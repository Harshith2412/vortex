"""
vortex/handlers/database.py

Database record encryption via VORTEX-SC-SIV.

Design
------
  SIV (Synthetic IV) mode is nonce-misuse resistant. Under transaction
  rollbacks or replication replays a database may encrypt the same
  plaintext twice with the same nonce. Standard GCM fails catastrophically
  in this case; SIV degrades gracefully to deterministic encryption —
  identical plaintext + identical context → identical ciphertext, which
  leaks equality but nothing else.

  Synthetic IV derivation:
      SIV = SHAKE-256(AUTH_KEY || context || plaintext)[:NONCE_SIZE]

  The SIV is then used as the CTR nonce for actual encryption:
      ciphertext = VORTEX-SC-CTR(ENC_KEY, SIV).encrypt(plaintext)

  context is caller-supplied associated data (table name, primary key,
  schema version, etc.) — authenticated but not encrypted.

Envelope payload layout:
  [2B ] context_len    (big-endian uint16)
  [NB ] context        (associated data, plaintext)
  [NB ] ciphertext     (SIV-encrypted record bytes)

  The SIV itself lives in header.nonce.

Usage
-----
  handler = DatabaseHandler(session)

  ctx      = b"users:id=42:v1"
  envelope = handler.encrypt(record_bytes, context=ctx)
  record   = handler.decrypt(envelope)
"""

from __future__ import annotations

import struct
from hashlib import shake_256

from vortex.session.bootstrap import VortexSession
from vortex.modes.ctr         import VortexCTR
from vortex.auth.mac          import VortexMAC
from vortex.envelope.header   import EnvelopeHeader
from vortex.envelope.parser   import EnvelopeParser
from vortex.envelope.types    import ObjectType
from vortex.utils.constants   import NONCE_SIZE
from vortex.exceptions        import VortexTagMismatchError, VortexPayloadError


def _derive_siv(auth_key: bytes, context: bytes, plaintext: bytes) -> bytes:
    """
    Derive a Synthetic IV from auth_key, context, and plaintext.

    Using auth_key (not enc_key) for SIV derivation keeps the two
    key usages separated: enc_key is only ever seen by the cipher,
    auth_key is only ever seen by the MAC / SIV derivation path.
    """
    h = shake_256()
    h.update(auth_key)
    h.update(context)
    h.update(plaintext)
    return h.digest(NONCE_SIZE)


class DatabaseHandler:
    """Encrypt / decrypt database records using VORTEX-SC-SIV."""

    def __init__(self, session: VortexSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # Encrypt
    # ------------------------------------------------------------------

    def encrypt(self, plaintext: bytes, context: bytes = b"") -> bytes:
        """
        Encrypt a database record.

        Parameters
        ----------
        plaintext : bytes
            Serialised record bytes (JSON, msgpack, raw binary, etc.).
        context   : bytes
            Associated data (table, PK, schema version). Authenticated
            and used for SIV derivation but NOT encrypted.

        Returns
        -------
        bytes
            Complete VORTEX envelope.
        """
        enc_key  = self._session.msk
        auth_key = self._session.auth_key

        # 1. Derive SIV — deterministic from (auth_key, context, plaintext)
        siv = _derive_siv(auth_key, context, plaintext)

        # 2. Encrypt with SIV as CTR nonce
        ciphertext = VortexCTR(enc_key).encrypt(plaintext, siv)

        # 3. Build payload: context || ciphertext
        payload  = struct.pack(">H", len(context))
        payload += context
        payload += ciphertext

        # 4. MAC over SIV || payload (binds ciphertext to its context)
        tag = VortexMAC(auth_key).compute(siv + payload)

        header = EnvelopeHeader(
            object_type=ObjectType.DATABASE,
            nonce=siv,                     # SIV stored as nonce field
            ct_kem=self._session.ct_kem,
            ct_bike=self._session.ct_bike,
            tag=tag,
        )
        return header.serialize() + payload

    # ------------------------------------------------------------------
    # Decrypt
    # ------------------------------------------------------------------

    def decrypt(self, envelope: bytes) -> tuple[bytes, bytes]:
        """
        Decrypt a database record envelope.

        Returns
        -------
        (plaintext, context) : tuple[bytes, bytes]
            Decrypted record bytes and the associated context data.

        Raises
        ------
        VortexTagMismatchError  — MAC verification failed.
        VortexPayloadError      — Payload structure is invalid.
        """
        header, payload = EnvelopeParser.parse(envelope)
        enc_key  = self._session.msk
        auth_key = self._session.auth_key
        siv      = header.nonce

        # 1. Verify MAC
        expected_tag = VortexMAC(auth_key).compute(siv + payload)
        if not VortexMAC.constant_time_compare(header.tag, expected_tag):
            raise VortexTagMismatchError(
                "Database record MAC verification failed — may be tampered."
            )

        # 2. Parse payload
        if len(payload) < 2:
            raise VortexPayloadError("Database payload too short.")

        ctx_len    = struct.unpack_from(">H", payload, 0)[0]
        offset     = 2

        if offset + ctx_len > len(payload):
            raise VortexPayloadError("Truncated context in database payload.")

        context    = payload[offset:offset + ctx_len]; offset += ctx_len
        ciphertext = payload[offset:]

        if not ciphertext:
            raise VortexPayloadError("No ciphertext in database payload.")

        # 3. Decrypt — SIV is the CTR nonce
        plaintext = VortexCTR(enc_key).decrypt(ciphertext, siv)
        return plaintext, context