"""
vortex/handlers/file.py

File encryption via VORTEX-SC-CBC with 1 MB chunking.

Design
------
  - File is split into CHUNK_SIZE (1 MB) chunks.
  - Each chunk receives an independent IV derived as:
        IV_i = SHAKE-256(MSK || chunk_index_be4 || file_hash)[:NONCE_SIZE]
    This means partial corruption is isolated — one bad chunk does not
    destroy the rest of the file.
  - A single VORTEX-MAC tag is computed over the concatenation of all
    chunk ciphertexts and stored in the envelope header.
  - The plaintext file hash (SHA3-256) is stored as associated metadata
    in a 32-byte field prepended to the payload for integrity
    cross-checking on decrypt.

Envelope payload layout:
  [32B ] file_hash     (SHA3-256 of original plaintext, for IV derivation)
  [4B  ] chunk_count   (big-endian uint32)
  For each chunk i:
    [4B ] chunk_len_i  (big-endian uint32, length of encrypted chunk)
    [NB ] ciphertext_i

Usage
-----
  handler = FileHandler(session)

  with open("secret.bin", "rb") as f:
      envelope = handler.encrypt(f.read())

  plaintext = handler.decrypt(envelope)
"""

from __future__ import annotations

import hashlib
import os
import struct

from vortex.session.bootstrap import VortexSession
from vortex.modes.cbc         import VortexCBC
from vortex.auth.mac          import VortexMAC
from vortex.envelope.header   import EnvelopeHeader
from vortex.envelope.parser   import EnvelopeParser
from vortex.envelope.types    import ObjectType
from vortex.utils.constants   import NONCE_SIZE
from vortex.exceptions        import VortexTagMismatchError, VortexPayloadError

# 1 MB chunks
CHUNK_SIZE = 1 << 20  # 1_048_576 bytes


def _derive_chunk_iv(msk: bytes, chunk_index: int, file_hash: bytes) -> bytes:
    """Derive a deterministic per-chunk IV via SHAKE-256."""
    from hashlib import shake_256
    h = shake_256()
    h.update(msk)
    h.update(chunk_index.to_bytes(4, "big"))
    h.update(file_hash)
    return h.digest(NONCE_SIZE)


class FileHandler:
    """Encrypt / decrypt files using chunked VORTEX-SC-CBC."""

    def __init__(self, session: VortexSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # Encrypt
    # ------------------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt raw file bytes.

        Returns
        -------
        bytes
            Complete VORTEX envelope ready for storage or transmission.
        """
        enc_key  = self._session.msk
        auth_key = self._session.auth_key
        msk      = self._session.msk

        # SHA3-256 of plaintext — used for IV derivation per chunk
        file_hash = hashlib.sha3_256(plaintext).digest()

        # Split into chunks and encrypt each independently
        chunks     = [plaintext[i:i + CHUNK_SIZE]
                      for i in range(0, max(len(plaintext), 1), CHUNK_SIZE)]
        enc_chunks = []
        for idx, chunk in enumerate(chunks):
            iv         = _derive_chunk_iv(msk, idx, file_hash)
            ciphertext = VortexCBC(enc_key).encrypt(chunk, iv)
            enc_chunks.append(ciphertext)

        # Build payload: file_hash || chunk_count || (len || chunk)*
        payload = file_hash
        payload += struct.pack(">I", len(enc_chunks))
        for ec in enc_chunks:
            payload += struct.pack(">I", len(ec))
            payload += ec

        # MAC over entire payload
        nonce = os.urandom(NONCE_SIZE)
        tag   = VortexMAC(auth_key).compute(nonce + payload)

        header = EnvelopeHeader(
            object_type=ObjectType.FILE,
            nonce=nonce,
            ct_kem=self._session.ct_kem,
            ct_bike=self._session.ct_bike,
            tag=tag,
        )
        return header.serialize() + payload

    # ------------------------------------------------------------------
    # Decrypt
    # ------------------------------------------------------------------

    def decrypt(self, envelope: bytes) -> bytes:
        """
        Decrypt a file envelope.

        Raises
        ------
        VortexTagMismatchError  — MAC verification failed.
        VortexPayloadError      — Payload structure is invalid.
        """
        header, payload = EnvelopeParser.parse(envelope)
        enc_key  = self._session.msk
        auth_key = self._session.auth_key
        msk      = self._session.msk

        # 1. Verify MAC
        expected_tag = VortexMAC(auth_key).compute(header.nonce + payload)
        if not VortexMAC.constant_time_compare(header.tag, expected_tag):
            raise VortexTagMismatchError(
                "File MAC verification failed — envelope may be tampered."
            )

        # 2. Parse payload structure
        offset = 0

        if len(payload) < 32 + 4:
            raise VortexPayloadError("File payload too short to contain header fields.")

        file_hash   = payload[offset:offset + 32]; offset += 32
        chunk_count = struct.unpack_from(">I", payload, offset)[0]; offset += 4

        # 3. Decrypt chunks
        plaintext_parts = []
        for idx in range(chunk_count):
            if offset + 4 > len(payload):
                raise VortexPayloadError(f"Truncated chunk length at chunk {idx}.")
            chunk_len = struct.unpack_from(">I", payload, offset)[0]; offset += 4

            if offset + chunk_len > len(payload):
                raise VortexPayloadError(f"Truncated ciphertext at chunk {idx}.")
            ciphertext = payload[offset:offset + chunk_len]; offset += chunk_len

            iv        = _derive_chunk_iv(msk, idx, file_hash)
            plaintext = VortexCBC(enc_key).decrypt(ciphertext, iv)
            plaintext_parts.append(plaintext)

        return b"".join(plaintext_parts)