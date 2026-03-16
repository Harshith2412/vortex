"""
vortex/handlers/document.py

PDF / document encryption via VORTEX-SC-GCM.

Design
------
  Documents carry metadata (filename, timestamp, author, mime type)
  that should be readable without decrypting the body. VORTEX-SC-GCM
  handles this via Associated Authenticated Data (AAD):

    - AAD  : metadata fields — authenticated but NOT encrypted.
    - Body : document bytes  — encrypted AND authenticated.

  The GCM authentication tag covers both AAD and body ciphertext, so
  any tampering with the metadata is detected during decryption even
  though the metadata itself is stored in plaintext.

  AAD is serialised as a length-prefixed UTF-8 JSON string and stored
  in the payload so recipients can read it before decryption. Callers
  provide metadata as a plain dict[str, str].

Envelope payload layout:
  [2B ] aad_len          (big-endian uint16)
  [NB ] aad              (UTF-8 JSON of metadata dict, plaintext)
  [NB ] ciphertext       (GCM-encrypted document body)

  header.nonce is the random 256-bit GCM nonce.
  header.tag   is the 256-bit VORTEX-MAC / GCM auth tag.

Usage
-----
  handler = DocumentHandler(session)

  meta     = {"filename": "report.pdf", "author": "alice", "ts": "2025-01-01"}
  envelope = handler.encrypt(pdf_bytes, metadata=meta)
  body, meta_out = handler.decrypt(envelope)
"""

from __future__ import annotations

import json
import os
import struct

from vortex.session.bootstrap import VortexSession
from vortex.modes.gcm         import VortexGCM
from vortex.auth.mac          import VortexMAC
from vortex.envelope.header   import EnvelopeHeader
from vortex.envelope.parser   import EnvelopeParser
from vortex.envelope.types    import ObjectType
from vortex.utils.constants   import NONCE_SIZE
from vortex.exceptions        import VortexTagMismatchError, VortexPayloadError


class DocumentHandler:
    """Encrypt / decrypt PDFs and documents with metadata AAD."""

    def __init__(self, session: VortexSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # Encrypt
    # ------------------------------------------------------------------

    def encrypt(
        self,
        body: bytes,
        metadata: dict[str, str] | None = None,
    ) -> bytes:
        """
        Encrypt a document.

        Parameters
        ----------
        body     : bytes
            Raw document bytes (PDF, DOCX, etc.).
        metadata : dict[str, str], optional
            Plaintext metadata fields (filename, author, timestamp, …).
            Authenticated but not encrypted.

        Returns
        -------
        bytes
            Complete VORTEX envelope.
        """
        enc_key  = self._session.msk
        auth_key = self._session.auth_key

        aad_bytes = json.dumps(metadata or {}, separators=(",", ":")).encode("utf-8")
        nonce     = os.urandom(NONCE_SIZE)

        # 1. GCM-style encrypt: body encrypted, AAD authenticated
        ciphertext, gcm_tag = VortexGCM(enc_key).encrypt(body, nonce, aad=aad_bytes)

        # 2. Build payload: aad || ciphertext
        #    gcm_tag is folded into the VORTEX-MAC below alongside the header
        payload  = struct.pack(">H", len(aad_bytes))
        payload += aad_bytes
        payload += ciphertext

        # 3. VORTEX-MAC over nonce || gcm_tag || payload
        #    Binding gcm_tag into the outer MAC prevents tag stripping attacks.
        tag = VortexMAC(auth_key).compute(nonce + gcm_tag + payload)

        header = EnvelopeHeader(
            object_type=ObjectType.DOCUMENT,
            nonce=nonce,
            ct_kem=self._session.ct_kem,
            ct_bike=self._session.ct_bike,
            tag=tag,
        )
        # gcm_tag stored as a 32-byte field immediately after header,
        # before the aad/ciphertext payload.
        return header.serialize() + gcm_tag + payload

    # ------------------------------------------------------------------
    # Decrypt
    # ------------------------------------------------------------------

    def decrypt(self, envelope: bytes) -> tuple[bytes, dict[str, str]]:
        """
        Decrypt a document envelope.

        Returns
        -------
        (body, metadata) : tuple[bytes, dict[str, str]]
            Decrypted document bytes and the authenticated metadata dict.

        Raises
        ------
        VortexTagMismatchError  — Outer MAC or GCM tag verification failed.
        VortexPayloadError      — Payload structure is malformed.
        """
        from vortex.utils.constants import TAG_SIZE

        header, raw = EnvelopeParser.parse(envelope)
        enc_key  = self._session.msk
        auth_key = self._session.auth_key
        nonce    = header.nonce

        # 1. Split GCM tag (first TAG_SIZE bytes) from the rest
        if len(raw) < TAG_SIZE:
            raise VortexPayloadError("Document payload too short to contain GCM tag.")
        gcm_tag = raw[:TAG_SIZE]
        payload = raw[TAG_SIZE:]

        # 2. Verify outer VORTEX-MAC
        expected_tag = VortexMAC(auth_key).compute(nonce + gcm_tag + payload)
        if not VortexMAC.constant_time_compare(header.tag, expected_tag):
            raise VortexTagMismatchError(
                "Document MAC verification failed — envelope may be tampered."
            )

        # 3. Parse payload → aad || ciphertext
        if len(payload) < 2:
            raise VortexPayloadError("Document payload too short.")

        aad_len    = struct.unpack_from(">H", payload, 0)[0]
        offset     = 2

        if offset + aad_len > len(payload):
            raise VortexPayloadError("Truncated AAD in document payload.")

        aad_bytes  = payload[offset:offset + aad_len]; offset += aad_len
        ciphertext = payload[offset:]

        if not ciphertext:
            raise VortexPayloadError("No ciphertext in document payload.")

        # 4. GCM decrypt — verifies gcm_tag over (aad, ciphertext)
        body = VortexGCM(enc_key).decrypt(ciphertext, nonce, gcm_tag, aad=aad_bytes)

        # 5. Deserialise metadata
        try:
            metadata: dict[str, str] = json.loads(aad_bytes.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise VortexPayloadError(f"Invalid AAD JSON in document: {exc}") from exc

        return body, metadata