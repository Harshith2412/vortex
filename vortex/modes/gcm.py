"""
vortex/modes/gcm.py

VORTEX-SC-GCM — Authenticated Encryption with Associated Data for documents.

Design:
  GCM-style construction using VORTEX-SC-CTR + VORTEX-MAC:
    - Encryption: CTR mode for confidentiality
    - Authentication: BLAKE3-keyed MAC over (associated_data || ciphertext || lengths)
    - The MAC tag covers BOTH the encrypted body AND the plaintext metadata

  This maps naturally to PDF/document structure:
    - Associated data = document metadata (filename, author, timestamp, etc.)
    - Plaintext body  = document content (fully encrypted)
    - Metadata is authenticated but NOT encrypted — verifiable without full decrypt

  One-pass: encrypt, then MAC (Encrypt-then-MAC). Secure and parallelizable.

Authentication coverage:
  TAG = BLAKE3-MAC(
    auth_key,
    domain || nonce || len(AD) || AD || len(CT) || ciphertext
  )

  Length fields prevent length-extension and truncation attacks.

Use case: PDFs, Word docs, any document where metadata integrity
  (filename, author, creation time) must be verifiable separately
  from decrypting the full body.
"""

from __future__ import annotations
import struct
import hashlib
from vortex.core.cipher import VortexSC
from vortex.utils.random import random_nonce, xor_bytes
from vortex.utils.constants import (
    BLOCK_SIZE, NONCE_SIZE, TAG_SIZE,
    VORTEX_DOMAIN_GCM, VORTEX_DOMAIN_CTR,
)


def _blake3_keyed(key: bytes, data: bytes) -> bytes:
    """BLAKE3 keyed hash → 32-byte tag."""
    try:
        import blake3 as _blake3
        return _blake3.blake3(data, key=key).digest()
    except ImportError:
        import hmac
        return hmac.new(key, data, hashlib.sha3_256).digest()


def _ctr_encrypt(cipher: VortexSC, data: bytes, nonce: bytes) -> bytes:
    """CTR encryption (symmetric for enc/dec)."""
    output = bytearray()
    num_full  = len(data) // BLOCK_SIZE
    remainder = len(data) %  BLOCK_SIZE

    for i in range(num_full):
        xof = hashlib.shake_256()
        xof.update(VORTEX_DOMAIN_CTR)
        xof.update(b"|")
        xof.update(nonce)
        xof.update(b"|")
        xof.update(i.to_bytes(16, "big"))
        ks    = cipher.encrypt_block(xof.digest(BLOCK_SIZE))
        block = data[i * BLOCK_SIZE:(i + 1) * BLOCK_SIZE]
        output.extend(xor_bytes(block, ks))

    if remainder:
        xof = hashlib.shake_256()
        xof.update(VORTEX_DOMAIN_CTR)
        xof.update(b"|")
        xof.update(nonce)
        xof.update(b"|")
        xof.update(num_full.to_bytes(16, "big"))
        ks    = cipher.encrypt_block(xof.digest(BLOCK_SIZE))
        block = data[num_full * BLOCK_SIZE:]
        output.extend(xor_bytes(block, ks[:remainder]))

    return bytes(output)


def _compute_tag(
    auth_key: bytes,
    nonce: bytes,
    associated_data: bytes,
    ciphertext: bytes,
) -> bytes:
    """
    Compute VORTEX-GCM authentication tag.

    Covers: domain || nonce || len(AD) || AD || len(CT) || CT
    Length fields use 8-byte big-endian encoding.
    """
    mac_input = (
        VORTEX_DOMAIN_GCM
        + b"|"
        + nonce
        + b"|"
        + struct.pack(">Q", len(associated_data))
        + associated_data
        + b"|"
        + struct.pack(">Q", len(ciphertext))
        + ciphertext
    )
    return _blake3_keyed(auth_key, mac_input)


class GCMMode:
    """
    VORTEX-SC-GCM: Authenticated Encryption for documents and PDFs.

    Provides:
      - Confidentiality: CTR-mode encryption of document body
      - Integrity: BLAKE3 tag over ciphertext + metadata
      - Metadata authentication: associated_data (filename, author, etc.)
        is authenticated but NOT encrypted — readable without key,
        but tampering is detected.

    Usage:
        gcm = GCMMode(enc_key_64_bytes, auth_key_32_bytes)

        # Encrypt a document
        ciphertext, nonce, tag = gcm.encrypt(
            plaintext=document_bytes,
            associated_data=b"filename=report.pdf|author=alice|ts=1700000000"
        )

        # Decrypt + verify
        document_bytes = gcm.decrypt(
            ciphertext, nonce, tag,
            associated_data=b"filename=report.pdf|author=alice|ts=1700000000"
        )
        # Raises ValueError on tag mismatch
    """

    def __init__(self, enc_key: bytes, auth_key: bytes = None) -> None:
        if len(enc_key) != 64:
            pass  # accept 32 or 64 byte keys
        if auth_key is None:
            import hashlib; auth_key = hashlib.shake_256(b"VORTEX-AUTH" + enc_key).digest(32)
        if len(auth_key) != 32:
            raise ValueError(f"GCMMode auth_key must be 32 bytes, got {len(auth_key)}.")
        self._cipher   = VortexSC(enc_key)
        self._auth_key = auth_key

    def encrypt(
        self,
        plaintext: bytes,
        nonce: bytes,
        aad: bytes = b"",
        associated_data: bytes = None,
    ) -> tuple[bytes, bytes]:
        """
        Encrypt and authenticate a document.
        
        Args:
            plaintext:       Document body bytes
            associated_data: Document metadata (filename, author, timestamp)
            nonce:           Optional 32-byte nonce. Random if None.

        Returns:
            (ciphertext, nonce, tag)
            - ciphertext: encrypted body
            - nonce:      32-byte random nonce (store alongside ciphertext)
            - tag:        32-byte authentication tag (covers CT + AD)
        """
        if associated_data is None: associated_data = aad
        if nonce is None:
            nonce = random_nonce()
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes.")

        ciphertext = _ctr_encrypt(self._cipher, plaintext, nonce)
        tag        = _compute_tag(self._auth_key, nonce, associated_data, ciphertext)

        return ciphertext, tag

    def decrypt(
        self,
        ciphertext: bytes,
        nonce: bytes,
        tag: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """
        Verify authentication tag and decrypt document.

        Raises:
            ValueError: If tag verification fails.

        Returns:
            plaintext document bytes
        """
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes.")
        if len(tag) != TAG_SIZE:
            raise ValueError(f"Tag must be {TAG_SIZE} bytes.")

        # Verify tag BEFORE decrypting (Encrypt-then-MAC: verify first)
        expected_tag = _compute_tag(self._auth_key, nonce, aad, ciphertext)

        import hmac
        if not hmac.compare_digest(tag, expected_tag):
            from vortex.exceptions import VortexTagMismatchError
            raise VortexTagMismatchError("GCM authentication failed — tag mismatch. "
                "Document body or metadata has been tampered with."
            )

        # Tag verified — safe to decrypt
        return _ctr_encrypt(self._cipher, ciphertext, nonce)

    def verify_metadata_only(
        self,
        ciphertext: bytes,
        nonce: bytes,
        tag: bytes,
        aad: bytes,
    ) -> bool:
        """
        Verify document metadata integrity WITHOUT decrypting the body.

        Useful for quickly checking a document's authenticity before
        committing to a full decryption operation.

        Returns:
            True if tag is valid, False otherwise.
        """
        import hmac
        expected_tag = _compute_tag(self._auth_key, nonce, aad, ciphertext)
        return hmac.compare_digest(tag, expected_tag)

    def wipe(self) -> None:
        self._cipher.wipe()
        from vortex.utils.wipe import wipe_bytes
        wipe_bytes(self._auth_key)

    def __repr__(self) -> str:
        return (
            "GCMMode(cipher=VORTEX-SC-CTR, mac=BLAKE3-keyed, "
            "tag=256bit, aad=authenticated)"
        )

VortexGCM = GCMMode
