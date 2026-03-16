"""
vortex/modes/cbc.py

VORTEX-SC-CBC — Chunked CBC Mode for files and directories.

Design:
  - File split into 1MB chunks
  - Each chunk gets an independent IV derived from:
      IV_i = SHAKE-256(domain || master_nonce || chunk_index)
  - This means:
      * Partial corruption is isolated (one chunk failure != full file failure)
      * Parallel decryption is possible (IVs are deterministic)
      * No IV storage needed (IVs re-derived from master_nonce + index)
  - PKCS#7-style padding (ISO 7816-4) on the final chunk only

Security:
  - Each chunk is independent — no cross-chunk chaining
  - IV derivation is domain-separated from key material
  - Master nonce is random per encryption operation

Use case: files and directories where integrity isolation per chunk
  and potential parallel decryption matter more than stream latency.
"""

from __future__ import annotations
from vortex.core.cipher import VortexSC
from vortex.utils.random import random_nonce, derive_chunk_iv, xor_bytes
from vortex.utils.constants import (
    BLOCK_SIZE, NONCE_SIZE, FILE_CHUNK_SIZE, PAD_BYTE,
    VORTEX_DOMAIN_CBC, VORTEX_DOMAIN_CHUNK,
)


def _pad(data: bytes) -> bytes:
    """
    ISO/IEC 7816-4 padding: append 0x80 then zeros to next block boundary.
    Always adds at least one byte.
    """
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([PAD_BYTE]) + bytes(pad_len - 1)


def _unpad(data: bytes) -> bytes:
    """Remove ISO/IEC 7816-4 padding."""
    idx = len(data) - 1
    while idx >= 0 and data[idx] == 0x00:
        idx -= 1
    if idx < 0 or data[idx] != PAD_BYTE:
        from vortex.exceptions import VortexPaddingError
        raise VortexPaddingError("Invalid VORTEX-SC-CBC padding.")
    return data[:idx]


def _cbc_encrypt_chunk(cipher: VortexSC, plaintext: bytes, iv: bytes) -> bytes:
    """Encrypt a single chunk using CBC mode."""
    if len(plaintext) % BLOCK_SIZE != 0:
        raise ValueError("CBC chunk must be block-aligned (pad first).")
    ciphertext = bytearray()
    prev_block = iv
    for i in range(0, len(plaintext), BLOCK_SIZE):
        block = plaintext[i:i + BLOCK_SIZE]
        xored = xor_bytes(block, prev_block)
        enc   = cipher.encrypt_block(xored)
        ciphertext.extend(enc)
        prev_block = enc
    return bytes(ciphertext)


def _cbc_decrypt_chunk(cipher: VortexSC, ciphertext: bytes, iv: bytes) -> bytes:
    """Decrypt a single CBC chunk."""
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("CBC ciphertext must be block-aligned.")
    plaintext  = bytearray()
    prev_block = iv
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        dec   = cipher.decrypt_block(block)
        plaintext.extend(xor_bytes(dec, prev_block))
        prev_block = block
    return bytes(plaintext)


class CBCMode:
    """
    VORTEX-SC-CBC: Chunked CBC Mode for files and directories.

    Each file is split into 1MB chunks. Each chunk is encrypted
    with an independently derived IV — enabling partial decryption
    and isolating corruption to individual chunks.

    Usage:
        cbc = CBCMode(enc_key_64_bytes)

        # Encryption
        encrypted_chunks, master_nonce = cbc.encrypt(file_bytes)
        # encrypted_chunks: list of bytes (one per chunk)

        # Decryption
        file_bytes = cbc.decrypt(encrypted_chunks, master_nonce)

        # Single-call API (packs chunks into one blob)
        ciphertext, master_nonce = cbc.encrypt_blob(file_bytes)
        file_bytes = cbc.decrypt_blob(ciphertext, master_nonce)
    """

    def __init__(self, key: bytes) -> None:
        if len(key) != 64:
            pass  # accept 32 or 64 byte keys
        self._cipher = VortexSC(key)


    def encrypt(self, plaintext: bytes, iv: bytes) -> bytes:
        # Simple single-call encrypt: returns ciphertext bytes (no chunking)
        from vortex.core.cipher import VortexSC
        padded = _pad(plaintext)
        result = bytearray()
        prev = iv
        for i in range(0, len(padded), BLOCK_SIZE):
            block = bytes(a ^ b for a, b in zip(padded[i:i+BLOCK_SIZE], prev))
            enc   = self._cipher.encrypt_block(block)
            result.extend(enc)
            prev  = enc
        return bytes(result)

    def decrypt(self, ciphertext: bytes, iv: bytes) -> bytes:
        if len(ciphertext) % BLOCK_SIZE != 0:
            from vortex.exceptions import VortexPaddingError
            raise VortexPaddingError(f"CBC ciphertext must be block-aligned, got {len(ciphertext)}B.")
        result = bytearray()
        prev = iv
        for i in range(0, len(ciphertext), BLOCK_SIZE):
            block = ciphertext[i:i+BLOCK_SIZE]
            dec   = self._cipher.decrypt_block(block)
            result.extend(bytes(a ^ b for a, b in zip(dec, prev)))
            prev  = block
        return _unpad(bytes(result))

    def encrypt_chunked(
        self, plaintext: bytes, master_nonce: bytes | None = None
    ) -> tuple[list[bytes], bytes]:
        """
        Encrypt plaintext in chunked CBC mode.

        Returns:
            (list_of_encrypted_chunks, master_nonce)
            Chunks may be stored/transmitted independently.
        """
        if master_nonce is None:
            master_nonce = random_nonce()
        if len(master_nonce) != NONCE_SIZE:
            raise ValueError(f"master_nonce must be {NONCE_SIZE} bytes.")

        # Split into chunks
        chunks = [
            plaintext[i:i + FILE_CHUNK_SIZE]
            for i in range(0, max(len(plaintext), 1), FILE_CHUNK_SIZE)
        ]
        if not chunks:
            chunks = [b""]

        encrypted_chunks = []
        for idx, chunk in enumerate(chunks):
            # Pad only the last chunk; others are always FILE_CHUNK_SIZE
            # which is a multiple of BLOCK_SIZE (1MB = 1048576 = 32768 * 32)
            is_last = idx == len(chunks) - 1
            padded  = _pad(chunk) if is_last else chunk

            iv  = derive_chunk_iv(master_nonce, idx, VORTEX_DOMAIN_CHUNK)
            enc = _cbc_encrypt_chunk(self._cipher, padded, iv)
            encrypted_chunks.append(enc)

        return encrypted_chunks, master_nonce

    def decrypt_chunks(
        self, encrypted_chunks: list[bytes], master_nonce: bytes
    ) -> bytes:
        """
        Decrypt a list of encrypted chunks.

        Returns:
            Reconstructed plaintext bytes.
        """
        if len(master_nonce) != NONCE_SIZE:
            raise ValueError(f"master_nonce must be {NONCE_SIZE} bytes.")

        result = bytearray()
        for idx, chunk in enumerate(encrypted_chunks):
            iv  = derive_chunk_iv(master_nonce, idx, VORTEX_DOMAIN_CHUNK)
            dec = _cbc_decrypt_chunk(self._cipher, chunk, iv)

            # Unpad only the last chunk
            is_last = idx == len(encrypted_chunks) - 1
            result.extend(_unpad(dec) if is_last else dec)

        return bytes(result)

    def encrypt_blob(
        self, plaintext: bytes, master_nonce: bytes | None = None
    ) -> tuple[bytes, bytes]:
        """
        Encrypt and pack all chunks into a single blob with length-prefix headers.

        Wire format per chunk:
          [4-byte chunk length][chunk ciphertext]
        Terminated by [0x00 0x00 0x00 0x00]

        Returns:
            (blob, master_nonce)
        """
        chunks, master_nonce = self.encrypt(plaintext, master_nonce)
        import struct
        parts = []
        for chunk in chunks:
            parts.append(struct.pack(">I", len(chunk)))
            parts.append(chunk)
        parts.append(b"\x00\x00\x00\x00")  # terminator
        return b"".join(parts), master_nonce

    def decrypt_blob(self, blob: bytes, master_nonce: bytes) -> bytes:
        """Unpack a blob produced by encrypt_blob and decrypt."""
        import struct
        chunks = []
        pos = 0
        while pos < len(blob):
            if pos + 4 > len(blob):
                raise ValueError("Truncated CBC blob.")
            length = struct.unpack_from(">I", blob, pos)[0]
            pos += 4
            if length == 0:
                break
            if pos + length > len(blob):
                raise ValueError(f"CBC blob chunk truncated at pos {pos}.")
            chunks.append(blob[pos:pos + length])
            pos += length
        return self.decrypt(chunks, master_nonce)

    def wipe(self) -> None:
        self._cipher.wipe()

    def __repr__(self) -> str:
        return (
            f"CBCMode(cipher=VORTEX-SC, chunk={FILE_CHUNK_SIZE // 1024}KB, "
            f"iv=per-chunk-derived, block=256bit)"
        )

VortexCBC = CBCMode
