"""
vortex/utils/random.py

Secure random generation and deterministic IV/key derivation helpers.

Exports (matching vortex/utils/__init__.py imports):
  random_bytes(n)                         → n random bytes
  random_nonce()                          → 32-byte random nonce
  random_iv()                             → 32-byte random IV  (alias of random_nonce)
  random_salt()                           → 32-byte random salt
  random_key()                            → 64-byte random key (512-bit)
  derive_chunk_iv(msk, chunk_index, file_hash) → deterministic per-chunk IV
  derive_file_key(msk, filepath, dir_nonce)    → deterministic per-file key
  counter_to_block(nonce, counter)        → 32-byte CTR keystream block input
  xor_bytes(a, b)                         → XOR two equal-length byte strings
"""

from __future__ import annotations

import os
import struct
from hashlib import shake_256

from vortex.utils.constants import NONCE_SIZE, KEY_SIZE


# ---------------------------------------------------------------------------
# Secure random primitives
# ---------------------------------------------------------------------------

def random_bytes(n: int) -> bytes:
    """Return *n* cryptographically secure random bytes."""
    return os.urandom(n)


def random_nonce() -> bytes:
    """Return a fresh 256-bit (32-byte) random nonce."""
    return os.urandom(NONCE_SIZE)


def random_iv() -> bytes:
    """Return a fresh 256-bit random IV (alias of random_nonce)."""
    return os.urandom(NONCE_SIZE)


def random_salt() -> bytes:
    """Return a fresh 256-bit random salt (for KDF use)."""
    return os.urandom(NONCE_SIZE)


def random_key() -> bytes:
    """Return a fresh 512-bit (64-byte) random symmetric key."""
    return os.urandom(KEY_SIZE)


# ---------------------------------------------------------------------------
# Deterministic IV / key derivation helpers
# ---------------------------------------------------------------------------

def derive_chunk_iv(msk: bytes, chunk_index: int, file_hash: bytes) -> bytes:
    """
    Derive a deterministic per-chunk IV for chunked CBC file encryption.

    IV_i = SHAKE-256(MSK || chunk_index_be4 || file_hash)[:NONCE_SIZE]

    Binding the IV to (MSK, index, file_hash) means:
    - Different files → different IVs for the same chunk index
    - Different sessions → different IVs for the same file
    - Partial corruption stays isolated to one chunk
    """
    h = shake_256()
    h.update(msk)
    h.update(chunk_index.to_bytes(4, "big"))
    h.update(file_hash)
    return h.digest(NONCE_SIZE)


def derive_file_key(msk: bytes, filepath: str, dir_nonce: bytes) -> bytes:
    """
    Derive a deterministic per-file 512-bit key for directory encryption.

    key = SHAKE-256(MSK || filepath_utf8 || dir_nonce)[:KEY_SIZE]

    Compromise of one file key reveals nothing about other files.
    """
    h = shake_256()
    h.update(msk)
    h.update(filepath.encode("utf-8"))
    h.update(dir_nonce)
    return h.digest(KEY_SIZE)


# ---------------------------------------------------------------------------
# CTR mode helpers
# ---------------------------------------------------------------------------

def counter_to_block(nonce: bytes, counter: int) -> bytes:
    """
    Build a 32-byte CTR input block: nonce XOR'd with counter in the low 4 bytes.

    nonce   : 32-byte base nonce
    counter : int counter value (encoded as big-endian uint32 in bytes 28-31)
    """
    if len(nonce) != NONCE_SIZE:
        from vortex.exceptions import VortexNonceError
        raise VortexNonceError(
            f"counter_to_block: nonce must be {NONCE_SIZE}B, got {len(nonce)}B"
        )
    block = bytearray(nonce)
    # XOR the counter into the last 4 bytes
    ctr_bytes = struct.pack(">I", counter & 0xFFFFFFFF)
    block[28] ^= ctr_bytes[0]
    block[29] ^= ctr_bytes[1]
    block[30] ^= ctr_bytes[2]
    block[31] ^= ctr_bytes[3]
    return bytes(block)


# ---------------------------------------------------------------------------
# XOR helper
# ---------------------------------------------------------------------------

def xor_bytes(a: bytes, b: bytes) -> bytes:
    """
    XOR two equal-length byte strings.

    Raises ValueError if lengths differ.
    Used by CTR mode for plaintext ⊕ keystream.
    """
    if len(a) != len(b):
        raise ValueError(
            f"xor_bytes: length mismatch — {len(a)}B vs {len(b)}B"
        )
    return bytes(x ^ y for x, y in zip(a, b))