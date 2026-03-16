"""
vortex/utils — Shared utilities for VORTEX.
"""
from vortex.utils.random import (
    random_bytes, random_nonce, random_iv, random_salt,
    random_key, derive_chunk_iv, derive_file_key,
    counter_to_block, xor_bytes,
)
from vortex.utils.wipe import wipe_bytes, wipe_bytearray, secure_del, SecureBuffer
from vortex.utils.serialization import BinaryWriter, BinaryReader
from vortex.utils import constants

__all__ = [
    "random_bytes", "random_nonce", "random_iv", "random_salt", "random_key",
    "derive_chunk_iv", "derive_file_key", "counter_to_block", "xor_bytes",
    "wipe_bytes", "wipe_bytearray", "secure_del", "SecureBuffer",
    "BinaryWriter", "BinaryReader",
    "constants",
]