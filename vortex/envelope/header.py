"""
vortex/envelope/header.py

Binary envelope header for all VORTEX encrypted objects.

Every encrypted object begins with this header:

  [4B  ] Magic       = b"VRTX"
  [1B  ] Version     = 0x01
  [1B  ] ObjectType  = TYPE_MESSAGE | FILE | DATABASE | DOCUMENT | DIRECTORY
  [32B ] Nonce       (session/encryption nonce)
  [2B  ] ct_kem len  + [N B] ct_kem   (ML-KEM ciphertext)
  [2B  ] ct_bike len + [N B] ct_bike  (BIKE ciphertext)
  [32B ] MAC tag     (VORTEX-MAC over header fields)
  --- payload follows ---
"""

from __future__ import annotations
from vortex.utils.serialization import BinaryWriter, BinaryReader
from vortex.utils.constants import (
    ENVELOPE_MAGIC, VORTEX_VERSION_BYTE, NONCE_SIZE, TAG_SIZE,
)
from vortex.envelope.types import ObjectType


class EnvelopeHeader:
    def __init__(
        self,
        object_type: int,
        nonce:       bytes,
        ct_kem:      bytes,
        ct_bike:     bytes,
        tag:         bytes,
    ) -> None:
        self.object_type = object_type
        self.nonce       = nonce
        self.ct_kem      = ct_kem
        self.ct_bike     = ct_bike
        self.tag         = tag

    def serialize(self) -> bytes:
        w = BinaryWriter()
        w.write_fixed(ENVELOPE_MAGIC)
        w.write_u8(VORTEX_VERSION_BYTE)
        w.write_u8(self.object_type)
        w.write_fixed(self.nonce)
        w.write_lv16(self.ct_kem)
        w.write_lv16(self.ct_bike)
        w.write_fixed(self.tag)
        return w.finalize()

    @classmethod
    def deserialize(cls, data: bytes) -> tuple["EnvelopeHeader", int]:
        """Parse header from bytes. Returns (header, bytes_consumed)."""
        r = BinaryReader(data)
        magic = r.read_fixed(4)
        if magic != ENVELOPE_MAGIC:
            raise ValueError(f"Invalid VORTEX magic: {magic!r}")
        version = r.read_u8()
        if version != VORTEX_VERSION_BYTE:
            raise ValueError(f"Unsupported VORTEX version: {version}")
        object_type = r.read_u8()
        if not ObjectType.is_valid(object_type):
            raise ValueError(f"Unknown object type: 0x{object_type:02x}")
        nonce   = r.read_fixed(NONCE_SIZE)
        ct_kem  = r.read_lv16()
        ct_bike = r.read_lv16()
        tag     = r.read_fixed(TAG_SIZE)
        return cls(object_type, nonce, ct_kem, ct_bike, tag), r.position

    def __repr__(self) -> str:
        return (
            f"EnvelopeHeader(type={ObjectType.name(self.object_type)}, "
            f"nonce={self.nonce.hex()[:16]}..., "
            f"ct_kem={len(self.ct_kem)}B, ct_bike={len(self.ct_bike)}B)"
        )