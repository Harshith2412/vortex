"""
vortex/utils/serialization.py

Lightweight binary serialisation helpers for VORTEX envelope headers.

BinaryWriter  — sequential big-endian write buffer
BinaryReader  — sequential big-endian read cursor

Supported field types:
  write_fixed(b)   / read_fixed(n)    — exact-length byte field
  write_u8(v)      / read_u8()        — unsigned 8-bit integer
  write_u16(v)     / read_u16()       — unsigned 16-bit big-endian integer
  write_u32(v)     / read_u32()       — unsigned 32-bit big-endian integer
  write_lv16(b)    / read_lv16()      — 2-byte length prefix + payload
  write_lv32(b)    / read_lv32()      — 4-byte length prefix + payload
"""

from __future__ import annotations

import struct


class BinaryWriter:
    """Accumulates bytes sequentially into an internal buffer."""

    def __init__(self) -> None:
        self._buf: list[bytes] = []

    # ── Primitives ────────────────────────────────────────────────

    def write_fixed(self, data: bytes) -> None:
        """Append a fixed-length byte field with no length prefix."""
        self._buf.append(data)

    def write_u8(self, value: int) -> None:
        """Append an unsigned 8-bit integer."""
        self._buf.append(struct.pack("B", value))

    def write_u16(self, value: int) -> None:
        """Append an unsigned 16-bit big-endian integer."""
        self._buf.append(struct.pack(">H", value))

    def write_u32(self, value: int) -> None:
        """Append an unsigned 32-bit big-endian integer."""
        self._buf.append(struct.pack(">I", value))

    # ── Length-prefixed fields ─────────────────────────────────────

    def write_lv16(self, data: bytes) -> None:
        """Append a 2-byte big-endian length prefix followed by *data*."""
        if len(data) > 0xFFFF:
            raise ValueError(
                f"write_lv16: data too large ({len(data)}B > 65535B)"
            )
        self.write_u16(len(data))
        self._buf.append(data)

    def write_lv32(self, data: bytes) -> None:
        """Append a 4-byte big-endian length prefix followed by *data*."""
        self.write_u32(len(data))
        self._buf.append(data)

    # ── Finalise ──────────────────────────────────────────────────

    def finalize(self) -> bytes:
        """Return all accumulated bytes as a single bytes object."""
        return b"".join(self._buf)


class BinaryReader:
    """
    Sequential big-endian read cursor over an existing bytes buffer.

    Tracks the current read position via `self.position`.
    All read methods advance the cursor automatically.
    """

    def __init__(self, data: bytes) -> None:
        self._data    = data
        self.position = 0

    # ── Internal ──────────────────────────────────────────────────

    def _require(self, n: int) -> None:
        if self.position + n > len(self._data):
            raise ValueError(
                f"BinaryReader: need {n}B at offset {self.position}, "
                f"only {len(self._data) - self.position}B remaining"
            )

    # ── Primitives ────────────────────────────────────────────────

    def read_fixed(self, n: int) -> bytes:
        """Read exactly *n* bytes and advance the cursor."""
        self._require(n)
        out            = self._data[self.position : self.position + n]
        self.position += n
        return out

    def read_u8(self) -> int:
        """Read an unsigned 8-bit integer."""
        self._require(1)
        value          = self._data[self.position]
        self.position += 1
        return value

    def read_u16(self) -> int:
        """Read an unsigned 16-bit big-endian integer."""
        self._require(2)
        (value,)       = struct.unpack_from(">H", self._data, self.position)
        self.position += 2
        return value

    def read_u32(self) -> int:
        """Read an unsigned 32-bit big-endian integer."""
        self._require(4)
        (value,)       = struct.unpack_from(">I", self._data, self.position)
        self.position += 4
        return value

    # ── Length-prefixed fields ─────────────────────────────────────

    def read_lv16(self) -> bytes:
        """Read a 2-byte big-endian length prefix then that many bytes."""
        length = self.read_u16()
        return self.read_fixed(length)

    def read_lv32(self) -> bytes:
        """Read a 4-byte big-endian length prefix then that many bytes."""
        length = self.read_u32()
        return self.read_fixed(length)

    # ── Remaining ─────────────────────────────────────────────────

    def remaining(self) -> int:
        """Return the number of unread bytes."""
        return len(self._data) - self.position

    def read_remaining(self) -> bytes:
        """Read and return all remaining bytes."""
        return self.read_fixed(self.remaining())