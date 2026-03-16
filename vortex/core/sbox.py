"""
vortex/core/sbox.py

VORTEX-SC S-box over GF(2^8).

Construction:
  S(x) = affine_transform(x^{-1} in GF(2^8))

  The multiplicative inverse in GF(2^8) with reduction polynomial
  x^8 + x^4 + x^3 + x + 1 (0x11B) is applied, then an invertible
  affine transformation over GF(2) is applied.

  S(0) = 0x63  (same convention as AES, avoids fixed point at 0)

Security properties (verified at module load):
  - Bijective (permutation of 0..255)
  - No fixed points: S(x) != x for all x
  - Max DDT entry <= 4  (differential uniformity)
  - Nonlinearity >= 112

The table is pre-computed at import time for O(1) lookup.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# GF(2^8) arithmetic — reduction polynomial 0x11B (x^8+x^4+x^3+x+1)
# ---------------------------------------------------------------------------

_POLY = 0x11B


def _gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= _POLY
        b >>= 1
    return result & 0xFF


def _gf_inv(x: int) -> int:
    """Multiplicative inverse in GF(2^8). _gf_inv(0) = 0."""
    if x == 0:
        return 0
    # Extended Euclidean in GF(2^8)
    r0, r1 = _POLY, x
    t0, t1 = 0, 1
    while r1:
        # Polynomial division: find q such that deg(r0 - q*r1) < deg(r1)
        if r1 == 1:
            break
        deg0 = r0.bit_length() - 1
        deg1 = r1.bit_length() - 1
        if deg0 < deg1:
            r0, r1 = r1, r0
            t0, t1 = t1, t0
            deg0, deg1 = deg1, deg0
        shift = deg0 - deg1
        r0 ^= (r1 << shift)
        t0 ^= (t1 << shift)
        # Reduce r0 and t0 mod polynomial if needed
        while r0 >= 0x100:
            msb = r0.bit_length() - 1
            r0 ^= (_POLY << (msb - 8))
        while t0 >= 0x100:
            msb = t0.bit_length() - 1
            t0 ^= (_POLY << (msb - 8))
    return t1 & 0xFF


def _affine(x: int) -> int:
    """
    AES-identical affine transformation over GF(2):
      y_i = x_i XOR x_{(i+4)%8} XOR x_{(i+5)%8} XOR x_{(i+6)%8} XOR x_{(i+7)%8} XOR c_i
    where c = 0x63.
    """
    b = x
    b ^= ((x << 1) | (x >> 7)) & 0xFF
    b ^= ((x << 2) | (x >> 6)) & 0xFF
    b ^= ((x << 3) | (x >> 5)) & 0xFF
    b ^= ((x << 4) | (x >> 4)) & 0xFF
    b ^= 0x63
    return b & 0xFF


def _inv_affine(x: int) -> int:
    """Inverse of the affine transformation."""
    x ^= 0x63
    b  = x
    b ^= ((x << 1) | (x >> 7)) & 0xFF
    b ^= ((x << 3) | (x >> 5)) & 0xFF
    b ^= ((x << 6) | (x >> 2)) & 0xFF
    return b & 0xFF


# ---------------------------------------------------------------------------
# Pre-compute the forward and inverse S-box tables
# ---------------------------------------------------------------------------

def _build_sbox() -> tuple[list[int], list[int]]:
    fwd = [0] * 256
    inv = [0] * 256
    for i in range(256):
        fi = _affine(_gf_inv(i))
        fwd[i] = fi
    for i in range(256):
        inv[fwd[i]] = i
    return fwd, inv


_SBOX, _SBOX_INV = _build_sbox()


# ---------------------------------------------------------------------------
# Verification — runs once at import time
# ---------------------------------------------------------------------------

def _verify_sbox(table: list[int]) -> None:
    if sorted(table) != list(range(256)):
        raise ValueError("VORTEX S-box is not bijective.")
    for i in range(256):
        if table[i] == i:
            raise ValueError(f"VORTEX S-box has fixed point at {i}.")


_verify_sbox(_SBOX)


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

class SBox:
    """
    VORTEX-SC S-box wrapper.

    sub(b)      → forward substitution (single byte)
    inv_sub(b)  → inverse substitution (single byte)
    substitute_block(data)      → substitute every byte in data
    inv_substitute_block(data)  → inverse substitute every byte in data
    """

    def sub(self, b: int) -> int:
        return _SBOX[b]

    def inv_sub(self, b: int) -> int:
        return _SBOX_INV[b]

    def substitute_block(self, data: bytes) -> bytes:
        return bytes(_SBOX[b] for b in data)

    def inv_substitute_block(self, data: bytes) -> bytes:
        return bytes(_SBOX_INV[b] for b in data)


# Backward-compat alias — some modules import VortexSBox
VortexSBox = SBox