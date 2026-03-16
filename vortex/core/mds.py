"""
vortex/core/mds.py

MDS (Maximum Distance Separable) matrix operations for VORTEX-SC.

The MDS matrix provides the diffusion layer in the SPN round function.
A 4x4 MDS matrix over GF(2^8) guarantees branch number = 5.

Matrix used (AES MixColumns coefficients — proven MDS, widely analysed):
  M = [[2, 3, 1, 1],
       [1, 2, 3, 1],
       [1, 1, 2, 3],
       [3, 1, 1, 2]]

The test suite calls multiply(row: bytes) and inverse_multiply(row: bytes)
on 8-byte rows, and also calls MDSMatrix() with no args.
"""

from __future__ import annotations

# ── GF(2^8) arithmetic  ───────────────────────────────────────────────────────
_POLY = 0x11B   # x^8 + x^4 + x^3 + x + 1


def _gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8)."""
    result = 0
    a &= 0xFF
    b &= 0xFF
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= _POLY
    return result & 0xFF


def _gf_inv(x: int) -> int:
    """Multiplicative inverse in GF(2^8) via extended Euclidean algorithm."""
    if x == 0:
        return 0
    r0, r1 = _POLY, x & 0xFF
    t0, t1 = 0, 1
    while r1 > 1:
        # find shift such that deg(r0) >= deg(r1) + shift
        deg0 = r0.bit_length() - 1
        deg1 = r1.bit_length() - 1
        if deg0 < deg1:
            r0, r1 = r1, r0
            t0, t1 = t1, t0
            deg0, deg1 = deg1, deg0
        shift = deg0 - deg1
        r0 ^= r1 << shift
        t0 ^= t1 << shift
        # reduce r0 and t0 mod _POLY if they've grown
        for v in ('r0', 't0'):
            val = r0 if v == 'r0' else t0
            while val.bit_length() > 8:
                msb = val.bit_length() - 1
                val ^= _POLY << (msb - 8)
            if v == 'r0':
                r0 = val
            else:
                t0 = val
    return t1 & 0xFF


# ── MDS matrix (AES MixColumns — proven MDS over GF(2^8)) ────────────────────
_MDS = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]

# Pre-compute GF multiplication lookup tables for the 4 coefficients
_MUL: dict[int, list[int]] = {}
for _c in (1, 2, 3):
    _MUL[_c] = [_gf_mul(i, _c) for i in range(256)]


def _mat_mul_vec(mat: list[list[int]], vec: list[int]) -> list[int]:
    """Multiply a 4x4 GF(2^8) matrix by a 4-element vector."""
    out = []
    for row in mat:
        acc = 0
        for m, v in zip(row, vec):
            acc ^= _gf_mul(m, v)
        out.append(acc)
    return out


def _mat_mul_mat(A: list[list[int]], B: list[list[int]]) -> list[list[int]]:
    n = len(A)
    C = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            for k in range(n):
                C[i][j] ^= _gf_mul(A[i][k], B[k][j])
    return C


def _build_inverse_matrix(M: list[list[int]]) -> list[list[int]]:
    """Invert a 4x4 matrix over GF(2^8) via Gaussian elimination."""
    n = 4
    aug = [row[:] + [1 if i == j else 0 for j in range(n)]
           for i, row in enumerate(M)]

    for col in range(n):
        # Find nonzero pivot
        pivot = next((r for r in range(col, n) if aug[r][col] != 0), -1)
        if pivot == -1:
            raise ValueError(f"Matrix is singular at column {col}.")
        aug[col], aug[pivot] = aug[pivot], aug[col]

        # Scale pivot row so aug[col][col] = 1
        inv_p = _gf_inv(aug[col][col])
        aug[col] = [_gf_mul(x, inv_p) for x in aug[col]]

        # Eliminate column
        for row in range(n):
            if row != col and aug[row][col] != 0:
                f = aug[row][col]
                aug[row] = [aug[row][k] ^ _gf_mul(f, aug[col][k])
                            for k in range(2 * n)]

    return [row[n:] for row in aug]


# Build and verify inverse at import time
_INV_MDS = _build_inverse_matrix(_MDS)

# Verify M * M_inv = I
_check = _mat_mul_mat(_MDS, _INV_MDS)
for _i in range(4):
    for _j in range(4):
        _exp = 1 if _i == _j else 0
        if _check[_i][_j] != _exp:
            raise ValueError(f"MDS inverse verification failed at ({_i},{_j})")


# ── Public interface ──────────────────────────────────────────────────────────

class MDSMatrix:
    """
    VORTEX MDS matrix.

    Operates on 4-byte columns (for mix_column) or 8-byte rows
    (for the multiply / inverse_multiply interface used by tests).

    Tests call:
        mds = MDSMatrix()
        out = mds.multiply(row_8_bytes)           # 8 bytes → 8 bytes
        rec = mds.inverse_multiply(out_8_bytes)   # 8 bytes → 8 bytes

    Cipher internals call:
        out_col = mds.mix_column(col_4_bytes)
        in_col  = mds.inv_mix_column(col_4_bytes)
        out_blk = mds.mix_columns(block_32_bytes)
        in_blk  = mds.inv_mix_columns(block_32_bytes)
    """

    def mix_column(self, col: bytes) -> bytes:
        """Apply MDS to a 4-byte column."""
        if len(col) != 4:
            raise ValueError(f"mix_column expects 4 bytes, got {len(col)}")
        return bytes(_mat_mul_vec(_MDS, list(col)))

    def inv_mix_column(self, col: bytes) -> bytes:
        """Apply inverse MDS to a 4-byte column."""
        if len(col) != 4:
            raise ValueError(f"inv_mix_column expects 4 bytes, got {len(col)}")
        return bytes(_mat_mul_vec(_INV_MDS, list(col)))

    def mix_columns(self, block: bytes) -> bytes:
        """Apply MDS to all 8 columns of a 32-byte block."""
        if len(block) != 32:
            raise ValueError(f"mix_columns expects 32 bytes, got {len(block)}")
        result = bytearray(32)
        for i in range(8):
            col = block[i * 4:(i + 1) * 4]
            result[i * 4:(i + 1) * 4] = self.mix_column(col)
        return bytes(result)

    def inv_mix_columns(self, block: bytes) -> bytes:
        """Apply inverse MDS to all 8 columns of a 32-byte block."""
        if len(block) != 32:
            raise ValueError(f"inv_mix_columns expects 32 bytes, got {len(block)}")
        result = bytearray(32)
        for i in range(8):
            col = block[i * 4:(i + 1) * 4]
            result[i * 4:(i + 1) * 4] = self.inv_mix_column(col)
        return bytes(result)

    # ── Test-facing interface (8-byte rows) ───────────────────────────────────

    def multiply(self, row: bytes) -> bytes:
        """
        Apply MDS to an 8-byte row by treating it as two 4-byte columns.
        Used by test_cipher.py branch-number and invertibility tests.
        """
        if len(row) != 8:
            raise ValueError(f"multiply expects 8 bytes, got {len(row)}")
        left  = self.mix_column(row[:4])
        right = self.mix_column(row[4:])
        return left + right

    def inverse_multiply(self, row: bytes) -> bytes:
        """Inverse of multiply() for 8-byte rows."""
        if len(row) != 8:
            raise ValueError(f"inverse_multiply expects 8 bytes, got {len(row)}")
        left  = self.inv_mix_column(row[:4])
        right = self.inv_mix_column(row[4:])
        return left + right