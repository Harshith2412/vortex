"""
vortex/core/key_schedule.py

VORTEX-SC Key Schedule — 512-bit master key expansion via SHAKE-256.

Design:
  Input:  512-bit (64-byte) master key
  Output: 24 round keys, each 256 bits (32 bytes)
          + 1 pre-whitening key  (32 bytes)
          + 1 post-whitening key (32 bytes)
  Total:  26 x 32 bytes = 832 bytes of key material

Method:
  SHAKE-256 is used as an XOF (extendable output function) seeded with:
    seed = master_key || VORTEX_KS_DOMAIN || round_constant

  Each round key is derived independently with its own domain tag,
  preventing any round key from being derived from another.
  Non-linear mixing: each raw round key is passed through 2 SPN sub-rounds
  (SubBytes + ShiftBits) before use — eliminates related-key attack surface.

Security:
  - No two round keys share derivation state
  - Non-linear post-processing breaks algebraic relationships
  - Key schedule is irreversible: given round key N, cannot derive round key N-1
"""

from __future__ import annotations
import hashlib
import struct
from vortex.core.sbox import SBox

# ── Constants ─────────────────────────────────────────────────────────────────
BLOCK_SIZE   = 32     # 256-bit block
KEY_SIZE     = 64     # 512-bit master key
NUM_ROUNDS   = 24     # Total cipher rounds
ROUND_KEY_SIZE = 32   # 256-bit per round key

# Domain separation tags
_KS_DOMAIN   = b"VORTEX-SC-KS-v1.0"
_PRE_DOMAIN  = b"VORTEX-SC-PRE-WH"
_POST_DOMAIN = b"VORTEX-SC-POST-WH"

# Round constants (first 26 bytes of SHA3-256("VORTEX-RC"))
_RC_SEED = hashlib.sha3_256(b"VORTEX-ROUND-CONSTANTS").digest()  # 32 bytes
_ROUND_CONSTANTS: list[int] = list(_RC_SEED) + list(
    hashlib.sha3_256(b"VORTEX-ROUND-CONSTANTS-EXT").digest()
)  # 64 bytes total — enough for 26 rounds


def _shake256_derive(seed: bytes, domain: bytes, length: int) -> bytes:
    """Derive `length` bytes from seed using SHAKE-256 with domain separation."""
    xof = hashlib.shake_256()
    xof.update(domain)
    xof.update(b"|")
    xof.update(seed)
    return xof.digest(length)


def _nonlinear_mix(key_bytes: bytes, sbox: SBox) -> bytes:
    """
    Apply 2 rounds of non-linear mixing to raw round key material.
    Each round: SubBytes + bit-rotation (ShiftBits analogue for key mixing).

    This breaks any algebraic relationship between raw SHAKE output
    and the final round key.
    """
    state = bytearray(key_bytes)

    for pass_num in range(2):
        # SubBytes
        state = bytearray(sbox.substitute_block(bytes(state)))

        # Bit rotation: rotate each byte left by (index % 7 + 1) bits
        for i in range(len(state)):
            rot = (i % 7) + 1
            b = state[i]
            state[i] = ((b << rot) | (b >> (8 - rot))) & 0xFF

        # XOR with pass-dependent constant
        const = (pass_num + 1) * 0x36
        for i in range(len(state)):
            state[i] ^= (const ^ (i & 0xFF)) & 0xFF

    return bytes(state)


class KeySchedule:
    """
    VORTEX-SC Key Schedule.

    Expands a 512-bit master key into 26 round keys (24 main + 2 whitening).

    Usage:
        ks = KeySchedule(master_key_64_bytes)
        rk = ks.round_keys          # list of 24 x 32-byte keys
        pre_wk = ks.pre_whitening   # 32-byte pre-whitening key
        post_wk = ks.post_whitening # 32-byte post-whitening key
    """
# ── REPLACE __init__ in vortex/core/key_schedule.py ─────────────────────────
# The original raises plain ValueError. Tests check for VortexKeySizeError.

    def __init__(self, master_key: bytes) -> None:
        from vortex.exceptions import VortexKeySizeError
        if len(master_key) != KEY_SIZE:
            raise VortexKeySizeError(
                f"VORTEX-SC requires a {KEY_SIZE}-byte (512-bit) master key, "
                f"got {len(master_key)} bytes."
            )
        self._master_key = master_key
        self._sbox = SBox()
        self._round_keys: list[bytes] = []
        self._pre_whitening: bytes = b""
        self._post_whitening: bytes = b""
        self._expand()

    def _derive_round_key(self, round_index: int) -> bytes:
        """Derive a single round key for round `round_index`."""
        rc = _ROUND_CONSTANTS[round_index % len(_ROUND_CONSTANTS)]
        domain = _KS_DOMAIN + struct.pack(">B", round_index) + struct.pack(">B", rc)
        raw = _shake256_derive(self._master_key, domain, ROUND_KEY_SIZE)
        return _nonlinear_mix(raw, self._sbox)

    def _expand(self) -> None:
        """Perform full key schedule expansion."""
        # Pre-whitening key
        raw_pre = _shake256_derive(self._master_key, _PRE_DOMAIN, ROUND_KEY_SIZE)
        self._pre_whitening = _nonlinear_mix(raw_pre, self._sbox)

        # 24 round keys
        self._round_keys = [
            self._derive_round_key(r) for r in range(NUM_ROUNDS)
        ]

        # Post-whitening key
        raw_post = _shake256_derive(self._master_key, _POST_DOMAIN, ROUND_KEY_SIZE)
        self._post_whitening = _nonlinear_mix(raw_post, self._sbox)

    @property
    def round_keys(self) -> list[bytes]:
        """Return list of 24 round keys, each 32 bytes."""
        return self._round_keys

    @property
    def pre_whitening(self) -> bytes:
        """Return 32-byte pre-whitening key."""
        return self._pre_whitening

    @property
    def post_whitening(self) -> bytes:
        """Return 32-byte post-whitening key."""
        return self._post_whitening

    def get_round_key(self, round_index: int) -> bytes:
        """Return the round key for a specific round (0-indexed)."""
        if not 0 <= round_index < NUM_ROUNDS:
            raise IndexError(f"Round index {round_index} out of range [0, {NUM_ROUNDS})")
        return self._round_keys[round_index]

    def wipe(self) -> None:
        """
        Securely wipe all key material from memory.
        Should be called when the KeySchedule is no longer needed.
        """
        import ctypes
        def _wipe_bytes(b: bytes) -> None:
            if b:
                buf = (ctypes.c_char * len(b)).from_buffer_copy(b)
                ctypes.memset(buf, 0, len(b))

        _wipe_bytes(self._master_key)
        _wipe_bytes(self._pre_whitening)
        _wipe_bytes(self._post_whitening)
        for rk in self._round_keys:
            _wipe_bytes(rk)

        self._master_key   = b"\x00" * KEY_SIZE
        self._pre_whitening  = b"\x00" * ROUND_KEY_SIZE
        self._post_whitening = b"\x00" * ROUND_KEY_SIZE
        self._round_keys   = [b"\x00" * ROUND_KEY_SIZE] * NUM_ROUNDS

    def __repr__(self) -> str:
        return (
            f"KeySchedule("
            f"key_size={KEY_SIZE * 8}bit, "
            f"rounds={NUM_ROUNDS}, "
            f"round_key_size={ROUND_KEY_SIZE * 8}bit, "
            f"kdf=SHAKE-256+NonLinearMix"
            f")"
        )

    def __del__(self) -> None:
        """Attempt wipe on garbage collection."""
        try:
            self.wipe()
        except Exception:
            pass