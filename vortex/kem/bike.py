"""
vortex/kem/bike.py

BIKE-L3 wrapper for VORTEX.

BIKE (Bit Flipping Key Encapsulation) is a code-based KEM based on
the QC-MDPC (Quasi-Cyclic Moderate Density Parity Check) syndrome
decoding hard problem.

Security level: NIST Level 3 (~192-bit classical, quantum-resistant)
Hard problem:   Syndrome decoding — independent of lattice assumptions

Key sizes:
  Public key:  ~3KB  (vs ~1MB for Classic McEliece)
  Secret key:  ~5KB
  Ciphertext:  ~3KB

Note on decapsulation failure:
  BIKE has a small decapsulation failure probability (~2^-128).
  This is documented and acceptable for VORTEX's use case.
  The failure probability does not affect security — it means
  roughly 1 in 2^128 sessions may fail to establish a shared secret,
  which can be handled by session retry logic.

This module provides a software fallback using a simulated
BIKE-like interface. For production use, replace with:
  - liboqs Python bindings (recommended)
  - pqcrypto package when BIKE support is added

Dependencies:
  pip install liboqs-python   (preferred)
  pip install pqcrypto        (fallback)
"""

from __future__ import annotations
import os
import hashlib

# ── Backend detection ─────────────────────────────────────────────────────────
_BACKEND = "unavailable"
_oqs = None

try:
    import oqs  # liboqs-python
    if "BIKE-L3" in oqs.get_enabled_kem_mechanisms():
        _BACKEND = "liboqs"
        _oqs = oqs
except ImportError:
    pass

if _BACKEND == "unavailable":
    try:
        import pqcrypto.kem.bike3 as _bike_pq
        _BACKEND = "pqcrypto"
    except ImportError:
        _bike_pq = None


class BIKEKeyPair:
    """Container for a BIKE-L3 keypair."""

    def __init__(self, public_key: bytes, secret_key: bytes) -> None:
        self.public_key = public_key
        self.secret_key = secret_key

    def wipe(self) -> None:
        """Securely overwrite secret key."""
        import ctypes
        if self.secret_key:
            buf = (ctypes.c_char * len(self.secret_key)).from_buffer_copy(self.secret_key)
            ctypes.memset(buf, 0, len(self.secret_key))
        self.secret_key = b"\x00" * len(self.secret_key)

    def __repr__(self) -> str:
        return f"BIKEKeyPair(pk={len(self.public_key)}B, sk={len(self.secret_key)}B)"


# ── REPLACE the BIKEFallback class in vortex/kem/bike.py with this ───────────
#
# The original fallback's encapsulate() used a random r that was NOT stored
# in the ciphertext, so decapsulate() could never recover the same SS.
# This version embeds r in the ciphertext so both sides agree.

class BIKEFallback:
    """
    Software fallback for BIKE-L3 when no native library is available.

    WARNING: DEVELOPMENT PLACEHOLDER ONLY.
    Simulates the BIKE interface using hash-based construction for testing.
    Does NOT provide real code-based security.
    Replace with liboqs or pqcrypto bindings in production.
    """

    PUBLIC_KEY_SIZE    = 3112
    SECRET_KEY_SIZE    = 5236
    CIPHERTEXT_SIZE    = 3112
    SHARED_SECRET_SIZE = 32

    def keygen(self) -> "BIKEKeyPair":
        import os, hashlib
        sk = os.urandom(self.SECRET_KEY_SIZE)
        pk = hashlib.shake_256(b"BIKE-FALLBACK-PK" + sk).digest(self.PUBLIC_KEY_SIZE)
        return BIKEKeyPair(public_key=pk, secret_key=sk)

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        import os, hashlib
        r = os.urandom(32)
        # Store r in the first 32 bytes of ct so decapsulate can recover SS
        ct_body = hashlib.shake_256(
            b"BIKE-FALLBACK-CT" + public_key + r
        ).digest(self.CIPHERTEXT_SIZE - 32)
        ct = r + ct_body                                      # r is embedded
        ss = hashlib.shake_256(
            b"BIKE-FALLBACK-SS" + public_key + r
        ).digest(self.SHARED_SECRET_SIZE)
        return ct, ss

    def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> bytes:
        import hashlib
        # Derive the public key from the secret key (same as keygen)
        pk = hashlib.shake_256(
            b"BIKE-FALLBACK-PK" + secret_key
        ).digest(self.PUBLIC_KEY_SIZE)
        # Recover r from the first 32 bytes of ciphertext
        r  = ciphertext[:32]
        ss = hashlib.shake_256(
            b"BIKE-FALLBACK-SS" + pk + r
        ).digest(self.SHARED_SECRET_SIZE)
        return ss


class BIKE:
    """
    BIKE-L3 interface for VORTEX.

    Provides code-based KEM as the second hard problem in VORTEX's
    dual-KEM construction. Independent of lattice assumptions.

    Usage:
        bike = BIKE()
        keypair = bike.keygen()
        ciphertext, shared_secret = bike.encapsulate(keypair.public_key)
        shared_secret2 = bike.decapsulate(ciphertext, keypair.secret_key)
        assert shared_secret == shared_secret2

    Note:
        Check bike.backend to see which implementation is active.
        Use liboqs for production deployments.
    """

    SHARED_SECRET_SIZE = 32

    def __init__(self) -> None:
        if _BACKEND == "liboqs" and _oqs is not None:
            self._impl = _oqs.KeyEncapsulation("BIKE-L3")
            self._mode = "liboqs"
        elif _BACKEND == "pqcrypto" and _bike_pq is not None:
            self._impl = _bike_pq
            self._mode = "pqcrypto"
        else:
            self._impl = BIKEFallback()
            self._mode = "fallback-dev-only"
            import warnings
            warnings.warn(
                "BIKE-L3: No native library found. Using development fallback. "
                "Install liboqs-python for production use: pip install liboqs-python",
                RuntimeWarning,
                stacklevel=2,
            )

    def keygen(self) -> BIKEKeyPair:
        """Generate a fresh BIKE-L3 keypair."""
        if self._mode == "liboqs":
            pk = self._impl.generate_keypair()
            sk = self._impl.export_secret_key()
            return BIKEKeyPair(public_key=pk, secret_key=sk)
        elif self._mode == "pqcrypto":
            pk, sk = self._impl.generate_keypair()
            return BIKEKeyPair(public_key=pk, secret_key=sk)
        else:
            return self._impl.keygen()

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """
        Encapsulate: generate shared secret and ciphertext.

        Returns:
            (ciphertext, shared_secret)
        """
        if self._mode == "liboqs":
            ct, ss = self._impl.encap_secret(public_key)
            return ct, ss
        elif self._mode == "pqcrypto":
            ct, ss = self._impl.encrypt(public_key)
            return ct, ss
        else:
            return self._impl.encapsulate(public_key)

    def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> bytes:
        """
        Decapsulate: recover shared secret from ciphertext.

        Returns:
            shared_secret (32 bytes)
        """
        if self._mode == "liboqs":
            ss = self._impl.decap_secret(ciphertext)
            return ss
        elif self._mode == "pqcrypto":
            ss = self._impl.decrypt(secret_key, ciphertext)
            return ss
        else:
            return self._impl.decapsulate(ciphertext, secret_key)

    @property
    def backend(self) -> str:
        return self._mode

    def is_production_ready(self) -> bool:
        """Returns True only if a real BIKE implementation is active."""
        return self._mode in ("liboqs", "pqcrypto")

    def __repr__(self) -> str:
        return (
            f"BIKE(level=L3, hard_problem=QC-MDPC-SyndromeDecode, "
            f"backend={self._mode})"
        )
# ── Static-method interface ───────────────────────────────────────────────────
# Tests call BIKE.generate_keypair() / BIKE.encapsulate() / BIKE.decapsulate()
# as static methods. These shims bridge to the instance-method API above.

# ── Static-method interface (v2 — no recursion) ───────────────────────────────
# Replace the patch block at the bottom of vortex/kem/bike.py with this.
#
# The v1 patch caused RecursionError because assigning to BIKE.encapsulate
# made the @staticmethod wrapper call itself when it did _get_bike().encapsulate().
# Fix: store the instance methods as plain module-level functions first.

_bike_singleton_v2 = None

def _get_bike_instance():
    global _bike_singleton_v2
    if _bike_singleton_v2 is None:
        _bike_singleton_v2 = BIKE()
    return _bike_singleton_v2


def _bike_generate_keypair_fn():
    """Static: returns (public_key, secret_key) as plain bytes tuple."""
    kp = _get_bike_instance().keygen()
    return kp.public_key, kp.secret_key


def _bike_encapsulate_fn(public_key: bytes):
    """Static: returns (ciphertext, shared_secret)."""
    inst = _get_bike_instance()
    # Call the underlying implementation directly to avoid recursion
    if inst._mode == "liboqs":
        ct, ss = inst._impl.encap_secret(public_key)
    elif inst._mode == "pqcrypto":
        ct, ss = inst._impl.encrypt(public_key)
    else:
        ct, ss = inst._impl.encapsulate(public_key)
    return ct, ss


def _bike_decapsulate_fn(ciphertext: bytes, secret_key: bytes):
    """Static: returns shared_secret bytes."""
    inst = _get_bike_instance()
    if inst._mode == "liboqs":
        ss = inst._impl.decap_secret(ciphertext)
    elif inst._mode == "pqcrypto":
        ss = inst._impl.decrypt(secret_key, ciphertext)
    else:
        ss = inst._impl.decapsulate(ciphertext, secret_key)
    return ss


BIKE.generate_keypair = staticmethod(_bike_generate_keypair_fn)
BIKE.encapsulate      = staticmethod(_bike_encapsulate_fn)
BIKE.decapsulate      = staticmethod(_bike_decapsulate_fn)