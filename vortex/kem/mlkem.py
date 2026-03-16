"""vortex/kem/mlkem.py — ML-KEM-1024 (kyber-py 1.2.0)

kyber_py.ml_kem.default_parameters.ML_KEM_1024 API:
  keygen()     -> (ek: 1568B, dk: 3168B)
  encaps(ek)   -> (ss: 32B, ct: 1568B)   ← NOTE: ss first, ct second
  decaps(dk, ct) -> ss: 32B
"""
from __future__ import annotations

_kem = None
_BACKEND = "unavailable"

try:
    from kyber_py.ml_kem.default_parameters import ML_KEM_1024 as _kem
    _BACKEND = "kyber-py(ML_KEM_1024)"
except (ImportError, AttributeError):
    pass


class MLKEMKeyPair:
    def __init__(self, public_key: bytes, secret_key: bytes):
        self.public_key = public_key   # ek (encapsulation key)
        self.secret_key = secret_key   # dk (decapsulation key)

    def wipe(self):
        import ctypes
        buf = (ctypes.c_char * len(self.secret_key)).from_buffer_copy(self.secret_key)
        ctypes.memset(buf, 0, len(self.secret_key))
        self.secret_key = b"\x00" * len(self.secret_key)

    def __repr__(self):
        return f"MLKEMKeyPair(ek={len(self.public_key)}B, dk={len(self.secret_key)}B)"


class MLKEM:
    SHARED_SECRET_SIZE = 32
    PUBLIC_KEY_SIZE    = 1568
    SECRET_KEY_SIZE    = 3168
    CIPHERTEXT_SIZE    = 1568

    def __init__(self):
        if _kem is None:
            raise ImportError("kyber-py ML-KEM-1024 not found. pip install kyber-py")

    def keygen(self) -> MLKEMKeyPair:
        ek, dk = _kem.keygen()
        return MLKEMKeyPair(public_key=ek, secret_key=dk)

    def encapsulate(self, ek: bytes) -> tuple[bytes, bytes]:
        """Returns (ciphertext, shared_secret)."""
        ss, ct = _kem.encaps(ek)   # API returns (ss, ct) — swap to (ct, ss)
        return ct, ss

    def decapsulate(self, ct: bytes, dk: bytes) -> bytes:
        """Returns shared_secret."""
        return _kem.decaps(dk, ct)

    @property
    def backend(self): return _BACKEND
    def __repr__(self): return f"MLKEM(backend={_BACKEND})"


# ── Static shims ──────────────────────────────────────────────────────────────

def _sm_keygen():
    if _kem is None: raise ImportError("kyber-py unavailable")
    ek, dk = _kem.keygen()
    return ek, dk

def _sm_enc(ek):
    if _kem is None: raise ImportError("kyber-py unavailable")
    ss, ct = _kem.encaps(ek)   # returns (ss, ct) — normalise to (ct, ss)
    return ct, ss

def _sm_dec(ct, dk):
    if _kem is None: raise ImportError("kyber-py unavailable")
    return _kem.decaps(dk, ct)

MLKEM.generate_keypair = staticmethod(_sm_keygen)
MLKEM.encapsulate      = staticmethod(_sm_enc)
MLKEM.decapsulate      = staticmethod(_sm_dec)
