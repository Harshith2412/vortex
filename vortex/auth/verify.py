"""vortex/auth/verify.py"""
from __future__ import annotations
import hashlib, hmac
from vortex.exceptions import VortexSignatureError


def verify_ephemeral_binding(
    pk_lwe: bytes, pk_bike: bytes,
    eph_pk_lwe: bytes, eph_pk_bike: bytes,
    sig: bytes,
) -> bool:
    h = hashlib.shake_256()
    h.update(b"VORTEX-v1-IDENTITY-SIGN")
    h.update(pk_lwe)
    h.update(pk_bike)
    key      = h.digest(32)
    data     = eph_pk_lwe + eph_pk_bike
    expected = hmac.new(key, data, hashlib.sha3_256).digest()
    if not hmac.compare_digest(sig, expected):
        raise VortexSignatureError("Ephemeral key binding verification failed.")
    return True