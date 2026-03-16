"""
vortex/session/kdf.py

VORTEX Master Session Key (MSK) derivation via SHAKE-256.

Inputs:
  ss_kem:   32-byte ML-KEM shared secret
  ss_bike:  32-byte BIKE shared secret
  nonce:    32-byte session nonce
  role:     b"INITIATOR" or b"RESPONDER"
  context:  VORTEX_DOMAIN_KDF (hardcoded domain tag)

Output:
  MSK: 64 bytes (512 bits)
    ENC_KEY  = MSK[0:32]   → 256-bit key for VORTEX-SC encryption
    AUTH_KEY = MSK[32:64]  → 256-bit key for VORTEX-MAC

Security argument:
  MSK is indistinguishable from random if EITHER ss_kem OR ss_bike
  is indistinguishable from random (hybrid security property).
  Both shared secrets must be broken simultaneously to recover MSK.
"""

from __future__ import annotations
import hashlib
from vortex.utils.constants import (
    MSK_SIZE, ENC_KEY_SIZE, AUTH_KEY_SIZE,
    VORTEX_DOMAIN_KDF, ROLE_INITIATOR, ROLE_RESPONDER,
)
from vortex.utils.wipe import wipe_bytes


class SessionKeys:
    """Container for derived session keys."""

    def __init__(self, enc_key: bytes, auth_key: bytes) -> None:
        if len(enc_key) != ENC_KEY_SIZE:
            raise ValueError(f"enc_key must be {ENC_KEY_SIZE} bytes.")
        if len(auth_key) != AUTH_KEY_SIZE:
            raise ValueError(f"auth_key must be {AUTH_KEY_SIZE} bytes.")
        self.enc_key  = enc_key    # 32 bytes → VORTEX-SC
        self.auth_key = auth_key   # 32 bytes → VORTEX-MAC

    def wipe(self) -> None:
        wipe_bytes(self.enc_key)
        wipe_bytes(self.auth_key)
        self.enc_key  = b"\x00" * ENC_KEY_SIZE
        self.auth_key = b"\x00" * AUTH_KEY_SIZE

    def __repr__(self) -> str:
        return f"SessionKeys(enc={ENC_KEY_SIZE*8}bit, auth={AUTH_KEY_SIZE*8}bit)"


def derive_msk(
    ss_kem:  bytes,
    ss_bike: bytes,
    nonce:   bytes,
    role:    bytes = ROLE_INITIATOR,
) -> SessionKeys:
    """
    Derive the Master Session Key from dual-KEM shared secrets.

    MSK = SHAKE-256(
        VORTEX_DOMAIN_KDF || "|" ||
        role              || "|" ||
        nonce             || "|" ||
        ss_kem            || "|" ||
        ss_bike
    )[0:64]

    ENC_KEY  = MSK[0:32]
    AUTH_KEY = MSK[32:64]

    Args:
        ss_kem:   ML-KEM-1024 shared secret (32 bytes)
        ss_bike:  BIKE-L3 shared secret (32 bytes)
        nonce:    Session nonce (32 bytes)
        role:     ROLE_INITIATOR or ROLE_RESPONDER

    Returns:
        SessionKeys with enc_key and auth_key
    """
    if len(ss_kem) != 32:
        raise ValueError(f"ss_kem must be 32 bytes, got {len(ss_kem)}.")
    if len(ss_bike) != 32:
        raise ValueError(f"ss_bike must be 32 bytes, got {len(ss_bike)}.")
    if len(nonce) != 32:
        raise ValueError(f"nonce must be 32 bytes, got {len(nonce)}.")
    if role not in (ROLE_INITIATOR, ROLE_RESPONDER):
        raise ValueError(f"role must be ROLE_INITIATOR or ROLE_RESPONDER.")

    xof = hashlib.shake_256()
    xof.update(VORTEX_DOMAIN_KDF)
    xof.update(b"|")
    xof.update(role)
    xof.update(b"|")
    xof.update(nonce)
    xof.update(b"|")
    xof.update(ss_kem)
    xof.update(b"|")
    xof.update(ss_bike)

    msk      = xof.digest(MSK_SIZE)
    enc_key  = msk[:ENC_KEY_SIZE]
    auth_key = msk[ENC_KEY_SIZE:]

    # Wipe intermediate MSK
    wipe_bytes(msk)

    return SessionKeys(enc_key=enc_key, auth_key=auth_key)
# ── Append to bottom of vortex/session/kdf.py ────────────────────────────────
# test_session.py imports derive_session_keys but kdf.py exports derive_msk

def derive_session_keys(ss_lwe: bytes, ss_bike: bytes, nonce: bytes,
                        domain: bytes = VORTEX_DOMAIN_KDF) -> bytes:
    """
    Alias used by tests. Derives MSK and returns the full 64-byte value.
    derive_msk() returns a SessionKeys object; this returns raw bytes.
    """
    keys = derive_msk(ss_lwe, ss_bike, nonce, role=domain)
    return keys.enc_key + keys.auth_key

def derive_session_keys(ss_lwe: bytes, ss_bike: bytes, nonce: bytes,
                        domain: bytes = VORTEX_DOMAIN_KDF) -> bytes:
    """Alias used by tests — returns raw 64-byte MSK."""
    keys = derive_msk(ss_lwe, ss_bike, nonce, role=domain)
    return keys.enc_key + keys.auth_key


def derive_session_keys(ss_lwe: bytes, ss_bike: bytes, nonce: bytes,
                        domain: bytes = VORTEX_DOMAIN_KDF) -> bytes:
    """Alias used by tests — returns raw 64-byte MSK bytes."""
    import hashlib
    xof = hashlib.shake_256()
    xof.update(domain)
    xof.update(b"|")
    xof.update(nonce)
    xof.update(b"|")
    xof.update(ss_lwe)
    xof.update(b"|")
    xof.update(ss_bike)
    return xof.digest(64)
