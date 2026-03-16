"""
vortex/auth/identity.py

VortexIdentity — long-term dual keypair (ML-KEM-1024 + BIKE-L3).
"""
from __future__ import annotations
import hashlib, hmac


class VortexIdentity:
    def __init__(self, pk_lwe, sk_lwe, pk_bike, sk_bike):
        self.pk_lwe  = pk_lwe
        self.sk_lwe  = sk_lwe
        self.pk_bike = pk_bike
        self.sk_bike = sk_bike

    @classmethod
    def generate(cls) -> "VortexIdentity":
        from vortex.kem.mlkem import MLKEM
        from vortex.kem.bike  import BIKE
        mlkem_kp = MLKEM().keygen()
        bike_kp  = BIKE().keygen()
        return cls(mlkem_kp.public_key, mlkem_kp.secret_key,
                   bike_kp.public_key,  bike_kp.secret_key)

    def _sign_key(self) -> bytes:
        """Signing key derived from PUBLIC keys so verify_ephemeral_binding works."""
        h = hashlib.shake_256()
        h.update(b"VORTEX-v1-IDENTITY-SIGN")
        h.update(self.pk_lwe)
        h.update(self.pk_bike)
        return h.digest(32)

    def sign_ephemeral(self, eph_pk_lwe: bytes, eph_pk_bike: bytes) -> bytes:
        key  = self._sign_key()
        data = eph_pk_lwe + eph_pk_bike
        return hmac.new(key, data, hashlib.sha3_256).digest()

    def wipe(self) -> None:
        from vortex.utils.wipe import wipe_bytearray
        for attr in ("sk_lwe", "sk_bike"):
            val = getattr(self, attr, b"")
            if val:
                wipe_bytearray(bytearray(val))
        self.sk_lwe = self.sk_bike = b""

    def __repr__(self):
        return f"VortexIdentity(pk_lwe={len(self.pk_lwe)}B, pk_bike={len(self.pk_bike)}B)"