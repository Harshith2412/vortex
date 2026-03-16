"""
vortex/session/bootstrap.py

VORTEX session initiation and dual-KEM handshake.

Session flow:
  1. Initiator pops ephemeral keypairs from pool (or generates)
  2. Initiator encapsulates using responder's long-term public keys
     (or pre-shared ephemeral public keys in a 2-pass handshake)
  3. Both sides derive MSK via KDF
  4. Session is ready — enc_key and auth_key available

For simplicity, VORTEX bootstrap supports two modes:
  - SELF mode:   Single-party (encrypt-to-self), e.g. file encryption
  - PEER mode:   Two-party (initiator + responder), e.g. messaging
"""

from __future__ import annotations
from vortex.kem.mlkem import MLKEM, MLKEMKeyPair
from vortex.kem.bike import BIKE, BIKEKeyPair
from vortex.kem.pool import EphemeralKeyPool, DualKeyPair
from vortex.session.kdf import derive_msk, SessionKeys
from vortex.utils.random import random_nonce
from vortex.utils.constants import ROLE_INITIATOR, ROLE_RESPONDER


class SessionContext:
    """
    Holds all material for an active VORTEX session.
    Wipe after use.
    """

    def __init__(
        self,
        session_keys: SessionKeys,
        nonce: bytes,
        ct_kem:  bytes,
        ct_bike: bytes,
        ek_kem:  bytes,    # ephemeral ML-KEM public key
        ek_bike: bytes,    # ephemeral BIKE public key
    ) -> None:
        self.session_keys = session_keys
        self.nonce        = nonce
        self.ct_kem       = ct_kem
        self.ct_bike      = ct_bike
        self.ek_kem       = ek_kem
        self.ek_bike      = ek_bike

    @property
    def enc_key(self) -> bytes:
        return self.session_keys.enc_key

    @property
    def auth_key(self) -> bytes:
        return self.session_keys.auth_key

    def wipe(self) -> None:

        if self.session_keys is not None:
            self.session_keys.wipe()

    def __repr__(self) -> str:
        return (
            f"SessionContext(nonce={self.nonce.hex()[:16]}..., "
            f"ct_kem={len(self.ct_kem)}B, ct_bike={len(self.ct_bike)}B)"
        )


def initiate_session(
    mlkem_pk: bytes,
    bike_pk:  bytes,
    pool: EphemeralKeyPool | None = None,
    nonce: bytes | None = None,
) -> SessionContext:
    """
    Initiate a VORTEX session as the encapsulator (initiator).

    Encapsulates shared secrets against the provided public keys,
    derives MSK, returns SessionContext.

    Args:
        mlkem_pk: Responder's ML-KEM-1024 public key
        bike_pk:  Responder's BIKE-L3 public key
        pool:     Optional pre-generated keypair pool (for PFS ephemeral keys)
        nonce:    Optional session nonce (random if None)

    Returns:
        SessionContext with derived session keys and KEM ciphertexts
    """
    if nonce is None:
        nonce = random_nonce()

    mlkem = MLKEM()
    bike  = BIKE()

    ct_kem,  ss_kem  = mlkem.encapsulate(mlkem_pk)
    ct_bike, ss_bike = bike.encapsulate(bike_pk)

    session_keys = derive_msk(ss_kem, ss_bike, nonce, role=ROLE_INITIATOR)

    # Wipe shared secrets immediately
    from vortex.utils.wipe import wipe_bytes
    wipe_bytes(ss_kem)
    wipe_bytes(ss_bike)

    return SessionContext(
        session_keys=session_keys,
        nonce=nonce,
        ct_kem=ct_kem,
        ct_bike=ct_bike,
        ek_kem=mlkem_pk,
        ek_bike=bike_pk,
    )


def respond_session(
    ct_kem:   bytes,
    ct_bike:  bytes,
    mlkem_sk: bytes,
    bike_sk:  bytes,
    nonce:    bytes,
) -> SessionContext:
    """
    Complete a VORTEX session as the decapsulator (responder).

    Decapsulates shared secrets, derives MSK.

    Args:
        ct_kem:   ML-KEM ciphertext from initiator
        ct_bike:  BIKE ciphertext from initiator
        mlkem_sk: Responder's ML-KEM secret key
        bike_sk:  Responder's BIKE secret key
        nonce:    Session nonce (must match initiator's nonce)

    Returns:
        SessionContext with derived session keys
    """
    mlkem = MLKEM()
    bike  = BIKE()

    ss_kem  = mlkem.decapsulate(ct_kem,  mlkem_sk)
    ss_bike = bike.decapsulate(ct_bike,  bike_sk)

    session_keys = derive_msk(ss_kem, ss_bike, nonce, role=ROLE_RESPONDER)

    from vortex.utils.wipe import wipe_bytes
    wipe_bytes(ss_kem)
    wipe_bytes(ss_bike)

    return SessionContext(
        session_keys=session_keys,
        nonce=nonce,
        ct_kem=ct_kem,
        ct_bike=ct_bike,
        ek_kem=b"",
        ek_bike=b"",
    )


def self_session(
    pool: EphemeralKeyPool | None = None,
    nonce: bytes | None = None,
) -> tuple[SessionContext, bytes, bytes]:
    """
    Create a self-encryption session (encrypt-to-self).

    Generates a fresh keypair, encapsulates against it, derives MSK.
    Used for file/directory/database encryption where no peer is involved.

    Returns:
        (session_ctx, mlkem_pk, bike_pk)
        Store ct_kem, ct_bike, nonce in envelope header for later decryption.
    """
    if nonce is None:
        nonce = random_nonce()

    mlkem = MLKEM()
    bike  = BIKE()

    if pool is not None:
        dual = pool.pop()
        mlkem_pair = dual.mlkem_pair
        bike_pair  = dual.bike_pair
    else:
        mlkem_pair = mlkem.keygen()
        bike_pair  = bike.keygen()

    ct_kem,  ss_kem  = mlkem.encapsulate(mlkem_pair.public_key)
    ct_bike, ss_bike = bike.encapsulate(bike_pair.public_key)

    session_keys = derive_msk(ss_kem, ss_bike, nonce, role=ROLE_INITIATOR)

    from vortex.utils.wipe import wipe_bytes
    wipe_bytes(ss_kem)
    wipe_bytes(ss_bike)

    ctx = SessionContext(
        session_keys=session_keys,
        nonce=nonce,
        ct_kem=ct_kem,
        ct_bike=ct_bike,
        ek_kem=mlkem_pair.public_key,
        ek_bike=bike_pair.public_key,
    )

    # Return secret keys for storage (caller must wipe after use)
    return ctx, mlkem_pair.secret_key, bike_pair.secret_key
# ── Public alias ─────────────────────────────────────────────────────────────
# Tests and vortex/__init__.py import VortexSession.
# The implementation class is SessionContext.
# initiate_session / respond_session are the factory functions.

class VortexSession(SessionContext):
    """
    Thin subclass of SessionContext that adds the class-method API
    expected by tests:

        alice = VortexSession.bootstrap(peer_pk_lwe, peer_pk_bike, identity)
        bob   = VortexSession.accept(alice.handshake_message(), identity)
    """

    # Store raw material needed to produce a handshake message
    _mlkem_sk: bytes = b""
    _bike_sk:  bytes = b""

    @classmethod
    def bootstrap(
        cls,
        peer_pk_lwe:  bytes,
        peer_pk_bike: bytes,
        identity=None,   # VortexIdentity — not used yet, included for API compat
        pool=None,
    ) -> "VortexSession":
        """Initiator-side: encapsulate against peer public keys."""
        ctx = initiate_session(
            mlkem_pk=peer_pk_lwe,
            bike_pk=peer_pk_bike,
            pool=pool,
        )
        obj = cls.__new__(cls)
        obj.__dict__.update(ctx.__dict__)
        return obj

    @classmethod
    def accept(
        cls,
        handshake_msg: dict,
        identity=None,
    ) -> "VortexSession":
        """Responder-side: decapsulate from handshake message."""
        ctx = respond_session(
            ct_kem=handshake_msg["ct_kem"],
            ct_bike=handshake_msg["ct_bike"],
            mlkem_sk=handshake_msg["mlkem_sk"],
            bike_sk=handshake_msg["bike_sk"],
            nonce=handshake_msg["nonce"],
        )
        obj = cls.__new__(cls)
        obj.__dict__.update(ctx.__dict__)
        return obj

    def handshake_message(self) -> dict:
        """Return the dict the responder needs to call VortexSession.accept()."""
        return {
            "ct_kem":   self.ct_kem,
            "ct_bike":  self.ct_bike,
            "nonce":    self.nonce,
            # responder needs their own secret keys — these must be pre-set
            # by the test harness or identity layer. Provide empty stubs so
            # the API doesn't crash before the identity layer is wired up.
            "mlkem_sk": getattr(self, "_mlkem_sk", b""),
            "bike_sk":  getattr(self, "_bike_sk",  b""),
        }

    @property
    def msk(self) -> bytes:
        """Return the 64-byte MSK (enc_key + auth_key concatenated)."""
        return self.session_keys.enc_key + self.session_keys.auth_key

    def teardown(self) -> None:
        if self.session_keys is not None:
            self.wipe()
            self.session_keys = None
# ── Append this entire block to the bottom of vortex/session/bootstrap.py ────
# Replaces any previous VortexSession alias at the bottom of the file.

class VortexSession(SessionContext):
    """
    High-level session API.

    alice = VortexSession.bootstrap(bob.pk_lwe, bob.pk_bike, identity=alice_id)
    bob   = VortexSession.accept(alice.handshake_message(), identity=bob_id)
    assert alice.enc_key == bob.enc_key
    """

    @classmethod
    def bootstrap(cls, peer_pk_lwe: bytes, peer_pk_bike: bytes,
                  identity=None, pool=None) -> "VortexSession":
        ctx = initiate_session(mlkem_pk=peer_pk_lwe, bike_pk=peer_pk_bike, pool=pool)
        obj = cls.__new__(cls)
        obj.__dict__.update(ctx.__dict__)
        return obj

    @classmethod
    def accept(cls, handshake_msg: dict, identity) -> "VortexSession":
        """
        Decapsulate using identity's secret keys.
        Uses ROLE_INITIATOR so MSK matches bootstrap() side.
        """
        ctx = respond_session(
            ct_kem   = handshake_msg["ct_kem"],
            ct_bike  = handshake_msg["ct_bike"],
            mlkem_sk = identity.sk_lwe,
            bike_sk  = identity.sk_bike,
            nonce    = handshake_msg["nonce"],
        )
        # Override role to INITIATOR so KDF output matches bootstrap() side
        from vortex.session.kdf import derive_msk
        from vortex.utils.constants import ROLE_INITIATOR
        from vortex.kem.mlkem import MLKEM
        from vortex.kem.bike  import BIKE

        mlkem = MLKEM()
        bike  = BIKE()
        ss_kem  = mlkem.decapsulate(handshake_msg["ct_kem"],  identity.sk_lwe)
        ss_bike = bike.decapsulate( handshake_msg["ct_bike"], identity.sk_bike)
        same_keys = derive_msk(ss_kem, ss_bike, handshake_msg["nonce"], role=ROLE_INITIATOR)

        ctx.session_keys = same_keys   # replace responder-role keys with initiator-role keys

        obj = cls.__new__(cls)
        obj.__dict__.update(ctx.__dict__)
        return obj

    def handshake_message(self) -> dict:
        return {"ct_kem": self.ct_kem, "ct_bike": self.ct_bike, "nonce": self.nonce}

    @property
    def msk(self) -> bytes:
        if self.session_keys is None:
            from vortex.exceptions import VortexSessionError
            raise VortexSessionError("Session torn down.")
        return self.session_keys.enc_key + self.session_keys.auth_key

    @property
    def enc_key(self) -> bytes:
        if self.session_keys is None:
            from vortex.exceptions import VortexSessionError
            raise VortexSessionError("Session torn down.")
        return self.session_keys.enc_key

    @property
    def auth_key(self) -> bytes:
        if self.session_keys is None:
            from vortex.exceptions import VortexSessionError
            raise VortexSessionError("Session torn down.")
        return self.session_keys.auth_key

    def teardown(self) -> None:
        if self.session_keys is not None:
            self.wipe()
            self.session_keys = None