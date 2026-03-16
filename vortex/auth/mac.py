"""
vortex/auth/mac.py

VORTEX-MAC — Message Authentication Code via BLAKE3 keyed hash.

Construction:
  TAG = BLAKE3(
    key  = context_key (32 bytes derived from auth_key + context),
    data = domain_tag || "|" || context || "|" || message
  )

Properties:
  - 256-bit tag (32 bytes)
  - Constant-time verification via hmac.compare_digest
  - Domain-separated per use case
  - Fallback to HMAC-SHA3-256 if blake3 not installed
  - auth_key may be 32 or 64 bytes (first 32 bytes used for MAC key)
"""

from __future__ import annotations
import hashlib
import hmac
from vortex.utils.constants import TAG_SIZE


# Domain tag — defined inline to avoid circular import if constants changes
_VORTEX_DOMAIN_MAC = b"VORTEX-v1-MAC-2025"


def _blake3_keyed(key: bytes, data: bytes) -> bytes:
    """BLAKE3 keyed hash with HMAC-SHA3-256 fallback."""
    try:
        import blake3 as _blake3
        return _blake3.blake3(data, key=key).digest()
    except ImportError:
        # HMAC-SHA3-256 fallback — key must be exactly 32 bytes for blake3
        # compat, so we use it directly as the HMAC key
        return hmac.digest(key, data, hashlib.sha3_256)


def _derive_context_key(auth_key: bytes, context: bytes) -> bytes:
    """Derive a 32-byte context-specific MAC key to prevent cross-context reuse."""
    xof = hashlib.shake_256()
    xof.update(_VORTEX_DOMAIN_MAC)
    xof.update(b"|")
    xof.update(auth_key)
    xof.update(b"|")
    xof.update(context)
    pad = xof.digest(32)
    # XOR auth_key (first 32 bytes) with the SHAKE pad
    key32 = auth_key[:32]
    return bytes(a ^ b for a, b in zip(key32, pad))


class VortexMAC:
    """
    VORTEX-MAC interface.

    auth_key may be 32 bytes (256-bit) or 64 bytes (512-bit MSK).
    Only the first 32 bytes are used as the MAC key material.

    Usage:
        mac = VortexMAC(auth_key)
        tag = mac.compute(message)
        ok  = VortexMAC.constant_time_compare(tag, expected_tag)
    """

    def __init__(self, auth_key: bytes) -> None:
        if len(auth_key) not in (32, 64):
            raise ValueError(
                f"auth_key must be 32 or 64 bytes, got {len(auth_key)}."
            )
        self._auth_key = auth_key

    def compute(self, message: bytes, context: bytes = b"default") -> bytes:
        """
        Compute a 32-byte MAC tag over message.

        Args:
            message: bytes to authenticate (nonce || ciphertext, etc.)
            context: optional domain context (default b"default")

        Returns:
            32-byte tag
        """
        ctx_key = _derive_context_key(self._auth_key, context)
        data    = _VORTEX_DOMAIN_MAC + b"|" + context + b"|" + message
        return _blake3_keyed(ctx_key, data)

    def verify(self, message: bytes, tag: bytes, context: bytes = b"default") -> None:
        """
        Verify MAC tag. Raises VortexTagMismatchError on failure.
        Uses constant-time comparison.
        """
        if len(tag) != TAG_SIZE:
            from vortex.exceptions import VortexTagMismatchError
            raise VortexTagMismatchError(
                f"Tag must be {TAG_SIZE} bytes, got {len(tag)}."
            )
        expected = self.compute(message, context)
        if not hmac.compare_digest(tag, expected):
            from vortex.exceptions import VortexTagMismatchError
            raise VortexTagMismatchError(
                "VORTEX-MAC: Authentication failed — tag mismatch."
            )

    @staticmethod
    def constant_time_compare(a: bytes, b: bytes) -> bool:
        """
        Constant-time comparison of two byte strings.
        Returns True if equal, False otherwise.
        Never raises — returns False on length mismatch.
        """
        if len(a) != len(b):
            return False
        return hmac.compare_digest(a, b)

    def wipe(self) -> None:
        from vortex.utils.wipe import wipe_bytes
        wipe_bytes(bytearray(self._auth_key))

    def __repr__(self) -> str:
        return "VortexMAC(hash=BLAKE3-keyed|HMAC-SHA3-256, tag=256bit)"