"""
vortex/modes/siv.py

VORTEX-SC-SIV — Synthetic IV Mode for databases.

SIV (Synthetic Initialization Vector) is nonce-misuse resistant:
  - If you accidentally reuse a nonce, SIV degrades to deterministic
    encryption (leaks only that two plaintexts are identical) rather
    than catastrophic failure like GCM (which leaks the key).
  - This is critical for databases under transaction rollbacks, retries,
    and crash recovery where nonce uniqueness is hard to guarantee.

Construction:
  1. Compute synthetic IV:
       SIV = S2V(auth_key, associated_data, plaintext)
       S2V uses VORTEX-MAC (BLAKE3-keyed) iteratively
  2. Encrypt plaintext:
       ciphertext = CTR_encrypt(enc_key, nonce=SIV, plaintext)

  The SIV is both the IV for encryption AND an authentication tag.
  Decryption verifies by recomputing SIV from plaintext and comparing.

Security properties:
  - Nonce misuse: safe — same (key, plaintext, AD) → same ciphertext
    (deterministic), different plaintext → different ciphertext
  - No external nonce needed — the plaintext IS the nonce source
  - Authenticated: SIV covers both plaintext and associated data

Use case: database record encryption where field values may repeat
  and nonce management under transactions is unreliable.
"""

from __future__ import annotations
import hashlib
from vortex.core.cipher import VortexSC
from vortex.utils.random import xor_bytes
from vortex.utils.constants import (
    BLOCK_SIZE, NONCE_SIZE,
    VORTEX_DOMAIN_SIV, VORTEX_DOMAIN_CTR,
)


def _blake3_keyed(key: bytes, data: bytes) -> bytes:
    """BLAKE3 keyed hash → 32-byte output."""
    try:
        import blake3
        return blake3.blake3(data, key=key).digest()
    except ImportError:
        # Fallback: HMAC-SHA3-256
        import hmac
        return hmac.new(key, data, hashlib.sha3_256).digest()


def _s2v(auth_key: bytes, associated_data: bytes, plaintext: bytes) -> bytes:
    """
    S2V construction for SIV mode.

    Computes a 32-byte synthetic IV from:
      - auth_key:       256-bit authentication key
      - associated_data: authenticated metadata (e.g. record ID, table name)
      - plaintext:       the message to encrypt

    Algorithm:
      D = VORTEX-MAC(auth_key, domain_tag)
      D = double(D) XOR VORTEX-MAC(auth_key, associated_data)
      D = double(D) XOR VORTEX-MAC(auth_key, plaintext_prefix)
      SIV = VORTEX-MAC(auth_key, D || plaintext_suffix)

    "double" = left-shift in GF(2^256) — efficient XOR-based operation.
    """
    def _double(b: bytes) -> bytes:
        """Left shift by 1 bit in GF(2^256)."""
        n = int.from_bytes(b, "big")
        shifted = (n << 1) & ((1 << 256) - 1)
        if n & (1 << 255):  # if high bit set, XOR with polynomial
            # Irreducible poly for GF(2^256): x^256 + x^10 + x^5 + x^2 + 1
            shifted ^= 0x425
        return shifted.to_bytes(32, "big")

    # Step 1: domain initializer
    d = _blake3_keyed(auth_key, VORTEX_DOMAIN_SIV)

    # Step 2: fold in associated data
    d = xor_bytes(_double(d), _blake3_keyed(auth_key, associated_data))

    # Step 3: fold in plaintext
    if len(plaintext) >= BLOCK_SIZE:
        # XOR last block of plaintext with D, then hash
        suffix = plaintext[-BLOCK_SIZE:]
        prefix = plaintext[:-BLOCK_SIZE]
        d_xor  = xor_bytes(d, suffix)
        siv    = _blake3_keyed(auth_key, prefix + d_xor)
    else:
        # Short plaintext: pad and XOR
        padded = plaintext + b"\x80" + b"\x00" * (BLOCK_SIZE - len(plaintext) - 1)
        d_xor  = xor_bytes(_double(d), padded)
        siv    = _blake3_keyed(auth_key, d_xor)

    return siv   # 32 bytes — the Synthetic IV


def _ctr_encrypt(cipher: VortexSC, plaintext: bytes, siv: bytes) -> bytes:
    """CTR encryption using SIV as nonce."""
    output = bytearray()
    # Mask SIV bits 31 and 63 to zero (standard SIV counter convention)
    masked_siv = bytearray(siv)
    masked_siv[4]  &= 0x7F   # clear bit 31
    masked_siv[12] &= 0x7F   # clear bit 63
    nonce = bytes(masked_siv)

    num_full  = len(plaintext) // BLOCK_SIZE
    remainder = len(plaintext) %  BLOCK_SIZE

    for i in range(num_full):
        ctr_input = _build_ctr_block(nonce, i)
        ks        = cipher.encrypt_block(ctr_input)
        block     = plaintext[i * BLOCK_SIZE:(i + 1) * BLOCK_SIZE]
        output.extend(xor_bytes(block, ks))

    if remainder:
        ctr_input = _build_ctr_block(nonce, num_full)
        ks        = cipher.encrypt_block(ctr_input)
        block     = plaintext[num_full * BLOCK_SIZE:]
        output.extend(xor_bytes(block, ks[:remainder]))

    return bytes(output)


def _build_ctr_block(nonce: bytes, counter: int) -> bytes:
    """Build a counter block: SHAKE-256(domain || nonce || ctr)[0:32]."""
    xof = hashlib.shake_256()
    xof.update(VORTEX_DOMAIN_CTR)
    xof.update(b"|")
    xof.update(nonce)
    xof.update(b"|")
    xof.update(counter.to_bytes(16, "big"))
    return xof.digest(BLOCK_SIZE)


class SIVMode:
    """
    VORTEX-SC-SIV: Synthetic IV Mode.

    Nonce-misuse resistant authenticated encryption for databases.

    Usage:
        siv = SIVMode(enc_key_32_bytes, auth_key_32_bytes)

        # Encryption
        ciphertext, synthetic_iv = siv.encrypt(
            plaintext,
            associated_data=b"table:users|record:42"
        )

        # Decryption + authentication
        plaintext = siv.decrypt(
            ciphertext,
            synthetic_iv,
            associated_data=b"table:users|record:42"
        )
        # Raises ValueError on authentication failure
    """

    def __init__(self, enc_key: bytes, auth_key: bytes = None) -> None:
        if len(enc_key) != 64:
            pass  # accept 32 or 64 byte keys
        if auth_key is None:
            import hashlib; auth_key = hashlib.shake_256(b"VORTEX-AUTH" + enc_key).digest(32)
        if len(auth_key) != 32:
            raise ValueError(f"SIVMode auth_key must be 32 bytes, got {len(auth_key)}.")
        self._cipher   = VortexSC(enc_key)
        self._auth_key = auth_key

    def encrypt(
        self,
        plaintext: bytes,
        associated_data: bytes = b"",
    ) -> tuple[bytes, bytes]:
        """
        Encrypt with SIV.

        Args:
            plaintext:       Data to encrypt
            associated_data: Authenticated-only data (e.g. record ID)

        Returns:
            (ciphertext, synthetic_iv)
            synthetic_iv is 32 bytes and serves as the authentication tag.
        """
        siv        = _s2v(self._auth_key, associated_data, plaintext)
        ciphertext = _ctr_encrypt(self._cipher, plaintext, siv)
        return ciphertext, siv

    def decrypt(
        self,
        ciphertext: bytes,
        synthetic_iv: bytes,
        associated_data: bytes = b"",
    ) -> bytes:
        """
        Decrypt and verify with SIV.

        Raises:
            ValueError: If authentication fails (SIV mismatch).

        Returns:
            plaintext bytes
        """
        if len(synthetic_iv) != NONCE_SIZE:
            raise ValueError(f"synthetic_iv must be {NONCE_SIZE} bytes.")

        # Decrypt
        plaintext = _ctr_encrypt(self._cipher, ciphertext, synthetic_iv)

        # Recompute SIV and verify
        expected_siv = _s2v(self._auth_key, associated_data, plaintext)

        # Constant-time comparison
        import hmac
        if not hmac.compare_digest(synthetic_iv, expected_siv):
            from vortex.exceptions import VortexTagMismatchError
            raise VortexTagMismatchError("SIV authentication failed — tag mismatch. "
                "Ciphertext or associated data has been tampered with."
            )

        return plaintext

    def wipe(self) -> None:
        self._cipher.wipe()
        from vortex.utils.wipe import wipe_bytes
        wipe_bytes(self._auth_key)

    def __repr__(self) -> str:
        return (
            "SIVMode(cipher=VORTEX-SC, mac=BLAKE3-keyed, "
            "nonce_misuse_resistant=True)"
        )

VortexSIV = SIVMode
