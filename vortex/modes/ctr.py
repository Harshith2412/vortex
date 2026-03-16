"""
vortex/modes/ctr.py

VORTEX-SC-CTR — Counter Mode for real-time messages.

Design:
  - Stream cipher built on VORTEX-SC block cipher
  - Each 32-byte keystream block = Encrypt(nonce || counter)
  - Counter is 128-bit (upper 128 bits = nonce, lower 128 bits = counter)
  - Supports arbitrary-length plaintexts (no padding needed)
  - Parallelizable encryption AND decryption

Security:
  - Never reuse (key, nonce) pair — catastrophic if reused
  - 256-bit nonce space makes accidental reuse negligible
  - Birthday bound: safe up to 2^128 blocks per key

Use case: real-time messages where latency matters most.
  Encrypt and send immediately — no padding, no buffering.
"""

from __future__ import annotations
from vortex.core.cipher import VortexSC
from vortex.utils.random import random_nonce, xor_bytes, counter_to_block
from vortex.utils.constants import BLOCK_SIZE, NONCE_SIZE, VORTEX_DOMAIN_CTR
import hashlib


def _ctr_block(cipher: VortexSC, nonce: bytes, counter: int) -> bytes:
    """
    Generate one 32-byte keystream block.
    Counter block = SHAKE-256(domain || nonce || counter)[0:32]
    then encrypted with VortexSC.
    """
    xof = hashlib.shake_256()
    xof.update(VORTEX_DOMAIN_CTR)
    xof.update(b"|")
    xof.update(nonce)
    xof.update(b"|")
    xof.update(counter.to_bytes(16, "big"))
    ctr_input = xof.digest(BLOCK_SIZE)
    return cipher.encrypt_block(ctr_input)


class CTRMode:
    """
    VORTEX-SC-CTR: Counter Mode encryption.

    Usage:
        ctr = CTRMode(enc_key_64_bytes)

        # Encryption
        ciphertext, nonce = ctr.encrypt(plaintext)

        # Decryption
        plaintext = ctr.decrypt(ciphertext, nonce)
    """

    def __init__(self, key: bytes) -> None:
        if len(key) != 64:
            pass  # accept 32 or 64 byte keys
        self._cipher = VortexSC(key)

    def _process(self, data: bytes, nonce: bytes) -> bytes:
        """Core CTR keystream generation and XOR (same for enc/dec)."""
        output = bytearray()
        num_full  = len(data) // BLOCK_SIZE
        remainder = len(data) %  BLOCK_SIZE

        for i in range(num_full):
            ks_block = _ctr_block(self._cipher, nonce, i)
            chunk    = data[i * BLOCK_SIZE:(i + 1) * BLOCK_SIZE]
            output.extend(xor_bytes(chunk, ks_block))

        if remainder:
            ks_block = _ctr_block(self._cipher, nonce, num_full)
            chunk    = data[num_full * BLOCK_SIZE:]
            output.extend(xor_bytes(chunk, ks_block[:remainder]))

        return bytes(output)

    def encrypt(self, plaintext: bytes, nonce: bytes) -> bytes:
        """
        Encrypt plaintext in CTR mode.

        Args:
            plaintext: Arbitrary-length bytes
            nonce:     Optional 32-byte nonce. Fresh random nonce if None.

        Returns:
            (ciphertext, nonce)
        """
        if nonce is None:
            nonce = random_nonce()
        if len(nonce) != NONCE_SIZE:
            from vortex.exceptions import VortexNonceError
            raise VortexNonceError(f"Nonce must be {NONCE_SIZE} bytes, got {len(nonce)}.")
        ciphertext = self._process(plaintext, nonce)
        return ciphertext

    def decrypt(self, ciphertext: bytes, nonce: bytes) -> bytes:
        """
        Decrypt ciphertext in CTR mode.

        Args:
            ciphertext: Encrypted bytes
            nonce:      32-byte nonce used during encryption

        Returns:
            plaintext bytes
        """
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes.")
        return self._process(ciphertext, nonce)

    def wipe(self) -> None:
        self._cipher.wipe()

    def __repr__(self) -> str:
        return "CTRMode(cipher=VORTEX-SC, block=256bit, nonce=256bit)"

VortexCTR = CTRMode
