"""
tests/test_modes.py

Tests for all VORTEX-SC cipher modes: CTR, CBC, SIV, GCM.

Each mode test class covers:
  - Basic encrypt/decrypt round-trip
  - Nonce uniqueness enforcement (where applicable)
  - Malformed input rejection
  - Mode-specific security properties
"""

import unittest
import os


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

NONCE = os.urandom(32)
KEY   = os.urandom(64)


class TestCTRMode(unittest.TestCase):

    def setUp(self):
        from vortex.modes.ctr import VortexCTR
        self.CTR = VortexCTR

    def test_roundtrip(self):
        pt  = b"real-time message payload" * 10
        ctr = self.CTR(KEY)
        ct  = ctr.encrypt(pt, NONCE)
        self.assertEqual(ctr.decrypt(ct, NONCE), pt)

    def test_ciphertext_length_equals_plaintext(self):
        """CTR is a stream cipher — no padding, lengths must match."""
        pt  = os.urandom(137)   # odd length to catch padding bugs
        ctr = self.CTR(KEY)
        ct  = ctr.encrypt(pt, NONCE)
        self.assertEqual(len(ct), len(pt))

    def test_different_nonces_different_ciphertext(self):
        pt   = b"same plaintext"
        ctr  = self.CTR(KEY)
        ct1  = ctr.encrypt(pt, os.urandom(32))
        ct2  = ctr.encrypt(pt, os.urandom(32))
        self.assertNotEqual(ct1, ct2)

    def test_nonce_reuse_produces_identical_keystream(self):
        """
        CTR nonce reuse is catastrophic — two messages XOR'd together
        reveals both plaintexts.  Verify the property holds so tests
        can catch accidental nonce reuse at the handler layer.
        """
        nonce = os.urandom(32)
        pt1   = b"message alpha padded to len"
        pt2   = b"message beta  padded to len"
        ctr   = self.CTR(KEY)
        ct1   = ctr.encrypt(pt1, nonce)
        ct2   = ctr.encrypt(pt2, nonce)
        # XOR of ciphertexts == XOR of plaintexts when nonce is reused
        xor_ct = bytes(a ^ b for a, b in zip(ct1, ct2))
        xor_pt = bytes(a ^ b for a, b in zip(pt1, pt2))
        self.assertEqual(xor_ct, xor_pt)

    def test_empty_plaintext(self):
        ctr = self.CTR(KEY)
        ct  = ctr.encrypt(b"", NONCE)
        self.assertEqual(ct, b"")
        self.assertEqual(ctr.decrypt(b"", NONCE), b"")

    def test_wrong_nonce_size_rejected(self):
        from vortex.exceptions import VortexNonceError
        ctr = self.CTR(KEY)
        with self.assertRaises(VortexNonceError):
            ctr.encrypt(b"test", os.urandom(16))   # 128-bit — wrong


class TestCBCMode(unittest.TestCase):

    def setUp(self):
        from vortex.modes.cbc import VortexCBC
        self.CBC = VortexCBC

    def test_roundtrip(self):
        pt  = os.urandom(1024)
        cbc = self.CBC(KEY)
        ct  = cbc.encrypt(pt, NONCE)
        self.assertEqual(cbc.decrypt(ct, NONCE), pt)

    def test_ciphertext_multiple_of_block_size(self):
        """CBC output is always padded to a block boundary."""
        block_size = 32   # VORTEX-SC block = 256 bits
        for pt_len in [1, 31, 32, 33, 127, 128, 500]:
            pt = os.urandom(pt_len)
            ct = self.CBC(KEY).encrypt(pt, NONCE)
            self.assertEqual(len(ct) % block_size, 0,
                f"CBC ciphertext length {len(ct)} not a multiple of {block_size} "
                f"for plaintext length {pt_len}")

    def test_different_ivs_different_ciphertext(self):
        pt  = os.urandom(64)
        ct1 = self.CBC(KEY).encrypt(pt, os.urandom(32))
        ct2 = self.CBC(KEY).encrypt(pt, os.urandom(32))
        self.assertNotEqual(ct1, ct2)

    def test_chained_blocks(self):
        """In CBC, changing block i changes all subsequent ciphertext blocks."""
        pt = os.urandom(96)   # 3 blocks
        cbc = self.CBC(KEY)
        ct  = bytearray(cbc.encrypt(pt, NONCE))
        # Flip a bit in the first ciphertext block
        ct[0] ^= 0xFF
        recovered = cbc.decrypt(bytes(ct), NONCE)
        # First block of plaintext is garbled; blocks 2-3 are affected
        self.assertNotEqual(recovered, pt)

    def test_bad_padding_rejected(self):
        from vortex.exceptions import VortexPaddingError
        cbc = self.CBC(KEY)
        ct  = bytearray(cbc.encrypt(os.urandom(64), NONCE))
        ct[-1] ^= 0xFF   # corrupt padding byte
        with self.assertRaises(VortexPaddingError):
            cbc.decrypt(bytes(ct), NONCE)

    def test_empty_plaintext_roundtrip(self):
        cbc = self.CBC(KEY)
        ct  = cbc.encrypt(b"", NONCE)
        self.assertEqual(cbc.decrypt(ct, NONCE), b"")


class TestSIVMode(unittest.TestCase):

    def setUp(self):
        from vortex.modes.siv import VortexSIV
        self.SIV = VortexSIV

    def test_roundtrip(self):
        pt      = b"database record bytes"
        context = b"users:id=1"
        siv     = self.SIV(KEY)
        ct, iv  = siv.encrypt(pt, context)
        self.assertEqual(siv.decrypt(ct, iv, context), pt)

    def test_deterministic_under_same_inputs(self):
        """SIV must produce identical ciphertext for identical inputs."""
        pt      = b"same record"
        context = b"same:context"
        siv     = self.SIV(KEY)
        ct1, iv1 = siv.encrypt(pt, context)
        ct2, iv2 = siv.encrypt(pt, context)
        self.assertEqual(ct1, ct2)
        self.assertEqual(iv1, iv2)

    def test_different_context_different_ciphertext(self):
        pt = b"same record"
        siv = self.SIV(KEY)
        ct1, _ = siv.encrypt(pt, b"table:id=1")
        ct2, _ = siv.encrypt(pt, b"table:id=2")
        self.assertNotEqual(ct1, ct2)

    def test_nonce_misuse_resistant(self):
        """
        Core SIV guarantee: even if the caller 'reuses' a nonce by
        passing the same (pt, context) twice, correctness is preserved
        (deterministic, not catastrophic).
        """
        pt      = b"repeated record"
        context = b"tx:id=99"
        siv     = self.SIV(KEY)
        ct1, iv1 = siv.encrypt(pt, context)
        ct2, iv2 = siv.encrypt(pt, context)
        # Both should decrypt correctly
        self.assertEqual(siv.decrypt(ct1, iv1, context), pt)
        self.assertEqual(siv.decrypt(ct2, iv2, context), pt)

    def test_tampered_ciphertext_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        pt       = b"sensitive record"
        context  = b"table:pk=5"
        siv      = self.SIV(KEY)
        ct, iv   = siv.encrypt(pt, context)
        bad_ct   = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with self.assertRaises(VortexTagMismatchError):
            siv.decrypt(bad_ct, iv, context)

    def test_tampered_context_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        pt          = b"record"
        context     = b"users:id=1"
        siv         = self.SIV(KEY)
        ct, iv      = siv.encrypt(pt, context)
        with self.assertRaises(VortexTagMismatchError):
            siv.decrypt(ct, iv, b"users:id=2")   # wrong context


class TestGCMMode(unittest.TestCase):

    def setUp(self):
        from vortex.modes.gcm import VortexGCM
        self.GCM = VortexGCM

    def test_roundtrip(self):
        pt       = b"PDF document body bytes" * 100
        aad      = b'{"filename":"report.pdf","author":"alice"}'
        gcm      = self.GCM(KEY)
        ct, tag  = gcm.encrypt(pt, NONCE, aad=aad)
        self.assertEqual(gcm.decrypt(ct, NONCE, tag, aad=aad), pt)

    def test_tag_is_256_bits(self):
        gcm     = self.GCM(KEY)
        _, tag  = gcm.encrypt(b"body", NONCE, aad=b"meta")
        self.assertEqual(len(tag), 32)

    def test_aad_not_in_ciphertext(self):
        """AAD should not appear encrypted inside the ciphertext."""
        aad = b"this is authenticated metadata"
        gcm = self.GCM(KEY)
        ct, _ = gcm.encrypt(b"body", NONCE, aad=aad)
        self.assertNotIn(aad, ct)

    def test_tampered_body_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        gcm      = self.GCM(KEY)
        ct, tag  = gcm.encrypt(b"document", NONCE, aad=b"meta")
        bad_ct   = bytes([ct[0] ^ 0x01]) + ct[1:]
        with self.assertRaises(VortexTagMismatchError):
            gcm.decrypt(bad_ct, NONCE, tag, aad=b"meta")

    def test_tampered_aad_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        gcm      = self.GCM(KEY)
        ct, tag  = gcm.encrypt(b"document", NONCE, aad=b"original metadata")
        with self.assertRaises(VortexTagMismatchError):
            gcm.decrypt(ct, NONCE, tag, aad=b"modified metadata")

    def test_tampered_tag_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        gcm      = self.GCM(KEY)
        ct, tag  = gcm.encrypt(b"document", NONCE, aad=b"meta")
        bad_tag  = bytes([tag[0] ^ 0xFF]) + tag[1:]
        with self.assertRaises(VortexTagMismatchError):
            gcm.decrypt(ct, NONCE, bad_tag, aad=b"meta")

    def test_no_aad_still_works(self):
        gcm      = self.GCM(KEY)
        ct, tag  = gcm.encrypt(b"body", NONCE)
        self.assertEqual(gcm.decrypt(ct, NONCE, tag), b"body")


if __name__ == "__main__":
    unittest.main()