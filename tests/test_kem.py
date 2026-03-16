"""
tests/test_kem.py

Tests for ML-KEM-1024 and BIKE-L3 wrappers + ephemeral keypair pool.

Covers:
  - Keypair generation (sizes, randomness)
  - Encapsulation / decapsulation round-trip
  - Shared secret agreement (both sides derive the same secret)
  - Shared secret is the correct length
  - Bad ciphertext / wrong key rejection
  - Ephemeral pool: pre-generation, consumption, non-reuse
"""

import unittest
import os


class TestMLKEM(unittest.TestCase):

    def setUp(self):
        from vortex.kem.mlkem import MLKEM
        self.MLKEM = MLKEM

    def test_keypair_generation(self):
        pk, sk = self.MLKEM.generate_keypair()
        self.assertIsInstance(pk, bytes)
        self.assertIsInstance(sk, bytes)
        self.assertGreater(len(pk), 0)
        self.assertGreater(len(sk), 0)

    def test_keypairs_are_random(self):
        pk1, _ = self.MLKEM.generate_keypair()
        pk2, _ = self.MLKEM.generate_keypair()
        self.assertNotEqual(pk1, pk2)

    def test_encaps_decaps_roundtrip(self):
        pk, sk       = self.MLKEM.generate_keypair()
        ct, ss_enc   = self.MLKEM.encapsulate(pk)
        ss_dec       = self.MLKEM.decapsulate(ct, sk)
        self.assertEqual(ss_enc, ss_dec)

    def test_shared_secret_length(self):
        """ML-KEM-1024 shared secret should be 32 bytes."""
        pk, sk     = self.MLKEM.generate_keypair()
        _, ss      = self.MLKEM.encapsulate(pk)
        self.assertEqual(len(ss), 32)

    def test_wrong_secret_key_gives_different_shared_secret(self):
        pk, _      = self.MLKEM.generate_keypair()
        _, sk_bad  = self.MLKEM.generate_keypair()
        ct, ss_enc = self.MLKEM.encapsulate(pk)
        ss_bad     = self.MLKEM.decapsulate(ct, sk_bad)
        # ML-KEM is IND-CCA2: wrong SK produces a pseudorandom (wrong) SS
        self.assertNotEqual(ss_enc, ss_bad)

    def test_ciphertext_size(self):
        """ML-KEM-1024 ciphertext should be 1568 bytes per NIST spec."""
        pk, _  = self.MLKEM.generate_keypair()
        ct, _  = self.MLKEM.encapsulate(pk)
        self.assertEqual(len(ct), 1568)

    def test_public_key_size(self):
        """ML-KEM-1024 public key should be 1568 bytes per NIST spec."""
        pk, _ = self.MLKEM.generate_keypair()
        self.assertEqual(len(pk), 1568)


class TestBIKE(unittest.TestCase):

    def setUp(self):
        from vortex.kem.bike import BIKE
        self.BIKE = BIKE

    def test_keypair_generation(self):
        pk, sk = self.BIKE.generate_keypair()
        self.assertIsInstance(pk, bytes)
        self.assertIsInstance(sk, bytes)
        self.assertGreater(len(pk), 0)
        self.assertGreater(len(sk), 0)

    def test_keypairs_are_random(self):
        pk1, _ = self.BIKE.generate_keypair()
        pk2, _ = self.BIKE.generate_keypair()
        self.assertNotEqual(pk1, pk2)

    def test_encaps_decaps_roundtrip(self):
        pk, sk       = self.BIKE.generate_keypair()
        ct, ss_enc   = self.BIKE.encapsulate(pk)
        ss_dec       = self.BIKE.decapsulate(ct, sk)
        self.assertEqual(ss_enc, ss_dec)

    def test_shared_secret_length(self):
        """BIKE-L3 shared secret should be 32 bytes."""
        pk, sk   = self.BIKE.generate_keypair()
        _, ss    = self.BIKE.encapsulate(pk)
        self.assertEqual(len(ss), 32)

    def test_wrong_key_gives_different_shared_secret(self):
        pk, _       = self.BIKE.generate_keypair()
        _, sk_bad   = self.BIKE.generate_keypair()
        ct, ss_enc  = self.BIKE.encapsulate(pk)
        ss_bad      = self.BIKE.decapsulate(ct, sk_bad)
        self.assertNotEqual(ss_enc, ss_bad)

    def test_independent_from_mlkem(self):
        """
        Verify the two KEM shared secrets are independent — they should
        almost never match, confirming they come from different hard problems.
        """
        from vortex.kem.mlkem import MLKEM
        pk_lwe, sk_lwe = MLKEM.generate_keypair()
        pk_cb,  sk_cb  = self.BIKE.generate_keypair()
        _, ss_lwe      = MLKEM.encapsulate(pk_lwe)
        _, ss_cb       = self.BIKE.encapsulate(pk_cb)
        self.assertNotEqual(ss_lwe, ss_cb)


class TestEphemeralPool(unittest.TestCase):

    def setUp(self):
        from vortex.kem.pool import EphemeralPool
        self.EphemeralPool = EphemeralPool

    def test_pool_initialises(self):
        pool = self.EphemeralPool(size=4)
        self.assertEqual(pool.available(), 4)

    def test_consume_returns_keypair(self):
        pool = self.EphemeralPool(size=2)
        pk, sk = pool.consume()
        self.assertIsInstance(pk, bytes)
        self.assertIsInstance(sk, bytes)

    def test_consume_decrements_pool(self):
        pool = self.EphemeralPool(size=4)
        pool.consume()
        self.assertEqual(pool.available(), 3)

    def test_keypairs_not_reused(self):
        pool = self.EphemeralPool(size=4)
        pk1, _ = pool.consume()
        pk2, _ = pool.consume()
        self.assertNotEqual(pk1, pk2)

    def test_pool_refills_when_empty(self):
        pool = self.EphemeralPool(size=2)
        pool.consume()
        pool.consume()
        # Pool should auto-refill (or raise a recoverable error — not crash)
        try:
            pk, sk = pool.consume()
            self.assertIsInstance(pk, bytes)
        except Exception as e:
            self.fail(f"Pool raised unexpected exception after empty: {e}")

    def test_consumed_keypairs_are_wiped(self):
        """
        After consumption, the pool must not hold a reference to the
        secret key. We verify the pool's internal store no longer
        contains the consumed SK.
        """
        pool    = self.EphemeralPool(size=2)
        _, sk   = pool.consume()
        # The consumed SK should not appear in any remaining pool entries
        remaining_sks = [entry[1] for entry in pool._entries]
        self.assertNotIn(sk, remaining_sks)


if __name__ == "__main__":
    unittest.main()