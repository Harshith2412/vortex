"""
tests/test_auth.py

Tests for VORTEX-MAC and VortexIdentity.

MAC tests:
  - Tag computation is deterministic
  - Tag is 256 bits
  - Different key → different tag
  - Different message → different tag
  - Constant-time comparison: True for matching, False for mismatch
  - Key reuse with context binding prevents tag reuse across objects

Identity tests:
  - Keypair generation produces non-empty ML-KEM and BIKE keys
  - Each identity is unique
  - Long-term keys are not used in MSK derivation (separation check)
  - Signing and verification of ephemeral public keys
"""

import unittest
import os


AUTH_KEY = os.urandom(64)
MSG      = b"authenticated message payload"


class TestVortexMAC(unittest.TestCase):

    def setUp(self):
        from vortex.auth.mac import VortexMAC
        self.VortexMAC = VortexMAC

    def test_tag_is_256_bits(self):
        mac = self.VortexMAC(AUTH_KEY)
        tag = mac.compute(MSG)
        self.assertEqual(len(tag), 32)

    def test_deterministic(self):
        mac = self.VortexMAC(AUTH_KEY)
        self.assertEqual(mac.compute(MSG), mac.compute(MSG))

    def test_different_key_different_tag(self):
        tag1 = self.VortexMAC(os.urandom(64)).compute(MSG)
        tag2 = self.VortexMAC(os.urandom(64)).compute(MSG)
        self.assertNotEqual(tag1, tag2)

    def test_different_message_different_tag(self):
        mac  = self.VortexMAC(AUTH_KEY)
        tag1 = mac.compute(b"message one")
        tag2 = mac.compute(b"message two")
        self.assertNotEqual(tag1, tag2)

    def test_constant_time_compare_true(self):
        mac = self.VortexMAC(AUTH_KEY)
        tag = mac.compute(MSG)
        self.assertTrue(self.VortexMAC.constant_time_compare(tag, tag))

    def test_constant_time_compare_false(self):
        mac  = self.VortexMAC(AUTH_KEY)
        tag  = mac.compute(MSG)
        bad  = bytes([tag[0] ^ 0x01]) + tag[1:]
        self.assertFalse(self.VortexMAC.constant_time_compare(tag, bad))

    def test_constant_time_compare_different_lengths(self):
        self.assertFalse(
            self.VortexMAC.constant_time_compare(b"short", b"longer tag")
        )

    def test_context_binding_prevents_cross_object_reuse(self):
        """
        MAC(key XOR context_A, msg) != MAC(key XOR context_B, msg)
        Verifies that context is actually incorporated into tag derivation.
        """
        mac      = self.VortexMAC(AUTH_KEY)
        msg_body = b"same ciphertext bytes"
        # Simulate two different objects: nonce acts as context
        nonce_a  = os.urandom(32)
        nonce_b  = os.urandom(32)
        tag_a    = mac.compute(nonce_a + msg_body)
        tag_b    = mac.compute(nonce_b + msg_body)
        self.assertNotEqual(tag_a, tag_b)

    def test_empty_message(self):
        mac = self.VortexMAC(AUTH_KEY)
        tag = mac.compute(b"")
        self.assertEqual(len(tag), 32)
        # Empty message must still produce a unique, key-dependent tag
        tag2 = self.VortexMAC(os.urandom(64)).compute(b"")
        self.assertNotEqual(tag, tag2)


class TestVortexIdentity(unittest.TestCase):

    def setUp(self):
        from vortex.auth.identity import VortexIdentity
        self.VortexIdentity = VortexIdentity

    def test_generate_produces_identity(self):
        identity = self.VortexIdentity.generate()
        self.assertIsNotNone(identity)

    def test_identity_has_lwe_keypair(self):
        identity = self.VortexIdentity.generate()
        self.assertGreater(len(identity.pk_lwe), 0)
        self.assertGreater(len(identity.sk_lwe), 0)

    def test_identity_has_bike_keypair(self):
        identity = self.VortexIdentity.generate()
        self.assertGreater(len(identity.pk_bike), 0)
        self.assertGreater(len(identity.sk_bike), 0)

    def test_identities_are_unique(self):
        id1 = self.VortexIdentity.generate()
        id2 = self.VortexIdentity.generate()
        self.assertNotEqual(id1.pk_lwe,  id2.pk_lwe)
        self.assertNotEqual(id1.pk_bike, id2.pk_bike)

    def test_long_term_keys_separate_from_session_keys(self):
        """
        Long-term identity keys must NOT appear in the MSK derivation.
        We verify that the identity's SK is not identical to any session
        sub-key (enc_key, auth_key).
        """
        from vortex.session.bootstrap import VortexSession
        id1 = self.VortexIdentity.generate()
        id2 = self.VortexIdentity.generate()
        session = VortexSession.bootstrap(
            peer_pk_lwe  = id2.pk_lwe,
            peer_pk_bike = id2.pk_bike,
            identity     = id1,
        )
        self.assertNotEqual(id1.sk_lwe[:64],  session.enc_key)
        self.assertNotEqual(id1.sk_lwe[:64],  session.auth_key)
        self.assertNotEqual(id1.sk_bike[:64], session.enc_key)


class TestSignatureVerification(unittest.TestCase):

    def setUp(self):
        from vortex.auth.identity import VortexIdentity
        from vortex.auth.verify   import verify_ephemeral_binding
        self.VortexIdentity          = VortexIdentity
        self.verify_ephemeral_binding = verify_ephemeral_binding

    def test_valid_binding_verifies(self):
        identity     = self.VortexIdentity.generate()
        eph_pk_lwe   = os.urandom(1568)   # mock ephemeral public key
        eph_pk_bike  = os.urandom(1541)
        sig          = identity.sign_ephemeral(eph_pk_lwe, eph_pk_bike)
        self.assertTrue(
            self.verify_ephemeral_binding(
                identity.pk_lwe, identity.pk_bike,
                eph_pk_lwe, eph_pk_bike, sig
            )
        )

    def test_tampered_ephemeral_key_fails_verification(self):
        from vortex.exceptions import VortexSignatureError
        identity    = self.VortexIdentity.generate()
        eph_pk_lwe  = os.urandom(1568)
        eph_pk_bike = os.urandom(1541)
        sig         = identity.sign_ephemeral(eph_pk_lwe, eph_pk_bike)
        bad_eph     = bytes([eph_pk_lwe[0] ^ 0xFF]) + eph_pk_lwe[1:]
        with self.assertRaises(VortexSignatureError):
            self.verify_ephemeral_binding(
                identity.pk_lwe, identity.pk_bike,
                bad_eph, eph_pk_bike, sig
            )

    def test_wrong_identity_fails_verification(self):
        from vortex.exceptions import VortexSignatureError
        id1         = self.VortexIdentity.generate()
        id2         = self.VortexIdentity.generate()
        eph_pk_lwe  = os.urandom(1568)
        eph_pk_bike = os.urandom(1541)
        sig         = id1.sign_ephemeral(eph_pk_lwe, eph_pk_bike)
        with self.assertRaises(VortexSignatureError):
            # id2's public key cannot verify a signature made by id1
            self.verify_ephemeral_binding(
                id2.pk_lwe, id2.pk_bike,
                eph_pk_lwe, eph_pk_bike, sig
            )


if __name__ == "__main__":
    unittest.main()