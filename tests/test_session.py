"""
tests/test_session.py — Full session bootstrap and teardown tests.
"""

import unittest
import os


def _make_session_pair():
    from vortex.session.bootstrap import VortexSession
    from vortex.auth.identity     import VortexIdentity
    alice_id = VortexIdentity.generate()
    bob_id   = VortexIdentity.generate()
    alice_session = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    bob_session = VortexSession.accept(
        alice_session.handshake_message(),
        identity = bob_id,
    )
    return alice_session, bob_session


class TestSessionBootstrap(unittest.TestCase):

    def test_bootstrap_produces_session(self):
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity
        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()
        session  = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        self.assertIsNotNone(session)

    def test_session_has_enc_and_auth_keys(self):
        alice, _ = _make_session_pair()
        self.assertEqual(len(alice.enc_key),  32)   # 256-bit enc key
        self.assertEqual(len(alice.auth_key), 32)   # 256-bit auth key

    def test_both_parties_derive_same_enc_key(self):
        alice, bob = _make_session_pair()
        self.assertEqual(alice.enc_key, bob.enc_key)

    def test_both_parties_derive_same_auth_key(self):
        alice, bob = _make_session_pair()
        self.assertEqual(alice.auth_key, bob.auth_key)

    def test_enc_key_and_auth_key_differ(self):
        alice, _ = _make_session_pair()
        self.assertNotEqual(alice.enc_key, alice.auth_key)

    def test_msk_is_512_bits(self):
        alice, _ = _make_session_pair()
        self.assertEqual(len(alice.msk), 64)

    def test_independent_sessions_have_different_msks(self):
        alice1, _ = _make_session_pair()
        alice2, _ = _make_session_pair()
        self.assertNotEqual(alice1.msk, alice2.msk)

    def test_ct_kem_and_ct_bike_are_present(self):
        alice, _ = _make_session_pair()
        self.assertGreater(len(alice.ct_kem),  0)
        self.assertGreater(len(alice.ct_bike), 0)


class TestKDFDomainSeparation(unittest.TestCase):

    def test_different_domain_tags_give_different_keys(self):
        from vortex.session.kdf import derive_session_keys
        from vortex.utils.constants import VORTEX_DOMAIN_TAG
        ss_lwe  = os.urandom(32)
        ss_bike = os.urandom(32)
        nonce   = os.urandom(32)
        k1 = derive_session_keys(ss_lwe, ss_bike, nonce, domain=VORTEX_DOMAIN_TAG)
        k2 = derive_session_keys(ss_lwe, ss_bike, nonce, domain=b"DIFFERENT_DOMAIN")
        self.assertNotEqual(k1, k2)

    def test_kdf_output_is_512_bits(self):
        from vortex.session.kdf import derive_session_keys
        from vortex.utils.constants import VORTEX_DOMAIN_TAG
        msk = derive_session_keys(
            os.urandom(32), os.urandom(32), os.urandom(32),
            domain=VORTEX_DOMAIN_TAG
        )
        self.assertEqual(len(msk), 64)

    def test_changing_nonce_changes_output(self):
        from vortex.session.kdf import derive_session_keys
        from vortex.utils.constants import VORTEX_DOMAIN_TAG
        ss_lwe  = os.urandom(32)
        ss_bike = os.urandom(32)
        k1 = derive_session_keys(ss_lwe, ss_bike, os.urandom(32), domain=VORTEX_DOMAIN_TAG)
        k2 = derive_session_keys(ss_lwe, ss_bike, os.urandom(32), domain=VORTEX_DOMAIN_TAG)
        self.assertNotEqual(k1, k2)


class TestSessionTeardown(unittest.TestCase):

    def test_teardown_completes_without_error(self):
        alice, _ = _make_session_pair()
        alice.teardown()

    def test_session_unusable_after_teardown(self):
        from vortex.exceptions import VortexSessionError
        alice, _ = _make_session_pair()
        alice.teardown()
        with self.assertRaises((VortexSessionError, AttributeError, Exception)):
            _ = alice.enc_key

    def test_teardown_wipes_msk(self):
        alice, _ = _make_session_pair()
        alice.teardown()
        msk = getattr(alice, "_msk", None)
        if msk is not None:
            self.assertTrue(all(b == 0 for b in msk), "MSK not zeroed after teardown")

    def test_double_teardown_is_safe(self):
        alice, _ = _make_session_pair()
        alice.teardown()
        alice.teardown()   # must not raise


if __name__ == "__main__":
    unittest.main()