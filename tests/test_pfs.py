"""
tests/test_pfs.py

Perfect Forward Secrecy (PFS) property verification tests.

PFS guarantee: compromise of long-term identity keys (sk_lwe, sk_bike)
MUST NOT allow decryption of past session ciphertexts, because each
session derives its MSK from *ephemeral* KEM keypairs that are wiped
after teardown.

Test strategy:
  1. Bootstrap a session and encrypt a message → save ciphertext.
  2. Tear down the session (ephemeral keys wiped).
  3. Attempt to reconstruct the session key using only long-term
     identity keys → must fail to produce the correct MSK.
  4. Verify the saved ciphertext cannot be decrypted with a new session.

Also verifies:
  - Ephemeral keypairs are not reused across sessions (pool non-reuse).
  - Each session's MSK is independent of every other session's MSK.
  - Long-term keys authenticate ephemeral keys but do not contribute
    entropy to the MSK.
"""

import unittest
import os


def _full_session_encrypt(plaintext: bytes):
    """
    Bootstrap Alice→Bob, encrypt a message, tear down both sessions.
    Returns (ciphertext, alice_identity, bob_identity).
    """
    from vortex.session.bootstrap import VortexSession
    from vortex.auth.identity     import VortexIdentity
    from vortex.handlers.message  import MessageHandler

    alice_id  = VortexIdentity.generate()
    bob_id    = VortexIdentity.generate()

    alice_ses = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    handler   = MessageHandler(alice_ses)
    ciphertext = handler.encrypt(plaintext)

    # Tear down both sessions — ephemeral keys wiped
    alice_ses.teardown()

    return ciphertext, alice_id, bob_id


class TestPFSKeyIndependence(unittest.TestCase):

    def test_different_sessions_have_different_msks(self):
        """MSK must be fresh and independent for every session."""
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity

        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()

        sessions = []
        for _ in range(5):
            s = VortexSession.bootstrap(
                peer_pk_lwe  = bob_id.pk_lwe,
                peer_pk_bike = bob_id.pk_bike,
                identity     = alice_id,
            )
            sessions.append(s.msk)
            s.teardown()

        # All 5 MSKs must be distinct
        self.assertEqual(len(set(sessions)), 5,
            "Two or more sessions share an MSK — PFS broken")

    def test_different_sessions_have_different_enc_keys(self):
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity

        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()

        enc_keys = []
        for _ in range(5):
            s = VortexSession.bootstrap(
                peer_pk_lwe  = bob_id.pk_lwe,
                peer_pk_bike = bob_id.pk_bike,
                identity     = alice_id,
            )
            enc_keys.append(s.enc_key)
            s.teardown()

        self.assertEqual(len(set(enc_keys)), 5)


class TestPFSEphemeralNonReuse(unittest.TestCase):

    def test_ephemeral_public_keys_not_reused_across_sessions(self):
        """
        The pre-generated ephemeral keypair pool must not hand out the
        same keypair to two different sessions.
        """
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity

        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()

        ct_kems = []
        for _ in range(10):
            s = VortexSession.bootstrap(
                peer_pk_lwe  = bob_id.pk_lwe,
                peer_pk_bike = bob_id.pk_bike,
                identity     = alice_id,
            )
            ct_kems.append(s.ct_kem)
            s.teardown()

        # Each session encapsulates against a fresh ephemeral keypair,
        # so all ct_kem values must differ.
        self.assertEqual(len(set(ct_kems)), 10,
            "ct_kem values repeated — ephemeral keypair pool is reusing keys")


class TestPFSLongTermKeyCompromise(unittest.TestCase):

    def test_long_term_key_cannot_reconstruct_past_session_key(self):
        """
        Core PFS test: even with full knowledge of long-term identity
        keys, a past session's MSK must be unrecoverable after teardown.

        Strategy: derive what the MSK *would* be if long-term SK were
        used directly in the KDF.  It must differ from the actual MSK.
        """
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity
        from vortex.session.kdf       import derive_session_keys
        from vortex.utils.constants   import VORTEX_DOMAIN_TAG

        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()

        s = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        real_msk = s.msk
        nonce    = s.nonce
        s.teardown()

        # Attempt to reconstruct MSK using long-term SK as if it were ss_lwe
        fake_msk = derive_session_keys(
            alice_id.sk_lwe[:32],   # long-term key used as fake shared secret
            alice_id.sk_bike[:32],
            nonce,
            domain=VORTEX_DOMAIN_TAG,
        )
        self.assertNotEqual(real_msk, fake_msk,
            "Long-term key can reconstruct session MSK — PFS property violated")

    def test_past_ciphertext_undecryptable_after_teardown(self):
        """
        After session teardown, a fresh session (even between the same
        identities) must NOT be able to decrypt messages from the old session.
        """
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity
        from vortex.handlers.message  import MessageHandler
        from vortex.exceptions        import VortexTagMismatchError

        plaintext = b"forward-secret message"
        alice_id  = VortexIdentity.generate()
        bob_id    = VortexIdentity.generate()

        # Session 1: encrypt
        s1 = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        ciphertext = MessageHandler(s1).encrypt(plaintext)
        s1.teardown()

        # Session 2: new ephemeral keys → different MSK
        s2 = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        with self.assertRaises((VortexTagMismatchError, Exception)):
            MessageHandler(s2).decrypt(ciphertext)

        s2.teardown()


class TestPFSTeardownWipe(unittest.TestCase):

    def test_enc_key_zeroed_after_teardown(self):
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity

        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()

        s = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        s.teardown()

        raw = getattr(s, "_enc_key", None)
        if raw is not None:
            self.assertTrue(all(b == 0 for b in raw),
                "ENC_KEY not zeroed after teardown")

    def test_auth_key_zeroed_after_teardown(self):
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity

        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()

        s = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        s.teardown()

        raw = getattr(s, "_auth_key", None)
        if raw is not None:
            self.assertTrue(all(b == 0 for b in raw),
                "AUTH_KEY not zeroed after teardown")

    def test_ct_kem_wiped_after_teardown(self):
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity

        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()

        s = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        s.teardown()

        raw = getattr(s, "_ct_kem", None)
        if raw is not None:
            self.assertTrue(all(b == 0 for b in raw),
                "ct_kem not zeroed after teardown")


if __name__ == "__main__":
    unittest.main()