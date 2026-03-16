"""
tests/test_handlers.py

End-to-end per-use-case handler tests.

Each handler is tested through the full stack:
  VortexSession → Handler.encrypt() → Handler.decrypt() → original plaintext

Also tests:
  - Tampered envelope detection (MAC fails, not silent corruption)
  - Wrong handler type rejection (ObjectType mismatch)
  - Edge cases: empty input, large input, unicode paths (directory)
"""

import unittest
import os


# ---------------------------------------------------------------------------
# Session fixture — shared across all handler tests
# ---------------------------------------------------------------------------

def _bootstrap_session():
    from vortex.session.bootstrap import VortexSession
    from vortex.auth.identity     import VortexIdentity
    alice_id  = VortexIdentity.generate()
    bob_id    = VortexIdentity.generate()
    alice_ses = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    bob_ses = VortexSession.accept(
        alice_ses.handshake_message(),
        identity = bob_id,
    )
    return alice_ses, bob_ses


class TestMessageHandler(unittest.TestCase):

    def setUp(self):
        from vortex.handlers.message import MessageHandler
        alice, bob = _bootstrap_session()
        self.enc = MessageHandler(alice)
        self.dec = MessageHandler(bob)

    def test_roundtrip(self):
        pt = b"Hello, post-quantum world!"
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(pt)), pt)

    def test_empty_message(self):
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(b"")), b"")

    def test_large_message(self):
        pt = os.urandom(1 << 20)   # 1 MB
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(pt)), pt)

    def test_each_envelope_has_unique_nonce(self):
        from vortex.envelope.parser import EnvelopeParser
        pt = b"same message"
        h1, _ = EnvelopeParser.parse(self.enc.encrypt(pt))
        h2, _ = EnvelopeParser.parse(self.enc.encrypt(pt))
        self.assertNotEqual(h1.nonce, h2.nonce)

    def test_tampered_ciphertext_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        env = bytearray(self.enc.encrypt(b"secret"))
        env[-1] ^= 0xFF
        with self.assertRaises(VortexTagMismatchError):
            self.dec.decrypt(bytes(env))

    def test_binary_payload(self):
        pt = bytes(range(256)) * 100
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(pt)), pt)


class TestFileHandler(unittest.TestCase):

    def setUp(self):
        from vortex.handlers.file import FileHandler
        alice, bob = _bootstrap_session()
        self.enc = FileHandler(alice)
        self.dec = FileHandler(bob)

    def test_roundtrip_small(self):
        pt = b"small file content"
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(pt)), pt)

    def test_roundtrip_multi_chunk(self):
        """File > 1 MB triggers multi-chunk path."""
        pt = os.urandom((1 << 20) + 512)   # 1 MB + 512 B
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(pt)), pt)

    def test_roundtrip_exact_chunk_boundary(self):
        pt = os.urandom(1 << 20)   # exactly 1 MB
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(pt)), pt)

    def test_empty_file(self):
        self.assertEqual(self.dec.decrypt(self.enc.encrypt(b"")), b"")

    def test_tampered_chunk_detected(self):
        from vortex.exceptions import VortexTagMismatchError
        pt  = os.urandom(512)
        env = bytearray(self.enc.encrypt(pt))
        env[-10] ^= 0xAB
        with self.assertRaises(VortexTagMismatchError):
            self.dec.decrypt(bytes(env))

    def test_chunk_ivs_are_deterministic(self):
        """Same file encrypted twice should produce different envelopes
        (different nonce) but decrypt to the same plaintext."""
        pt   = os.urandom(1024)
        env1 = self.enc.encrypt(pt)
        env2 = self.enc.encrypt(pt)
        self.assertNotEqual(env1, env2)   # different session nonces
        self.assertEqual(self.dec.decrypt(env1), pt)
        self.assertEqual(self.dec.decrypt(env2), pt)


class TestDirectoryHandler(unittest.TestCase):

    def setUp(self):
        from vortex.handlers.directory import DirectoryHandler
        alice, bob = _bootstrap_session()
        self.enc = DirectoryHandler(alice)
        self.dec = DirectoryHandler(bob)

    def _make_files(self) -> dict[str, bytes]:
        return {
            "readme.txt":         b"This is the readme.",
            "src/main.py":        b"print('hello')",
            "data/records.bin":   os.urandom(2048),
            "docs/spec.md":       b"# Specification\n" * 100,
        }

    def test_roundtrip(self):
        files     = self._make_files()
        recovered = self.dec.decrypt(self.enc.encrypt(files))
        self.assertEqual(recovered, files)

    def test_empty_directory(self):
        recovered = self.dec.decrypt(self.enc.encrypt({}))
        self.assertEqual(recovered, {})

    def test_single_file(self):
        files     = {"only.bin": os.urandom(64)}
        recovered = self.dec.decrypt(self.enc.encrypt(files))
        self.assertEqual(recovered, files)

    def test_unicode_paths(self):
        files     = {"résumé/données.txt": b"unicode path content"}
        recovered = self.dec.decrypt(self.enc.encrypt(files))
        self.assertEqual(recovered, files)

    def test_per_file_keys_are_independent(self):
        """Encrypting the same directory twice produces different blobs."""
        files = self._make_files()
        env1  = self.enc.encrypt(files)
        env2  = self.enc.encrypt(files)
        self.assertNotEqual(env1, env2)

    def test_tampered_envelope_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        files = {"secret.txt": b"top secret"}
        env   = bytearray(self.enc.encrypt(files))
        env[-5] ^= 0x99
        with self.assertRaises(VortexTagMismatchError):
            self.dec.decrypt(bytes(env))


class TestDatabaseHandler(unittest.TestCase):

    def setUp(self):
        from vortex.handlers.database import DatabaseHandler
        alice, bob = _bootstrap_session()
        self.enc = DatabaseHandler(alice)
        self.dec = DatabaseHandler(bob)

    def test_roundtrip(self):
        record  = b'{"id":42,"name":"alice","balance":9999}'
        ctx     = b"accounts:id=42:v1"
        env     = self.enc.encrypt(record, context=ctx)
        pt, c   = self.dec.decrypt(env)
        self.assertEqual(pt, record)
        self.assertEqual(c, ctx)

    def test_roundtrip_no_context(self):
        record  = b"bare record bytes"
        env     = self.enc.encrypt(record)
        pt, ctx = self.dec.decrypt(env)
        self.assertEqual(pt, record)
        self.assertEqual(ctx, b"")

    def test_deterministic(self):
        """Same (record, context) → same ciphertext (SIV property)."""
        record = b"same record"
        ctx    = b"table:pk=1"
        env1   = self.enc.encrypt(record, context=ctx)
        env2   = self.enc.encrypt(record, context=ctx)
        self.assertEqual(env1, env2)

    def test_different_context_different_ciphertext(self):
        record = b"same record"
        env1   = self.enc.encrypt(record, context=b"table:pk=1")
        env2   = self.enc.encrypt(record, context=b"table:pk=2")
        self.assertNotEqual(env1, env2)

    def test_tampered_record_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        env = bytearray(self.enc.encrypt(b"record", context=b"ctx"))
        env[-1] ^= 0x01
        with self.assertRaises(VortexTagMismatchError):
            self.dec.decrypt(bytes(env))

    def test_large_record(self):
        record  = os.urandom(65536)
        ctx     = b"blobs:id=1"
        env     = self.enc.encrypt(record, context=ctx)
        pt, _   = self.dec.decrypt(env)
        self.assertEqual(pt, record)


class TestDocumentHandler(unittest.TestCase):

    def setUp(self):
        from vortex.handlers.document import DocumentHandler
        alice, bob = _bootstrap_session()
        self.enc = DocumentHandler(alice)
        self.dec = DocumentHandler(bob)

    def _meta(self) -> dict:
        return {"filename": "report.pdf", "author": "alice", "ts": "2025-01-01"}

    def test_roundtrip(self):
        body          = b"%PDF-1.4 fake pdf body" * 500
        env           = self.enc.encrypt(body, metadata=self._meta())
        rec_body, rec_meta = self.dec.decrypt(env)
        self.assertEqual(rec_body, body)
        self.assertEqual(rec_meta, self._meta())

    def test_no_metadata(self):
        body          = b"plain document"
        env           = self.enc.encrypt(body)
        rec_body, rec_meta = self.dec.decrypt(env)
        self.assertEqual(rec_body, body)
        self.assertEqual(rec_meta, {})

    def test_metadata_readable_in_plaintext(self):
        """AAD must appear in plaintext form inside the envelope payload."""
        import json
        body = b"document"
        meta = self._meta()
        env  = self.enc.encrypt(body, metadata=meta)
        aad  = json.dumps(meta, separators=(",", ":")).encode()
        self.assertIn(aad, env)

    def test_tampered_body_rejected(self):
        from vortex.exceptions import VortexTagMismatchError
        env = bytearray(self.enc.encrypt(b"document body", metadata=self._meta()))
        env[-1] ^= 0xFF
        with self.assertRaises(VortexTagMismatchError):
            self.dec.decrypt(bytes(env))

    def test_tampered_metadata_rejected(self):
        """Modifying AAD bytes inside the envelope must be detected."""
        from vortex.exceptions import VortexTagMismatchError
        import json
        body = b"document"
        meta = self._meta()
        env  = bytearray(self.enc.encrypt(body, metadata=meta))
        # Locate and corrupt the author field in the raw bytes
        aad_bytes = json.dumps(meta, separators=(",", ":")).encode()
        idx = env.find(aad_bytes)
        if idx != -1:
            env[idx] ^= 0x01
        with self.assertRaises(VortexTagMismatchError):
            self.dec.decrypt(bytes(env))

    def test_large_document(self):
        body          = os.urandom(5 << 20)   # 5 MB
        env           = self.enc.encrypt(body, metadata=self._meta())
        rec_body, _   = self.dec.decrypt(env)
        self.assertEqual(rec_body, body)


if __name__ == "__main__":
    unittest.main()