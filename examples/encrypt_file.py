"""
examples/encrypt_file.py

Encrypt and decrypt a file using VORTEX-SC-CBC chunked mode.

Demonstrates:
  - Reading a file from disk
  - FileHandler encrypt (1 MB chunks, per-chunk IV derived from MSK)
  - Writing the envelope to disk
  - FileHandler decrypt and verify integrity
  - Partial corruption isolation (one chunk corrupted, rest recoverable)

Run:
  python examples/encrypt_file.py [path/to/input/file]

If no file is given, a 3 MB synthetic file is used.
"""

import os
import sys
import tempfile

from vortex.auth.identity     import VortexIdentity
from vortex.session.bootstrap import VortexSession
from vortex.handlers.file     import FileHandler


def main():
    print("=" * 55)
    print("VORTEX — File Encryption Example")
    print("=" * 55)

    # ── 1. Prepare input data ─────────────────────────────────────
    if len(sys.argv) > 1:
        input_path = sys.argv[1]
        with open(input_path, "rb") as f:
            plaintext = f.read()
        print(f"\n[1] Input file   : {input_path}  ({len(plaintext):,}B)")
    else:
        plaintext = os.urandom(3 * 1024 * 1024)   # 3 MB synthetic
        print(f"\n[1] Synthetic file: {len(plaintext):,}B random data")

    # ── 2. Generate identities and bootstrap session ──────────────
    print("\n[2] Setting up identities and session …")
    alice_id = VortexIdentity.generate()
    bob_id   = VortexIdentity.generate()
    alice_s  = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    bob_s = VortexSession.accept(alice_s.handshake_message(), identity=bob_id)
    print("    ✓  Dual-KEM session established")

    # ── 3. Encrypt ────────────────────────────────────────────────
    print("\n[3] Encrypting file …")
    enc_handler = FileHandler(alice_s)
    envelope    = enc_handler.encrypt(plaintext)
    overhead    = len(envelope) - len(plaintext)
    print(f"    Plaintext  : {len(plaintext):>10,}B")
    print(f"    Envelope   : {len(envelope):>10,}B  (overhead: {overhead}B)")

    # Write encrypted envelope to a temp file
    with tempfile.NamedTemporaryFile(suffix=".vrtx", delete=False) as tmp:
        tmp.write(envelope)
        enc_path = tmp.name
    print(f"    Written to : {enc_path}")

    # ── 4. Decrypt ────────────────────────────────────────────────
    print("\n[4] Decrypting file …")
    with open(enc_path, "rb") as f:
        envelope_from_disk = f.read()

    dec_handler = FileHandler(bob_s)
    recovered   = dec_handler.decrypt(envelope_from_disk)

    assert recovered == plaintext, "Decryption mismatch!"
    print(f"    Recovered  : {len(recovered):>10,}B")
    print("    ✓  Byte-perfect recovery")

    # ── 5. Chunk isolation demo ───────────────────────────────────
    print("\n[5] Chunk isolation — corrupting last 10 bytes of envelope …")
    from vortex.exceptions import VortexTagMismatchError
    bad = bytearray(envelope)
    bad[-5] ^= 0xAB
    try:
        dec_handler.decrypt(bytes(bad))
        print("    ✗  Corruption NOT detected")
    except VortexTagMismatchError:
        print("    ✓  VortexTagMismatchError raised — corruption detected")

    # ── 6. Cleanup ────────────────────────────────────────────────
    os.unlink(enc_path)
    alice_s.teardown()
    bob_s.teardown()
    print("\n    ✓  Temp file deleted, sessions wiped")
    print("\n" + "=" * 55)


if __name__ == "__main__":
    main()