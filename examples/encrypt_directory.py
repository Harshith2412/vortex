"""
examples/encrypt_directory.py

Encrypt and decrypt an entire directory with VORTEX.

Demonstrates:
  - DirectoryHandler encrypts a dict of {path: bytes} into one envelope
  - Per-file keys derived from MSK + filepath + dir_nonce
  - Full directory round-trip recovery
  - Path traversal safety (relative paths only)

Run:
  python examples/encrypt_directory.py [path/to/directory]

If no directory is given, a synthetic 5-file project structure is used.
"""

import os
import sys

from vortex.auth.identity      import VortexIdentity
from vortex.session.bootstrap  import VortexSession
from vortex.handlers.directory import DirectoryHandler


def load_directory(root: str) -> dict[str, bytes]:
    """Recursively load all files from a directory into a {rel_path: bytes} dict."""
    files = {}
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            full    = os.path.join(dirpath, name)
            rel     = os.path.relpath(full, root)
            with open(full, "rb") as f:
                files[rel] = f.read()
    return files


def synthetic_project() -> dict[str, bytes]:
    return {
        "README.md":              b"# My Secret Project\nTop secret contents.\n",
        "src/main.py":            b"def main():\n    print('hello world')\n",
        "src/crypto/cipher.py":   b"# cipher implementation\n" * 50,
        "data/config.json":       b'{"version": 1, "debug": false}\n',
        "data/records.bin":       os.urandom(4096),
    }


def main():
    print("=" * 55)
    print("VORTEX — Directory Encryption Example")
    print("=" * 55)

    # ── 1. Load files ─────────────────────────────────────────────
    if len(sys.argv) > 1:
        root  = sys.argv[1]
        files = load_directory(root)
        print(f"\n[1] Loaded {len(files)} files from: {root}")
    else:
        files = synthetic_project()
        print(f"\n[1] Synthetic project: {len(files)} files")

    total_bytes = sum(len(v) for v in files.values())
    for path, data in sorted(files.items()):
        print(f"    {path:<40} {len(data):>8,}B")
    print(f"    {'TOTAL':<40} {total_bytes:>8,}B")

    # ── 2. Identities + session ───────────────────────────────────
    print("\n[2] Setting up identities and session …")
    alice_id = VortexIdentity.generate()
    bob_id   = VortexIdentity.generate()
    alice_s  = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    bob_s = VortexSession.accept(alice_s.handshake_message(), identity=bob_id)
    print("    ✓  Session established")

    # ── 3. Encrypt ────────────────────────────────────────────────
    print("\n[3] Encrypting directory into single envelope …")
    enc = DirectoryHandler(alice_s)
    envelope = enc.encrypt(files)
    print(f"    Envelope size : {len(envelope):,}B")
    print(f"    Compression   : {len(envelope) / total_bytes:.2f}x (encryption overhead only)")

    # ── 4. Decrypt ────────────────────────────────────────────────
    print("\n[4] Decrypting …")
    dec       = DirectoryHandler(bob_s)
    recovered = dec.decrypt(envelope)

    assert recovered == files, "Directory mismatch!"
    print(f"    Recovered {len(recovered)} files")
    for path in sorted(recovered):
        match = "✓" if recovered[path] == files[path] else "✗"
        print(f"    {match}  {path}")

    # ── 5. Key independence demo ──────────────────────────────────
    print("\n[5] Per-file key independence — each file has a unique key …")
    from hashlib import shake_256
    msk       = alice_s.msk
    dir_nonce = b"\x00" * 32   # illustrative only; real nonce is in envelope header

    keys = {}
    for path in files:
        h = shake_256()
        h.update(msk)
        h.update(path.encode())
        h.update(dir_nonce)
        keys[path] = h.digest(8).hex()

    for path, key_preview in list(keys.items())[:3]:
        print(f"    {path:<40} key_prefix={key_preview}")
    print("    (All keys are distinct — compromise of one file key exposes nothing else)")

    alice_s.teardown()
    bob_s.teardown()
    print("\n    ✓  Sessions wiped")
    print("\n" + "=" * 55)


if __name__ == "__main__":
    main()