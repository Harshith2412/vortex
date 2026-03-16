"""
examples/encrypt_document.py

Encrypt and decrypt a PDF / document using VORTEX-SC-GCM.

Demonstrates:
  - DocumentHandler with Associated Authenticated Data (AAD)
  - Metadata (filename, author, timestamp) authenticated but not encrypted
  - Body fully encrypted
  - Metadata readable from envelope without decryption
  - Tampered metadata and tampered body both detected

Run:
  python examples/encrypt_document.py [path/to/document.pdf]

If no file is given, a synthetic PDF-like payload is used.
"""

import os
import sys
import json

from vortex.auth.identity     import VortexIdentity
from vortex.session.bootstrap import VortexSession
from vortex.handlers.document import DocumentHandler
from vortex.exceptions        import VortexTagMismatchError


def synthetic_pdf(size_kb: int = 512) -> bytes:
    """Generate a synthetic PDF-like binary payload."""
    header  = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
    body    = os.urandom(size_kb * 1024 - len(header))
    return header + body


def read_aad_from_envelope(envelope: bytes) -> dict:
    """
    Read the plaintext AAD from an envelope without decrypting.
    AAD is stored at a fixed offset after the VORTEX header + GCM tag.
    """
    from vortex.envelope.parser  import EnvelopeParser
    from vortex.utils.constants  import TAG_SIZE
    import struct

    _, raw     = EnvelopeParser.parse(envelope)
    payload    = raw[TAG_SIZE:]                          # skip gcm_tag
    aad_len    = struct.unpack_from(">H", payload, 0)[0]
    aad_bytes  = payload[2:2 + aad_len]
    return json.loads(aad_bytes.decode("utf-8"))


def main():
    print("=" * 60)
    print("VORTEX — Document Encryption Example (GCM + AAD)")
    print("=" * 60)

    # ── 1. Prepare document ───────────────────────────────────────
    if len(sys.argv) > 1:
        with open(sys.argv[1], "rb") as f:
            body = f.read()
        filename = os.path.basename(sys.argv[1])
    else:
        body     = synthetic_pdf(size_kb=256)
        filename = "quarterly_report_Q4_2025.pdf"

    metadata = {
        "filename":  filename,
        "author":    "Alice Nakamoto",
        "timestamp": "2025-01-15T09:30:00Z",
        "mime_type": "application/pdf",
        "pages":     "42",
    }

    print(f"\n[1] Document    : {filename}  ({len(body):,}B)")
    print(f"    Metadata    : {json.dumps(metadata, indent=14).lstrip()}")

    # ── 2. Setup session ──────────────────────────────────────────
    print("\n[2] Setting up session …")
    alice_id = VortexIdentity.generate()
    bob_id   = VortexIdentity.generate()
    alice_s  = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    bob_s = VortexSession.accept(alice_s.handshake_message(), identity=bob_id)
    enc   = DocumentHandler(alice_s)
    dec   = DocumentHandler(bob_s)
    print("    ✓  Session established")

    # ── 3. Encrypt ────────────────────────────────────────────────
    print("\n[3] Encrypting document …")
    envelope = enc.encrypt(body, metadata=metadata)
    print(f"    Envelope    : {len(envelope):,}B  (body + AAD + header)")

    # ── 4. Read metadata without decrypting ───────────────────────
    print("\n[4] Reading metadata from envelope (no decryption needed) …")
    read_meta = read_aad_from_envelope(envelope)
    for k, v in read_meta.items():
        print(f"    {k:<12}: {v}")
    assert read_meta == metadata
    print("    ✓  Metadata matches — readable without secret key")

    # ── 5. Full decrypt ───────────────────────────────────────────
    print("\n[5] Decrypting full document …")
    rec_body, rec_meta = dec.decrypt(envelope)
    assert rec_body == body,     "Body mismatch!"
    assert rec_meta == metadata, "Metadata mismatch!"
    print(f"    ✓  Body recovered ({len(rec_body):,}B), metadata verified")

    # ── 6. Tamper detection: body ─────────────────────────────────
    print("\n[6] Tamper test — corrupt 1 byte in encrypted body …")
    bad = bytearray(envelope)
    bad[-1] ^= 0xFF
    try:
        dec.decrypt(bytes(bad))
        print("    ✗  Body tampering NOT detected")
    except VortexTagMismatchError:
        print("    ✓  VortexTagMismatchError — body tampering detected")

    # ── 7. Tamper detection: metadata ────────────────────────────
    print("\n[7] Tamper test — corrupt 1 byte in AAD (metadata) …")
    aad_raw = json.dumps(metadata, separators=(",", ":")).encode()
    idx     = envelope.find(aad_raw)
    bad2    = bytearray(envelope)
    if idx != -1:
        bad2[idx] ^= 0x01
    try:
        dec.decrypt(bytes(bad2))
        print("    ✗  Metadata tampering NOT detected")
    except VortexTagMismatchError:
        print("    ✓  VortexTagMismatchError — metadata tampering detected")

    alice_s.teardown()
    bob_s.teardown()
    print("\n    ✓  Sessions wiped")
    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()