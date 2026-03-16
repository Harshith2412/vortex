"""
examples/encrypt_message.py

Quick-start: encrypt and decrypt a real-time message with VORTEX.

Demonstrates:
  - Identity generation for two parties
  - Session bootstrap (Alice → Bob handshake)
  - MessageHandler encrypt / decrypt
  - Session teardown (ephemeral key wipe)

Run:
  python examples/encrypt_message.py
"""

from vortex.auth.identity    import VortexIdentity
from vortex.session.bootstrap import VortexSession
from vortex.handlers.message  import MessageHandler


def main():
    print("=" * 55)
    print("VORTEX — Message Encryption Example")
    print("=" * 55)

    # ── 1. Generate long-term identities ─────────────────────────
    print("\n[1] Generating identities for Alice and Bob …")
    alice_id = VortexIdentity.generate()
    bob_id   = VortexIdentity.generate()
    print(f"    Alice pk_lwe : {alice_id.pk_lwe[:12].hex()}…  ({len(alice_id.pk_lwe)}B)")
    print(f"    Bob   pk_lwe : {bob_id.pk_lwe[:12].hex()}…  ({len(bob_id.pk_lwe)}B)")

    # ── 2. Bootstrap a session (dual-KEM handshake) ───────────────
    print("\n[2] Bootstrapping dual-KEM session …")
    alice_session = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    bob_session = VortexSession.accept(
        alice_session.handshake_message(),
        identity = bob_id,
    )
    print(f"    MSK (Alice) : {alice_session.msk[:16].hex()}…")
    print(f"    MSK (Bob)   : {bob_session.msk[:16].hex()}…")
    assert alice_session.enc_key == bob_session.enc_key, "MSK mismatch!"
    print("    ✓  Both parties derived the same session key")

    # ── 3. Encrypt a message (Alice → Bob) ───────────────────────
    plaintext = b"Hello Bob, this message is post-quantum secure!"
    print(f"\n[3] Plaintext  : {plaintext.decode()}")

    enc_handler = MessageHandler(alice_session)
    envelope    = enc_handler.encrypt(plaintext)
    print(f"    Envelope   : {envelope[:32].hex()}… ({len(envelope)}B total)")

    # ── 4. Decrypt (Bob's side) ───────────────────────────────────
    dec_handler = MessageHandler(bob_session)
    recovered   = dec_handler.decrypt(envelope)
    print(f"\n[4] Recovered  : {recovered.decode()}")
    assert recovered == plaintext, "Decryption mismatch!"
    print("    ✓  Decryption successful")

    # ── 5. Tamper detection demo ──────────────────────────────────
    print("\n[5] Tamper detection — flipping a byte in the envelope …")
    from vortex.exceptions import VortexTagMismatchError
    bad_envelope = bytearray(envelope)
    bad_envelope[-1] ^= 0xFF
    try:
        dec_handler.decrypt(bytes(bad_envelope))
        print("    ✗  Tampering NOT detected (this should not happen)")
    except VortexTagMismatchError:
        print("    ✓  VortexTagMismatchError raised — tampering detected")

    # ── 6. Teardown (wipe ephemeral keys) ────────────────────────
    print("\n[6] Tearing down sessions (ephemeral key wipe) …")
    alice_session.teardown()
    bob_session.teardown()
    print("    ✓  Session keys wiped — past messages are forward-secret")

    print("\n" + "=" * 55)


if __name__ == "__main__":
    main()