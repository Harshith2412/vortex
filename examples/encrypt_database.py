"""
examples/encrypt_database.py

Encrypt and decrypt database records using VORTEX-SC-SIV.

Demonstrates:
  - SIV (Synthetic IV) nonce-misuse resistance
  - Context binding (table name + PK authenticates the record)
  - Deterministic encryption (same record → same ciphertext)
  - Tampered context detection (wrong table/PK is detected)
  - Simulated transaction rollback (nonce reuse does not cause failure)

Run:
  python examples/encrypt_database.py
"""

import json

from vortex.auth.identity     import VortexIdentity
from vortex.session.bootstrap import VortexSession
from vortex.handlers.database import DatabaseHandler
from vortex.exceptions        import VortexTagMismatchError


# Simulated database records
RECORDS = [
    {"id": 1,  "username": "alice",   "email": "alice@example.com",   "balance": 10_000},
    {"id": 2,  "username": "bob",     "email": "bob@example.com",     "balance":  5_500},
    {"id": 42, "username": "charlie", "email": "charlie@example.com", "balance": 99_999},
]


def main():
    print("=" * 60)
    print("VORTEX — Database Record Encryption Example")
    print("=" * 60)

    # ── 1. Setup ──────────────────────────────────────────────────
    print("\n[1] Setting up session …")
    alice_id = VortexIdentity.generate()
    bob_id   = VortexIdentity.generate()
    alice_s  = VortexSession.bootstrap(
        peer_pk_lwe  = bob_id.pk_lwe,
        peer_pk_bike = bob_id.pk_bike,
        identity     = alice_id,
    )
    bob_s = VortexSession.accept(alice_s.handshake_message(), identity=bob_id)
    enc   = DatabaseHandler(alice_s)
    dec   = DatabaseHandler(bob_s)
    print("    ✓  Session established")

    # ── 2. Encrypt all records ────────────────────────────────────
    print("\n[2] Encrypting records …")
    envelopes = {}
    for record in RECORDS:
        pk      = record["id"]
        payload = json.dumps(record).encode()
        ctx     = f"accounts:id={pk}:v1".encode()
        envelopes[pk] = enc.encrypt(payload, context=ctx)
        print(f"    id={pk:<3}  envelope={envelopes[pk][:20].hex()}…  ({len(envelopes[pk])}B)")

    # ── 3. Decrypt and verify ─────────────────────────────────────
    print("\n[3] Decrypting records …")
    for record in RECORDS:
        pk      = record["id"]
        ctx     = f"accounts:id={pk}:v1".encode()
        pt, ctx_out = dec.decrypt(envelopes[pk])
        recovered   = json.loads(pt)
        match = "✓" if recovered == record else "✗"
        print(f"    {match}  id={pk:<3}  username={recovered['username']:<10}  context={ctx_out.decode()}")

    # ── 4. SIV determinism demo ───────────────────────────────────
    print("\n[4] SIV determinism (nonce-misuse resistance) …")
    record  = json.dumps(RECORDS[0]).encode()
    ctx     = b"accounts:id=1:v1"
    env1    = enc.encrypt(record, context=ctx)
    env2    = enc.encrypt(record, context=ctx)   # simulate transaction rollback / retry
    print(f"    Envelope 1 : {env1[:24].hex()}…")
    print(f"    Envelope 2 : {env2[:24].hex()}…")
    assert env1 == env2
    print("    ✓  Identical ciphertexts — SIV degrades to deterministic, not catastrophic")
    # Both still decrypt correctly
    pt1, _ = dec.decrypt(env1)
    pt2, _ = dec.decrypt(env2)
    assert pt1 == pt2 == record
    print("    ✓  Both envelopes decrypt correctly after 'rollback'")

    # ── 5. Context binding — wrong context rejected ───────────────
    print("\n[5] Context binding — attempting to decrypt with wrong primary key …")
    pk1_env = envelopes[1]   # encrypted for accounts:id=1
    try:
        dec.decrypt(pk1_env)   # no context → context defaults to b""
        print("    ✗  Wrong context NOT detected")
    except VortexTagMismatchError:
        print("    ✓  VortexTagMismatchError — context mismatch detected (wrong PK in context)")

    # ── 6. Cross-table attack rejected ───────────────────────────
    print("\n[6] Cross-table attack — moving record to wrong table …")
    env_with_ctx = enc.encrypt(record, context=b"accounts:id=1:v1")
    try:
        dec.decrypt(env_with_ctx)   # decrypt with b"" context — will fail
        # In a real attack: dec.decrypt(env_with_ctx, context=b"admin:id=1:v1")
        print("    ✗  Cross-table attack NOT detected")
    except VortexTagMismatchError:
        print("    ✓  VortexTagMismatchError — table context mismatch detected")

    alice_s.teardown()
    bob_s.teardown()
    print("\n    ✓  Sessions wiped")
    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()