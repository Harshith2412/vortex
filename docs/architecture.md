# VORTEX Architecture Documentation

**Version:** 1.0.0

---

## 1. Overview

VORTEX is a post-quantum hybrid cryptographic framework structured in six layers, each with a clearly defined responsibility. The layers compose upward: higher layers call lower layers; lower layers have no knowledge of higher layers.

```
┌─────────────────────────────────────────────────────────────┐
│  LAYER 5: HANDLERS                                          │
│  MessageHandler · FileHandler · DirectoryHandler           │
│  DatabaseHandler · DocumentHandler                         │
├─────────────────────────────────────────────────────────────┤
│  LAYER 4: ENVELOPE                                          │
│  EnvelopeHeader · EnvelopeParser · ObjectType              │
├─────────────────────────────────────────────────────────────┤
│  LAYER 3: AUTHENTICATION                                    │
│  VortexMAC (BLAKE3) · VortexIdentity · verify              │
├─────────────────────────────────────────────────────────────┤
│  LAYER 2: SESSION                                           │
│  VortexSession · KDF (SHAKE-256) · Teardown                │
├─────────────────────────────────────────────────────────────┤
│  LAYER 1: KEM                                               │
│  ML-KEM-1024 · BIKE-L3 · EphemeralPool                    │
├─────────────────────────────────────────────────────────────┤
│  LAYER 0: SYMMETRIC CORE                                    │
│  VORTEX-SC cipher · S-box · MDS · KeySchedule              │
│  Modes: CTR · CBC · SIV · GCM                              │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Module Map

```
vortex/
├── __init__.py              ← Public API surface
├── exceptions.py            ← Full exception hierarchy
│
├── core/                    ← VORTEX-SC block cipher
│   ├── cipher.py            ← VortexSC: encrypt_block / decrypt_block
│   ├── sbox.py              ← Custom S-box over GF(2⁸)
│   ├── mds.py               ← MDS matrix multiply / inverse
│   └── key_schedule.py      ← 512-bit → 24 × 256-bit via SHAKE-256
│
├── modes/                   ← Cipher mode implementations
│   ├── ctr.py               ← Stream mode, no padding
│   ├── cbc.py               ← Block mode, PKCS#7 padding
│   ├── siv.py               ← Synthetic IV, nonce-misuse resistant
│   └── gcm.py               ← Authenticated encryption + AAD
│
├── kem/                     ← Post-quantum KEM wrappers
│   ├── mlkem.py             ← ML-KEM-1024 (NIST FIPS 203)
│   ├── bike.py              ← BIKE-L3 (code-based)
│   └── pool.py              ← Pre-generated ephemeral keypair pool
│
├── session/                 ← Session lifecycle
│   ├── bootstrap.py         ← VortexSession: dual-KEM handshake
│   ├── kdf.py               ← SHAKE-256 MSK derivation
│   └── teardown.py          ← Secure key wipe
│
├── auth/                    ← Authentication primitives
│   ├── mac.py               ← VortexMAC: BLAKE3 keyed hash
│   ├── identity.py          ← Long-term dual keypair management
│   └── verify.py            ← Ephemeral key signature verification
│
├── envelope/                ← Binary envelope format
│   ├── header.py            ← EnvelopeHeader serialization
│   ├── parser.py            ← Header parse + payload split
│   └── types.py             ← ObjectType constants
│
├── handlers/                ← High-level use-case encrypt/decrypt
│   ├── message.py           ← CTR + streaming MAC
│   ├── file.py              ← Chunked CBC
│   ├── directory.py         ← Per-file key CBC
│   ├── database.py          ← SIV
│   └── document.py          ← GCM + AAD
│
└── utils/                   ← Internal helpers
    ├── random.py            ← Secure nonce generation
    ├── wipe.py              ← Memory zeroing
    ├── serialization.py     ← BinaryWriter / BinaryReader
    └── constants.py         ← VORTEX_DOMAIN_TAG, sizes, type bytes
```

---

## 3. Layer-by-Layer Design

### Layer 0: Symmetric Core

**`vortex/core/cipher.py` — VortexSC**

The block cipher takes a 512-bit key and operates on 256-bit blocks. It exposes only two public methods: `encrypt_block(block: bytes) → bytes` and `decrypt_block(block: bytes) → bytes`. All internal state (round keys, S-box lookups) is computed in `__init__` and held as instance attributes.

**`vortex/core/sbox.py` — VortexSBox**

Constructed algebraically over GF(2⁸) using the formula `S(x) = A·x⁻¹ + c`. The forward and inverse S-boxes are pre-computed into 256-element lookup tables at construction time. The `sub(b)` and `inv_sub(b)` methods are O(1) table lookups.

**`vortex/core/mds.py` — MDSMatrix**

An 8×8 MDS matrix over GF(2⁸). `multiply(row)` and `inverse_multiply(row)` both operate on 8-byte inputs. The GF(2⁸) field operations (`gf_mul`, `gf_inv`) use the irreducible polynomial `x⁸ + x⁴ + x³ + x + 1`.

**`vortex/core/key_schedule.py` — KeySchedule**

Expands a 512-bit master key into 24 round keys using SHAKE-256. Each raw round key is passed through two rounds of the SPN (SubBytes + MixBranch) to eliminate related-key attack surface. The resulting `round_keys` list is immutable after construction.

---

### Layer 1: KEM

**`vortex/kem/mlkem.py` — MLKEM**

A thin wrapper around the `kyber-py` or `pqcrypto` ML-KEM-1024 implementation. Exposes three static methods: `generate_keypair() → (pk, sk)`, `encapsulate(pk) → (ct, ss)`, `decapsulate(ct, sk) → ss`. All inputs/outputs are raw `bytes`.

**`vortex/kem/bike.py` — BIKE**

Same interface as MLKEM, wrapping a BIKE-L3 implementation. The shared secret from BIKE is independent of ML-KEM's shared secret by construction — they use different hard problems.

**`vortex/kem/pool.py` — EphemeralPool**

Pre-generates a fixed number of ephemeral keypairs at construction time using both KEM types. `consume() → (pk, sk)` pops one keypair from the pool and removes its reference from the pool's internal store (preventing reuse). The pool auto-refills when empty. Consuming a keypair removes the secret key from the pool — it is the caller's responsibility to wipe it after use.

---

### Layer 2: Session

**`vortex/session/bootstrap.py` — VortexSession**

The central session object. `VortexSession.bootstrap(peer_pk_lwe, peer_pk_bike, identity)` performs the full initiator-side handshake:

1. Pull ephemeral keypairs from `EphemeralPool`
2. Encapsulate against both peer public keys → `(ct_lwe, ss_lwe)`, `(ct_bike, ss_bike)`
3. Generate random `nonce`
4. Derive `MSK = SHAKE-256(ss_lwe || ss_bike || nonce || DOMAIN_TAG, 64)`
5. Split: `ENC_KEY = MSK[0:32]`, `AUTH_KEY = MSK[32:64]`
6. Sign ephemeral public keys with `identity.sk_lwe` (for binding)

`VortexSession.accept(handshake_msg, identity)` performs the responder-side:

1. Decapsulate `ct_lwe` and `ct_bike` using own ephemeral secret keys
2. Derive same `MSK` from shared secrets + nonce from handshake message
3. Verify initiator's ephemeral binding signature

**`vortex/session/kdf.py` — derive_session_keys**

```python
def derive_session_keys(ss_lwe, ss_bike, nonce, domain) -> bytes:
    h = shake_256()
    h.update(ss_lwe)
    h.update(ss_bike)
    h.update(nonce)
    h.update(domain)
    return h.digest(64)   # 512 bits
```

**`vortex/session/teardown.py`**

Zeros `_msk`, `_enc_key`, `_auth_key`, `_ct_kem`, `_ct_bike` in place using `secure_wipe()`. Sets a `_torn_down` flag so property accessors raise `VortexSessionError` on subsequent access.

---

### Layer 3: Authentication

**`vortex/auth/mac.py` — VortexMAC**

```python
class VortexMAC:
    def __init__(self, auth_key: bytes): ...
    def compute(self, message: bytes) -> bytes:   # 32-byte BLAKE3 keyed tag
    @staticmethod
    def constant_time_compare(a: bytes, b: bytes) -> bool:
        return hmac.compare_digest(a, b)
```

Constant-time comparison uses Python's `hmac.compare_digest` to prevent timing oracle attacks.

**`vortex/auth/identity.py` — VortexIdentity**

Holds `(pk_lwe, sk_lwe)` and `(pk_bike, sk_bike)` as instance attributes. `generate()` calls both KEM `generate_keypair()` methods. `sign_ephemeral(eph_pk_lwe, eph_pk_bike)` signs `eph_pk_lwe || eph_pk_bike` using a signature scheme tied to the ML-KEM long-term key (e.g., Dilithium or HMAC-based binding).

---

### Layer 4: Envelope

Every VORTEX encrypted object is a self-contained binary envelope: `header || [gcm_tag ||] payload`.

The header is fixed-structure and allows any receiver with the session key to identify the object type and recover the KEM ciphertexts needed to reconstruct the session key, without the header itself leaking plaintext.

`EnvelopeParser` provides four entry points covering the full range of parsing needs from streaming decryption to MAC-verification-first workflows (see `parser.py` docstring).

---

### Layer 5: Handlers

Each handler receives a `VortexSession` and exposes `encrypt(plaintext) → envelope` and `decrypt(envelope) → plaintext`. Internally, each handler:

1. Generates nonce / IV material
2. Calls the appropriate mode (`CTR`, `CBC`, `SIV`, or `GCM`)
3. Computes VORTEX-MAC
4. Assembles the envelope via `EnvelopeHeader`
5. On decrypt: parses the envelope, verifies MAC **first**, then decrypts

The authenticate-then-decrypt ordering is mandatory — plaintext is never returned if the MAC fails.

---

## 4. Data Flow: Message Encryption

```
Alice                                           Bob
─────                                           ───
VortexIdentity.generate()       ←→       VortexIdentity.generate()
        │                                         │
VortexSession.bootstrap(                          │
  peer_pk_lwe = bob.pk_lwe,                       │
  peer_pk_bike = bob.pk_bike)                      │
        │                                         │
        │──── handshake_message() ───────────────►│
        │                               VortexSession.accept(msg)
        │                                         │
alice.enc_key ══════════════════════════════ bob.enc_key (same)
        │                                         │
MessageHandler(alice).encrypt(pt)                 │
        │                                         │
   [EnvelopeHeader]                               │
   [ciphertext   ]──────────────────────────────►│
                                MessageHandler(bob).decrypt(env)
                                        │
                              verify MAC (constant-time)
                                        │
                              CTR_Decrypt(enc_key, nonce, ct)
                                        │
                                    plaintext ✓
```

---

## 5. Key Material Lifecycle

```
Session N:

  t=0   EphemeralPool.consume()     → (ek_lwe_N, dk_lwe_N), (ek_cb_N, dk_cb_N)
  t=1   KEM encaps/decaps           → ss_lwe_N, ss_bike_N
  t=2   KDF                         → MSK_N → ENC_KEY_N, AUTH_KEY_N
  t=3   Handler encrypt/decrypt     ← uses ENC_KEY_N, AUTH_KEY_N
  t=4   session.teardown()          → zero(dk_lwe_N), zero(dk_cb_N),
                                       zero(MSK_N), zero(ENC_KEY_N),
                                       zero(AUTH_KEY_N)

  Long-term sk_lwe, sk_bike:  used only at t=1 to sign ek_lwe_N, ek_cb_N.
                               Never input to KDF. Never wiped (persistent identity).

Session N+1:  fresh (ek_lwe_N+1, dk_lwe_N+1) from pool → completely independent MSK_N+1
```

---

## 6. Extension Points

| To change... | Edit... |
|---|---|
| Block cipher (replace VORTEX-SC with AES-256) | `vortex/core/cipher.py` — implement same `encrypt_block`/`decrypt_block` interface |
| Replace BIKE with Classic McEliece | `vortex/kem/bike.py` — same `generate_keypair`/`encapsulate`/`decapsulate` interface |
| Replace BLAKE3 MAC with HMAC-SHA3 | `vortex/auth/mac.py` — swap the hash primitive |
| Add a new handler (e.g., streaming video) | New file in `vortex/handlers/`, add type tag to `vortex/envelope/types.py` |
| Change KDF (e.g., HKDF instead of SHAKE-256) | `vortex/session/kdf.py` |