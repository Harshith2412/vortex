# VORTEX Developer API Reference

**Version:** 1.0.0

---

## Quick Reference

```python
from vortex import VortexSession, VortexIdentity, ObjectType
from vortex.handlers.message   import MessageHandler
from vortex.handlers.file      import FileHandler
from vortex.handlers.directory import DirectoryHandler
from vortex.handlers.database  import DatabaseHandler
from vortex.handlers.document  import DocumentHandler
from vortex.exceptions         import VortexTagMismatchError, VortexSessionError
```

---

## VortexIdentity

Long-term dual keypair (ML-KEM-1024 + BIKE-L3).

### `VortexIdentity.generate() → VortexIdentity`

Generate a new random identity with fresh ML-KEM and BIKE keypairs.

```python
alice = VortexIdentity.generate()
bob   = VortexIdentity.generate()
```

### Attributes

| Attribute | Type | Description |
|-----------|------|-------------|
| `pk_lwe`  | `bytes` | ML-KEM-1024 public key (1568 bytes) |
| `sk_lwe`  | `bytes` | ML-KEM-1024 secret key |
| `pk_bike` | `bytes` | BIKE-L3 public key |
| `sk_bike` | `bytes` | BIKE-L3 secret key |

### `identity.sign_ephemeral(eph_pk_lwe, eph_pk_bike) → bytes`

Produce a binding signature over the ephemeral public keys. Used internally during session bootstrap.

---

## VortexSession

Session object produced by the dual-KEM handshake. Holds `ENC_KEY`, `AUTH_KEY`, and the KEM ciphertexts.

### `VortexSession.bootstrap(peer_pk_lwe, peer_pk_bike, identity) → VortexSession`

Initiator-side handshake. Encapsulates against the peer's public keys, derives MSK.

```python
alice_session = VortexSession.bootstrap(
    peer_pk_lwe  = bob.pk_lwe,
    peer_pk_bike = bob.pk_bike,
    identity     = alice,
)
```

### `VortexSession.accept(handshake_message, identity) → VortexSession`

Responder-side handshake. Decapsulates and derives the same MSK.

```python
bob_session = VortexSession.accept(
    alice_session.handshake_message(),
    identity = bob,
)
```

### `session.handshake_message() → bytes`

Returns the serialised handshake message to send to the peer (contains ephemeral public keys and KEM ciphertexts).

### `session.teardown() → None`

Securely wipe all key material from memory. After teardown, accessing `enc_key`, `auth_key`, or `msk` raises `VortexSessionError`. Safe to call multiple times.

```python
session.teardown()
```

### Attributes

| Attribute | Type | Notes |
|-----------|------|-------|
| `enc_key`  | `bytes` | 256-bit encryption key (ENC_KEY = MSK[0:32]) |
| `auth_key` | `bytes` | 256-bit authentication key (AUTH_KEY = MSK[32:64]) |
| `msk`      | `bytes` | 512-bit Master Session Key (split into enc/auth) |
| `ct_kem`   | `bytes` | ML-KEM-1024 ciphertext for this session |
| `ct_bike`  | `bytes` | BIKE-L3 ciphertext for this session |
| `nonce`    | `bytes` | 256-bit session nonce |

All attributes raise `VortexSessionError` after `teardown()`.

---

## Handlers

All handlers share the same two-method interface:

```python
handler.encrypt(plaintext, **kwargs) → bytes   # complete envelope
handler.decrypt(envelope)           → plaintext (or tuple)
```

All handlers raise `VortexTagMismatchError` on MAC or tag failure before returning any plaintext.

---

### MessageHandler

Real-time message encryption via **VORTEX-SC-CTR**.

```python
from vortex.handlers.message import MessageHandler

enc = MessageHandler(alice_session)
dec = MessageHandler(bob_session)

envelope  = enc.encrypt(b"Hello, Bob!")
plaintext = dec.decrypt(envelope)
```

#### `encrypt(plaintext: bytes) → bytes`

| Parameter | Type | Description |
|-----------|------|-------------|
| `plaintext` | `bytes` | Raw message bytes (arbitrary length, no padding needed) |

Returns a complete VORTEX envelope.

#### `decrypt(envelope: bytes) → bytes`

Verifies VORTEX-MAC, then CTR-decrypts. Raises `VortexTagMismatchError` on integrity failure.

---

### FileHandler

File encryption via **VORTEX-SC-CBC** with 1 MB chunking.

```python
from vortex.handlers.file import FileHandler

enc = FileHandler(alice_session)
dec = FileHandler(bob_session)

with open("secret.pdf", "rb") as f:
    envelope = enc.encrypt(f.read())

plaintext = dec.decrypt(envelope)
```

#### `encrypt(plaintext: bytes) → bytes`

Splits the file into 1 MB chunks. Each chunk is encrypted with an independent IV derived as `SHAKE-256(MSK || chunk_index || file_hash)`. A single MAC covers the entire encrypted payload.

#### `decrypt(envelope: bytes) → bytes`

Verifies MAC, then decrypts each chunk. Partial corruption is isolated — one bad chunk causes a MAC failure, but the error can be traced to the specific chunk index.

---

### DirectoryHandler

Directory encryption via **per-file key VORTEX-SC-CBC**.

```python
from vortex.handlers.directory import DirectoryHandler

enc = DirectoryHandler(alice_session)
dec = DirectoryHandler(bob_session)

files = {
    "src/main.py":    b"source code",
    "data/keys.bin":  os.urandom(256),
}
envelope  = enc.encrypt(files)
recovered = dec.decrypt(envelope)   # → dict[str, bytes]
```

#### `encrypt(files: dict[str, bytes]) → bytes`

| Parameter | Type | Description |
|-----------|------|-------------|
| `files` | `dict[str, bytes]` | Mapping of relative file path → raw bytes |

Each file is encrypted with a unique key: `file_key = SHAKE-256(MSK || filepath || dir_nonce)[:64]`.

#### `decrypt(envelope: bytes) → dict[str, bytes]`

Returns the original `{path: bytes}` mapping.

---

### DatabaseHandler

Database record encryption via **VORTEX-SC-SIV**.

```python
from vortex.handlers.database import DatabaseHandler

enc = DatabaseHandler(alice_session)
dec = DatabaseHandler(bob_session)

record  = json.dumps({"id": 42, "name": "alice"}).encode()
context = b"users:id=42:schema_v3"

envelope          = enc.encrypt(record, context=context)
plaintext, ctx    = dec.decrypt(envelope)   # → (bytes, bytes)
```

#### `encrypt(plaintext: bytes, context: bytes = b"") → bytes`

| Parameter | Type | Description |
|-----------|------|-------------|
| `plaintext` | `bytes` | Serialised record bytes |
| `context` | `bytes` | Associated data (table name, PK, schema). Authenticated, not encrypted. |

The SIV is derived as `SHAKE-256(auth_key || context || plaintext)`. Identical `(plaintext, context)` always produces identical ciphertext (deterministic).

#### `decrypt(envelope: bytes) → tuple[bytes, bytes]`

Returns `(plaintext, context)`. Context is the original associated data bytes.

---

### DocumentHandler

PDF / document encryption via **VORTEX-SC-GCM** with AAD.

```python
from vortex.handlers.document import DocumentHandler

enc = DocumentHandler(alice_session)
dec = DocumentHandler(bob_session)

metadata = {
    "filename": "report.pdf",
    "author":   "alice",
    "ts":       "2025-01-15",
}
envelope            = enc.encrypt(pdf_bytes, metadata=metadata)
body, recovered_meta = dec.decrypt(envelope)
```

#### `encrypt(body: bytes, metadata: dict[str, str] | None = None) → bytes`

| Parameter | Type | Description |
|-----------|------|-------------|
| `body`     | `bytes` | Document content bytes |
| `metadata` | `dict[str, str]` | Plaintext metadata (authenticated, not encrypted) |

Metadata is serialised as JSON (UTF-8) and stored as GCM AAD. The GCM authentication tag covers both the encrypted body and the plaintext metadata.

#### `decrypt(envelope: bytes) → tuple[bytes, dict[str, str]]`

Returns `(body, metadata)`. Verifies both the outer VORTEX-MAC and the inner GCM tag before returning.

---

## Exception Hierarchy

```
VortexError
├── VortexCipherError
│   └── VortexKeySizeError         # Wrong key/block size
├── VortexKEMError
│   ├── VortexMLKEMError           # ML-KEM-1024 failure
│   └── VortexBIKEError            # BIKE-L3 failure
├── VortexSessionError
│   ├── VortexBootstrapError       # Handshake failure
│   ├── VortexKeyDerivationError   # KDF failure
│   └── VortexTeardownError        # Wipe failure
├── VortexMACError
│   └── VortexTagMismatchError     # ← most common: integrity/auth failure
├── VortexParseError
│   ├── VortexEnvelopeError        # Bad magic/version/type
│   ├── VortexTruncatedError       # Data too short
│   └── VortexPayloadError         # Empty payload
├── VortexModeError
│   ├── VortexNonceError           # Nonce size/reuse
│   └── VortexPaddingError         # CBC unpadding failure
└── VortexIdentityError
    └── VortexSignatureError       # Ephemeral key verification failure
```

### Handling errors

```python
from vortex.exceptions import VortexTagMismatchError, VortexError

try:
    plaintext = handler.decrypt(envelope)
except VortexTagMismatchError:
    # Integrity failure — discard the envelope, alert the user
    logger.error("Envelope integrity check failed — possible tampering")
except VortexError as e:
    # Any other VORTEX error
    logger.error(f"VORTEX error: {e}")
```

---

## Constants

```python
from vortex.utils.constants import (
    ENVELOPE_MAGIC,       # b"VRTX"
    VORTEX_VERSION_BYTE,  # 0x01
    NONCE_SIZE,           # 32  (256 bits)
    TAG_SIZE,             # 32  (256 bits)
    VORTEX_DOMAIN_TAG,    # b"VORTEX-v1-MSK-DERIVATION-2025"
    TYPE_MESSAGE,         # 0x01
    TYPE_FILE,            # 0x02
    TYPE_DATABASE,        # 0x03
    TYPE_DOCUMENT,        # 0x04
    TYPE_DIRECTORY,       # 0x05
)
```

---

## Utilities

### `secure_random(n: int) → bytes`

Returns `n` cryptographically secure random bytes. Thin wrapper around `os.urandom`.

### `secure_wipe(buf: bytearray) → None`

Overwrites `buf` in-place with zeros. Use for key material that must not remain in memory after use.

```python
from vortex.utils.wipe import secure_wipe

key = bytearray(os.urandom(64))
# ... use key ...
secure_wipe(key)   # key is now all zeros
```

---

## Running Tests

```bash
# Full test suite
python -m pytest tests/ -v

# Specific module
python -m pytest tests/test_pfs.py -v

# With coverage
python -m pytest tests/ --cov=vortex --cov-report=term-missing
```

## Running Benchmarks

```bash
python -m benchmarks.bench_cipher    # VORTEX-SC throughput
python -m benchmarks.bench_modes     # Per-mode latency
python -m benchmarks.bench_kem       # KEM encaps/decaps timing
python -m benchmarks.bench_e2e       # End-to-end encrypt/decrypt
```