# VORTEX

**Post-Quantum Hybrid Cryptographic Framework**

VORTEX is a dual-assumption post-quantum cryptographic framework that combines lattice-based and code-based KEMs with a custom Feistel-SPN block cipher, use-case-aware encryption modes, and a binary envelope format — all under a single session API.

---

## Why VORTEX?

Three things no existing framework does together:

1. **Dual-assumption KEM** — ML-KEM-1024 (MLWE) + BIKE-L3 (syndrome decoding). Breaking one KEM does not break the session key. These two problems have completely orthogonal mathematical structures.

2. **Use-case-aware mode selection** — one framework, five modes, each optimised for its threat model:
   - Messages → CTR (stream, zero padding, microsecond latency)
   - Files → Chunked CBC (partial corruption isolated to one chunk)
   - Databases → SIV (nonce-misuse resistant — transaction rollbacks are safe)
   - Documents / PDFs → GCM (metadata authenticated but readable without decryption)
   - Directories → Per-file key CBC (file key compromise is blast-radius limited)

3. **VORTEX-SC** — a custom 256-bit block Feistel-SPN hybrid cipher with a 512-bit key and algebraically constructed S-boxes. The 256-bit block size pushes the birthday bound to 2¹²⁸ blocks, eliminating the birthday problem that affects AES-GCM in practice.

---

## Security Properties

| Property | Mechanism |
|----------|-----------|
| Confidentiality | VORTEX-SC, 512-bit key, 24-round Feistel-SPN |
| Integrity | VORTEX-MAC — BLAKE3 keyed hash, 256-bit tag |
| Authentication | Dual long-term keypairs bind identity to session |
| Perfect Forward Secrecy | Ephemeral dual-KEM, wiped after every session |
| Quantum Resistance | MLWE + Syndrome Decoding — independent assumptions |
| Nonce-Misuse Resistance | SIV mode for databases |
| Partial Corruption Isolation | Chunked CBC for files |

> **Note:** VORTEX-SC is a custom cipher and has not undergone public cryptanalysis. Users with the highest security requirements may wish to substitute AES-256 or ChaCha20 at `vortex/core/cipher.py` while keeping the session, KEM, and MAC layers.

---

## Installation

```bash
pip install vortex-crypto
```

**Dependencies:**
- `kyber-py` or `pqcrypto` — ML-KEM-1024
- `bike-python` — BIKE-L3
- `blake3` — VORTEX-MAC
- Python ≥ 3.11

---

## Quick Start

### Encrypt a message

```python
from vortex.auth.identity     import VortexIdentity
from vortex.session.bootstrap import VortexSession
from vortex.handlers.message  import MessageHandler

# Generate long-term identities for Alice and Bob
alice_id = VortexIdentity.generate()
bob_id   = VortexIdentity.generate()

# Dual-KEM handshake
alice_session = VortexSession.bootstrap(
    peer_pk_lwe  = bob_id.pk_lwe,
    peer_pk_bike = bob_id.pk_bike,
    identity     = alice_id,
)
bob_session = VortexSession.accept(
    alice_session.handshake_message(),
    identity = bob_id,
)

# Encrypt (Alice) / Decrypt (Bob)
envelope  = MessageHandler(alice_session).encrypt(b"Hello, post-quantum world!")
plaintext = MessageHandler(bob_session).decrypt(envelope)

# Wipe ephemeral keys — past messages are now forward-secret
alice_session.teardown()
bob_session.teardown()
```

### Encrypt a file

```python
from vortex.handlers.file import FileHandler

with open("secret.pdf", "rb") as f:
    data = f.read()

envelope  = FileHandler(alice_session).encrypt(data)
recovered = FileHandler(bob_session).decrypt(envelope)
```

### Encrypt a database record (nonce-misuse resistant)

```python
from vortex.handlers.database import DatabaseHandler
import json

record  = json.dumps({"id": 42, "name": "alice"}).encode()
context = b"accounts:id=42:v1"   # authenticated, not encrypted

envelope        = DatabaseHandler(alice_session).encrypt(record, context=context)
plaintext, ctx  = DatabaseHandler(bob_session).decrypt(envelope)
```

### Encrypt a document with metadata

```python
from vortex.handlers.document import DocumentHandler

metadata = {"filename": "report.pdf", "author": "alice", "ts": "2025-01-15"}
envelope            = DocumentHandler(alice_session).encrypt(pdf_bytes, metadata=metadata)
body, recovered_meta = DocumentHandler(bob_session).decrypt(envelope)
```

### Encrypt a directory

```python
from vortex.handlers.directory import DirectoryHandler

files = {
    "src/main.py":   b"print('hello')",
    "data/keys.bin": secret_bytes,
}
envelope  = DirectoryHandler(alice_session).encrypt(files)
recovered = DirectoryHandler(bob_session).decrypt(envelope)   # → dict[str, bytes]
```

---

## Architecture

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
│  VortexMAC (BLAKE3) · VortexIdentity · Signature verify    │
├─────────────────────────────────────────────────────────────┤
│  LAYER 2: SESSION                                           │
│  VortexSession · KDF (SHAKE-256) · Secure Teardown         │
├─────────────────────────────────────────────────────────────┤
│  LAYER 1: KEM                                               │
│  ML-KEM-1024 · BIKE-L3 · EphemeralPool                    │
├─────────────────────────────────────────────────────────────┤
│  LAYER 0: SYMMETRIC CORE                                    │
│  VORTEX-SC cipher · S-box · MDS · KeySchedule              │
│  Modes: CTR · CBC · SIV · GCM                              │
└─────────────────────────────────────────────────────────────┘
```

Full architecture documentation: [`docs/architecture.md`](docs/architecture.md)

---

## Repository Structure

```
vortex/
├── core/         VORTEX-SC block cipher (cipher, sbox, mds, key_schedule)
├── modes/        CTR · CBC · SIV · GCM
├── kem/          ML-KEM-1024 · BIKE-L3 · EphemeralPool
├── session/      Bootstrap · KDF · Teardown
├── auth/         VORTEX-MAC · VortexIdentity · Verify
├── envelope/     Header · Parser · ObjectType
├── handlers/     Message · File · Directory · Database · Document
├── utils/        Random · Wipe · Serialization · Constants
└── exceptions.py Full exception hierarchy

tests/            Unit + integration + PFS property tests
benchmarks/       Throughput and latency benchmarks
examples/         Runnable quick-start examples
docs/             Specification · Security model · Architecture · API reference
```

---

## Running Examples

```bash
python examples/encrypt_message.py
python examples/encrypt_file.py path/to/file.bin
python examples/encrypt_directory.py path/to/dir/
python examples/encrypt_database.py
python examples/encrypt_document.py path/to/doc.pdf
```

---

## Testing

```bash
pip install pytest pytest-cov
python -m pytest tests/ -v
python -m pytest tests/ --cov=vortex --cov-report=term-missing
```

---

## Benchmarks

```bash
python -m benchmarks.bench_cipher    # VORTEX-SC throughput
python -m benchmarks.bench_modes     # Per-mode latency (CTR/CBC/SIV/GCM)
python -m benchmarks.bench_kem       # ML-KEM-1024 + BIKE-L3 timing
python -m benchmarks.bench_e2e       # End-to-end handler benchmarks
```

---

## Documentation

| Document | Contents |
|----------|----------|
| [`docs/specification.md`](docs/specification.md) | Formal algorithm specification with pseudocode |
| [`docs/security_model.md`](docs/security_model.md) | Threat model, security properties, known limitations |
| [`docs/architecture.md`](docs/architecture.md) | Full module map and layer-by-layer design |
| [`docs/api_reference.md`](docs/api_reference.md) | Complete developer API reference |

---

## License

MIT License — see [`LICENSE`](LICENSE).

---

## Disclaimer

VORTEX is a research and educational project. VORTEX-SC has not undergone independent cryptographic review. Do not use in production systems without a full security audit.