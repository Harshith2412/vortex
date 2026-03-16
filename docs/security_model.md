# VORTEX Security Model and Threat Model

**Version:** 1.0.0

---

## 1. Security Goals

| Property | Mechanism | Strength |
|----------|-----------|----------|
| Confidentiality | VORTEX-SC, 512-bit key, 24 rounds | 256-bit classical / 128-bit quantum |
| Integrity | VORTEX-MAC (BLAKE3, 256-bit tag) | 128-bit forgery resistance |
| Authentication | Dual long-term keypairs + ephemeral binding | Dual-assumption |
| Perfect Forward Secrecy | Ephemeral dual-KEM, wipe-on-teardown | Per-session |
| Quantum Resistance | MLWE (ML-KEM-1024) + Syndrome Decoding (BIKE-L3) | Dual independent assumptions |
| Nonce-Misuse Resistance | SIV mode for databases | Graceful degradation |
| Partial Corruption Isolation | Chunked CBC with independent per-chunk IVs | Per-chunk |

---

## 2. Attacker Model

### 2.1 Classical Attacker

VORTEX is designed to resist a computationally bounded classical attacker with:
- Adaptive chosen-plaintext access (IND-CCA2 for KEM)
- Adaptive chosen-ciphertext access
- Full control of the network (Dolev-Yao model)
- Access to any number of sessions

**Not in scope:** Side-channel attacks (timing, power analysis) on specific hardware — these are implementation concerns, not protocol-level.

### 2.2 Quantum Attacker

VORTEX assumes a quantum attacker with:
- A large-scale quantum computer running Shor's algorithm (breaks RSA, ECC, DH)
- Grover's algorithm (halves effective key lengths)
- Any known quantum algorithm against lattice problems (square-root speedup at most)
- Any known quantum algorithm against syndrome decoding (no known superpolynomial speedup)

**Quantum security levels:**
- VORTEX-SC with 512-bit key: 256-bit security classically, ~256-bit against Grover (key too large for practical Grover search)
- ML-KEM-1024: NIST Level 5 (≥256-bit classical, ≥128-bit quantum)
- BIKE-L3: ~128-bit quantum security
- VORTEX-MAC (256-bit tag): 128-bit quantum forgery resistance (Grover halves)

---

## 3. Security Properties

### 3.1 Dual-Assumption KEM

**Property:** A passive or active adversary cannot recover the Master Session Key (MSK) without simultaneously breaking both ML-KEM-1024 (MLWE hardness) and BIKE-L3 (syndrome decoding hardness).

**Formal statement:** Under the MLWE assumption and the syndrome decoding assumption, the MSK is computationally indistinguishable from a random 512-bit string, even for a quantum adversary.

**Why this matters:** These two problems have completely orthogonal mathematical structures:
- MLWE hardness derives from the geometry of high-dimensional lattices
- Syndrome decoding hardness derives from the NP-hardness of decoding random linear codes

A single quantum algorithm breaking both simultaneously would require two independent breakthroughs in completely different areas of mathematics.

### 3.2 Perfect Forward Secrecy

**Property:** Compromise of long-term identity keys `(sk_lwe, sk_bike)` after a session teardown does NOT allow decryption of any past session's ciphertext.

**Mechanism:**
1. Each session generates fresh ephemeral KEM keypairs `(ek_lwe, dk_lwe)` and `(ek_cb, dk_cb)` from the pre-generated pool.
2. Long-term keys only authenticate the ephemeral public keys (via signature) — they contribute **no entropy** to the MSK.
3. The MSK is derived exclusively from the shared secrets `ss_lwe` and `ss_bike` produced by the ephemeral KEM operations.
4. On teardown, `dk_lwe`, `dk_cb`, `ENC_KEY`, `AUTH_KEY`, and `MSK` are securely wiped (zeroed) from memory.

After teardown, there is no information left anywhere that could reconstruct the session key, even with the long-term secret keys in hand.

### 3.3 Integrity and Authentication

**Property:** An adversary cannot produce a valid VORTEX envelope for a message they did not encrypt, nor can they modify a valid envelope without detection (existential unforgeability under chosen-message attack, EUF-CMA).

**Mechanism:** VORTEX-MAC uses BLAKE3 keyed hash with the 256-bit AUTH_KEY. The tag covers `nonce || ciphertext` (for CTR/CBC) or `nonce || gcm_tag || payload` (for GCM). The MAC is verified before any decryption occurs — plaintext is never returned on tag failure.

### 3.4 Nonce-Misuse Resistance (SIV)

**Property:** If a nonce is accidentally reused in database mode, confidentiality degrades to deterministic encryption (equality leakage) rather than full plaintext exposure.

**Contrast with GCM:** GCM nonce reuse allows an attacker to XOR two ciphertexts and recover the XOR of plaintexts. SIV nonce reuse only reveals that two records have identical plaintext — no keystream leakage.

### 3.5 Associated Data Authentication (GCM)

**Property:** Document metadata (filename, author, timestamp) is authenticated but not encrypted. Any modification to the metadata is detected during decryption.

**Implication:** Attackers cannot change document authorship, filename, or timestamp without detection, even though this information is stored in plaintext.

---

## 4. Threat Model

### 4.1 In-Scope Threats

| Threat | Mitigation |
|--------|-----------|
| Network eavesdropping | Session encryption (VORTEX-SC) |
| Network active MITM | Session authentication (long-term identity + ephemeral binding signature) |
| Replay attacks | Per-session ephemeral nonce + session binding in envelope header |
| Ciphertext tampering | VORTEX-MAC over every envelope |
| Quantum cryptanalysis (harvest-now-decrypt-later) | Dual post-quantum KEM |
| Long-term key compromise (after session) | PFS via ephemeral KEM wipe-on-teardown |
| Database nonce reuse / transaction rollback | SIV mode graceful degradation |
| Partial file corruption | Chunked CBC — one chunk failing does not corrupt adjacent chunks |
| Cross-context attacks (e.g., moving a DB record to wrong table) | Context binding in SIV derivation |
| Document metadata forgery | GCM AAD authentication |

### 4.2 Out-of-Scope Threats

| Threat | Reason |
|--------|--------|
| Side-channel attacks (timing, cache, power) | Implementation-level concern; not addressed at protocol layer |
| Compromised endpoint (key extraction at rest) | Requires OS-level key storage (HSM, TPM, Secure Enclave) |
| Denial of service | Protocol-level DoS is not in VORTEX's scope |
| Physical attacks | Out of scope |
| Long-term key compromise *before* session establishment | Attacker can perform active MITM before session is authenticated |
| Compromise of the ephemeral pool before consumption | Pool must be generated in a trusted execution context |
| Hash function breaks (SHAKE-256, BLAKE3) | Assumed secure; would require replacing the KDF and MAC primitives |

### 4.3 Trust Assumptions

1. **Secure randomness:** `os.urandom()` (or equivalent OS CSPRNG) is cryptographically secure.
2. **ML-KEM-1024 security:** The MLWE problem is hard for quantum computers (NIST confidence level: very high).
3. **BIKE-L3 security:** The syndrome decoding problem is hard for quantum computers (NIST confidence level: high; not yet standardised by NIST but under consideration).
4. **SHAKE-256 security:** Used as a PRF and XOF; assumed to be a secure random oracle.
5. **BLAKE3 security:** Used as a keyed MAC; assumed to be a secure PRF.
6. **Key material isolation:** `ENC_KEY` and `AUTH_KEY` are never passed to the same primitive.

---

## 5. Known Limitations

### 5.1 VORTEX-SC is Unreviewed

VORTEX-SC is a custom block cipher and **has not undergone public cryptanalysis**. Custom ciphers are inherently riskier than standardised algorithms (AES, ChaCha20). Users with stringent security requirements should consider replacing VORTEX-SC with AES-256 or ChaCha20 while keeping the session/KEM/MAC layers intact.

### 5.2 BIKE is Not NIST-Standardised

As of 2025, BIKE is an alternate candidate in the NIST post-quantum standardisation process but has not been standardised. If BIKE is broken, the system falls back to ML-KEM-1024 security alone (NIST Level 5). This is still quantum-resistant, but the dual-assumption advantage is lost.

### 5.3 No Group Messaging

VORTEX is a two-party protocol. Group messaging (one-to-many with PFS) requires a separate protocol layer (e.g., Sender Keys or the MLS protocol) built on top of VORTEX sessions.

### 5.4 No Post-Compromise Security (PCS)

VORTEX provides PFS (past messages secure after compromise) but not PCS (future messages secure after compromise). Implementing PCS requires a ratchet mechanism (e.g., Double Ratchet) layered on top.

---

## 6. Security Comparison

| Property | VORTEX | TLS 1.3 | Signal Protocol |
|----------|--------|---------|-----------------|
| Quantum-resistant KEM | ✓ (dual PQ) | Partially (X25519 + ML-KEM hybrid in some configs) | ✗ (X25519 only) |
| Dual-assumption KEM | ✓ | ✗ | ✗ |
| PFS | ✓ | ✓ | ✓ |
| PCS (future secrecy) | ✗ | ✗ | ✓ (Double Ratchet) |
| Nonce-misuse resistant mode | ✓ (SIV for DB) | ✗ | ✗ |
| Use-case-aware mode selection | ✓ | ✗ | ✗ |
| Custom cipher | ✓ (unreviewed) | ✗ (AES/ChaCha20) | ✗ (AES/ChaCha20) |