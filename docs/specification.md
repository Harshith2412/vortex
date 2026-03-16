# VORTEX Formal Algorithm Specification

**Version:** 1.0.0  
**Status:** Draft  

---

## 1. Notation

| Symbol | Meaning |
|--------|---------|
| `\|\|` | Byte string concatenation |
| `⊕` | Bitwise XOR |
| `GF(2⁸)` | Galois field with 256 elements, reduction polynomial `x⁸ + x⁴ + x³ + x + 1` |
| `SHAKE-256(m, l)` | SHAKE-256 extendable output function, output length `l` bytes |
| `[a:b]` | Byte slice from index `a` inclusive to `b` exclusive |

---

## 2. Parameters

| Parameter | Value | Notes |
|-----------|-------|-------|
| Block size | 256 bits (32 bytes) | 2× AES block; birthday bound at 2¹²⁸ blocks |
| Key size | 512 bits (64 bytes) | |
| Rounds | 24 | Conservative; 16-round speed mode available |
| Branches | 4 × 64-bit | Type-II Generalized Feistel |
| Nonce size | 256 bits (32 bytes) | |
| Tag size | 256 bits (32 bytes) | VORTEX-MAC |
| KEM 1 | ML-KEM-1024 | NIST FIPS 203 |
| KEM 2 | BIKE-L3 | Code-based, independent assumption |
| MSK size | 512 bits (64 bytes) | Split 256 + 256 into ENC_KEY + AUTH_KEY |

---

## 3. VORTEX-SC Block Cipher

### 3.1 S-Box Construction

The S-box `S : GF(2⁸) → GF(2⁸)` is constructed algebraically:

```
S(x) = A · x⁻¹ + c    (over GF(2⁸))
```

Where:
- `x⁻¹` is the multiplicative inverse in `GF(2⁸)` (S(0) = 0 by convention, then adjusted)
- `A` is an invertible 8×8 binary matrix chosen for maximum nonlinearity
- `c = 0x63` (affine constant, same convention as AES for familiarity)

**Security criteria satisfied:**
- Nonlinearity ≥ 112
- Maximum differential probability (MDP) ≤ 2⁻⁶ (DDT max entry ≤ 4)
- Maximum linear probability (MLP) ≤ 2⁻⁶
- No fixed points: S(x) ≠ x for all x
- No opposite fixed points: S(x) ≠ x ⊕ 0xFF for all x
- Bijective (permutation of 0..255)

### 3.2 MDS Matrix

An 8×8 Maximum Distance Separable (MDS) matrix `M` over `GF(2⁸)` with branch number 9 provides full diffusion across the 64-bit branch:

```
M = circulant(2, 3, 1, 1, 1, 1, 1, 1)    (illustrative; actual values chosen by exhaustive search)
```

**Property:** For all nonzero `x ∈ GF(2⁸)⁸`: `wt(x) + wt(M·x) ≥ 9`

### 3.3 Round Function

Each of the 24 rounds operates on 4 branches `(B₀, B₁, B₂, B₃)` of 64 bits each (total 256-bit state):

```
Round(B₀, B₁, B₂, B₃, RK):
  1. Apply SPN to B₀:
       a. SubBytes:   each byte b ← S(b)
       b. ShiftBits:  rotate each 8-bit lane by lane-dependent offset
                      (bit-level rotation, not byte-level)
       c. MixBranch:  B₀ ← M · B₀  (M is 8×8 MDS over GF(2⁸))
  2. B₁ ← B₁ ⊕ B₀
  3. Rotate branches: (B₀, B₁, B₂, B₃) ← (B₃, B₀, B₁, B₂)
  4. B₀ ← B₀ ⊕ RK[0:8],  B₁ ← B₁ ⊕ RK[8:16],
     B₂ ← B₂ ⊕ RK[16:24], B₃ ← B₃ ⊕ RK[24:32]
```

**ShiftBits offsets (lane i, offset δᵢ):**

| Lane | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|------|---|---|---|---|---|---|---|---|
| δᵢ   | 0 | 1 | 3 | 5 | 2 | 6 | 7 | 4 |

Bit-level rotation (vs. AES's byte-level ShiftRows) makes standard differential/linear cryptanalysis tables inapplicable directly.

### 3.4 Key Schedule

```
KeySchedule(K):
  Input:  K — 512-bit master key
  Output: RK[0..23] — 24 round keys, each 256 bits

  1. Expand: PRNG_material = SHAKE-256(K, 24 × 32 + 64)
  2. For i in 0..23:
       RK_raw[i] = PRNG_material[i×32 : (i+1)×32]
  3. Non-linear mixing (eliminates related-key attack surface):
       For i in 0..23:
         RK[i] = SPN_2rounds(RK_raw[i])
         where SPN_2rounds applies SubBytes + MixBranch twice
                with no key addition (whitening only)
  4. Return RK
```

### 3.5 Full Block Encrypt / Decrypt

```
VortexSC_Encrypt(K, P):         # P is 256-bit plaintext block
  RK = KeySchedule(K)
  (B₀, B₁, B₂, B₃) = split(P, 4 × 64 bits)
  For i in 0..23:
    (B₀, B₁, B₂, B₃) = Round(B₀, B₁, B₂, B₃, RK[i])
  Return B₀ || B₁ || B₂ || B₃

VortexSC_Decrypt(K, C):         # C is 256-bit ciphertext block
  RK = KeySchedule(K)
  (B₀, B₁, B₂, B₃) = split(C, 4 × 64 bits)
  For i in 23..0:
    (B₀, B₁, B₂, B₃) = InvRound(B₀, B₁, B₂, B₃, RK[i])
  Return B₀ || B₁ || B₂ || B₃
```

---

## 4. Cipher Modes

### 4.1 VORTEX-SC-CTR

```
CTR_Encrypt(K, N, P):
  # N is 256-bit nonce; P is arbitrary-length plaintext
  For i = 0, 1, 2, …:
    KS[i] = VortexSC_Encrypt(K, N ⊕ i_be32)   # i encoded as big-endian 32-bit in low bytes
  C = P ⊕ KS[0 : |P|]
  Return C
```

Properties: No padding, stream cipher semantics, `|C| = |P|`.  
**Warning:** Nonce reuse is catastrophic (two-time pad). Use handler layer for nonce management.

### 4.2 VORTEX-SC-CBC

```
CBC_Encrypt(K, IV, P):
  # PKCS#7 padding applied to P to reach block boundary
  P_padded = PKCS7_pad(P, block_size=32)
  C[0] = VortexSC_Encrypt(K, IV ⊕ P_padded[0:32])
  For i = 1..|blocks|-1:
    C[i] = VortexSC_Encrypt(K, C[i-1] ⊕ P_padded[i×32:(i+1)×32])
  Return C[0] || C[1] || … || C[n-1]

CBC_Decrypt(K, IV, C):
  For i = n-1..0:
    P[i] = VortexSC_Decrypt(K, C[i]) ⊕ (C[i-1] if i > 0 else IV)
  Return PKCS7_unpad(P[0] || … || P[n-1])
```

### 4.3 VORTEX-SC-SIV

```
SIV_Encrypt(K_enc, K_auth, context, P):
  SIV = SHAKE-256(K_auth || context || P, 32)    # Synthetic IV
  C   = CTR_Encrypt(K_enc, SIV, P)
  Return (C, SIV)

SIV_Decrypt(K_enc, K_auth, context, C, SIV):
  P        = CTR_Decrypt(K_enc, SIV, C)
  SIV_exp  = SHAKE-256(K_auth || context || P, 32)
  If SIV_exp ≠ SIV: raise VortexTagMismatchError
  Return P
```

Nonce-misuse resistant: identical `(context, P)` always produces identical `(C, SIV)` — equality leaks, but confidentiality is preserved.

### 4.4 VORTEX-SC-GCM

```
GCM_Encrypt(K, N, P, AAD):
  H       = VortexSC_Encrypt(K, 0^256)           # Hash subkey
  C       = CTR_Encrypt(K, N, P)
  GHASH   = Galois_Hash(H, AAD, C)               # Over GF(2^256)
  tag     = GHASH ⊕ VortexSC_Encrypt(K, N || 0^224)
  Return (C, tag)

GCM_Decrypt(K, N, AAD, C, tag):
  H       = VortexSC_Encrypt(K, 0^256)
  GHASH   = Galois_Hash(H, AAD, C)
  tag_exp = GHASH ⊕ VortexSC_Encrypt(K, N || 0^224)
  If tag_exp ≠ tag: raise VortexTagMismatchError
  Return CTR_Decrypt(K, N, C)
```

---

## 5. Session Key Derivation

### 5.1 Dual-KEM Encapsulation

```
Bootstrap(pk_lwe, pk_bike):
  (ct_lwe,  ss_lwe)  = ML-KEM-1024.Encaps(pk_lwe)
  (ct_bike, ss_bike) = BIKE-L3.Encaps(pk_bike)
  nonce              = SecureRandom(32)
  MSK                = SHAKE-256(ss_lwe || ss_bike || nonce || VORTEX_DOMAIN_TAG, 64)
  ENC_KEY            = MSK[0:32]
  AUTH_KEY           = MSK[32:64]
  Return Session(ENC_KEY, AUTH_KEY, ct_lwe, ct_bike, nonce)
```

### 5.2 Domain Tag

```
VORTEX_DOMAIN_TAG = b"VORTEX-v1-MSK-DERIVATION-2025"
```

Domain separation ensures the MSK derivation is context-bound and cannot be confused with any other SHAKE-256 usage within the framework.

---

## 6. VORTEX-MAC

```
VORTEX_MAC(AUTH_KEY, message):
  # BLAKE3 keyed hash
  tag = BLAKE3_keyed(key=AUTH_KEY, data=message, output_len=32)
  Return tag
```

BLAKE3 is chosen over HMAC-SHA3 for performance. The 256-bit tag provides 128-bit collision resistance. `AUTH_KEY` is distinct from `ENC_KEY` — they are never used in the same primitive.

---

## 7. Envelope Binary Format

Every VORTEX encrypted object begins with a binary header:

```
Offset  Length  Field
──────  ──────  ─────────────────────────────────────────
0       4       Magic:       0x56 0x52 0x54 0x58  ("VRTX")
4       1       Version:     0x01
5       1       ObjectType:  0x01=MSG 0x02=FILE 0x03=DB 0x04=DOC 0x05=DIR
6       32      Nonce:       random 256-bit session/encryption nonce
38      2       ct_kem_len:  length of ML-KEM-1024 ciphertext (big-endian uint16)
40      N       ct_kem:      ML-KEM-1024 ciphertext bytes
40+N    2       ct_bike_len: length of BIKE-L3 ciphertext (big-endian uint16)
42+N    M       ct_bike:     BIKE-L3 ciphertext bytes
42+N+M  32      tag:         VORTEX-MAC over header + payload
── payload follows ──
```

---

## 8. Test Vectors

Test vectors will be published in `tests/vectors/` once the reference implementation is finalised and independently reviewed. Implementers should verify:

1. VORTEX-SC known-answer test (KAT) for a fixed 512-bit key and 256-bit plaintext block.
2. CTR mode KAT for a 1024-byte message with a fixed nonce.
3. SIV determinism: two encryptions of the same `(context, plaintext)` produce byte-identical output.
4. MAC KAT: `VORTEX_MAC(K, b"")` equals a fixed 32-byte value for a fixed key `K`.