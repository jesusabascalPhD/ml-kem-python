# ML-KEM — Academic Python Implementation

Pure-Python reference implementation of **ML-KEM** (Module Lattice-Based Key Encapsulation Mechanism), standardised by NIST as **FIPS 203** (August 2024).  
This package is designed for learning, research, and future integration with TLS.

> ⚠️ **Not for production** — no side-channel hardening, no optimisation. Use a vetted library (liboqs, BouncyCastle) in production systems.

---

## Table of contents

1. [What is ML-KEM?](#1-what-is-ml-kem)
2. [Mathematical foundations](#2-mathematical-foundations)
3. [Algorithm walkthrough](#3-algorithm-walkthrough)
4. [Parameter sets](#4-parameter-sets)
5. [Package structure](#5-package-structure)
6. [Installation & quick start](#6-installation--quick-start)
7. [API reference](#7-api-reference)
8. [Running the tests](#8-running-the-tests)
9. [Future TLS integration roadmap](#9-future-tls-integration-roadmap)
10. [References](#10-references)

---

## 1. What is ML-KEM?

A **Key Encapsulation Mechanism (KEM)** is a one-way primitive that lets two parties establish a shared secret over a public channel:

```
Alice                             Bob
─────                             ───
(ek, dk) ← KeyGen()
                 ──── ek ────►
                               (K, c) ← Encaps(ek)
                 ◄─── c  ────
K ← Decaps(dk, c)

Both parties now hold the same K (32 bytes)
```

ML-KEM is **post-quantum secure**: its hardness rests on the **Module Learning With Errors (MLWE)** problem, which is believed to resist attacks by both classical and quantum computers (including Shor's algorithm that breaks RSA/ECDH).

NIST selected ML-KEM (originally called **CRYSTALS-Kyber**) in 2022 as its primary post-quantum KEM standard, finalised as FIPS 203 in August 2024.

---

## 2. Mathematical foundations

### 2.1 The polynomial ring R_q

All arithmetic happens in the quotient ring:

```
R_q = Z_q[X] / (X^256 + 1),   q = 3329
```

- **Z_q** = integers modulo q = 3329 (a prime).  
- Polynomials have degree < 256 and coefficients in {0, 1, …, 3328}.  
- The irreducible factor X²⁵⁶ + 1 is chosen so that the NTT (see below) works efficiently.

### 2.2 Module Learning With Errors (MLWE)

The public key contains a matrix **A** ∈ R_q^{k×k} and a vector **t** such that:

```
t = A·s + e
```

where **s** (secret) and **e** (error) have small coefficients sampled from the **Centered Binomial Distribution** (CBD).  
Given only (A, t), recovering s is the MLWE problem — computationally hard even for quantum adversaries.

### 2.3 Number Theoretic Transform (NTT)

Multiplying polynomials naively costs O(n²).  The NTT reduces this to O(n log n) via a discrete Fourier transform over Z_q.

Because q = 3329 satisfies `q ≡ 1 (mod 512)`, ζ = 17 is a primitive **512th root of unity** mod q:

```
17^256 ≡ −1 (mod 3329)   →   17^512 ≡ 1 (mod 3329)
```

The forward NTT maps a polynomial f ∈ R_q to 128 pairs (f̂[2i], f̂[2i+1]) living in Z_q[X]/(X² − γᵢ), where γᵢ = ζ^(2·BitRev7(i)+1).

Butterfly structure (Cooley-Tukey, FIPS 203 Alg 9):

```
t = ζ·f[j+len]
f[j+len] = f[j] − t
f[j]     = f[j] + t
```

Inverse NTT (Gentleman-Sande, FIPS 203 Alg 10):

```
t        = f[j]
f[j]     = t + f[j+len]
f[j+len] = ζ·(f[j+len] − t)
```

followed by scaling all coefficients by 128⁻¹ mod q = 3303.

### 2.4 Centered Binomial Distribution (CBD_η)

Each secret/error coefficient is sampled as:

```
f[i] = Σ_{j=0}^{η-1} a_j − Σ_{j=0}^{η-1} b_j,   a_j, b_j ∈ {0,1} uniform
```

This gives values in {−η, …, +η} stored as Z_q elements.  
The distribution has variance η/2, which bounds the error and ensures correct decapsulation.

### 2.5 Compression

Ciphertext coefficients are rounded to fewer bits to save bandwidth:

```
Compress_d(x) = round(2^d / q · x)  mod 2^d
Decompress_d(y) = round(q / 2^d · y)
```

The maximum rounding error is ⌊q/2^(d+1)⌋.  ML-KEM's parameters ensure this error does not cause decryption failures.

---

## 3. Algorithm walkthrough

### 3.1 K-PKE.KeyGen (Algorithm 13)

```
Input:  d ∈ {0,1}^256   (32-byte random seed)
Output: (ek, dk)

1.  (ρ, σ) ← SHA3-512(d ‖ k)          # k = module rank
2.  Â ← SampleMatrix(ρ)               # k×k NTT polynomials via SHAKE-128
3.  s ← CBD_η1(PRF(σ, 0..k−1))        # secret vector
4.  e ← CBD_η1(PRF(σ, k..2k−1))       # error vector
5.  ŝ ← NTT(s),  ê ← NTT(e)
6.  t̂ ← Â·ŝ + ê                       # in NTT domain
7.  ek ← ByteEncode₁₂(t̂) ‖ ρ
    dk ← ByteEncode₁₂(ŝ)
```

### 3.2 K-PKE.Encrypt (Algorithm 14)

```
Input:  ek, m ∈ {0,1}^256, r ∈ {0,1}^256
Output: c = c₁ ‖ c₂

1.  Decode (t̂, ρ) from ek
2.  Regenerate Â^T from ρ              # transposed for encryption
3.  r⃗ ← CBD_η1(PRF(r, 0..k−1))
    e₁ ← CBD_η2(PRF(r, k..2k−1))
    e₂ ← CBD_η2(PRF(r, 2k))
4.  r̂ ← NTT(r⃗)
5.  u ← NTT⁻¹(Â^T·r̂) + e₁
    v ← NTT⁻¹(t̂^T·r̂) + e₂ + Decompress₁(m)
6.  c₁ ← ByteEncode_{du}(Compress_{du}(u))
    c₂ ← ByteEncode_{dv}(Compress_{dv}(v))
```

### 3.3 K-PKE.Decrypt (Algorithm 15)

```
Input:  dk, c
Output: m

1.  Decode (u, v) from c  (decompress)
2.  Decode ŝ from dk
3.  w ← v − NTT⁻¹(ŝ^T · NTT(u))
4.  m ← ByteEncode₁(Compress₁(w))
```

The correctness argument: expanding the algebra shows that w ≈ Decompress₁(m) + small noise, so compressing back to 1 bit recovers m exactly (with overwhelming probability given the parameter choices).

### 3.4 ML-KEM.KeyGen (Algorithm 16 + 19)

Wraps K-PKE.KeyGen and appends a **rejection seed** z:

```
dk = dk_PKE ‖ ek ‖ H(ek) ‖ z
```

The extra fields are used during decapsulation for the Fujisaki-Okamoto transform.

### 3.5 ML-KEM.Encaps (Algorithm 17 + 20)

```
m ←$ {0,1}^256               # fresh random message
(K, r) ← SHA3-512(m ‖ H(ek))  # bind to public key
c ← K-PKE.Encrypt(ek, m, r)
return (K, c)
```

The deterministic derivation of r from (m, H(ek)) is the key insight of the Fujisaki-Okamoto transform: it prevents adaptive ciphertext attacks.

### 3.6 ML-KEM.Decaps (Algorithm 18 + 21)

```
1.  m' ← K-PKE.Decrypt(dk_PKE, c)
2.  (K', r') ← SHA3-512(m' ‖ H(ek))
3.  K̄  ← SHAKE-256(z ‖ c, 32)       # implicit-rejection key
4.  c' ← K-PKE.Encrypt(ek, m', r')  # re-encrypt
5.  return K' if c == c'  else K̄     (constant-time comparison)
```

**Implicit rejection**: if the ciphertext is invalid, the function returns K̄ (derived from private z and the bad ciphertext) — indistinguishable from a real key to an attacker who doesn't know z.

---

## 4. Parameter sets

| Parameter   | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|-------------|:----------:|:----------:|:-----------:|
| NIST level  | 1 (≈AES-128) | 3 (≈AES-192) | 5 (≈AES-256) |
| k (rank)    | 2          | 3          | 4           |
| η₁          | 3          | 2          | 2           |
| η₂          | 2          | 2          | 2           |
| du          | 10         | 10         | 11          |
| dv          | 4          | 4          | 5           |
| **ek size** | **800 B**  | **1184 B** | **1568 B**  |
| **dk size** | **1632 B** | **2400 B** | **3168 B**  |
| **ct size** | **768 B**  | **1088 B** | **1568 B**  |
| ss size     | 32 B       | 32 B       | 32 B        |

All variants produce a **32-byte shared secret**.  
**ML-KEM-768** is the recommended default (matches or exceeds ECDH P-256 security against quantum attacks).

---

## 5. Package structure

```
mlkem/
├── mlkem/
│   ├── __init__.py    Public API: MLKEM512, MLKEM768, MLKEM1024
│   ├── params.py      Immutable dataclass for the three parameter sets
│   ├── ntt.py         NTT forward/inverse + polynomial arithmetic
│   ├── sampling.py    CBD sampling, XOF (SHAKE-128/256) wrappers, hash functions
│   ├── encode.py      ByteEncode/Decode, Compress/Decompress
│   ├── pke.py         K-PKE inner CPA scheme (KeyGen, Encrypt, Decrypt)
│   └── kem.py         ML-KEM CCA wrapper (KeyGen, Encaps, Decaps)
├── tests/
│   └── test_mlkem.py  Correctness tests (NTT, encoding, full KEM roundtrip)
├── examples/
│   ├── basic_exchange.py   Two-party key establishment demo
│   └── tls_sketch.py       Future TLS integration architecture
├── pyproject.toml
└── README.md
```

---

## 6. Installation & quick start

**Requirements**: Python ≥ 3.11 (uses `list[int]` type hints and `pow(a, -1, m)`). No third-party dependencies — only the standard library.

```bash
# Clone / copy the repository
cd mlkem

# Optional: install as editable package
pip install -e .

# Run the exchange demo
python examples/basic_exchange.py

# Run the TLS sketch (loopback)
python examples/tls_sketch.py
```

**Minimal usage**:

```python
from mlkem import MLKEM768

# Key generation (Alice)
ek, dk = MLKEM768.keygen()

# Encapsulation (Bob) — sends ek to Bob first
K_bob, ciphertext = MLKEM768.encapsulate(ek)

# Decapsulation (Alice)
K_alice = MLKEM768.decapsulate(dk, ciphertext)

assert K_alice == K_bob   # both hold the same 32-byte secret
```

**Deterministic mode** (reproducible for testing):

```python
seed_64 = bytes(range(64))   # d ‖ z
ek, dk = MLKEM768._keygen_internal(seed_64[:32], seed_64[32:])

m_32 = bytes(range(32))
K, c = MLKEM768._encaps_internal(ek, m_32)
```

---

## 7. API reference

### `MLKEM` class

| Method | Signature | Description |
|--------|-----------|-------------|
| `keygen` | `(seed=None) → (ek, dk)` | Generate key pair. seed=64 random bytes or None |
| `encapsulate` | `(ek, seed=None) → (K, c)` | Create shared secret + ciphertext |
| `decapsulate` | `(dk, c) → K` | Recover shared secret; implicit rejection on bad c |
| `key_sizes` | property → dict | Dict of all sizes in bytes |
| `name` | property → str | e.g. `"ML-KEM-768"` |

### Pre-built instances

```python
from mlkem import MLKEM512, MLKEM768, MLKEM1024
```

### Low-level modules

| Module | Key exports |
|--------|-------------|
| `mlkem.ntt` | `ntt`, `ntt_inv`, `poly_mul_ntt`, `poly_add`, `poly_sub`, `Q`, `N`, `ZETAS`, `GAMMAS` |
| `mlkem.sampling` | `G`, `H`, `J`, `prf`, `sample_ntt`, `sample_cbd` |
| `mlkem.encode` | `byte_encode`, `byte_decode`, `compress`, `decompress` |
| `mlkem.pke` | `keygen_internal`, `encrypt_internal`, `decrypt_internal` |

---

## 8. Running the tests

```bash
# Unittest runner
python tests/test_mlkem.py

# pytest
pip install pytest
pytest tests/ -v
```

Tests cover:
- NTT roundtrip and linearity
- ByteEncode / ByteDecode roundtrip for all d values
- Compress / Decompress error bound for all d values  
- CBD support range
- Full KEM roundtrip for all three variants
- Deterministic keygen and encapsulation
- Implicit rejection on corrupted ciphertext
- Multiple fresh encapsulations produce distinct keys

---

## 9. Future TLS integration roadmap

The goal is to use ML-KEM as the key exchange in a real TLS 1.3 connection and capture both the traffic and the derived key.

### Option A — Application-layer hybrid (implemented in `tls_sketch.py`)

```
┌──────────────────────────────────────────────────────┐
│  TLS 1.3 (ECDHE + cert auth)  ←  classical security  │
├──────────────────────────────────────────────────────┤
│  ML-KEM application layer     ←  post-quantum layer   │
│    Alice sends ek in first app message                │
│    Bob sends c  in second app message                 │
│    Both derive K_hybrid = HKDF(K_ecdhe ‖ K_pqc)      │
└──────────────────────────────────────────────────────┘
```

To capture keys and traffic:

```bash
# 1. Start Wireshark / tshark with key log
export SSLKEYLOGFILE=/tmp/tls_keys.log
tshark -i lo -w capture.pcap &

# 2. Run server and client
python examples/tls_sketch.py server &
python examples/tls_sketch.py client

# 3. Open capture.pcap in Wireshark → Edit → Preferences →
#    Protocols → TLS → (Pre)-Master-Secret log = /tmp/tls_keys.log
```

### Option B — Native TLS with ML-KEM via liboqs (future)

When Python's ssl module gains ML-KEM support (expected via OpenSSL 3.x + oqs-provider):

```python
import ssl, oqs   # pip install liboqs-python

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.set_ciphers("TLS_AES_256_GCM_SHA384:kyber768")  # ML-KEM-768 in TLS
```

### Key logging for analysis

When using the application-layer approach, add this to `tls_sketch.py`:

```python
# Print SSLKEYLOGFILE-compatible line for Wireshark
# CLIENT_TRAFFIC_SECRET_0 <client_random_hex> <K_hybrid_hex>
print(f"ML_KEM_SHARED_SECRET {K_pqc.hex()}")
print(f"HYBRID_KEY           {K_hybrid.hex()}")
```

### Capture ciphertext with scapy / pyshark

```python
import pyshark

cap = pyshark.LiveCapture(interface="lo")
for pkt in cap.sniff_continuously(packet_count=20):
    if hasattr(pkt, "tcp") and pkt.tcp.dstport == "19876":
        print(f"Captured {len(pkt)} bytes of PQC handshake traffic")
```

---

## 10. References

| Document | Description |
|----------|-------------|
| [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) | Official ML-KEM standard (NIST, August 2024) |
| [CRYSTALS-Kyber spec](https://pq-crystals.org/kyber/) | Original Kyber submission (basis for ML-KEM) |
| [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography) | NIST standardisation process |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) | TLS 1.3 — the protocol ML-KEM will be integrated into |
| [IETF draft-ietf-tls-hybrid-design](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/) | Hybrid key exchange in TLS |

### Notation summary

| Symbol | Meaning |
|--------|---------|
| q = 3329 | Prime modulus |
| n = 256 | Polynomial degree |
| ζ = 17 | Primitive 512th root of unity mod q |
| k | Module rank (2 / 3 / 4) |
| η₁, η₂ | CBD noise parameters |
| du, dv | Compression bit depths |
| R_q | Z_q[X]/(X²⁵⁶+1) |
| T_q | NTT domain of R_q |
| G, H, J | SHA3-512, SHA3-256, SHAKE-256(·,32) |
| PRF_η | SHAKE-256(·, 64η) |
| XOF | SHAKE-128 (unbounded output) |
