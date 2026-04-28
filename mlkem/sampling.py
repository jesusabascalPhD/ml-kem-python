"""
Sampling algorithms for ML-KEM — FIPS 203 §4.2 and §4.3
---------------------------------------------------------
Two distributions are needed:

  1. Uniform in Z_q  — for generating the public matrix A.
     Uses rejection sampling driven by SHAKE-128 (the XOF).

  2. Centered Binomial Distribution (CBD) with parameter η —
     for secret vectors s, e and the ephemeral noise r, e1, e2.
     CBD_η samples each coefficient as Σaᵢ − Σbᵢ  (aᵢ, bᵢ ∈ {0,1},
     η terms each) giving small values in {−η, …, +η}.

Hash / XOF functions used (FIPS 203 §4.1):
  H(x)      = SHA3-256(x)          32-byte output
  G(x)      = SHA3-512(x)          64-byte output
  J(x)      = SHAKE-256(x, 32)     32-byte output
  PRF_η(s,b)= SHAKE-256(s‖b, 64η)  64η-byte output
  XOF(ρ,i,j)= SHAKE-128(ρ‖i‖j)    infinite stream
"""

import hashlib
from .ntt import Q, N


# ── Cryptographic hash / XOF wrappers ─────────────────────────────────────────

def G(data: bytes) -> bytes:
    """G: SHA3-512 — produces (ρ, σ) in KeyGen."""
    return hashlib.sha3_512(data).digest()           # 64 bytes

def H(data: bytes) -> bytes:
    """H: SHA3-256 — used to bind the encapsulation key."""
    return hashlib.sha3_256(data).digest()           # 32 bytes

def J(data: bytes) -> bytes:
    """J: SHAKE-256 with 32-byte output — implicit-rejection key."""
    return hashlib.shake_256(data).digest(32)        # 32 bytes

def prf(eta: int, s: bytes, b: int) -> bytes:
    """
    PRF_η(s, b) = SHAKE-256(s ‖ b)  truncated to 64η bytes.
    Used to derive secret and error polynomial coefficients via CBD.
    """
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# ── Uniform NTT-domain sampling (Algorithm 7: SampleNTT) ─────────────────────

def sample_ntt(rho: bytes, i: int, j: int) -> list[int]:
    """
    Sample a polynomial â uniformly in T_q (the NTT domain) using
    rejection sampling from SHAKE-128(ρ ‖ i ‖ j).

    Three consecutive XOF bytes → two 12-bit candidates:
      d1 = B[0] + 256·(B[1] mod 16)
      d2 = ⌊B[1]/16⌋ + 16·B[2]
    Accept each candidate if it is < q = 3329.

    Returns: list of 256 integers in [0, q).
    """
    seed = rho + bytes([i, j])
    result: list[int] = []
    n_bytes = 504        # 168·3 — typically enough in one pass (~230 expected)
    pos = 0

    while len(result) < N:
        if pos + 3 > n_bytes:
            n_bytes += 168          # extend digest on demand (very rare)
        buf = hashlib.shake_128(seed).digest(n_bytes)

        while pos + 3 <= n_bytes and len(result) < N:
            d1 = buf[pos] | ((buf[pos + 1] & 0x0F) << 8)
            d2 = (buf[pos + 1] >> 4) | (buf[pos + 2] << 4)
            if d1 < Q:
                result.append(d1)
            if d2 < Q and len(result) < N:
                result.append(d2)
            pos += 3

    return result


# ── Centered Binomial Distribution sampling (Algorithm 8: SamplePolyCBD) ─────

def sample_cbd(eta: int, b: bytes) -> list[int]:
    """
    Sample a polynomial whose coefficients follow CBD_η.

    Given 64η pseudo-random bytes, each coefficient fᵢ is:
      fᵢ = Σ_{j=0}^{η-1} (bit(2ηi+j) − bit(2ηi+η+j))

    Result is in Z_q: small values near 0 represented as integers in [0, q).
    For η=3 the support is {−3,…,+3}; for η=2 it is {−2,…,+2}.
    """
    assert len(b) == 64 * eta, f"CBD needs {64*eta} bytes, got {len(b)}"

    # Expand bytes to individual bits (LSB first within each byte)
    bits = [(b[byte_idx] >> bit_pos) & 1
            for byte_idx in range(len(b))
            for bit_pos in range(8)]

    f = []
    for i in range(N):
        base = 2 * eta * i
        a_sum = sum(bits[base + j]       for j in range(eta))
        b_sum = sum(bits[base + eta + j] for j in range(eta))
        f.append((a_sum - b_sum) % Q)   # reduce into Z_q

    return f
