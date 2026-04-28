"""
Number Theoretic Transform (NTT) for ML-KEM — FIPS 203 §4.3
-------------------------------------------------------------
The polynomial ring is  R_q = Z_q[X] / (X^256 + 1)   with q = 3329.

ζ = 17 is a primitive 512th root of unity mod q, i.e.:
  17^256 ≡ −1 (mod 3329)   →   17^512 ≡  1 (mod 3329)

The NTT maps each polynomial f ∈ R_q to 128 pairs (f̂[2i], f̂[2i+1])
that live in Z_q[X]/(X² − γᵢ) where γᵢ = ζ^(2·BitRev7(i)+1).

Algorithms referenced:
  Alg 9  — NTT  (forward transform)
  Alg 10 — NTT⁻¹ (inverse transform)
  Alg 11 — BaseCaseMultiply
  Alg 12 — MultiplyNTTs
"""

# ── Constants ─────────────────────────────────────────────────────────────────
Q   = 3329   # The prime modulus
N   = 256    # Polynomial degree
ZETA = 17   # Primitive 512th root of unity mod Q

# ── Pre-computed tables ───────────────────────────────────────────────────────

def _bit_rev7(x: int) -> int:
    """Reverse the 7 least-significant bits of x."""
    return int(f"{x:07b}"[::-1], 2)

# ZETAS[k] = 17^BitRev7(k) mod q   for k = 0..127
# Used by both NTT and NTT⁻¹ layer butterflies.
ZETAS: list[int] = [pow(ZETA, _bit_rev7(k), Q) for k in range(128)]

# GAMMAS[i] = 17^(2·BitRev7(i)+1) mod q   for i = 0..127
# Used as the "twisting factor" in base-case polynomial multiplication.
GAMMAS: list[int] = [pow(ZETA, 2 * _bit_rev7(i) + 1, Q) for i in range(128)]

# Normalization constant for NTT⁻¹: 128⁻¹ mod q = 3303
NTT_INV_FACTOR: int = pow(128, -1, Q)   # = 3303


# ── Forward NTT (Algorithm 9) ─────────────────────────────────────────────────

def ntt(f: list[int]) -> list[int]:
    """
    Forward NTT — transforms a polynomial in coefficient form
    to 128 pairs of degree-1 residues in NTT domain.

    Input / output: list of 256 integers in Z_q.
    Pure-Python, suitable for academic study.
    """
    f = list(f)
    k = 1           # index into ZETAS table
    length = 128    # current butterfly distance

    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                # Cooley-Tukey butterfly:  (a, b) → (a + ζb, a − ζb)
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j]          = (f[j] + t) % Q
        length >>= 1

    return f


# ── Inverse NTT (Algorithm 10) ────────────────────────────────────────────────

def ntt_inv(f: list[int]) -> list[int]:
    """
    Inverse NTT — transforms 128 degree-1 NTT residues back to coefficient form.

    Processes layers in reverse order and applies the 128⁻¹ normalization
    at the end so that  ntt_inv(ntt(f)) == f  for every f ∈ R_q.
    """
    f = list(f)
    k = 127         # ZETAS index, decrements each butterfly
    length = 2

    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                # Gentleman-Sande butterfly:  (a, b) → (a+b,  ζ(b−a))
                t         = f[j]
                f[j]          = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length <<= 1

    # Final normalization: multiply every coefficient by 128⁻¹ mod q
    return [NTT_INV_FACTOR * x % Q for x in f]


# ── Base-case polynomial multiplication (Algorithm 11) ────────────────────────

def _base_mul(a0: int, a1: int, b0: int, b1: int, gamma: int) -> tuple[int, int]:
    """
    Multiply (a0 + a1·X)(b0 + b1·X) mod (X² − γ) in Z_q[X].

    Result:
      c0 = a0·b0 + a1·b1·γ   (mod q)
      c1 = a0·b1 + a1·b0     (mod q)
    """
    c0 = (a0 * b0 + a1 * b1 * gamma) % Q
    c1 = (a0 * b1 + a1 * b0) % Q
    return c0, c1


# ── Pointwise NTT-domain multiplication (Algorithm 12) ───────────────────────

def poly_mul_ntt(f_hat: list[int], g_hat: list[int]) -> list[int]:
    """
    Multiply two polynomials that are already in NTT domain.

    Each pair (f̂[2i], f̂[2i+1]) lives in Z_q[X]/(X² − γᵢ);
    the product is computed pair-wise and assembled into h_hat.
    """
    h = [0] * N
    for i in range(128):
        h[2*i], h[2*i+1] = _base_mul(
            f_hat[2*i], f_hat[2*i+1],
            g_hat[2*i], g_hat[2*i+1],
            GAMMAS[i],
        )
    return h


# ── Polynomial arithmetic helpers ─────────────────────────────────────────────

def poly_add(f: list[int], g: list[int]) -> list[int]:
    """Coefficient-wise addition mod q."""
    return [(f[i] + g[i]) % Q for i in range(N)]

def poly_sub(f: list[int], g: list[int]) -> list[int]:
    """Coefficient-wise subtraction mod q."""
    return [(f[i] - g[i]) % Q for i in range(N)]
