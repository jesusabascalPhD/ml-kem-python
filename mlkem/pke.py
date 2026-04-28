"""
K-PKE: Module-Lattice-Based CPA-Secure Public-Key Encryption — FIPS 203 §5
---------------------------------------------------------------------------
K-PKE is the deterministic inner encryption scheme that ML-KEM wraps with
a Fujisaki-Okamoto transform to achieve IND-CCA2 security.

Security is based on the Module Learning With Errors (MLWE) problem:
given A ∈ R_q^{k×k}, t = As + e (with small s, e), it is hard to find s.

Algorithms:
  Alg 13  K-PKE.KeyGen(d)          → (ek, dk)
  Alg 14  K-PKE.Encrypt(ek, m, r)  → c
  Alg 15  K-PKE.Decrypt(dk, c)     → m
"""

from .ntt      import ntt, ntt_inv, poly_mul_ntt, poly_add, poly_sub, N
from .sampling import G, sample_ntt, sample_cbd, prf
from .encode   import byte_encode, byte_decode, compress, decompress
from .params   import MLKEMParams


# ── Key generation (Algorithm 13) ─────────────────────────────────────────────

def keygen_internal(d: bytes, params: MLKEMParams) -> tuple[bytes, bytes]:
    """
    K-PKE.KeyGen — generate a CPA-secure key pair from 32-byte seed d.

    Steps:
      1. Expand d via G into (ρ, σ).
      2. Use ρ and SHAKE-128 to sample the k×k public matrix  Â (in NTT form).
      3. Use σ and SHAKE-256 (PRF) with CBD to sample secret s and error e.
      4. Compute  t̂ = Â·ŝ + ê  (all operations in NTT domain).
      5. Encode: ek = ByteEncode₁₂(t̂) ‖ ρ
                 dk = ByteEncode₁₂(ŝ)
    """
    k, eta1 = params.k, params.eta1

    # ── Step 1: expand seed ──────────────────────────────────────────────────
    # Append the module rank so that different k values give independent keys
    rho_sigma = G(d + bytes([k]))
    rho, sigma = rho_sigma[:32], rho_sigma[32:]   # ρ: matrix seed, σ: noise seed

    # ── Step 2: generate public matrix  Â ∈ R_q^{k×k} in NTT domain ─────────
    A_hat = [
        [sample_ntt(rho, i, j) for j in range(k)]
        for i in range(k)
    ]

    # ── Step 3: sample secret s and error e using CBD_η1 ──────────────────────
    counter = 0
    s_hat = []
    for _ in range(k):
        poly = sample_cbd(eta1, prf(eta1, sigma, counter))
        s_hat.append(ntt(poly))    # lift to NTT domain
        counter += 1

    e_hat = []
    for _ in range(k):
        poly = sample_cbd(eta1, prf(eta1, sigma, counter))
        e_hat.append(ntt(poly))
        counter += 1

    # ── Step 4: t̂ = Â·ŝ + ê ────────────────────────────────────────────────
    t_hat = []
    for i in range(k):
        ti = [0] * N
        for j in range(k):
            ti = poly_add(ti, poly_mul_ntt(A_hat[i][j], s_hat[j]))
        ti = poly_add(ti, e_hat[i])
        t_hat.append(ti)

    # ── Step 5: encode keys ────────────────────────────────────────────────────
    ek = b"".join(byte_encode(12, ti) for ti in t_hat) + rho
    dk = b"".join(byte_encode(12, si) for si in s_hat)

    return ek, dk


# ── Encryption (Algorithm 14) ─────────────────────────────────────────────────

def encrypt_internal(
    ek: bytes, m: bytes, r: bytes, params: MLKEMParams
) -> bytes:
    """
    K-PKE.Encrypt — encrypt 32-byte message m under public key ek,
    using 32-byte randomness r.

    Steps:
      1. Decode t̂ and ρ from ek; regenerate Â^T from ρ.
      2. Sample r⃗, e₁, e₂ from CBD using PRF(r, ·).
      3. u = NTT⁻¹(Â^T · r̂) + e₁
         v = NTT⁻¹(t̂^T · r̂) + e₂ + Decompress₁(m)
      4. Compress and encode u, v into ciphertext c = c₁ ‖ c₂.
    """
    k, eta1, eta2, du, dv = params.k, params.eta1, params.eta2, params.du, params.dv

    # ── Step 1: decode public key ─────────────────────────────────────────────
    t_hat = [byte_decode(12, ek[384 * i : 384 * (i + 1)]) for i in range(k)]
    rho   = ek[384 * k :]

    # Regenerate Â^T  (swap i,j indices to transpose)
    A_hat_T = [
        [sample_ntt(rho, j, i) for j in range(k)]   # A^T[i][j] = A[j][i]
        for i in range(k)
    ]

    # ── Step 2: sample ephemeral randomness ───────────────────────────────────
    counter = 0
    r_vec = []
    for _ in range(k):
        r_vec.append(sample_cbd(eta1, prf(eta1, r, counter)))
        counter += 1

    e1 = []
    for _ in range(k):
        e1.append(sample_cbd(eta2, prf(eta2, r, counter)))
        counter += 1

    e2 = sample_cbd(eta2, prf(eta2, r, counter))

    # NTT-transform the ephemeral secret
    r_hat = [ntt(ri) for ri in r_vec]

    # ── Step 3: compute u and v ───────────────────────────────────────────────
    u = []
    for i in range(k):
        ui = [0] * N
        for j in range(k):
            ui = poly_add(ui, poly_mul_ntt(A_hat_T[i][j], r_hat[j]))
        ui = ntt_inv(ui)
        ui = poly_add(ui, e1[i])
        u.append(ui)

    # Decode message m as 1-bit coefficients and decompress to Z_q
    m_poly = byte_decode(1, m)
    mu = [decompress(b, 1) for b in m_poly]

    v = [0] * N
    for i in range(k):
        v = poly_add(v, poly_mul_ntt(t_hat[i], r_hat[i]))
    v = ntt_inv(v)
    v = poly_add(poly_add(v, e2), mu)

    # ── Step 4: compress and encode ───────────────────────────────────────────
    c1 = b"".join(
        byte_encode(du, [compress(x, du) for x in ui]) for ui in u
    )
    c2 = byte_encode(dv, [compress(x, dv) for x in v])

    return c1 + c2


# ── Decryption (Algorithm 15) ─────────────────────────────────────────────────

def decrypt_internal(dk: bytes, c: bytes, params: MLKEMParams) -> bytes:
    """
    K-PKE.Decrypt — recover 32-byte message m from ciphertext c
    using secret key dk.

    Steps:
      1. Decode u, v from c (decompress coefficients).
      2. Decode ŝ from dk.
      3. w = v − NTT⁻¹(ŝ^T · NTT(u))
      4. m = ByteEncode₁(Compress₁(w))
    """
    k, du, dv = params.k, params.du, params.dv

    # ── Step 1: decode ciphertext ─────────────────────────────────────────────
    u = [
        [decompress(x, du) for x in byte_decode(du, c[32 * du * i : 32 * du * (i + 1)])]
        for i in range(k)
    ]
    v = [decompress(x, dv) for x in byte_decode(dv, c[32 * du * k :])]

    # ── Step 2: decode secret key ─────────────────────────────────────────────
    s_hat = [byte_decode(12, dk[384 * i : 384 * (i + 1)]) for i in range(k)]

    # ── Step 3: recover message polynomial ───────────────────────────────────
    # w = v − ŝ^T · û
    u_hat = [ntt(ui) for ui in u]

    inner = [0] * N
    for i in range(k):
        inner = poly_add(inner, poly_mul_ntt(s_hat[i], u_hat[i]))
    inner = ntt_inv(inner)

    w = poly_sub(v, inner)

    # ── Step 4: compress to 1 bit and encode as 32 bytes ─────────────────────
    return byte_encode(1, [compress(x, 1) for x in w])
