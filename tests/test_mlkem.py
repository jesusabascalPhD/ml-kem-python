"""
Tests for the ML-KEM Python implementation.

Run with:  python -m pytest tests/ -v
       or: python tests/test_mlkem.py
"""

import sys
import os
import hashlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mlkem import MLKEM512, MLKEM768, MLKEM1024, MLKEM
from mlkem.ntt import ntt, ntt_inv, poly_mul_ntt, poly_add, Q, N, ZETAS
from mlkem.encode import byte_encode, byte_decode, compress, decompress
from mlkem.sampling import sample_cbd, sample_ntt


# ── NTT correctness ────────────────────────────────────────────────────────────

def test_ntt_roundtrip():
    """NTT⁻¹(NTT(f)) == f for random polynomials."""
    import random
    rng = random.Random(42)
    for _ in range(10):
        f = [rng.randrange(Q) for _ in range(N)]
        assert ntt_inv(ntt(f)) == f, "NTT roundtrip failed"
    print("  PASS  NTT roundtrip")


def test_ntt_linearity():
    """NTT is Z_q-linear: NTT(f+g) == NTT(f) + NTT(g) mod q."""
    import random
    rng = random.Random(7)
    f = [rng.randrange(Q) for _ in range(N)]
    g = [rng.randrange(Q) for _ in range(N)]
    lhs = ntt(poly_add(f, g))
    rhs = poly_add(ntt(f), ntt(g))
    assert lhs == rhs, "NTT linearity failed"
    print("  PASS  NTT linearity")


# ── Encode / decode roundtrip ─────────────────────────────────────────────────

def test_encode_roundtrip():
    """ByteDecode_d(ByteEncode_d(F)) == F for all supported d values."""
    import random
    rng = random.Random(99)
    for d in [1, 4, 5, 10, 11, 12]:
        modulus = Q if d == 12 else (1 << d)
        f = [rng.randrange(modulus) for _ in range(N)]
        enc = byte_encode(d, f)
        dec = byte_decode(d, enc)
        assert dec == f, f"Encode/decode roundtrip failed for d={d}"
    print("  PASS  ByteEncode / ByteDecode roundtrip")


def test_compress_decompress():
    """Decompress(Compress(x, d), d) ≈ x  within q/2^(d+1) for all x ∈ Z_q."""
    for d in [1, 4, 5, 10, 11]:
        bound = Q // (1 << (d + 1)) + 1
        for x in range(Q):
            y = compress(x, d)
            x2 = decompress(y, d)
            err = min(abs(x2 - x), Q - abs(x2 - x))
            assert err <= bound, f"Compress/Decompress error too large: d={d}, x={x}, err={err}"
    print("  PASS  Compress / Decompress error bound")


# ── CBD distribution ──────────────────────────────────────────────────────────

def test_cbd_support():
    """CBD_η coefficients are in the expected range {-η, ..., +η} ⊂ Z_q."""
    import random
    rng = random.Random(5)
    for eta in [2, 3]:
        b = bytes(rng.randrange(256) for _ in range(64 * eta))
        f = sample_cbd(eta, b)
        assert len(f) == 256
        for coeff in f:
            # Values are stored as Z_q elements; convert to signed
            c = coeff if coeff < Q // 2 else coeff - Q
            assert -eta <= c <= eta, f"CBD out of range: η={eta}, coeff={c}"
    print("  PASS  CBD support")


# ── Key encapsulation mechanism ───────────────────────────────────────────────

def _test_kem_roundtrip(kem, label: str):
    """Core property: decapsulate(encapsulate(ek)) == the same shared key."""
    ek, dk = kem.keygen()

    # Check key sizes
    assert len(ek) == kem.params.ek_size,  f"{label}: ek size mismatch"
    assert len(dk) == kem.params.dk_size,  f"{label}: dk size mismatch"

    K_bob, c = kem.encapsulate(ek)
    assert len(c) == kem.params.ct_size,   f"{label}: ciphertext size mismatch"
    assert len(K_bob) == 32,               f"{label}: shared key size mismatch"

    K_alice = kem.decapsulate(dk, c)
    assert len(K_alice) == 32
    assert K_alice == K_bob, f"{label}: shared keys differ!"
    print(f"  PASS  {label} roundtrip  (ek={len(ek)}B  dk={len(dk)}B  ct={len(c)}B)")


def test_mlkem512():
    _test_kem_roundtrip(MLKEM512, "ML-KEM-512")

def test_mlkem768():
    _test_kem_roundtrip(MLKEM768, "ML-KEM-768")

def test_mlkem1024():
    _test_kem_roundtrip(MLKEM1024, "ML-KEM-1024")


def test_deterministic_keygen():
    """Same seed → same keys every time."""
    seed = bytes(range(64))
    ek1, dk1 = MLKEM768._keygen_internal(seed[:32], seed[32:])
    ek2, dk2 = MLKEM768._keygen_internal(seed[:32], seed[32:])
    assert ek1 == ek2 and dk1 == dk2
    print("  PASS  Deterministic keygen")


def test_deterministic_encaps():
    """Same (ek, m) → same (K, c) every time."""
    seed = bytes(range(64))
    ek, dk = MLKEM768._keygen_internal(seed[:32], seed[32:])
    m = bytes(range(32))
    K1, c1 = MLKEM768._encaps_internal(ek, m)
    K2, c2 = MLKEM768._encaps_internal(ek, m)
    assert K1 == K2 and c1 == c2
    print("  PASS  Deterministic encapsulate")


def test_implicit_rejection():
    """Decapsulating a corrupted ciphertext yields a different key (rejection)."""
    ek, dk = MLKEM768.keygen()
    K_real, c = MLKEM768.encapsulate(ek)

    # Flip one bit in the ciphertext
    c_bad = bytearray(c)
    c_bad[0] ^= 0x01
    c_bad = bytes(c_bad)

    K_rejected = MLKEM768.decapsulate(dk, c_bad)
    assert K_rejected != K_real, "Implicit rejection should produce a different key"
    assert len(K_rejected) == 32
    print("  PASS  Implicit rejection on corrupted ciphertext")


def test_multiple_encapsulations():
    """Each encapsulation produces a different shared key (fresh randomness)."""
    ek, dk = MLKEM768.keygen()
    keys = set()
    for _ in range(5):
        K, c = MLKEM768.encapsulate(ek)
        keys.add(K)
    assert len(keys) == 5, "Repeated encapsulations should give distinct keys"
    print("  PASS  Multiple fresh encapsulations")


# ── Run all tests ─────────────────────────────────────────────────────────────

def run_all():
    tests = [
        test_ntt_roundtrip,
        test_ntt_linearity,
        test_encode_roundtrip,
        test_compress_decompress,
        test_cbd_support,
        test_mlkem512,
        test_mlkem768,
        test_mlkem1024,
        test_deterministic_keygen,
        test_deterministic_encaps,
        test_implicit_rejection,
        test_multiple_encapsulations,
    ]

    print(f"\n{'-'*60}")
    print(" ML-KEM test suite")
    print(f"{'-'*60}")
    passed = failed = 0
    for t in tests:
        try:
            t()
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"  ERROR {t.__name__}: {e}")
            import traceback; traceback.print_exc()
            failed += 1

    print(f"{'-'*60}")
    print(f" {passed} passed  {failed} failed")
    print(f"{'-'*60}\n")
    return failed == 0


if __name__ == "__main__":
    ok = run_all()
    sys.exit(0 if ok else 1)
