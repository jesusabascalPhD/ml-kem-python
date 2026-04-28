"""
Basic ML-KEM key exchange demo
================================
Simulates a two-party key establishment between Alice (responder)
and Bob (initiator) using each of the three ML-KEM parameter sets.

Run:  python examples/basic_exchange.py
"""

import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mlkem import MLKEM512, MLKEM768, MLKEM1024, ALL_PARAMS, MLKEM


def demo_exchange(kem: MLKEM) -> None:
    print(f"\n{'═'*60}")
    print(f"  {kem.name}")
    print(f"{'═'*60}")

    sizes = kem.key_sizes
    print(f"  Key sizes:")
    print(f"    Encapsulation key  : {sizes['encapsulation_key']:>5} bytes")
    print(f"    Decapsulation key  : {sizes['decapsulation_key']:>5} bytes")
    print(f"    Ciphertext         : {sizes['ciphertext']:>5} bytes")
    print(f"    Shared secret      : {sizes['shared_secret']:>5} bytes")

    # ── Alice: generate key pair ─────────────────────────────────────────────
    t0 = time.perf_counter()
    ek, dk = kem.keygen()
    t_keygen = time.perf_counter() - t0
    print(f"\n  [Alice] KeyGen  ({t_keygen*1000:.1f} ms)")
    print(f"    ek[:16] = {ek[:16].hex()}...")
    print(f"    dk[:16] = {dk[:16].hex()}...")

    # Alice sends `ek` to Bob over an authenticated channel.

    # ── Bob: encapsulate ─────────────────────────────────────────────────────
    t0 = time.perf_counter()
    K_bob, ciphertext = kem.encapsulate(ek)
    t_encaps = time.perf_counter() - t0
    print(f"\n  [Bob]   Encaps  ({t_encaps*1000:.1f} ms)")
    print(f"    ciphertext[:16] = {ciphertext[:16].hex()}...")
    print(f"    K_bob           = {K_bob.hex()}")

    # Bob sends `ciphertext` to Alice over any channel (can be public).

    # ── Alice: decapsulate ───────────────────────────────────────────────────
    t0 = time.perf_counter()
    K_alice = kem.decapsulate(dk, ciphertext)
    t_decaps = time.perf_counter() - t0
    print(f"\n  [Alice] Decaps  ({t_decaps*1000:.1f} ms)")
    print(f"    K_alice         = {K_alice.hex()}")

    # ── Verify ───────────────────────────────────────────────────────────────
    match = K_alice == K_bob
    print(f"\n  Shared secrets match: {'✓ YES' if match else '✗ NO'}")

    if match:
        print(f"\n  Both parties can now derive symmetric keys from K,")
        print(f"  e.g. AES-256 key = K (or HKDF-expand(K, context)).")

    # ── Implicit rejection demo ──────────────────────────────────────────────
    bad_ct = bytearray(ciphertext)
    bad_ct[0] ^= 0xFF
    K_rejected = kem.decapsulate(dk, bytes(bad_ct))
    print(f"\n  Implicit rejection (corrupted ciphertext):")
    print(f"    K_rejected = {K_rejected.hex()}")
    print(f"    (different from K_alice: {K_rejected != K_alice})")


if __name__ == "__main__":
    for kem in [MLKEM512, MLKEM768, MLKEM1024]:
        demo_exchange(kem)
    print()
