"""
mlkem — Pure-Python academic implementation of ML-KEM (FIPS 203)
================================================================
Module Lattice-Based Key Encapsulation Mechanism, standardised by NIST
as FIPS 203 in August 2024.  This package provides all three security
levels as ready-to-use objects:

    MLKEM512   ≈ AES-128  (NIST Category 1)
    MLKEM768   ≈ AES-192  (NIST Category 3)   ← recommended general-purpose
    MLKEM1024  ≈ AES-256  (NIST Category 5)

Quick start
-----------
    from mlkem import MLKEM768

    # Alice generates a key pair
    ek, dk = MLKEM768.keygen()

    # Bob encapsulates a fresh shared secret
    shared_key_bob, ciphertext = MLKEM768.encapsulate(ek)

    # Alice decapsulates
    shared_key_alice = MLKEM768.decapsulate(dk, ciphertext)

    assert shared_key_bob == shared_key_alice   # both hold the same 32-byte key

WARNING
-------
This implementation is designed for education and research.
It is NOT hardened against side-channel attacks (cache-timing, power
analysis, etc.) and should NOT be used in production systems.
Use a vetted library (e.g. liboqs, BouncyCastle, or a future stdlib)
for production-grade post-quantum cryptography.
"""

from .params import (
    MLKEM512_PARAMS,
    MLKEM768_PARAMS,
    MLKEM1024_PARAMS,
    ALL_PARAMS,
    MLKEMParams,
)
from .kem import MLKEM

# Singleton instances — import these for typical usage
MLKEM512  = MLKEM(MLKEM512_PARAMS)
MLKEM768  = MLKEM(MLKEM768_PARAMS)
MLKEM1024 = MLKEM(MLKEM1024_PARAMS)

__all__ = [
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM",
    "MLKEMParams",
    "MLKEM512_PARAMS",
    "MLKEM768_PARAMS",
    "MLKEM1024_PARAMS",
]

__version__ = "1.0.0"
__author__  = "Academic ML-KEM Reference"
__spec__    = "FIPS 203 (August 2024)"
