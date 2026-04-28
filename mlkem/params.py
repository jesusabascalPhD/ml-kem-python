"""
ML-KEM Parameter Sets — FIPS 203 (August 2024)
------------------------------------------------
Three concrete instantiations of ML-KEM that provide different
security / performance trade-offs:

  ML-KEM-512  ≈ AES-128 security (Category 1)
  ML-KEM-768  ≈ AES-192 security (Category 3)
  ML-KEM-1024 ≈ AES-256 security (Category 5)

All variants share:
  n = 256   (polynomial degree)
  q = 3329  (modulus, prime)
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class MLKEMParams:
    """Immutable parameter set for one ML-KEM variant."""

    name: str
    k: int    # Module rank (number of polynomials per vector)
    eta1: int # CBD noise width used in key generation
    eta2: int # CBD noise width used in encapsulation
    du: int   # Bits per coefficient when compressing u (ciphertext vector)
    dv: int   # Bits per coefficient when compressing v (ciphertext scalar)

    # ------------------------------------------------------------------ sizes
    @property
    def ek_size(self) -> int:
        """Encapsulation key (public key) size in bytes."""
        return 384 * self.k + 32          # k×NTT polys + rho seed

    @property
    def dk_size(self) -> int:
        """Decapsulation key (private key) size in bytes."""
        # dk_PKE | ek | H(ek) | z
        return 768 * self.k + 96

    @property
    def ct_size(self) -> int:
        """Ciphertext size in bytes."""
        return 32 * (self.du * self.k + self.dv)

    @property
    def shared_secret_size(self) -> int:
        return 32

    def __str__(self) -> str:
        return (
            f"{self.name}: k={self.k}, η1={self.eta1}, η2={self.eta2}, "
            f"du={self.du}, dv={self.dv} | "
            f"ek={self.ek_size}B  dk={self.dk_size}B  ct={self.ct_size}B"
        )


# --------------------------------------------------------------------------- #
#  Concrete parameter sets (Table 2 of FIPS 203)                              #
# --------------------------------------------------------------------------- #

MLKEM512_PARAMS = MLKEMParams(
    name="ML-KEM-512",
    k=2, eta1=3, eta2=2, du=10, dv=4,
)

MLKEM768_PARAMS = MLKEMParams(
    name="ML-KEM-768",
    k=3, eta1=2, eta2=2, du=10, dv=4,
)

MLKEM1024_PARAMS = MLKEMParams(
    name="ML-KEM-1024",
    k=4, eta1=2, eta2=2, du=11, dv=5,
)

ALL_PARAMS = (MLKEM512_PARAMS, MLKEM768_PARAMS, MLKEM1024_PARAMS)
