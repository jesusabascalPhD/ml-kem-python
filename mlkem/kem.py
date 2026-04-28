"""
ML-KEM: IND-CCA2-Secure Key Encapsulation Mechanism — FIPS 203 §6
-----------------------------------------------------------------
ML-KEM wraps K-PKE with a Fujisaki-Okamoto (FO) transform to achieve
chosen-ciphertext security.  The FO transform:

  1. Generates the encapsulation randomness deterministically from the
     message m and a hash of the public key  →  prevents adaptive attacks.
  2. Re-encrypts during decapsulation and compares the result to the
     received ciphertext (implicit rejection).
  3. If the ciphertext is invalid, returns a pseudorandom value derived
     from the private z seed  →  indistinguishable from a valid key.

Algorithms:
  Alg 16  ML-KEM.KeyGen_internal(d, z)   (deterministic)
  Alg 17  ML-KEM.Encaps_internal(ek, m)  (deterministic)
  Alg 18  ML-KEM.Decaps_internal(dk, c)
  Alg 19  ML-KEM.KeyGen()                (randomized wrapper)
  Alg 20  ML-KEM.Encaps(ek)             (randomized wrapper)
  Alg 21  ML-KEM.Decaps(dk, c)
"""

import os
from .params  import MLKEMParams
from .pke     import keygen_internal, encrypt_internal, decrypt_internal
from .sampling import G, H, J


class MLKEM:
    """
    High-level ML-KEM API for a single parameter set.

    Usage:
        from mlkem import MLKEM768

        ek, dk = MLKEM768.keygen()
        shared_key, ciphertext = MLKEM768.encapsulate(ek)
        recovered_key = MLKEM768.decapsulate(dk, ciphertext)
        assert shared_key == recovered_key
    """

    def __init__(self, params: MLKEMParams) -> None:
        self.params = params

    # ── Key generation (Algorithms 16 + 19) ───────────────────────────────────

    def keygen(self, seed: bytes | None = None) -> tuple[bytes, bytes]:
        """
        ML-KEM.KeyGen — generate a fresh encapsulation / decapsulation key pair.

        Args:
            seed: optional 64-byte deterministic seed (d ‖ z).
                  If None, drawn from os.urandom — recommended for production.

        Returns:
            (ek, dk)
              ek  — encapsulation key (public),  params.ek_size bytes
              dk  — decapsulation key (private), params.dk_size bytes
        """
        if seed is None:
            seed = os.urandom(64)
        if len(seed) != 64:
            raise ValueError("seed must be exactly 64 bytes")

        d, z = seed[:32], seed[32:]
        return self._keygen_internal(d, z)

    def _keygen_internal(self, d: bytes, z: bytes) -> tuple[bytes, bytes]:
        """Algorithm 16: deterministic key generation from (d, z)."""
        ek_pke, dk_pke = keygen_internal(d, self.params)
        h_ek = H(ek_pke)
        # dk = dk_PKE ‖ ek ‖ H(ek) ‖ z
        dk = dk_pke + ek_pke + h_ek + z
        return ek_pke, dk

    # ── Encapsulation (Algorithms 17 + 20) ────────────────────────────────────

    def encapsulate(
        self, ek: bytes, seed: bytes | None = None
    ) -> tuple[bytes, bytes]:
        """
        ML-KEM.Encaps — generate a shared secret and its ciphertext.

        Args:
            ek:   encapsulation key (public key).
            seed: optional 32-byte deterministic seed m.
                  If None, drawn from os.urandom.

        Returns:
            (K, c)
              K  — 32-byte shared secret
              c  — ciphertext of params.ct_size bytes to send to the other party
        """
        if len(ek) != self.params.ek_size:
            raise ValueError(
                f"ek must be {self.params.ek_size} bytes, got {len(ek)}"
            )
        if seed is None:
            seed = os.urandom(32)
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes")

        return self._encaps_internal(ek, seed)

    def _encaps_internal(self, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
        """Algorithm 17: deterministic encapsulation from message m."""
        # Bind m to the public key hash to prevent re-use attacks
        K_r = G(m + H(ek))
        K, r = K_r[:32], K_r[32:]
        c = encrypt_internal(ek, m, r, self.params)
        return K, c

    # ── Decapsulation (Algorithms 18 + 21) ────────────────────────────────────

    def decapsulate(self, dk: bytes, c: bytes) -> bytes:
        """
        ML-KEM.Decaps — recover the shared secret from a ciphertext.

        Uses implicit rejection: if the ciphertext is malformed or was not
        produced by a legitimate encapsulation, returns a pseudorandom
        value indistinguishable from a valid key (derived from the
        private z seed and the ciphertext).

        Args:
            dk: decapsulation key (private key).
            c:  ciphertext produced by encapsulate().

        Returns:
            32-byte shared secret K  (or implicit-rejection key K̄).
        """
        if len(dk) != self.params.dk_size:
            raise ValueError(
                f"dk must be {self.params.dk_size} bytes, got {len(dk)}"
            )
        if len(c) != self.params.ct_size:
            raise ValueError(
                f"c must be {self.params.ct_size} bytes, got {len(c)}"
            )
        return self._decaps_internal(dk, c)

    def _decaps_internal(self, dk: bytes, c: bytes) -> bytes:
        """Algorithm 18: decapsulation with implicit rejection."""
        k      = self.params.k
        dk_len = 384 * k        # dk_PKE portion
        ek_len = self.params.ek_size

        # ── Parse dk ────────────────────────────────────────────────────────
        dk_pke = dk[:dk_len]
        ek     = dk[dk_len : dk_len + ek_len]
        h      = dk[dk_len + ek_len : dk_len + ek_len + 32]   # H(ek)
        z      = dk[dk_len + ek_len + 32 :]                   # implicit-rejection seed

        # ── Decrypt ──────────────────────────────────────────────────────────
        m_prime = decrypt_internal(dk_pke, c, self.params)

        # ── Re-derive shared key and re-encrypt ──────────────────────────────
        K_r_prime = G(m_prime + h)
        K_prime   = K_r_prime[:32]
        r_prime   = K_r_prime[32:]

        # Implicit-rejection fallback (returned when ciphertext is invalid)
        K_bar = J(z + c)

        c_prime = encrypt_internal(ek, m_prime, r_prime, self.params)

        # ── Constant-time selection ───────────────────────────────────────────
        # Return K_prime if c == c_prime, else K_bar.
        # _ct_eq uses XOR-accumulation to avoid timing side-channels.
        if _ct_eq(c, c_prime):
            return K_prime
        return K_bar

    # ── Convenience properties ─────────────────────────────────────────────────

    @property
    def name(self) -> str:
        return self.params.name

    @property
    def key_sizes(self) -> dict[str, int]:
        """Return a summary of all key and ciphertext sizes in bytes."""
        return {
            "encapsulation_key":  self.params.ek_size,
            "decapsulation_key":  self.params.dk_size,
            "ciphertext":         self.params.ct_size,
            "shared_secret":      32,
        }

    def __repr__(self) -> str:
        return f"MLKEM({self.params.name})"


# ── Constant-time comparison ──────────────────────────────────────────────────

def _ct_eq(a: bytes, b: bytes) -> bool:
    """
    Compare two byte strings in constant time.

    XOR-accumulates differences; timing does not depend on position of
    the first differing byte, preventing oracle attacks.
    """
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0
