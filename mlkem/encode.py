"""
Byte encoding / decoding and coefficient compression — FIPS 203 §4.2.1
-----------------------------------------------------------------------
ML-KEM transmits polynomials as packed bit-strings.  Two operations:

  ByteEncode_d(F)   — pack 256 d-bit integers into (256·d/8) bytes
  ByteDecode_d(B)   — unpack bytes back to 256 integers

  Compress_d(x)     — map x ∈ Z_q to a d-bit integer (lossy rounding)
  Decompress_d(y)   — map a d-bit integer back to Z_q (approximate inverse)

The compression pair satisfies:
  Decompress_d(Compress_d(x)) ≈ x   (error bounded by ⌊q/2^(d+1)⌋)

Compression enables smaller ciphertexts at the cost of a small,
bounded noise that does not prevent correct decapsulation.
"""

from .ntt import Q, N


# ── Byte encoding (Algorithm 5) ───────────────────────────────────────────────

def byte_encode(d: int, f: list[int]) -> bytes:
    """
    ByteEncode_d: serialize 256 d-bit integers to (32·d) bytes.

    Bits are written LSB-first within each integer, and packed
    sequentially into bytes (also LSB-first within each byte).

    For d=12 the integers are in Z_q ⊂ [0, 4095].
    For d < 12 the integers are in [0, 2^d).
    """
    bits: list[int] = []
    for coeff in f:
        for bit_pos in range(d):
            bits.append((coeff >> bit_pos) & 1)

    # Pack bits into bytes, 8 bits per byte, LSB first
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits):
                byte |= bits[i + j] << j
        out.append(byte)
    return bytes(out)


# ── Byte decoding (Algorithm 6) ───────────────────────────────────────────────

def byte_decode(d: int, b: bytes) -> list[int]:
    """
    ByteDecode_d: deserialize (32·d) bytes back to 256 integers.

    For d=12 the result is taken mod q (values in Z_q).
    For d < 12 the result is taken mod 2^d.
    """
    # Expand every byte into individual bits, LSB first
    bits: list[int] = []
    for byte in b:
        for bit_pos in range(8):
            bits.append((byte >> bit_pos) & 1)

    modulus = Q if d == 12 else (1 << d)
    f = []
    for i in range(N):
        coeff = 0
        for j in range(d):
            coeff |= bits[i * d + j] << j
        f.append(coeff % modulus)
    return f


# ── Coefficient compression (§4.2.1) ─────────────────────────────────────────

def compress(x: int, d: int) -> int:
    """
    Compress_d(x): round x ∈ Z_q to the nearest multiple of q/2^d,
    then scale to [0, 2^d).

      Compress_d(x) = round(2^d / q · x)  mod 2^d

    Implemented with integer arithmetic to avoid floating-point:
      = ⌊(2^d · x + q/2) / q⌋  mod 2^d
    """
    return ((x * (1 << d) + Q // 2) // Q) % (1 << d)


def decompress(y: int, d: int) -> int:
    """
    Decompress_d(y): map a d-bit integer back to Z_q.

      Decompress_d(y) = round(q / 2^d · y)

    Implemented as:
      = ⌊q · y / 2^d + 1/2⌋ = (q · y + 2^(d-1)) >> d
    """
    return (Q * y + (1 << (d - 1))) >> d
