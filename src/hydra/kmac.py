"""NIST SP 800-185 encodings and KMAC256, plus Hydra's KDF, raw-KMAC, SHA3-512 and PKH helpers.

Python's hashlib has SHAKE256 but neither cSHAKE256 nor KMAC256. The SP 800-185 framing
(left_encode, right_encode, encode_string, bytepad and the KMAC construction) is implemented
here. The cSHAKE256 sponge itself (Keccak[512] with the cSHAKE `00` domain bits) comes from
pycryptodome's cSHAKE256 core, because no stdlib API exposes Keccak with that padding.
Correctness is checked against the NIST SP 800-185 sample vectors in tests/test_kmac.py.
"""

import hashlib

from Crypto.Hash import cSHAKE256 as _pyc_cshake256

from .encoding import lp

RATE_256 = 136  # Keccak[512] rate in bytes


def left_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return bytes([n]) + x.to_bytes(n, "big")


def right_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return x.to_bytes(n, "big") + bytes([n])


def encode_string(s: bytes) -> bytes:
    return left_encode(8 * len(s)) + s


def bytepad(x: bytes, w: int) -> bytes:
    z = left_encode(w) + x
    return z + b"\x00" * (-len(z) % w)


def cshake256(x: bytes, l_bits: int, n: bytes = b"", s: bytes = b"") -> bytes:
    """cSHAKE256(X, L, N, S) per SP 800-185 Section 3.3. L must be a multiple of 8."""
    if l_bits % 8:
        raise ValueError("L must be a whole number of bytes")
    if not n and not s:
        return hashlib.shake_256(x).digest(l_bits // 8)
    # Keccak[512](bytepad(encode_string(N) || encode_string(S), 136) || X || 00, L)
    return _pyc_cshake256._new(x, s, n).read(l_bits // 8)


def kmac256(k: bytes, x: bytes, l_bits: int, s: bytes = b"") -> bytes:
    """KMAC256(K, X, L, S) per SP 800-185 Section 4.3."""
    new_x = bytepad(encode_string(k), RATE_256) + x + right_encode(l_bits)
    return cshake256(new_x, l_bits, b"KMAC", s)


def kdf(k: bytes, label: str, context: bytes, lbytes: int) -> bytes:
    """Section 4.3 KDF()."""
    if len(k) < 32:
        raise ValueError("KDF key must be at least 32 bytes")
    return kmac256(k, lp(context), 8 * lbytes, b"Hydra-v1 kdf " + label.encode("ascii"))


def raw_kmac(k: bytes, x: bytes, l_bits: int, name: str) -> bytes:
    """Direct KMAC256 call with the reserved `Hydra-v1 raw ` prefix (Section 4.3)."""
    return kmac256(k, x, l_bits, b"Hydra-v1 raw " + name.encode("ascii"))


def sha3_512(x: bytes) -> bytes:
    return hashlib.sha3_512(x).digest()


def pkh(kind: str, pk: bytes) -> bytes:
    """Section 5.3 PKH(kind, pk)."""
    return sha3_512(lp(b"Hydra-v1 pk " + kind.encode("ascii")) + lp(pk))
