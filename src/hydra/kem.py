"""Component KEMs with Hydra's validity checks (spec Sections 6.1-6.3).

Every check that applies to an input field runs before any cryptographic operation on it (I1).
"""

import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import encoding as E
from ._oqs import KEM_MCE, KEM_MLKEM, oqs
from .encoding import HydraError
from .rng import csprng

ZERO32 = bytes(32)
ML_KEM_Q = 3329


def _pub(sk: X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


class X25519KEM:
    """X25519 wrapped as a KEM (Section 6.2). Only valid inside the combiner."""

    @staticmethod
    def keygen(hedge=None) -> tuple[bytes, bytes]:
        sk = csprng(32, b"x25519 keygen", hedge)
        return _pub(X25519PrivateKey.from_private_bytes(sk)), sk

    @staticmethod
    def _dh(sk: bytes, pk: bytes) -> bytes:
        try:
            ss = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))
        except ValueError:  # OpenSSL itself refuses an all-zero result
            raise HydraError("x25519: non-contributory input") from None
        if hmac.compare_digest(ss, ZERO32):
            raise HydraError("x25519: all-zero shared secret")
        return ss

    @staticmethod
    def encaps(pk_x: bytes, hedge=None) -> tuple[bytes, bytes]:
        if len(pk_x) != E.X25519_LEN:
            raise HydraError("x25519: bad pk length")
        ct_x, esk = X25519KEM.keygen(hedge)
        ss = X25519KEM._dh(esk, pk_x)
        del esk  # best-effort zeroization only (Section 11.1)
        return ss, ct_x

    @staticmethod
    def decaps(sk_x: bytes, ct_x: bytes) -> bytes:
        if len(ct_x) != E.X25519_LEN:
            raise HydraError("x25519: bad ct length")
        return X25519KEM._dh(sk_x, ct_x)


def mlkem_ek_check(ek: bytes) -> bool:
    """FIPS 203 Section 7.2 modulus check: every 12-bit coefficient of the 4 polynomials is < q."""
    if len(ek) != E.MLKEM_EK_LEN:
        return False
    t = ek[:384 * 4]
    for i in range(0, len(t), 3):
        b0, b1, b2 = t[i], t[i + 1], t[i + 2]
        if (b0 | (b1 & 0x0F) << 8) >= ML_KEM_Q or (b1 >> 4 | b2 << 4) >= ML_KEM_Q:
            return False
    return True


def mlkem_dk_check(dk: bytes) -> bool:
    """FIPS 203 Section 7.3 hash check: H(ek) stored inside dk matches. For keys loaded from storage."""
    if len(dk) != E.MLKEM_DK_LEN:
        return False
    ek, h = dk[1536:1536 + E.MLKEM_EK_LEN], dk[1536 + E.MLKEM_EK_LEN:1536 + E.MLKEM_EK_LEN + 32]
    return hmac.compare_digest(hashlib.sha3_256(ek).digest(), h)


class MLKEM:
    @staticmethod
    def keygen() -> tuple[bytes, bytes]:
        with oqs.KeyEncapsulation(KEM_MLKEM) as k:
            ek = k.generate_keypair()
            return ek, k.export_secret_key()

    @staticmethod
    def encaps(ek: bytes) -> tuple[bytes, bytes]:
        if not mlkem_ek_check(ek):
            raise HydraError("ml-kem: encapsulation key check failed")
        with oqs.KeyEncapsulation(KEM_MLKEM) as k:
            ct, ss = k.encap_secret(ek)
        return ss, ct

    @staticmethod
    def decaps(dk: bytes, ct: bytes) -> bytes:
        """Implicit rejection: a tampered ct gives a pseudorandom ss, never an error signal."""
        if len(ct) != E.MLKEM_CT_LEN or len(dk) != E.MLKEM_DK_LEN:
            raise HydraError("ml-kem: bad length")
        with oqs.KeyEncapsulation(KEM_MLKEM, secret_key=dk) as k:
            return k.decap_secret(ct)


class McEliece:
    @staticmethod
    def keygen() -> tuple[bytes, bytes]:
        with oqs.KeyEncapsulation(KEM_MCE) as k:
            pk = k.generate_keypair()
            return pk, k.export_secret_key()

    @staticmethod
    def encaps(pk: bytes) -> tuple[bytes, bytes]:
        if len(pk) != E.MCE_PK_LEN:
            raise HydraError("mceliece: bad pk length")
        with oqs.KeyEncapsulation(KEM_MCE) as k:
            ct, ss = k.encap_secret(pk)
        return ss, ct

    @staticmethod
    def decaps(sk: bytes, ct: bytes) -> bytes:
        if len(ct) != E.MCE_CT_LEN or len(sk) != E.MCE_SK_LEN:
            raise HydraError("mceliece: bad length")
        with oqs.KeyEncapsulation(KEM_MCE, secret_key=sk) as k:
            return k.decap_secret(ct)
