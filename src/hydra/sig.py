"""Composite ML-DSA-87 + SLH-DSA-SHAKE-256s signature (spec Section 7).

I4: the component keys live only inside CompositeKey; the only operations are comp_sign and
comp_verify. (Python cannot enforce privacy; this is a code-structure rule, not a guarantee.)
"""

from . import encoding as E
from ._oqs import SIG_MLDSA, SIG_SLH, oqs
from .encoding import HydraError, Reader, lp
from .kmac import pkh

LABEL = b"Hydra-v1 composite-sig"
CTX_MLDSA = b"Hydra-v1 ML-DSA-87"
CTX_SLH = b"Hydra-v1 SLH-DSA-SHAKE-256s"
ALLOWED_CTX = {"handshake R", "handshake I", "mce-key-cert", "share-manifest"}


class CompositeKey:
    """Secret composite key: (sk_mldsa, sk_slh, pkh_sig), generated, stored and destroyed together (7.1)."""

    __slots__ = ("_sk_mldsa", "_sk_slh", "pk_comp", "pkh_sig")

    def __init__(self, sk_mldsa: bytes, sk_slh: bytes, pk_comp: bytes):
        self._sk_mldsa, self._sk_slh = sk_mldsa, sk_slh
        self.pk_comp = pk_comp
        self.pkh_sig = pkh("composite-sig", pk_comp)

    def __repr__(self):
        return f"CompositeKey(pkh_sig={self.pkh_sig.hex()[:16]}...)"

    def destroy(self) -> None:
        self._sk_mldsa = self._sk_slh = None  # best effort only


def comp_keygen() -> tuple[bytes, CompositeKey]:
    with oqs.Signature(SIG_MLDSA) as a, oqs.Signature(SIG_SLH) as b:
        pk1, pk2 = a.generate_keypair(), b.generate_keypair()
        pk_comp = lp(pk1) + lp(pk2)
        return pk_comp, CompositeKey(a.export_secret_key(), b.export_secret_key(), pk_comp)


def _m_prime(ctx: str, pkh_sig: bytes, m: bytes) -> bytes:
    return lp(LABEL) + lp(ctx.encode("ascii")) + lp(pkh_sig) + lp(m)


def comp_sign(key: CompositeKey, ctx: str, m: bytes) -> bytes:
    """Both components sign the same M' with their own FIPS context. liboqs signing is hedged/randomized."""
    if ctx not in ALLOWED_CTX:
        raise ValueError("unknown composite-signature ctx")
    mp = _m_prime(ctx, key.pkh_sig, m)
    with oqs.Signature(SIG_MLDSA, secret_key=key._sk_mldsa) as a:
        s1 = a.sign_with_ctx_str(mp, CTX_MLDSA)
    with oqs.Signature(SIG_SLH, secret_key=key._sk_slh) as b:
        s2 = b.sign_with_ctx_str(mp, CTX_SLH)
    if len(s1) != E.MLDSA_SIG_LEN or len(s2) != E.SLH_SIG_LEN:
        raise HydraError("signature length mismatch")
    return lp(s1) + lp(s2)


def parse_pk_comp(pk_comp: bytes) -> tuple[bytes, bytes]:
    r = Reader(pk_comp)
    pk1, pk2 = r.lp(exact=E.MLDSA_PK_LEN), r.lp(exact=E.SLH_PK_LEN)
    r.end()
    return pk1, pk2


def parse_sig(sig: bytes) -> tuple[bytes, bytes]:
    r = Reader(sig)
    s1, s2 = r.lp(exact=E.MLDSA_SIG_LEN), r.lp(exact=E.SLH_SIG_LEN)
    r.end()
    return s1, s2


def comp_verify(pk_comp: bytes, ctx: str, m: bytes, sig: bytes) -> bool:
    """True only if both components verify. Malformed input returns False."""
    if ctx not in ALLOWED_CTX:
        return False
    try:
        pk1, pk2 = parse_pk_comp(pk_comp)
        s1, s2 = parse_sig(sig)
    except HydraError:
        return False
    mp = _m_prime(ctx, pkh("composite-sig", pk_comp), m)
    with oqs.Signature(SIG_MLDSA) as a, oqs.Signature(SIG_SLH) as b:
        v1 = a.verify_with_ctx_str(mp, s1, CTX_MLDSA, pk1)
        v2 = b.verify_with_ctx_str(mp, s2, CTX_SLH, pk2)  # always evaluate both (7.3)
    return bool(v1) and bool(v2)
