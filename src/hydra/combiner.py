"""The exact KEM combiner call (spec Section 6.4)."""

from .encoding import SUITE_ID, lp
from .kmac import raw_kmac


def combine(ss_mlkem: bytes, ss_mce: bytes, ss_x: bytes,
            ct_mlkem: bytes, ct_mce: bytes, ct_x: bytes,
            ek_i: bytes, pkh_mce: bytes, pk_x_i: bytes,
            suite_id: bytes = SUITE_ID) -> bytes:
    """K_comb. `suite_id` is a parameter only so tests can show the label is bound; callers use the default."""
    k = lp(ss_mlkem) + lp(ss_mce) + lp(ss_x)
    x = lp(suite_id) + lp(ct_mlkem) + lp(ct_mce) + lp(ct_x) + lp(ek_i) + lp(pkh_mce) + lp(pk_x_i)
    return raw_kmac(k, x, 256, "combiner")
