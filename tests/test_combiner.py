"""TV7 combiner sensitivity: a 1-bit flip in any of the 10 inputs, or a field swap, changes K_comb."""

import os

import pytest

from hydra.combiner import combine
from hydra.encoding import SUITE_ID

FIELDS = ["ss_mlkem", "ss_mce", "ss_x", "ct_mlkem", "ct_mce", "ct_x", "ek_i", "pkh_mce", "pk_x_i", "suite_id"]
SIZES = dict(ss_mlkem=32, ss_mce=32, ss_x=32, ct_mlkem=1568, ct_mce=208, ct_x=32, ek_i=1568, pkh_mce=64, pk_x_i=32)


@pytest.fixture(scope="module")
def base():
    b = {k: os.urandom(n) for k, n in SIZES.items()}
    b["suite_id"] = SUITE_ID
    return b


@pytest.mark.parametrize("field", FIELDS)
def test_flip_changes_key(base, field):
    ref = combine(**base)
    for pos in (0, len(base[field]) - 1):
        m = dict(base)
        v = bytearray(m[field])
        v[pos] ^= 1
        m[field] = bytes(v)
        assert combine(**m) != ref


def test_swap_changes_key(base):
    ref = combine(**base)
    m = dict(base, ss_mlkem=base["ss_x"], ss_x=base["ss_mlkem"])
    assert combine(**m) != ref
    m = dict(base, ct_x=base["pk_x_i"], pk_x_i=base["ct_x"])
    assert combine(**m) != ref
