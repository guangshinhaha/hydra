"""Composite signature (TV9): both components required, stripping/swapping/binding attacks rejected."""

import pytest

from hydra import encoding as E
from hydra._oqs import SIG_MLDSA, SIG_SLH, oqs
from hydra.encoding import lp
from hydra.kmac import pkh
from hydra.sig import CTX_MLDSA, CTX_SLH, CompositeKey, _m_prime, comp_sign, comp_verify, parse_pk_comp, parse_sig

M = b"message to sign"


@pytest.fixture(scope="module")
def signed(keys):
    sig = comp_sign(keys["k_r"], "handshake R", M)
    return keys["pk_r"], sig


def test_roundtrip_and_sizes(signed):
    pk, sig = signed
    assert len(pk) == E.PK_COMP_LEN == 2664
    assert len(sig) == E.SIG_COMP_LEN == 34427
    assert comp_verify(pk, "handshake R", M, sig)


def test_signing_is_randomized(keys):
    a = comp_sign(keys["k_i"], "handshake I", M)
    b = comp_sign(keys["k_i"], "handshake I", M)
    (a1, a2), (b1, b2) = parse_sig(a), parse_sig(b)
    assert a1 != b1 and a2 != b2  # hedged ML-DSA and randomized SLH-DSA


def test_rejections(signed, keys):
    pk, sig = signed
    s1, s2 = parse_sig(sig)
    bad = {
        "ml-dsa only": lp(s1),
        "slh-dsa only": lp(s2),
        "ml-dsa with zeroed slh": lp(s1) + lp(bytes(len(s2))),
        "swapped": lp(s2) + lp(s1),
        "flip ml-dsa": lp(bytes([s1[0] ^ 1]) + s1[1:]) + lp(s2),
        "flip slh-dsa": lp(s1) + lp(s2[:-1] + bytes([s2[-1] ^ 1])),
        "trailing": sig + b"\0",
        "truncated": sig[:-1],
        "empty": b"",
    }
    for name, s in bad.items():
        assert not comp_verify(pk, "handshake R", M, s), name
    assert not comp_verify(pk, "handshake I", M, sig), "wrong ctx"
    assert not comp_verify(pk, "not-a-ctx", M, sig), "unknown ctx"
    assert not comp_verify(pk, "handshake R", M + b"!", sig), "wrong message"
    assert not comp_verify(keys["pk_i"], "handshake R", M, sig), "wrong key"
    assert not comp_verify(pk + b"\0", "handshake R", M, sig), "pk trailing"


def test_wrong_key_binding(signed, keys):
    """Signature moved to a composite where one component key is replaced: pkh in M' changes, so it fails."""
    pk, sig = signed
    pk1, pk2 = parse_pk_comp(pk)
    other1, other2 = parse_pk_comp(keys["pk_i"])
    for mixed in (lp(pk1) + lp(other2), lp(other1) + lp(pk2)):
        assert not comp_verify(mixed, "handshake R", M, sig)


def test_component_contexts_block_standalone_use(signed):
    """A component signature does not verify with an empty FIPS context or under the other algorithm's context."""
    pk, sig = signed
    pk1, pk2 = parse_pk_comp(pk)
    s1, s2 = parse_sig(sig)
    mp = _m_prime("handshake R", pkh("composite-sig", pk), M)
    with oqs.Signature(SIG_MLDSA) as a, oqs.Signature(SIG_SLH) as b:
        assert a.verify_with_ctx_str(mp, s1, CTX_MLDSA, pk1)
        assert not a.verify(mp, s1, pk1) and not a.verify_with_ctx_str(mp, s1, CTX_SLH, pk1)
        assert b.verify_with_ctx_str(mp, s2, CTX_SLH, pk2)
        assert not b.verify(mp, s2, pk2) and not b.verify_with_ctx_str(mp, s2, CTX_MLDSA, pk2)


def test_component_signed_with_empty_context_rejected():
    """Attacker holding component keys signs with an empty FIPS context: the composite rejects it."""
    with oqs.Signature(SIG_MLDSA) as a, oqs.Signature(SIG_SLH) as b:
        pk1, pk2 = a.generate_keypair(), b.generate_keypair()
        pk = lp(pk1) + lp(pk2)
        key = CompositeKey(a.export_secret_key(), b.export_secret_key(), pk)
        good = comp_sign(key, "handshake I", M)
        mp = _m_prime("handshake I", key.pkh_sig, M)
        s1_empty, s2_empty = a.sign(mp), b.sign(mp)
    g1, g2 = parse_sig(good)
    assert comp_verify(pk, "handshake I", M, good)
    assert not comp_verify(pk, "handshake I", M, lp(s1_empty) + lp(g2))
    assert not comp_verify(pk, "handshake I", M, lp(g1) + lp(s2_empty))


def test_unknown_ctx_cannot_be_signed(keys):
    with pytest.raises(ValueError):
        comp_sign(keys["k_i"], "anything", M)
