"""McEliece key certificates (TV13): validity, wrong responder, rollback rules, persistence, rate limit."""

import pytest

from hydra import encoding as E
from hydra.encoding import HydraError, lp
from hydra.handshake import Party, Responder
from hydra.mkc import MkcRateLimiter, RollbackStore, make_mkc, mkc_request, verify_mkc

from .conftest import T0, Clock, fake_pk_mce

H = 3600


@pytest.fixture(scope="module")
def certs(keys):
    """Certificates over random 1,044,992-byte keys (signature checks only; no encapsulation needed)."""
    k = keys["k_r"]
    pk_a, pk_b = fake_pk_mce(), fake_pk_mce()
    mk = lambda ep, nb, na, pk: make_mkc(k, b"bob", ep, nb, na, keypair=(pk, None)).mkc_body  # noqa: E731
    return dict(
        e1=mk(1, T0 - H, T0 + H, pk_a), e1_other=mk(1, T0 - H, T0 + H, pk_b), e2=mk(2, T0 - H, T0 + H, pk_b),
        expired=mk(3, T0 - 3 * H, T0 - H, pk_a), future=mk(3, T0 + H, T0 + 2 * H, pk_a),
        wrong_id=make_mkc(k, b"carol", 3, T0 - H, T0 + H, keypair=(pk_a, None)).mkc_body,
    )


def ok(body, keys, store, now=T0):
    return verify_mkc(body, b"bob", keys["pk_r"], now, store)


def test_valid_and_redelivery(certs, keys):
    s = RollbackStore()
    c = ok(certs["e1"], keys, s)
    assert c.epoch == 1 and len(c.pk_mce) == E.MCE_PK_LEN
    assert ok(certs["e1"], keys, s).pkh_mce == c.pkh_mce  # same epoch, same pkh_mce: accepted


def test_rejections(certs, keys):
    for name in ("expired", "future", "wrong_id"):
        with pytest.raises(HydraError):
            ok(certs[name], keys, RollbackStore())
    with pytest.raises(HydraError):
        verify_mkc(certs["e1"], b"bob", keys["pk_i"], T0, RollbackStore())  # signed by someone else
    body = bytearray(certs["e1"])
    body[-100] ^= 1  # signature bit flip
    with pytest.raises(HydraError):
        ok(bytes(body), keys, RollbackStore())
    body = bytearray(certs["e1"])
    body[2000] ^= 1  # pk_mce bit flip
    with pytest.raises(HydraError):
        ok(bytes(body), keys, RollbackStore())
    for bad in (certs["e1"][:-1], certs["e1"] + b"\0"):
        with pytest.raises(HydraError):
            ok(bad, keys, RollbackStore())


def test_window_over_24h_rejected(keys):
    with pytest.raises(ValueError):  # R refuses to issue it...
        make_mkc(keys["k_r"], b"bob", 1, T0 - H, T0 + 24 * H, keypair=(fake_pk_mce(), None))
    # ...and I refuses it even if R's signing key produced one: hand-build the tbs.
    from hydra.mkc import _tbs
    from hydra.sig import comp_sign
    tbs = _tbs(b"bob", keys["k_r"].pkh_sig, 1, T0 - H, T0 + 24 * H, fake_pk_mce())
    body = lp(tbs) + lp(comp_sign(keys["k_r"], "mce-key-cert", tbs))
    with pytest.raises(HydraError):
        ok(body, keys, RollbackStore())


def test_rollback_rules(certs, keys, tmp_path):
    path = str(tmp_path / "rollback.json")
    s = RollbackStore(path)
    ok(certs["e2"], keys, s)
    with pytest.raises(HydraError):
        ok(certs["e1"], keys, s)  # older epoch
    s2 = RollbackStore(path)  # durable: survives restart and cache eviction
    with pytest.raises(HydraError):
        ok(certs["e1"], keys, s2)
    s3 = RollbackStore()
    ok(certs["e1"], keys, s3)
    with pytest.raises(HydraError):
        ok(certs["e1_other"], keys, s3)  # equal epoch, different pkh_mce
    ok(certs["e2"], keys, s3)  # strictly greater epoch


def test_failed_mkc_records_nothing(certs, keys):
    s = RollbackStore()
    with pytest.raises(HydraError):
        ok(certs["expired"], keys, s)
    assert s.get(b"bob", keys["k_r"].pkh_sig) is None


def test_mkc_request_only_explicit_and_rate_limited(keys, mce_key):
    clock = Clock()
    R = Party(b"bob", keys["k_r"], {b"alice": keys["pk_i"]})
    resp = Responder(R, [mce_key], clock=clock, mkc_limiter=MkcRateLimiter(per_source=2))
    req = mkc_request(b"bob", keys["k_r"].pkh_sig)
    assert len(req) == 77 + 3
    out = resp.handle_mkc_request(req, "1.2.3.4")
    assert E.unframe(out)[0] == E.MT_MKC and len(out) == 1_079_668 + 3
    resp.handle_mkc_request(req, "1.2.3.4")
    with pytest.raises(HydraError):
        resp.handle_mkc_request(req, "1.2.3.4")  # per-source limit
    resp.handle_mkc_request(req, "5.6.7.8")
    with pytest.raises(HydraError):
        resp.handle_mkc_request(mkc_request(b"eve", keys["k_r"].pkh_sig), "9.9.9.9")
    tiny = Responder(R, [mce_key], clock=clock, mkc_limiter=MkcRateLimiter(per_source=100, global_bytes=2_000_000))
    tiny.handle_mkc_request(req, "a")
    with pytest.raises(HydraError):
        tiny.handle_mkc_request(req, "b")  # global byte budget
