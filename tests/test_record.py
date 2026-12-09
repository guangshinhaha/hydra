"""Record layer (TV14): round trip, KeyUpdate, Close, replay/reorder/drop/tamper/truncation, all fatal."""

import os

import pytest

from hydra import encoding as E
from hydra.encoding import HydraError
from hydra.kmac import kdf
from hydra.record import T_APP, RecordLayer, Truncation


def pair():
    a, b = os.urandom(32), os.urandom(32)
    return RecordLayer(a, b), RecordLayer(b, a)  # (I, R)


def test_roundtrip_keyupdate_chain_and_close():
    i, r = pair()
    for gen in range(3):
        assert r.feed(i.send(b"gen %d" % gen)) == [b"gen %d" % gen]
        assert r.feed(i.key_update()) == []
        assert i._tx.g == r._rx.g == gen + 1
    assert r.feed(i.send(b"x" * 16384)) == [b"x" * 16384]
    assert i.feed(r.send(b"other direction independent")) == [b"other direction independent"]
    assert r._tx.g == 0
    r.feed(i.close())
    r.eof()  # clean close
    with pytest.raises(HydraError):
        i.send(b"after close")


def test_keyupdate_is_one_way_derivation():
    ts = os.urandom(32)
    i, r = RecordLayer(ts, ts), RecordLayer(ts, ts)
    r.feed(i.key_update())
    assert r._rx.ts == kdf(ts, "update", b"", 32)


def test_nonce_boundary():
    i, _ = pair()
    d = i._tx
    for seq in (0, 1, 2**32 - 1):
        d.seq = seq
        assert d.nonce() == bytes(a ^ b for a, b in zip(d.iv, b"\0\0\0\0" + seq.to_bytes(8, "big")))
    d.seq = 2**32 - 1
    with pytest.raises(HydraError):
        i.send(b"no more data at the last seq")
    i.key_update()  # last seq is reserved for the update
    assert i._tx.g == 1 and i._tx.seq == 0


def _expect_fatal(r, data):
    with pytest.raises(HydraError):
        r.feed(data)
    assert r.dead
    with pytest.raises(HydraError):
        r.feed(b"")


def test_replay_reorder_drop_reflection():
    i, r = pair()
    a, b = i.send(b"a"), i.send(b"b")
    r.feed(a)
    _expect_fatal(r, a)  # replay
    i, r = pair()
    a, b = i.send(b"a"), i.send(b"b")
    _expect_fatal(r, b)  # reorder / drop
    i, r = pair()
    _expect_fatal(i, i.send(b"reflected"))  # own record back to sender


@pytest.mark.parametrize("region,off", [("type", 0), ("generation", 4), ("length", 8), ("ciphertext", 10), ("tag", -1)])
def test_tamper_each_region(region, off):
    i, r = pair()
    rec = bytearray(i.send(b"hello world"))
    rec[off] ^= 1
    _expect_fatal(r, bytes(rec))


def test_length_increase_never_delivers_and_eof_is_truncation():
    i, r = pair()
    rec = bytearray(i.send(b"0123456789abcdef"))  # ciphertext length 32
    rec[8] ^= 1  # header length 33: receiver waits for a byte that never arrives
    assert r.feed(bytes(rec)) == []
    with pytest.raises(Truncation):
        r.eof()


def test_length_bounds_and_generation_mismatch():
    i, r = pair()
    rec = i.send(b"x")
    _expect_fatal(r, rec[:5] + (16384 + 17).to_bytes(4, "big") + rec[9:])
    i, r = pair()
    _expect_fatal(r, rec[:5] + (15).to_bytes(4, "big") + rec[9:])
    i, r = pair()
    i.key_update()
    _expect_fatal(r, i.send(b"from generation 1"))  # receiver still at g = 0


def test_control_record_rules():
    i, r = pair()
    d = i._tx
    header = bytes([T_APP]) + d.g.to_bytes(4, "big") + (16).to_bytes(4, "big")
    empty_app = header + d.aead.encrypt(d.nonce(), b"", header)
    _expect_fatal(r, empty_app)
    i, r = pair()
    r.feed(i.close())
    _expect_fatal(r, b"\x17")  # anything after Close is fatal


@pytest.mark.parametrize("code", [1, 2, 3])
def test_handshake_framed_after_m3_is_fatal(code):
    _, r = pair()
    _expect_fatal(r, E.alert(code))
    _, r = pair()
    _expect_fatal(r, E.frame(E.MT_FINISH, b""))


def test_truncation():
    i, r = pair()
    r.feed(i.send(b"data"))
    with pytest.raises(Truncation):
        r.eof()
    i, r = pair()
    rec = i.close()
    r.feed(rec[:-3])  # Close record cut short
    with pytest.raises(Truncation):
        r.eof()


def test_send_side_limits():
    i, _ = pair()
    with pytest.raises(ValueError):
        i.send(b"")
    with pytest.raises(ValueError):
        i.send(b"x" * 16385)
