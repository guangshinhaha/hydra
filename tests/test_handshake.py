"""Handshake round trip, sizes, per-region tamper matrix for M1/M2/M3 (TV12), replay, timeouts, alerts."""

import copy
import struct

import pytest

from hydra import encoding as E
from hydra.encoding import HydraError
from hydra.handshake import Party, PeerAlert, Responder
from hydra.sig import comp_keygen

M1_FIELDS = ["suite", "nonce_i", "id_i", "pkh_sig_i", "id_r", "pkh_sig_r", "pk_x_i", "ek_i", "pkh_mce", "ct_mce"]
M2_FIELDS = ["nonce_r", "ct_x", "ct_mlkem", "sig_r", "fin_r"]
M3_FIELDS = ["sig_i", "fin_i"]


def regions(msg: bytes, names: list[str]) -> list[tuple[str, int]]:
    """(label, byte offset) for: frame type, frame length, and each field's length prefix and value.
    Composite signatures also get their inner ML-DSA/SLH-DSA prefixes and bodies."""
    out = [("frame type", 0), ("frame length", 4)]
    i = 5
    for name in names:
        n = struct.unpack(">I", msg[i:i + 4])[0]
        out += [(f"{name} prefix", i + 3), (f"{name} value", i + 4 + n // 2)]
        if name.startswith("sig"):
            j = i + 4
            n1 = struct.unpack(">I", msg[j:j + 4])[0]
            out += [(f"{name} ml-dsa prefix", j + 3), (f"{name} ml-dsa body", j + 4 + 7),
                    (f"{name} slh-dsa prefix", j + 4 + n1 + 3), (f"{name} slh-dsa body", j + 8 + n1 + 1000)]
        i += 4 + n
    assert i == len(msg)
    return out


def mutations(msg: bytes, names: list[str]) -> dict[str, bytes]:
    out = {f"flip {label}": msg[:off] + bytes([msg[off] ^ 0x01]) + msg[off + 1:] for label, off in regions(msg, names)}
    out.update({"truncate 1 byte": msg[:-1], "extend 1 byte": msg + b"\0", "drop body": msg[:5]})
    return out


def labels(names: list[str]) -> list[str]:
    out = ["flip frame type", "flip frame length"]
    for n in names:
        out += [f"flip {n} prefix", f"flip {n} value"]
        if n.startswith("sig"):
            out += [f"flip {n} {p}" for p in ("ml-dsa prefix", "ml-dsa body", "slh-dsa prefix", "slh-dsa body")]
    return out + ["truncate 1 byte", "extend 1 byte", "drop body"]


def test_roundtrip_and_sizes(honest):
    h = honest
    a, b = len(b"alice"), len(b"bob")
    assert len(h["m1"]) == 2184 + a + b
    assert len(h["m2"]) == 36116
    assert len(h["m3"]) == 34472
    s_i, s_r = h["s_i"], h["s_r"]
    assert s_i.sid == s_r.sid and s_i.transcript_hash == s_r.transcript_hash
    assert s_i.peer_id == b"bob" and s_r.peer_id == b"alice"
    assert s_r.records.feed(s_i.records.send(b"ping")) == [b"ping"]
    assert s_i.records.feed(s_r.records.send(b"pong")) == [b"pong"]


def test_secrets_agree_and_sessions_differ(world):
    si, sr = {}, {}
    ini = world.initiator(secrets_sink=si)
    m2, hs = world.resp.handle_m1(ini.start(), secrets_sink=sr)
    m3, s_i = ini.handle_m2(m2)
    s_r = hs.handle_m3(m3)
    assert si == sr and len(si["k_comb"]) == 32
    other = world.run()
    assert other["s_i"].sid != s_i.sid


def _m1_case(h, m1x):
    ini = copy.copy(h["ini_snapshot"])
    try:
        m2, _ = h["world"].resp.handle_m1(m1x)
    except HydraError as e:
        return "R rejected M1", e.alert
    with pytest.raises(HydraError) as ei:
        ini.handle_m2(m2)
    return "I rejected M2", ei.value.alert


@pytest.mark.parametrize("label", labels(M1_FIELDS))
def test_tamper_m1(honest, label):
    m1x = mutations(honest["m1"], M1_FIELDS)[label]
    where, code = _m1_case(honest, m1x)
    expected = E.ALERT_UNKNOWN_MCE_KEY if label == "flip pkh_mce value" else E.ALERT_FAILURE
    assert code == expected, (label, where)


@pytest.mark.parametrize("label", labels(M2_FIELDS))
def test_tamper_m2(honest, label):
    m2x = mutations(honest["m2"], M2_FIELDS)[label]
    ini = copy.copy(honest["ini_snapshot"])
    with pytest.raises(HydraError) as ei:
        ini.handle_m2(m2x)
    assert ei.value.alert == E.ALERT_FAILURE, label
    assert ini.state == "dead" and ini.sk_x is None and ini.dk is None


@pytest.mark.parametrize("label", labels(M3_FIELDS))
def test_tamper_m3(honest, label):
    m3x = mutations(honest["m3"], M3_FIELDS)[label]
    hs = copy.copy(honest["hs_snapshot"])
    with pytest.raises(HydraError) as ei:
        hs.handle_m3(m3x)
    assert ei.value.alert == E.ALERT_FAILURE, label
    assert hs.state == "dead" and hs.master is None


def test_mutation_labels_cover_everything(honest):
    for m, names in ((honest["m1"], M1_FIELDS), (honest["m2"], M2_FIELDS), (honest["m3"], M3_FIELDS)):
        assert list(mutations(m, names)) == labels(names)


def test_m1_replay_gives_fresh_m2_and_old_m3_fails(world):
    r = world.run()
    m2b, hs_b = world.resp.handle_m1(r["m1"])  # replayed M1
    assert m2b != r["m2"]
    with pytest.raises(HydraError):
        hs_b.handle_m3(r["m3"])
    with pytest.raises(HydraError):  # the real initiator is done and accepts nothing more
        r["ini"].handle_m2(m2b)


def test_m3_from_another_session(world):
    a = world.run()
    ini = world.initiator()
    _, hs = world.resp.handle_m1(ini.start())
    with pytest.raises(HydraError):
        hs.handle_m3(a["m3"])


def test_replayed_m2_and_m3_rejected(honest):
    with pytest.raises(HydraError):
        honest["world"].initiator().handle_m2(honest["m2"])  # wrong state, never started
    hs = copy.copy(honest["hs_snapshot"])
    hs.handle_m3(honest["m3"])
    with pytest.raises(HydraError):
        hs.handle_m3(honest["m3"])


def test_unknown_initiator_and_pkh_mismatch(world, keys):
    m1 = world.initiator().start()
    stranger = Responder(Party(b"bob", keys["k_r"], {}), [world.mce_key], clock=world.clock)
    with pytest.raises(HydraError) as e:
        stranger.handle_m1(m1)
    assert e.value.alert == E.ALERT_FAILURE
    other_pk, _ = comp_keygen()
    wrong_pin = Responder(Party(b"bob", keys["k_r"], {b"alice": other_pk}), [world.mce_key], clock=world.clock)
    with pytest.raises(HydraError) as e:
        wrong_pin.handle_m1(m1)
    assert e.value.alert == E.ALERT_FAILURE


def test_mce_key_window_and_grace(world):
    ini = world.initiator()
    m1 = ini.start()
    k = world.mce_key
    world.clock.t = k.not_after + 1800  # inside the 1 h grace: accepted
    world.resp.handle_m1(m1)
    world.clock.t = k.not_after + 3601  # past grace: ALERT(0x02), key destroyed
    with pytest.raises(HydraError) as e:
        world.resp.handle_m1(m1)
    assert e.value.alert == E.ALERT_UNKNOWN_MCE_KEY
    assert k.sk is None and world.resp.keys == []


def test_mce_key_not_yet_valid(world):
    m1 = world.initiator().start()
    world.clock.t = world.mce_key.not_before - 1
    with pytest.raises(HydraError) as e:
        world.resp.handle_m1(m1)
    assert e.value.alert == E.ALERT_UNKNOWN_MCE_KEY


def test_initiator_evicts_expired_cache(world):
    world.clock.t = world.cache.not_after
    with pytest.raises(HydraError):
        world.initiator().start()


def test_timeouts(world):
    ini = world.initiator()
    m2, hs = world.resp.handle_m1(ini.start())
    world.clock.t += 31
    with pytest.raises(HydraError):
        ini.handle_m2(m2)
    ini2 = world.initiator()
    m2, hs = world.resp.handle_m1(ini2.start())
    m3, _ = ini2.handle_m2(m2)
    world.clock.t += 31
    with pytest.raises(HydraError):
        hs.handle_m3(m3)


def test_peer_alert_aborts(honest):
    ini = copy.copy(honest["ini_snapshot"])
    with pytest.raises(PeerAlert) as e:
        ini.handle_m2(E.alert(E.ALERT_UNKNOWN_MCE_KEY))
    assert e.value.peer_code == 2 and ini.state == "dead"
    with pytest.raises(HydraError):
        ini.handle_m2(honest["m2"])  # no retry within the same state


def test_initiator_can_send_records_with_m3(world):
    ini = world.initiator()
    m2, hs = world.resp.handle_m1(ini.start())
    m3, s_i = ini.handle_m2(m2)
    early = s_i.records.send(b"early data after M3")
    s_r = hs.handle_m3(m3)
    assert s_r.records.feed(early) == [b"early data after M3"]
    with pytest.raises(HydraError):  # truncation defence: no handshake-framed message after M3
        s_r.records.feed(E.alert(E.ALERT_CLOSE))
    assert s_r.records.dead
