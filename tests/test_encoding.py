import pytest

from hydra import encoding as E
from hydra.encoding import HydraError, Reader, lp


def test_suite_id():
    assert len(E.SUITE_ID) == 107
    assert E.SUITE_ID.startswith(b"Hydra-v1:")


def test_lp_edges():
    assert lp(b"") == b"\x00\x00\x00\x00"
    assert lp(b"ab") == b"\x00\x00\x00\x02ab"
    assert Reader(lp(b"")).lp() == b""


@pytest.mark.parametrize("data", [b"", b"\x00\x00\x00", b"\x00\x00\x00\x05abcd", b"\xff\xff\xff\xffab"])
def test_reader_rejects_truncated_and_oversize(data):
    with pytest.raises(HydraError):
        Reader(data).lp()


def test_reader_rejects_trailing_and_wrong_fixed_length():
    r = Reader(lp(b"abc") + b"x")
    r.lp()
    with pytest.raises(HydraError):
        r.end()
    with pytest.raises(HydraError):
        Reader(lp(bytes(31))).lp(exact=32)
    with pytest.raises(HydraError):
        Reader(lp(b"")).ident()
    with pytest.raises(HydraError):
        Reader(lp(bytes(256))).ident()


def test_framing():
    assert E.unframe(E.frame(E.MT_INIT, b"xyz")) == (E.MT_INIT, b"xyz")
    for bad in (b"\x04\x00\x00\x00\x00", E.frame(E.MT_INIT, b"xyz") + b"!", E.frame(E.MT_INIT, b"xyz")[:-1]):
        with pytest.raises(HydraError):
            E.unframe(bad)
    assert E.alert(1) == b"\x1f\x00\x00\x00\x01\x01"
