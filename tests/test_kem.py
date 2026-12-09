"""Component KEM wrappers: lengths, validity checks, X25519 low-order rejection, implicit rejection (TV4-TV6)."""

import pytest

from hydra import encoding as E
from hydra.encoding import HydraError
from hydra.kem import MLKEM, McEliece, X25519KEM, mlkem_dk_check, mlkem_ek_check

P = 2**255 - 19
LOW_ORDER = [0, 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
             39382357235489614581723060781553021112529911719440698176882885853963445705823, P - 1, P, P + 1]
LOW_ORDER_ENC = [v.to_bytes(32, "little") for v in LOW_ORDER] + [(v + 2**255).to_bytes(32, "little") for v in LOW_ORDER]


def flip(b: bytes, i: int, mask: int = 1) -> bytes:
    return b[:i] + bytes([b[i] ^ mask]) + b[i + 1:]


def test_x25519_roundtrip():
    pk, sk = X25519KEM.keygen()
    ss, ct = X25519KEM.encaps(pk)
    assert X25519KEM.decaps(sk, ct) == ss and len(ss) == 32


@pytest.mark.parametrize("u", LOW_ORDER_ENC, ids=range(len(LOW_ORDER_ENC)))
def test_x25519_low_order_rejected_both_ways(u):
    with pytest.raises(HydraError):
        X25519KEM.encaps(u)
    _, sk = X25519KEM.keygen()
    with pytest.raises(HydraError):
        X25519KEM.decaps(sk, u)


def test_x25519_high_bit_masked_and_lengths():
    pk, sk = X25519KEM.keygen()
    ss, ct = X25519KEM.encaps(pk)
    assert X25519KEM.decaps(sk, flip(ct, 31, 0x80)) == ss  # RFC 7748: MSB of last byte masked
    for bad in (ct[:-1], ct + b"\0"):
        with pytest.raises(HydraError):
            X25519KEM.decaps(sk, bad)
        with pytest.raises(HydraError):
            X25519KEM.encaps(bad)


def test_mlkem_roundtrip_checks_and_implicit_rejection():
    ek, dk = MLKEM.keygen()
    assert mlkem_ek_check(ek) and mlkem_dk_check(dk)
    ss, ct = MLKEM.encaps(ek)
    assert MLKEM.decaps(dk, ct) == ss
    bad = b"\xff\xff\xff" + ek[3:]  # first coefficient = 4095 >= q
    assert not mlkem_ek_check(bad)
    with pytest.raises(HydraError):
        MLKEM.encaps(bad)
    for wrong in (ek[:-1], ek + b"\0"):
        with pytest.raises(HydraError):
            MLKEM.encaps(wrong)
    for wrong in (ct[:-1], ct + b"\0"):
        with pytest.raises(HydraError):
            MLKEM.decaps(dk, wrong)
    rej = MLKEM.decaps(dk, flip(ct, 100))  # no error signal, pseudorandom ss
    assert len(rej) == 32 and rej != ss
    assert not mlkem_dk_check(flip(dk, 1536 + 1568))  # stored H(ek) corrupted


def test_mceliece_lengths_and_implicit_rejection(mce_keypair):
    pk, sk = mce_keypair
    assert len(pk) == E.MCE_PK_LEN and len(sk) == E.MCE_SK_LEN
    ss, ct = McEliece.encaps(pk)
    assert len(ct) == 208 and McEliece.decaps(sk, ct) == ss
    for wrong in (pk[:-1], pk + b"\0"):
        with pytest.raises(HydraError):
            McEliece.encaps(wrong)
    for wrong in (ct[:-1], ct + b"\0"):
        with pytest.raises(HydraError):
            McEliece.decaps(sk, wrong)
    rej = McEliece.decaps(sk, flip(ct, 5))
    assert len(rej) == 32 and rej != ss
