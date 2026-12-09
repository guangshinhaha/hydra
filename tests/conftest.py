import copy
import os

import pytest

from hydra import encoding as E
from hydra.handshake import Initiator, Party, Responder
from hydra.kem import McEliece
from hydra.mkc import RollbackStore, make_mkc, verify_mkc
from hydra.sig import comp_keygen

T0 = 1_800_000_000  # fixed fake "now" (Unix seconds)


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture(scope="session")
def keys():
    pk_i, k_i = comp_keygen()
    pk_r, k_r = comp_keygen()
    return dict(pk_i=pk_i, k_i=k_i, pk_r=pk_r, k_r=k_r)


@pytest.fixture(scope="session")
def mce_keypair():
    return McEliece.keygen()  # one slow keygen per test run


@pytest.fixture(scope="session")
def mce_key(keys, mce_keypair):
    return make_mkc(keys["k_r"], b"bob", 1, T0 - 60, T0 + 6 * 3600, keypair=mce_keypair)


def fake_pk_mce():
    return os.urandom(E.MCE_PK_LEN)


class World:
    """One I/R pair with pinned keys, a fake clock and a verified MKC cache entry."""

    def __init__(self, keys, mce_key):
        self.clock = Clock()
        self.I = Party(b"alice", keys["k_i"], {b"bob": keys["pk_r"]})
        self.R = Party(b"bob", keys["k_r"], {b"alice": keys["pk_i"]})
        self.mce_key = copy.copy(mce_key)
        self.resp = Responder(self.R, [self.mce_key], clock=self.clock)
        _, body = E.unframe(E.frame(E.MT_MKC, mce_key.mkc_body))
        self.cache = verify_mkc(body, b"bob", keys["pk_r"], self.clock(), RollbackStore())

    def initiator(self, **kw):
        return Initiator(self.I, b"bob", self.cache, clock=self.clock, **kw)

    def run(self):
        ini = self.initiator()
        m1 = ini.start()
        m2, hs = self.resp.handle_m1(m1)
        m3, s_i = ini.handle_m2(m2)
        s_r = hs.handle_m3(m3)
        return dict(ini=ini, hs=hs, m1=m1, m2=m2, m3=m3, s_i=s_i, s_r=s_r)


@pytest.fixture
def world(keys, mce_key):
    return World(keys, mce_key)


@pytest.fixture(scope="session")
def honest(keys, mce_key):
    """A completed honest handshake plus pre-M2 / pre-M3 snapshots for tamper tests."""
    w = World(keys, mce_key)
    ini = w.initiator()
    m1 = ini.start()
    ini_snapshot = copy.copy(ini)
    m2, hs = w.resp.handle_m1(m1)
    hs_snapshot = copy.copy(hs)
    m3, s_i = ini.handle_m2(m2)
    s_r = hs.handle_m3(m3)
    return dict(world=w, m1=m1, m2=m2, m3=m3, s_i=s_i, s_r=s_r, ini_snapshot=ini_snapshot, hs_snapshot=hs_snapshot)
