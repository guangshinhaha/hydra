"""Hydra-v1 handshake: M1 INIT, M2 RESP, M3 FINISH (spec Sections 5.5, 5.6, 6.5, 8).

Errors raise HydraError; its `.alert` is the code to send (best effort) with encoding.alert().
After any failure the handshake object is dead (no retry within the same state, Section 8.3).

`secrets_sink`: TEST-ONLY hook. If a dict is passed, shared secrets and K_comb are copied into it
so tests and tools/attack.py can simulate a broken KEM. Never pass it outside tests (I6).
"""

import hmac
import time
from dataclasses import dataclass, field

from . import encoding as E
from .combiner import combine
from .encoding import SUITE_ID, HydraError, Reader, frame, lp, u8, unframe
from .kem import MLKEM, McEliece, X25519KEM
from .kmac import kdf, pkh, raw_kmac, sha3_512
from .mkc import MAX_GRACE, CachedMce, MkcRateLimiter, ResponderMceKey
from .record import RecordLayer
from .rng import Hedge, csprng
from .sig import CompositeKey, comp_sign, comp_verify

HANDSHAKE_TIMEOUT = 30


class PeerAlert(HydraError):
    """The peer sent ALERT. Alerts only cause an abort; they change no security decision."""

    def __init__(self, code: int):
        super().__init__(f"peer sent alert {code}")
        self.peer_code = code


@dataclass
class Party:
    id: bytes
    key: CompositeKey
    pinned: dict[bytes, bytes]  # peer ID -> full pk_comp (A-PIN, I5)
    hedge: Hedge | None = None

    def __post_init__(self):
        if not 1 <= len(self.id) <= 255:
            raise ValueError("identity must be 1..255 bytes")


@dataclass
class Session:
    role: str
    sid: bytes
    peer_id: bytes
    peer_pk: bytes
    transcript_hash: bytes
    records: RecordLayer = field(repr=False)


def _fin(master: bytes, role: str, th: bytes) -> bytes:
    fk = kdf(master, f"finished key {role}", b"", 32)
    return raw_kmac(fk, lp(th), 256, f"finished {role}")


def _session(role: str, master: bytes, th4: bytes, peer_id: bytes, peer_pk: bytes) -> Session:
    ts_i2r = kdf(master, "traffic I2R", th4, 32)
    ts_r2i = kdf(master, "traffic R2I", th4, 32)
    sid = kdf(master, "session id", th4, 32)
    send, recv = (ts_i2r, ts_r2i) if role == "I" else (ts_r2i, ts_i2r)
    return Session(role, sid, peer_id, peer_pk, th4, RecordLayer(send, recv))


def _expect(msg: bytes, want: int) -> bytes:
    t, body = unframe(msg)
    if t == E.MT_ALERT:
        if len(body) != 1:
            raise HydraError("malformed alert")
        raise PeerAlert(body[0])
    if t != want:
        raise HydraError("unexpected message type")
    return body


def parse_m1(body: bytes) -> dict:
    r = Reader(body)
    if r.lp(exact=len(SUITE_ID)) != SUITE_ID:
        raise HydraError("suite mismatch")
    m = dict(nonce_i=r.lp(exact=E.NONCE_LEN), id_i=r.ident(), pkh_sig_i=r.lp(exact=E.PKH_LEN),
             id_r=r.ident(), pkh_sig_r=r.lp(exact=E.PKH_LEN), pk_x_i=r.lp(exact=E.X25519_LEN),
             ek_i=r.lp(exact=E.MLKEM_EK_LEN), pkh_mce=r.lp(exact=E.PKH_LEN), ct_mce=r.lp(exact=E.MCE_CT_LEN))
    r.end()
    return m


def parse_m2(body: bytes) -> dict:
    r = Reader(body)
    m = dict(nonce_r=r.lp(exact=E.NONCE_LEN), ct_x=r.lp(exact=E.X25519_LEN), ct_mlkem=r.lp(exact=E.MLKEM_CT_LEN))
    m["core"] = body[:r.i]
    m["sig_r"], m["fin_r"] = r.lp(exact=E.SIG_COMP_LEN), r.lp(exact=E.FIN_LEN)
    r.end()
    return m


def parse_m3(body: bytes) -> dict:
    r = Reader(body)
    m = dict(sig_i=r.lp(exact=E.SIG_COMP_LEN), fin_i=r.lp(exact=E.FIN_LEN))
    r.end()
    return m


def t0() -> bytes:
    return lp(b"Hydra-v1 transcript") + lp(SUITE_ID)


class Initiator:
    def __init__(self, me: Party, id_r: bytes, mce: CachedMce, clock=time.time,
                 timeout: float = HANDSHAKE_TIMEOUT, secrets_sink: dict | None = None):
        if id_r not in me.pinned:
            raise HydraError("peer not pinned")
        if mce.id_r != id_r or mce.pkh_sig_r != pkh("composite-sig", me.pinned[id_r]):
            raise HydraError("cached McEliece key belongs to another responder")
        self.me, self.id_r, self.mce, self.clock, self.timeout = me, id_r, mce, clock, timeout
        self.sink = secrets_sink
        self.state = "new"

    def start(self) -> bytes:
        if self.state != "new":
            raise HydraError("bad state")
        if not self.clock() < self.mce.not_after:  # evict at not_after (Section 10.2)
            raise HydraError("cached McEliece key expired")
        if pkh("mceliece", self.mce.pk_mce) != self.mce.pkh_mce:
            raise HydraError("pkh_mce mismatch")
        h = self.me.hedge
        self.pk_x, self.sk_x = X25519KEM.keygen(h)
        self.ek, self.dk = MLKEM.keygen()
        self.ss_mce, self.ct_mce = McEliece.encaps(self.mce.pk_mce)
        nonce_i = csprng(E.NONCE_LEN, b"nonce_I", h)
        self.pkh_sig_r = pkh("composite-sig", self.me.pinned[self.id_r])
        body = (lp(SUITE_ID) + lp(nonce_i) + lp(self.me.id) + lp(self.me.key.pkh_sig) + lp(self.id_r)
                + lp(self.pkh_sig_r) + lp(self.pk_x) + lp(self.ek) + lp(self.mce.pkh_mce) + lp(self.ct_mce))
        self.t = t0() + u8(E.MT_INIT) + lp(body)
        self.sent_at = self.clock()
        self.state = "sent_m1"
        return frame(E.MT_INIT, body)

    def _wipe(self):
        for a in ("sk_x", "dk", "ss_mce"):
            setattr(self, a, None)  # best effort (Section 11.1)

    def handle_m2(self, msg: bytes) -> tuple[bytes, Session]:
        if self.state != "sent_m1":
            raise HydraError("bad state")
        self.state = "dead"
        try:
            if self.clock() - self.sent_at > self.timeout:
                raise HydraError("timeout waiting for M2")
            m = parse_m2(_expect(msg, E.MT_RESP))
            ss_x = X25519KEM.decaps(self.sk_x, m["ct_x"])
            ss_mlkem = MLKEM.decaps(self.dk, m["ct_mlkem"])
            k_comb = combine(ss_mlkem, self.ss_mce, ss_x, m["ct_mlkem"], self.ct_mce, m["ct_x"],
                             self.ek, self.mce.pkh_mce, self.pk_x)
            if self.sink is not None:
                self.sink.update(ss_x=ss_x, ss_mlkem=ss_mlkem, ss_mce=self.ss_mce, k_comb=k_comb)
            self._wipe()
            del ss_x, ss_mlkem
            t2a = self.t + u8(E.MT_RESP) + lp(m["core"])
            th2 = sha3_512(t2a)
            master = kdf(k_comb, "master", th2, 64)
            pk_r = self.me.pinned[self.id_r]
            sig_ok = comp_verify(pk_r, "handshake R", th2, m["sig_r"])
            t2b = t2a + lp(m["sig_r"])
            fin_ok = hmac.compare_digest(_fin(master, "R", sha3_512(t2b)), m["fin_r"])
            if not (sig_ok and fin_ok):
                raise HydraError("responder authentication failed")
            t3p = t2b + lp(m["fin_r"]) + u8(E.MT_FINISH)
            sig_i = comp_sign(self.me.key, "handshake I", sha3_512(t3p))
            t3a = t3p + lp(sig_i)
            fin_i = _fin(master, "I", sha3_512(t3a))
            t3 = t3a + lp(fin_i)
            sess = _session("I", master, sha3_512(t3), self.id_r, pk_r)
            del master, k_comb
            self.state = "done"
            return frame(E.MT_FINISH, lp(sig_i) + lp(fin_i)), sess
        finally:
            self._wipe()


class Responder:
    def __init__(self, me: Party, mce_keys: list[ResponderMceKey], clock=time.time, grace: int = MAX_GRACE,
                 timeout: float = HANDSHAKE_TIMEOUT, mkc_limiter: MkcRateLimiter | None = None):
        if not 0 <= grace <= MAX_GRACE:
            raise ValueError("grace must be <= 1 hour")
        self.me, self.keys, self.clock, self.grace, self.timeout = me, list(mce_keys), clock, grace, timeout
        self.limiter = mkc_limiter or MkcRateLimiter()

    def purge(self) -> None:
        """Destroy sk_mce no later than not_after + grace (Section 10.2)."""
        now = self.clock()
        for k in self.keys:
            if now > k.not_after + self.grace:
                k.sk = None
        self.keys = [k for k in self.keys if k.sk is not None]

    def _find_key(self, pkh_mce: bytes) -> ResponderMceKey | None:
        self.purge()
        now = self.clock()
        for k in self.keys:
            if hmac.compare_digest(k.pkh_mce, pkh_mce) and k.not_before <= now <= k.not_after + self.grace:
                return k
        return None

    def handle_m1(self, msg: bytes, secrets_sink: dict | None = None) -> tuple[bytes, "ResponderHandshake"]:
        body = _expect(msg, E.MT_INIT)
        m = parse_m1(body)  # step 1 (all fixed lengths checked here, I1)
        if m["id_r"] != self.me.id or m["pkh_sig_r"] != self.me.key.pkh_sig:  # step 2
            raise HydraError("not for me")
        pk_i = self.me.pinned.get(m["id_i"])  # step 3
        if pk_i is None or pkh("composite-sig", pk_i) != m["pkh_sig_i"]:
            raise HydraError("initiator not pinned")
        key = self._find_key(m["pkh_mce"])  # step 4
        if key is None:
            raise HydraError("unknown or expired McEliece key", alert=E.ALERT_UNKNOWN_MCE_KEY)
        h = self.me.hedge  # steps 5-6 (ek check inside MLKEM.encaps, zero check inside X25519KEM)
        ss_mce = McEliece.decaps(key.sk, m["ct_mce"])
        ss_x, ct_x = X25519KEM.encaps(m["pk_x_i"], h)
        ss_mlkem, ct_mlkem = MLKEM.encaps(m["ek_i"])
        nonce_r = csprng(E.NONCE_LEN, b"nonce_R", h)
        k_comb = combine(ss_mlkem, ss_mce, ss_x, ct_mlkem, m["ct_mce"], ct_x, m["ek_i"], m["pkh_mce"], m["pk_x_i"])
        if secrets_sink is not None:
            secrets_sink.update(ss_x=ss_x, ss_mlkem=ss_mlkem, ss_mce=ss_mce, k_comb=k_comb)
        del ss_mce, ss_x, ss_mlkem
        core = lp(nonce_r) + lp(ct_x) + lp(ct_mlkem)
        t2a = t0() + u8(E.MT_INIT) + lp(body) + u8(E.MT_RESP) + lp(core)
        th2 = sha3_512(t2a)
        master = kdf(k_comb, "master", th2, 64)
        del k_comb
        sig_r = comp_sign(self.me.key, "handshake R", th2)
        t2b = t2a + lp(sig_r)
        fin_r = _fin(master, "R", sha3_512(t2b))
        hs = ResponderHandshake(self, master, t2b + lp(fin_r), m["id_i"], pk_i)
        return frame(E.MT_RESP, core + lp(sig_r) + lp(fin_r)), hs

    def handle_mkc_request(self, msg: bytes, source: str) -> bytes:
        """Answer only an explicit MKC_REQUEST, rate-limited (Section 8.7). Serves the newest valid key."""
        r = Reader(_expect(msg, E.MT_MKC_REQUEST))
        id_r, pkh_sig_r = r.ident(), r.lp(exact=E.PKH_LEN)
        r.end()
        if id_r != self.me.id or pkh_sig_r != self.me.key.pkh_sig:
            raise HydraError("not for me")
        self.purge()
        now = self.clock()
        live = [k for k in self.keys if k.not_before <= now < k.not_after]
        if not live:
            raise HydraError("no current McEliece key", alert=E.ALERT_UNKNOWN_MCE_KEY)
        out = frame(E.MT_MKC, max(live, key=lambda k: k.epoch).mkc_body)
        if not self.limiter.allow(source, len(out), now):
            raise HydraError("MKC rate limit")
        return out


class ResponderHandshake:
    def __init__(self, resp: Responder, master: bytes, t2: bytes, id_i: bytes, pk_i: bytes):
        self.resp, self.master, self.t2, self.id_i, self.pk_i = resp, master, t2, id_i, pk_i
        self.started = resp.clock()
        self.state = "sent_m2"

    def handle_m3(self, msg: bytes) -> Session:
        if self.state != "sent_m2":
            raise HydraError("bad state")
        self.state = "dead"
        master, self.master = self.master, None
        if self.resp.clock() - self.started > self.resp.timeout:  # discard half-open state (8.7)
            raise HydraError("half-open state expired")
        m = parse_m3(_expect(msg, E.MT_FINISH))
        t3p = self.t2 + u8(E.MT_FINISH)
        sig_ok = comp_verify(self.pk_i, "handshake I", sha3_512(t3p), m["sig_i"])
        t3a = t3p + lp(m["sig_i"])
        fin_ok = hmac.compare_digest(_fin(master, "I", sha3_512(t3a)), m["fin_i"])
        if not (sig_ok and fin_ok):
            raise HydraError("initiator authentication failed")
        self.state = "done"
        return _session("R", master, sha3_512(t3a + lp(m["fin_i"])), self.id_i, self.pk_i)
