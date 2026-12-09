"""McEliece key certificates, initiator caching and rollback protection (spec Sections 5.5, 8.7, 10.2)."""

import json
import os
from dataclasses import dataclass

from . import encoding as E
from .encoding import SUITE_ID, HydraError, Reader, lp, u64
from .kem import McEliece
from .kmac import pkh
from .sig import CompositeKey, comp_sign, comp_verify

MKC_LABEL = b"Hydra-v1 mce-key-cert"
MAX_EPOCH_SECONDS = 24 * 3600
MAX_GRACE = 3600


def _tbs(id_r: bytes, pkh_sig_r: bytes, epoch: int, nb: int, na: int, pk_mce: bytes) -> bytes:
    return (lp(MKC_LABEL) + lp(SUITE_ID) + lp(id_r) + lp(pkh_sig_r)
            + u64(epoch) + u64(nb) + u64(na) + lp(pk_mce))


@dataclass
class ResponderMceKey:
    """R's semi-static McEliece key for one epoch, with its signed MKC body."""
    pk: bytes
    sk: bytes | None
    pkh_mce: bytes
    epoch: int
    not_before: int
    not_after: int
    mkc_body: bytes


def make_mkc(sig_key: CompositeKey, id_r: bytes, epoch: int, not_before: int, not_after: int,
             keypair: tuple[bytes, bytes] | None = None) -> ResponderMceKey:
    if not (0 < not_after - not_before <= MAX_EPOCH_SECONDS):
        raise ValueError("epoch must be > 0 and <= 24 hours")
    pk, sk = keypair or McEliece.keygen()
    if len(pk) != E.MCE_PK_LEN:
        raise ValueError("bad McEliece public key")
    tbs = _tbs(id_r, sig_key.pkh_sig, epoch, not_before, not_after, pk)
    body = lp(tbs) + lp(comp_sign(sig_key, "mce-key-cert", tbs))
    return ResponderMceKey(pk, sk, pkh("mceliece", pk), epoch, not_before, not_after, body)


class RollbackStore:
    """Highest accepted (epoch, pkh_mce) per (ID_R, pkh_sig_R). Durable if `path` is given.

    It is never cleared when a cached key is evicted (Section 10.2, rollback protection).
    """

    def __init__(self, path: str | None = None):
        self.path = path
        self._d: dict[str, list] = {}
        if path and os.path.exists(path):
            with open(path) as f:
                self._d = json.load(f)

    @staticmethod
    def _k(id_r: bytes, pkh_sig_r: bytes) -> str:
        return id_r.hex() + ":" + pkh_sig_r.hex()

    def get(self, id_r, pkh_sig_r):
        v = self._d.get(self._k(id_r, pkh_sig_r))
        return (v[0], bytes.fromhex(v[1])) if v else None

    def put(self, id_r, pkh_sig_r, epoch: int, pkh_mce: bytes) -> None:
        self._d[self._k(id_r, pkh_sig_r)] = [epoch, pkh_mce.hex()]
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self._d, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)


@dataclass
class CachedMce:
    id_r: bytes
    pkh_sig_r: bytes
    epoch: int
    not_after: int
    pk_mce: bytes
    pkh_mce: bytes


def verify_mkc(body: bytes, id_r: bytes, pinned_pk_r: bytes, now: int, store: RollbackStore) -> CachedMce:
    """Initiator-side MKC acceptance. Any failure raises HydraError; nothing is recorded on failure."""
    r = Reader(body)
    tbs = r.lp()
    sig = r.lp(exact=E.SIG_COMP_LEN)
    r.end()
    t = Reader(tbs)
    if t.lp() != MKC_LABEL or t.lp() != SUITE_ID:
        raise HydraError("mkc: label or suite mismatch")
    c_id, c_pkh = t.ident(), t.lp(exact=E.PKH_LEN)
    epoch, nb, na = t.u64(), t.u64(), t.u64()
    pk_mce = t.lp(exact=E.MCE_PK_LEN)
    t.end()
    pinned_pkh = pkh("composite-sig", pinned_pk_r)
    if c_id != id_r or c_pkh != pinned_pkh:
        raise HydraError("mkc: wrong responder")
    if not comp_verify(pinned_pk_r, "mce-key-cert", tbs, sig):
        raise HydraError("mkc: bad signature")
    if not (nb <= now < na) or na - nb > MAX_EPOCH_SECONDS:
        raise HydraError("mkc: outside validity window or window over 24 h")
    pkh_mce = pkh("mceliece", pk_mce)
    prev = store.get(id_r, c_pkh)
    if prev is not None:
        hi, hi_pkh = prev
        if not (epoch > hi or (epoch == hi and pkh_mce == hi_pkh)):
            raise HydraError("mkc: epoch rollback")
    if prev is None or epoch > prev[0]:
        store.put(id_r, c_pkh, epoch, pkh_mce)
    return CachedMce(id_r, c_pkh, epoch, na, pk_mce, pkh_mce)


def mkc_request(id_r: bytes, pkh_sig_r: bytes) -> bytes:
    return E.frame(E.MT_MKC_REQUEST, lp(id_r) + lp(pkh_sig_r))


class MkcRateLimiter:
    """Per-source request count and global byte budget per window (Section 8.7). Minimal by design."""

    def __init__(self, per_source: int = 2, global_bytes: int = 64 * 1024 * 1024, window: int = 3600):
        self.per_source, self.global_bytes, self.window = per_source, global_bytes, window
        self._start, self._src, self._bytes = None, {}, 0

    def allow(self, source: str, nbytes: int, now: int) -> bool:
        if self._start is None or now - self._start >= self.window:
            self._start, self._src, self._bytes = now, {}, 0
        if self._src.get(source, 0) >= self.per_source or self._bytes + nbytes > self.global_bytes:
            return False
        self._src[source] = self._src.get(source, 0) + 1
        self._bytes += nbytes
        return True
