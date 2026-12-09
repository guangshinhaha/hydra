"""Randomness (spec Section 11.2).

R1/R2: OS CSPRNG only, short reads fatal. R4 (SHOULD): optional hedged derivation for the
randomness Hydra itself draws (nonces, X25519 scalars). liboqs-python 0.16 exposes no custom
randomness callback, so randomness inside liboqs (ML-KEM, McEliece, ML-DSA, SLH-DSA) is not
hedged. See IMPLEMENTATION-NOTES.md.
"""

import os
import threading

from .encoding import lp, u64
from .kmac import raw_kmac


def os_random(n: int) -> bytes:
    out = os.urandom(n)
    if len(out) != n:  # R2
        raise RuntimeError("short read from OS RNG")
    return out


class Hedge:
    """R4: r = KMAC256(hedge_key, lp(os_random(64)) || lp(u64(counter)) || lp(context), 8n, "Hydra-v1 raw hedge")."""

    def __init__(self, hedge_key: bytes, os_rng=os_random):
        if len(hedge_key) != 32:
            raise ValueError("hedge_key must be 32 bytes")
        self._key = hedge_key
        self._os = os_rng
        self._ctr = 0
        self._lock = threading.Lock()

    def __call__(self, n: int, context: bytes = b"") -> bytes:
        with self._lock:
            ctr = self._ctr
            self._ctr += 1
        x = lp(self._os(64)) + lp(u64(ctr)) + lp(context)
        return raw_kmac(self._key, x, 8 * n, "hedge")


def csprng(n: int, context: bytes = b"", hedge: Hedge | None = None) -> bytes:
    return hedge(n, context) if hedge is not None else os_random(n)
