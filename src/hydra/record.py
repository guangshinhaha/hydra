"""Record layer: ChaCha20-Poly1305, per-direction keys, implicit sequence numbers, KeyUpdate, Close (spec Section 9).

Any failure is fatal: the layer zeroizes (best effort) both directions and refuses all later use.
"""

import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .encoding import HydraError, u8, u32, u64
from .kmac import kdf

T_APP, T_KEYUPDATE, T_CLOSE = 0x17, 0x18, 0x15
RECORD_TYPES = {T_APP, T_KEYUPDATE, T_CLOSE}
MAX_PLAINTEXT = 1 << 14
TAG = 16
HEADER = 9
SEQ_LIMIT = 1 << 32  # seq must never reach this (9.2)
MAX_GENERATION = (1 << 32) - 2  # generations 0 .. 2^32-2, i.e. 2^32-1 of them (9.4)


class Truncation(HydraError):
    """End of stream without an authenticated Close (9.3). Never a clean close."""


class _Direction:
    def __init__(self, ts: bytes):
        self.g = 0
        self._set(ts)

    def _set(self, ts: bytes):
        self.ts = ts
        self.aead = ChaCha20Poly1305(kdf(ts, "key", b"", 32))
        self.iv = kdf(ts, "iv", b"", 12)
        self.seq = 0

    def nonce(self) -> bytes:
        return bytes(a ^ b for a, b in zip(self.iv, u32(0) + u64(self.seq)))

    def update(self):
        if self.g >= MAX_GENERATION:
            raise HydraError("key generations exhausted; re-handshake")
        nxt = kdf(self.ts, "update", b"", 32)
        self.g += 1
        self._set(nxt)  # old ts/key/iv dropped (best-effort zeroization)


class RecordLayer:
    def __init__(self, send_ts: bytes, recv_ts: bytes):
        self._tx, self._rx = _Direction(send_ts), _Direction(recv_ts)
        self._buf = b""
        self.dead = False
        self.sent_close = False
        self.peer_closed = False

    def _fatal(self, why: str):
        self.dead = True
        self._tx = self._rx = None
        self._buf = b""
        raise HydraError(why)

    def _check_alive(self):
        if self.dead:
            raise HydraError("connection is dead")

    def seal(self, rtype: int, plaintext: bytes = b"") -> bytes:
        self._check_alive()
        if self.sent_close:
            raise HydraError("already closed")
        if rtype == T_APP:
            if not 1 <= len(plaintext) <= MAX_PLAINTEXT:
                raise ValueError("application data must be 1..16384 bytes")
            if self._tx.seq >= SEQ_LIMIT - 1:  # keep the last seq for KeyUpdate/Close
                raise HydraError("key update required before more data")
        elif rtype in (T_KEYUPDATE, T_CLOSE):
            if plaintext:
                raise ValueError("KeyUpdate/Close carry no plaintext")
            if self._tx.seq >= SEQ_LIMIT:
                raise HydraError("sequence space exhausted")
        else:
            raise ValueError("unknown record type")
        d = self._tx
        header = u8(rtype) + u32(d.g) + u32(len(plaintext) + TAG)
        rec = header + d.aead.encrypt(d.nonce(), plaintext, header)
        d.seq += 1
        if rtype == T_KEYUPDATE:
            d.update()
        elif rtype == T_CLOSE:
            self.sent_close = True
        return rec

    def send(self, data: bytes) -> bytes:
        return self.seal(T_APP, data)

    def key_update(self) -> bytes:
        return self.seal(T_KEYUPDATE)

    def close(self) -> bytes:
        return self.seal(T_CLOSE)

    def feed(self, data: bytes) -> list[bytes]:
        """Consume stream bytes; return decrypted application payloads. Raises on any fatal error."""
        self._check_alive()
        self._buf += data
        out = []
        while len(self._buf) >= 1:
            rtype = self._buf[0]
            if rtype not in RECORD_TYPES:  # includes every handshake-framed message after M3
                self._fatal("non-record message after handshake")
            if self.peer_closed:
                self._fatal("data after Close")
            if len(self._buf) < HEADER:
                break
            g, clen = struct.unpack(">II", self._buf[1:HEADER])
            if not TAG <= clen <= MAX_PLAINTEXT + TAG:
                self._fatal("bad record length")
            if g != self._rx.g:
                self._fatal("generation mismatch")
            if len(self._buf) < HEADER + clen:
                break
            header, ct = self._buf[:HEADER], self._buf[HEADER:HEADER + clen]
            self._buf = self._buf[HEADER + clen:]
            d = self._rx
            if d.seq >= SEQ_LIMIT:
                self._fatal("sequence space exhausted")
            try:
                pt = d.aead.decrypt(d.nonce(), ct, header)
            except InvalidTag:
                self._fatal("record authentication failed")
            d.seq += 1
            if rtype == T_APP:
                if not pt:
                    self._fatal("empty application record")
                out.append(pt)
            elif pt:
                self._fatal("non-empty control record")
            elif rtype == T_KEYUPDATE:
                d.update()
            else:
                self.peer_closed = True
        return out

    def eof(self) -> None:
        """Call on end of stream. Clean only after an authenticated Close; otherwise Truncation."""
        if self.peer_closed and not self._buf:
            return
        self.dead = True
        raise Truncation("stream ended without authenticated Close")
