"""Hydra-v1 constants, integer/length-prefixed encodings, strict parsing and framing (spec Sections 4.1, 5)."""

import struct

SUITE_ID = (
    b"Hydra-v1:X25519+ML-KEM-1024+mceliece6688128:"
    b"ML-DSA-87+SLH-DSA-SHAKE-256s:ChaCha20-Poly1305:KMAC256+SHA3-512"
)
assert len(SUITE_ID) == 107

# Fixed sizes (Section 4.1 plus the fixed fields of Section 5.5).
X25519_LEN = 32
MLKEM_EK_LEN = 1568
MLKEM_DK_LEN = 3168
MLKEM_CT_LEN = 1568
MCE_PK_LEN = 1044992
MCE_SK_LEN = 13932
MCE_CT_LEN = 208
SS_LEN = 32
MLDSA_PK_LEN, MLDSA_SK_LEN, MLDSA_SIG_LEN = 2592, 4896, 4627
SLH_PK_LEN, SLH_SK_LEN, SLH_SIG_LEN = 64, 128, 29792
PK_COMP_LEN = 4 + MLDSA_PK_LEN + 4 + SLH_PK_LEN  # 2,664
SIG_COMP_LEN = 4 + MLDSA_SIG_LEN + 4 + SLH_SIG_LEN  # 34,427
NONCE_LEN = 32
PKH_LEN = 64
FIN_LEN = 32

# Handshake message types (Section 5.4).
MT_INIT, MT_RESP, MT_FINISH = 0x01, 0x02, 0x03
MT_MKC_REQUEST, MT_MKC, MT_ALERT = 0x10, 0x11, 0x1F
HANDSHAKE_TYPES = {MT_INIT, MT_RESP, MT_FINISH, MT_MKC_REQUEST, MT_MKC, MT_ALERT}

ALERT_FAILURE, ALERT_UNKNOWN_MCE_KEY, ALERT_CLOSE = 0x01, 0x02, 0x03


class HydraError(Exception):
    """Any protocol failure. `alert` is the only externally visible detail (Section 11.3 I3)."""

    def __init__(self, msg="handshake failure", alert=ALERT_FAILURE):
        super().__init__(msg)
        self.alert = alert


def u8(n: int) -> bytes:
    return struct.pack(">B", n)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(x: bytes) -> bytes:
    if len(x) >= 1 << 32:
        raise HydraError("field too long")
    return u32(len(x)) + bytes(x)


class Reader:
    """Strict parser: every read is bounds-checked and `end()` rejects trailing bytes (Section 5.1)."""

    def __init__(self, data: bytes):
        self.d = memoryview(bytes(data))
        self.i = 0

    def _take(self, n: int) -> bytes:
        if n > len(self.d) - self.i:
            raise HydraError("truncated")
        out = bytes(self.d[self.i:self.i + n])
        self.i += n
        return out

    def u8(self) -> int:
        return self._take(1)[0]

    def u32(self) -> int:
        return struct.unpack(">I", self._take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self._take(8))[0]

    def lp(self, exact: int | None = None, lo: int | None = None, hi: int | None = None) -> bytes:
        n = self.u32()
        if n > len(self.d) - self.i:
            raise HydraError("length prefix exceeds remaining bytes")
        if exact is not None and n != exact:
            raise HydraError("wrong fixed length")
        if lo is not None and not (lo <= n <= hi):
            raise HydraError("length out of range")
        return self._take(n)

    def ident(self) -> bytes:
        return self.lp(lo=1, hi=255)

    def end(self) -> None:
        if self.i != len(self.d):
            raise HydraError("trailing bytes")


def frame(msg_type: int, body: bytes) -> bytes:
    return u8(msg_type) + u32(len(body)) + body


def unframe(msg: bytes) -> tuple[int, bytes]:
    """Parse exactly one handshake message. Unknown types and length mismatches are fatal."""
    r = Reader(msg)
    t = r.u8()
    if t not in HANDSHAKE_TYPES:
        raise HydraError("unknown message type")
    n = r.u32()
    body = r._take(n)
    r.end()
    return t, body


def alert(code: int) -> bytes:
    return frame(MT_ALERT, u8(code))
