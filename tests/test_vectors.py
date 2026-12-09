"""Known-answer / consistency vectors (TV3, TV7, TV8, TV14, TV15).

Each value is checked twice: against the frozen JSON, and against an independent, spec-literal
recomputation that uses pycryptodome's public KMAC256 and hashlib instead of hydra.kmac.
"""

import hashlib
import json
import struct
from pathlib import Path

from Crypto.Hash import KMAC256

from tools.gen_vectors import build

V = json.loads((Path(__file__).parent / "vectors" / "kat.json").read_text())
I = {k: bytes.fromhex(v) for k, v in V["input"].items()}
X = {k: bytes.fromhex(v) for k, v in V["expected"].items()}
SUITE = b"Hydra-v1:X25519+ML-KEM-1024+mceliece6688128:ML-DSA-87+SLH-DSA-SHAKE-256s:ChaCha20-Poly1305:KMAC256+SHA3-512"


def lp(x):
    return struct.pack(">I", len(x)) + x


def kmac(k, x, nbytes, s):
    return KMAC256.new(key=k, data=x, mac_len=nbytes, custom=s).digest()


def kdf(k, label, ctx, n):
    return kmac(k, lp(ctx), n, b"Hydra-v1 kdf " + label.encode())


def test_frozen_vectors_reproduce():
    assert build()["expected"] == V["expected"]


def test_pkh_independent():
    want = hashlib.sha3_512(lp(b"Hydra-v1 pk composite-sig") + lp(I["pk_comp"])).digest()
    assert want == X["pkh_composite"]


def test_combiner_and_key_schedule_independent():
    k = lp(I["ss_mlkem"]) + lp(I["ss_mce"]) + lp(I["ss_x"])
    x = (lp(SUITE) + lp(I["ct_mlkem"]) + lp(I["ct_mce"]) + lp(I["ct_x"]) + lp(I["ek_i"])
         + lp(I["pkh_mce"]) + lp(I["pk_x_i"]))
    assert len(k) == 108
    k_comb = kmac(k, x, 32, b"Hydra-v1 raw combiner")
    assert k_comb == X["k_comb"]
    master = kdf(k_comb, "master", I["th2"], 64)
    assert master == X["master"]
    fk_r, fk_i = kdf(master, "finished key R", b"", 32), kdf(master, "finished key I", b"", 32)
    assert kmac(fk_r, lp(I["th2s"]), 32, b"Hydra-v1 raw finished R") == X["fin_R"]
    assert kmac(fk_i, lp(I["th3s"]), 32, b"Hydra-v1 raw finished I") == X["fin_I"]
    ts = kdf(master, "traffic I2R", I["th4"], 32)
    assert ts == X["ts_I2R_0"]
    assert kdf(master, "traffic R2I", I["th4"], 32) == X["ts_R2I_0"]
    assert kdf(master, "session id", I["th4"], 32) == X["sid"]
    assert kdf(ts, "key", b"", 32) == X["key_I2R_0"]
    assert kdf(ts, "update", b"", 32) == X["ts_I2R_1"]
    iv = kdf(ts, "iv", b"", 12)
    assert iv == X["iv_I2R_0"]
    for seq in (0, 1, 2**32 - 1):
        assert bytes(a ^ b for a, b in zip(iv, b"\0\0\0\0" + seq.to_bytes(8, "big"))) == X[f"nonce_seq_{seq}"]


def test_hedge_independent():
    x = lp(I["os_bytes"]) + lp((0).to_bytes(8, "big")) + lp(b"nonce_I")
    assert kmac(I["hedge_key"], x, 32, b"Hydra-v1 raw hedge") == X["hedge_32"]
