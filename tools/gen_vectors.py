"""Generate tests/vectors/kat.json: deterministic consistency vectors for PKH, the combiner (TV7),
the key schedule (TV8), record nonces (TV14) and the R4 hedge (TV15).

Inputs come from the spec's test-only DRBG, SHAKE256(seed || u64(counter)). These are vectors
produced by this implementation (regression + cross-implementation material), not upstream KATs.
liboqs-python exposes no randomness hook, so full-handshake vectors (TV11) are not generated.
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hydra.combiner import combine  # noqa: E402
from hydra.encoding import lp, u32, u64  # noqa: E402
from hydra.kmac import kdf, pkh, raw_kmac  # noqa: E402
from hydra.rng import Hedge  # noqa: E402

SEED = bytes.fromhex("48796472612d7631207465737420766563746f7273")  # "Hydra-v1 test vectors"


class Drbg:
    def __init__(self, seed):
        self.seed, self.ctr = seed, 0

    def __call__(self, n):
        out = hashlib.shake_256(self.seed + u64(self.ctr)).digest(n)
        self.ctr += 1
        return out


def build():
    d = Drbg(SEED)
    inp = dict(ss_mlkem=d(32), ss_mce=d(32), ss_x=d(32), ct_mlkem=d(1568), ct_mce=d(208), ct_x=d(32),
               ek_i=d(1568), pk_x_i=d(32), pk_comp=d(2664), th2=d(64), th2s=d(64), th3s=d(64), th4=d(64),
               hedge_key=d(32), os_bytes=d(64))
    inp["pkh_mce"] = pkh("mceliece", d(1000))
    k_comb = combine(inp["ss_mlkem"], inp["ss_mce"], inp["ss_x"], inp["ct_mlkem"], inp["ct_mce"], inp["ct_x"],
                     inp["ek_i"], inp["pkh_mce"], inp["pk_x_i"])
    master = kdf(k_comb, "master", inp["th2"], 64)
    fk_r, fk_i = kdf(master, "finished key R", b"", 32), kdf(master, "finished key I", b"", 32)
    ts_i2r = kdf(master, "traffic I2R", inp["th4"], 32)
    iv = kdf(ts_i2r, "iv", b"", 12)
    exp = dict(
        pkh_composite=pkh("composite-sig", inp["pk_comp"]), k_comb=k_comb, master=master, fk_R=fk_r, fk_I=fk_i,
        fin_R=raw_kmac(fk_r, lp(inp["th2s"]), 256, "finished R"),
        fin_I=raw_kmac(fk_i, lp(inp["th3s"]), 256, "finished I"),
        ts_I2R_0=ts_i2r, ts_R2I_0=kdf(master, "traffic R2I", inp["th4"], 32),
        sid=kdf(master, "session id", inp["th4"], 32),
        key_I2R_0=kdf(ts_i2r, "key", b"", 32), iv_I2R_0=iv,
        ts_I2R_1=kdf(ts_i2r, "update", b"", 32),
        hedge_32=Hedge(inp["hedge_key"], os_rng=lambda n: inp["os_bytes"])(32, b"nonce_I"),
    )
    for seq in (0, 1, 2**32 - 1):
        exp[f"nonce_seq_{seq}"] = bytes(a ^ b for a, b in zip(iv, u32(0) + u64(seq)))
    return dict(suite="Hydra-v1", group="consistency", source="tools/gen_vectors.py, DRBG SHAKE256(seed||u64(ctr))",
                seed=SEED.hex(), input={k: v.hex() for k, v in inp.items()}, expected={k: v.hex() for k, v in exp.items()})


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "kat.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build(), indent=1) + "\n")
    print(f"wrote {out}")
