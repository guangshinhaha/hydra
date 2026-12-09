"""Hydra-v1 attack and measurement harness.

  1. Layer ablation: give the attacker one (or two) KEM shared secrets plus the full public
     transcript, and check the session keys stay out of reach; show every combiner input matters.
  2. Tamper matrix over M1/M2/M3 and records.
  3. Composite-signature attacks (strip, swap, wrong key binding, ...).
  4. Sizes vs the spec, and wall-clock timings.

Timings are plain wall-clock medians. They are NOT a constant-time or side-channel analysis.
Run: .venv/bin/python tools/attack.py  (prints a report; exit code 1 if any check fails)
"""

import copy
import hashlib
import os
import platform
import statistics
import sys
import time
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from hydra import encoding as E  # noqa: E402
from hydra._oqs import SIG_MLDSA, SIG_SLH, oqs  # noqa: E402
from hydra.combiner import combine  # noqa: E402
from hydra.encoding import HydraError, lp, u8  # noqa: E402
from hydra.handshake import _fin, parse_m1, parse_m2, parse_m3, t0  # noqa: E402
from hydra.kem import MLKEM, McEliece, X25519KEM  # noqa: E402
from hydra.kmac import kdf, sha3_512  # noqa: E402
from hydra.record import RecordLayer  # noqa: E402
from hydra.sig import CTX_MLDSA, CTX_SLH, CompositeKey, _m_prime, comp_keygen, comp_sign, comp_verify  # noqa: E402
from hydra.sig import parse_pk_comp, parse_sig  # noqa: E402
from hydra.mkc import make_mkc, mkc_request  # noqa: E402
from tests.conftest import T0, World  # noqa: E402
from tests.test_handshake import M1_FIELDS, M2_FIELDS, M3_FIELDS, mutations  # noqa: E402

FAILS = []


def check(cond: bool, what: str) -> str:
    if not cond:
        FAILS.append(what)
    return "PASS" if cond else "FAIL"


def h(title):
    print(f"\n## {title}\n")


# ---------------------------------------------------------------- 1. layer ablation

def public_view(m1, m2, m3):
    """Everything a passive network attacker sees, and what it can compute from it."""
    b1, b2, b3 = E.unframe(m1)[1], E.unframe(m2)[1], E.unframe(m3)[1]
    p1, p2, p3 = parse_m1(b1), parse_m2(b2), parse_m3(b3)
    t2a = t0() + u8(E.MT_INIT) + lp(b1) + u8(E.MT_RESP) + lp(p2["core"])
    t2b = t2a + lp(p2["sig_r"])
    t3 = t2b + lp(p2["fin_r"]) + u8(E.MT_FINISH) + lp(p3["sig_i"]) + lp(p3["fin_i"])
    return dict(m1=p1, m2=p2, th2=sha3_512(t2a), th2s=sha3_512(t2b), th4=sha3_512(t3))


def attacker_keys(v, ss):
    """Attacker's full key schedule from a guess of the three shared secrets."""
    k = combine(ss["ss_mlkem"], ss["ss_mce"], ss["ss_x"], v["m2"]["ct_mlkem"], v["m1"]["ct_mce"], v["m2"]["ct_x"],
                v["m1"]["ek_i"], v["m1"]["pkh_mce"], v["m1"]["pk_x_i"])
    master = kdf(k, "master", v["th2"], 64)
    return dict(k_comb=k, ts_i2r=kdf(master, "traffic I2R", v["th4"], 32),
                ts_r2i=kdf(master, "traffic R2I", v["th4"], 32), sid=kdf(master, "session id", v["th4"], 32),
                fin_ok=_fin(master, "R", v["th2s"]) == v["m2"]["fin_r"])


def guesses_for(name, v, known, n_random):
    """Values an attacker can produce for a secret it does NOT have."""
    ct = {"ss_x": v["m2"]["ct_x"], "ss_mlkem": v["m2"]["ct_mlkem"], "ss_mce": v["m1"]["ct_mce"]}[name]
    pk = {"ss_x": v["m1"]["pk_x_i"], "ss_mlkem": v["m1"]["ek_i"], "ss_mce": v["m1"]["pkh_mce"]}[name]
    g = [bytes(32), b"\xff" * 32, ct[:32], ct[-32:], pk[:32], hashlib.sha3_256(ct).digest(),
         hashlib.sha3_256(pk).digest(), hashlib.sha3_256(ct + pk).digest()] + list(known.values())
    return g + [os.urandom(32) for _ in range(n_random)]


def layer_ablation(world):
    h("1. Layer ablation (attacker is handed broken KEM secrets + the full public transcript)")
    sink = {}
    ini = world.initiator(secrets_sink=sink)
    m1 = ini.start()
    m2, hs = world.resp.handle_m1(m1)
    m3, s_i = ini.handle_m2(m2)
    s_r = hs.handle_m3(m3)
    real = dict(k_comb=sink["k_comb"], ts_i2r=s_i.records._tx.ts, ts_r2i=s_r.records._tx.ts, sid=s_i.sid)
    v = public_view(m1, m2, m3)
    ss_all = {k: sink[k] for k in ("ss_x", "ss_mlkem", "ss_mce")}

    ctl = attacker_keys(v, ss_all)
    ok = all(ctl[k] == real[k] for k in real) and ctl["fin_ok"]
    print(f"- Positive control, attacker given all 3 secrets: recomputes K_comb, both traffic secrets, sid "
          f"and a valid fin_R: {check(ok, 'ablation positive control')}")

    n_random = 300
    print(f"\n| Broken (given to attacker) | Unknown | Candidates tried | K_comb hit | traffic/sid hit | "
          f"fin_R oracle hit | Result |\n|---|---|---|---|---|---|---|")
    names = list(ss_all)
    for r in (1, 2):
        for broken in combinations(names, r):
            known = {k: ss_all[k] for k in broken}
            unknown = [k for k in names if k not in broken]
            cand_lists = [guesses_for(u, v, known, n_random) for u in unknown]
            tried = hit_k = hit_t = hit_f = 0
            if len(unknown) == 1:
                combos = [(c,) for c in cand_lists[0]]
            else:  # two unknowns: structured guesses crossed, plus independent random pairs
                combos = [(a, b) for a in cand_lists[0][:20] for b in cand_lists[1][:20]]
                combos += [(os.urandom(32), os.urandom(32)) for _ in range(n_random)]
            for combo in combos:
                guess = dict(known, **dict(zip(unknown, combo)))
                if all(guess[u] == ss_all[u] for u in unknown):
                    continue  # never hand the attacker the true value by accident
                a = attacker_keys(v, guess)
                tried += 1
                hit_k += a["k_comb"] == real["k_comb"]
                hit_t += a["ts_i2r"] in (real["ts_i2r"], real["ts_r2i"]) or a["sid"] == real["sid"]
                hit_f += a["fin_ok"]
            res = check(hit_k == hit_t == hit_f == 0, f"ablation {broken}")
            print(f"| {', '.join(broken)} | {', '.join(unknown)} | {tried} | {hit_k} | {hit_t} | {hit_f} | {res} |")
    print("\nInterpretation: with any one secret withheld, none of the attacker-computable candidates "
          "reproduces K_comb, the traffic secrets, sid or a valid fin_R. This is a demonstration "
          "on concrete values, not a proof (spec Q1).")

    print("\nSingle-input sensitivity on the real handshake values (1-bit flip of each combiner input):\n")
    base = dict(ss_mlkem=sink["ss_mlkem"], ss_mce=sink["ss_mce"], ss_x=sink["ss_x"], ct_mlkem=v["m2"]["ct_mlkem"],
                ct_mce=v["m1"]["ct_mce"], ct_x=v["m2"]["ct_x"], ek_i=v["m1"]["ek_i"], pkh_mce=v["m1"]["pkh_mce"],
                pk_x_i=v["m1"]["pk_x_i"], suite_id=E.SUITE_ID)
    ref = combine(**base)
    print("| Input flipped | K_comb changed |\n|---|---|")
    for f in base:
        m = dict(base)
        m[f] = bytes([m[f][0] ^ 1]) + m[f][1:]
        print(f"| {f} | {check(combine(**m) != ref, f'sensitivity {f}')} |")


# ---------------------------------------------------------------- 2. tamper matrix

def tamper_matrix(world):
    h("2. Tamper matrix (one mutation per region; every case must fail closed)")
    ini0 = world.initiator()
    m1 = ini0.start()
    snap_i = copy.copy(ini0)
    m2, hs0 = world.resp.handle_m1(m1)
    snap_r = copy.copy(hs0)
    m3, s_i = ini0.handle_m2(m2)
    print("| Message | Mutation | Rejected by | Alert | Result |\n|---|---|---|---|---|")
    total = 0
    for label, x in mutations(m1, M1_FIELDS).items():
        ini = copy.copy(snap_i)
        try:
            m2x, _ = world.resp.handle_m1(x)
            try:
                ini.handle_m2(m2x)
                who, code = "nobody", None
            except HydraError as e:
                who, code = "I at M2", e.alert
        except HydraError as e:
            who, code = "R at M1", e.alert
        want = E.ALERT_UNKNOWN_MCE_KEY if label == "flip pkh_mce value" else E.ALERT_FAILURE
        total += 1
        print(f"| M1 | {label} | {who} | {code} | {check(who != 'nobody' and code == want, 'M1 ' + label)} |")
    for msg, names, run in ((m2, M2_FIELDS, lambda x: copy.copy(snap_i).handle_m2(x)),
                            (m3, M3_FIELDS, lambda x: copy.copy(snap_r).handle_m3(x))):
        tag = "M2" if msg is m2 else "M3"
        for label, x in mutations(msg, names).items():
            try:
                run(x)
                who, code = "nobody", None
            except HydraError as e:
                who, code = ("I" if tag == "M2" else "R"), e.alert
            total += 1
            print(f"| {tag} | {label} | {who} | {code} | {check(who != 'nobody' and code == 1, tag + ' ' + label)} |")
    regions = {"type": 0, "generation": 4, "length": 8, "ciphertext": 12, "tag": -1}
    for name, off in regions.items():
        tx, rx = RecordLayer(b"k" * 32, b"j" * 32), RecordLayer(b"j" * 32, b"k" * 32)
        rec = bytearray(tx.send(b"application data"))
        rec[off] ^= 1
        delivered = []
        try:
            delivered = rx.feed(bytes(rec))
            # A larger length makes the receiver wait for bytes that never come: nothing is
            # delivered, and end of stream must then be reported as truncation.
            rx.eof()
            who = "nobody"
        except HydraError as e:
            who = f"receiver ({type(e).__name__})"
        total += 1
        ok = who != "nobody" and rx.dead and not delivered
        print(f"| record | flip {name} | {who} | n/a | {check(ok, 'record ' + name)} |")
    for name, fn in (("replay", lambda t, r: (r.feed(a := t.send(b"x")), r.feed(a))),
                     ("reorder", lambda t, r: (t.send(b"x"), r.feed(t.send(b"y")))),
                     ("ALERT after M3", lambda t, r: r.feed(E.alert(3))),
                     ("EOF without Close", lambda t, r: (r.feed(t.send(b"x")), r.eof()))):
        tx, rx = RecordLayer(b"k" * 32, b"j" * 32), RecordLayer(b"j" * 32, b"k" * 32)
        try:
            fn(tx, rx)
            who = "nobody"
        except HydraError as e:
            who = type(e).__name__
        total += 1
        print(f"| record | {name} | {who} | n/a | {check(who != 'nobody', 'record ' + name)} |")
    print(f"\nTamper cases run: {total}")


# ---------------------------------------------------------------- 3. composite signature

def sig_attacks(keys):
    h("3. Composite-signature attacks")
    pk, key = keys["pk_r"], keys["k_r"]
    m = b"TH2 stand-in"
    sig = comp_sign(key, "handshake R", m)
    s1, s2 = parse_sig(sig)
    pk1, pk2 = parse_pk_comp(pk)
    o1, o2 = parse_pk_comp(keys["pk_i"])
    with oqs.Signature(SIG_MLDSA) as a, oqs.Signature(SIG_SLH) as b:  # attacker holds its own component keys
        apk1, apk2 = a.generate_keypair(), b.generate_keypair()
        akey = CompositeKey(a.export_secret_key(), b.export_secret_key(), lp(apk1) + lp(apk2))
        mp = _m_prime("handshake R", akey.pkh_sig, m)
        empty1, empty2 = a.sign(mp), b.sign(mp)
        cross1 = a.sign_with_ctx_str(mp, CTX_SLH)
    agood = comp_sign(akey, "handshake R", m)
    g1, g2 = parse_sig(agood)
    apk = akey.pk_comp
    cases = [
        ("honest signature (control, must ACCEPT)", pk, "handshake R", sig, True),
        ("strip SLH-DSA (ML-DSA only)", pk, "handshake R", lp(s1), False),
        ("strip ML-DSA (SLH-DSA only)", pk, "handshake R", lp(s2), False),
        ("SLH-DSA replaced by zeros", pk, "handshake R", lp(s1) + lp(bytes(len(s2))), False),
        ("components swapped", pk, "handshake R", lp(s2) + lp(s1), False),
        ("wrong key binding: ML-DSA key replaced", lp(o1) + lp(pk2), "handshake R", sig, False),
        ("wrong key binding: SLH-DSA key replaced", lp(pk1) + lp(o2), "handshake R", sig, False),
        ("signature under another party's key", keys["pk_i"], "handshake R", sig, False),
        ("wrong ctx (handshake I)", pk, "handshake I", sig, False),
        ("ML-DSA bit flip", pk, "handshake R", lp(bytes([s1[0] ^ 1]) + s1[1:]) + lp(s2), False),
        ("SLH-DSA bit flip", pk, "handshake R", lp(s1) + lp(s2[:-1] + bytes([s2[-1] ^ 1])), False),
        ("trailing byte", pk, "handshake R", sig + b"\0", False),
        ("ML-DSA signed with empty FIPS ctx", apk, "handshake R", lp(empty1) + lp(g2), False),
        ("SLH-DSA signed with empty FIPS ctx", apk, "handshake R", lp(g1) + lp(empty2), False),
        ("ML-DSA signed under SLH-DSA's ctx string", apk, "handshake R", lp(cross1) + lp(g2), False),
    ]
    print("| Case | Verified | Expected | Result |\n|---|---|---|---|")
    for name, p, ctx, s, want in cases:
        got = comp_verify(p, ctx, m, s)
        print(f"| {name} | {got} | {want} | {check(got == want, 'sig ' + name)} |")


# ---------------------------------------------------------------- 4. sizes and timing

def median_time(fn, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return statistics.median(ts), min(ts), max(ts)


def measurements(world, keys):
    h("4. Sizes and timings")
    r = world.run()
    a, b = len(world.I.id), len(world.R.id)
    sig = comp_sign(keys["k_r"], "handshake R", b"x")
    mkc_len = 5 + len(world.mce_key.mkc_body)
    rows = [("M1 body", len(r["m1"]) - 5, 2179 + a + b), ("M1 on wire", len(r["m1"]), 2184 + a + b),
            ("M2 body", len(r["m2"]) - 5, 36111), ("M2 on wire", len(r["m2"]), 36116),
            ("M3 body", len(r["m3"]) - 5, 34467), ("M3 on wire", len(r["m3"]), 34472),
            ("Composite signature", len(sig), 34427), ("Composite public key", len(keys["pk_r"]), 2664),
            ("MKC on wire", mkc_len, 1079668 + b), ("MKC_REQUEST on wire", len(mkc_request(world.R.id, keys["k_r"].pkh_sig)), 77 + b),
            ("Handshake total (M1+M2+M3)", len(r["m1"]) + len(r["m2"]) + len(r["m3"]), 2184 + a + b + 36116 + 34472)]
    print(f"Identities: ID_I = {world.I.id!r} (a = {a}), ID_R = {world.R.id!r} (b = {b}).\n")
    print("| Item | Measured bytes | Spec formula | Match |\n|---|---|---|---|")
    for name, got, want in rows:
        print(f"| {name} | {got:,} | {want:,} | {check(got == want, 'size ' + name)} |")

    print(f"\nPlatform: {platform.platform()}, {platform.machine()}, Python {platform.python_version()}, "
          f"liboqs {oqs.oqs_version()}, liboqs-python {oqs.oqs_python_version()}.")
    print("Wall-clock medians via time.perf_counter. NOT a constant-time or side-channel analysis.\n")
    pk_x, sk_x = X25519KEM.keygen()
    _, ct_x = X25519KEM.encaps(pk_x)
    ek, dk = MLKEM.keygen()
    _, ct_k = MLKEM.encaps(ek)
    pk_m, sk_m = world.mce_key.pk, world.mce_key.sk
    _, ct_m = McEliece.encaps(pk_m)
    sk1 = keys["k_r"]._sk_mldsa
    sk2 = keys["k_r"]._sk_slh
    pk1, pk2 = parse_pk_comp(keys["pk_r"])
    msg = b"m" * 64

    def comp_sign_one():
        comp_sign(keys["k_r"], "handshake R", msg)

    sig_c = comp_sign(keys["k_r"], "handshake R", msg)
    with oqs.Signature(SIG_MLDSA, secret_key=sk1) as s1, oqs.Signature(SIG_SLH, secret_key=sk2) as s2:
        sg1, sg2 = s1.sign_with_ctx_str(msg, CTX_MLDSA), s2.sign_with_ctx_str(msg, CTX_SLH)
        ops = [
            ("X25519-KEM keygen", X25519KEM.keygen, 200), ("X25519-KEM encaps", lambda: X25519KEM.encaps(pk_x), 200),
            ("X25519-KEM decaps", lambda: X25519KEM.decaps(sk_x, ct_x), 200),
            ("ML-KEM-1024 keygen", MLKEM.keygen, 200), ("ML-KEM-1024 encaps (incl. ek check)", lambda: MLKEM.encaps(ek), 200),
            ("ML-KEM-1024 decaps", lambda: MLKEM.decaps(dk, ct_k), 200),
            ("mceliece6688128 encaps", lambda: McEliece.encaps(pk_m), 50),
            ("mceliece6688128 decaps", lambda: McEliece.decaps(sk_m, ct_m), 50),
            ("ML-DSA-87 sign", lambda: s1.sign_with_ctx_str(msg, CTX_MLDSA), 50),
            ("ML-DSA-87 verify", lambda: s1.verify_with_ctx_str(msg, sg1, CTX_MLDSA, pk1), 50),
            ("SLH-DSA-SHAKE-256s sign", lambda: s2.sign_with_ctx_str(msg, CTX_SLH), 5),
            ("SLH-DSA-SHAKE-256s verify", lambda: s2.verify_with_ctx_str(msg, sg2, CTX_SLH, pk2), 20),
            ("Composite keygen", comp_keygen, 5), ("Composite sign", comp_sign_one, 5),
            ("Composite verify", lambda: comp_verify(keys["pk_r"], "handshake R", msg, sig_c), 20),
            ("mceliece6688128 keygen", McEliece.keygen, 5),
            ("Full handshake M1..M3 (in-process, both sides)", world.run, 3),
        ]
        print("| Operation | Runs | Median ms | Min ms | Max ms |\n|---|---|---|---|---|")
        for name, fn, n in ops:
            med, lo, hi = median_time(fn, n)
            print(f"| {name} | {n} | {med * 1e3:.2f} | {lo * 1e3:.2f} | {hi * 1e3:.2f} |")


def main():
    print("# Hydra-v1 attack harness output\n")
    print(f"Started {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    pk_i, k_i = comp_keygen()
    pk_r, k_r = comp_keygen()
    keys = dict(pk_i=pk_i, k_i=k_i, pk_r=pk_r, k_r=k_r)
    mce = make_mkc(k_r, b"bob", 1, T0 - 60, T0 + 6 * 3600)
    world = World(keys, mce)
    layer_ablation(world)
    tamper_matrix(world)
    sig_attacks(keys)
    measurements(world, keys)
    h("Summary")
    if FAILS:
        print(f"FAILED checks ({len(FAILS)}):")
        for f in FAILS:
            print(f"- {f}")
    else:
        print("All checks passed.")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
