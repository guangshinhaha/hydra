# Hydra-v1 attack report

All numbers below come from real runs on 2026-12-09:

- `.venv/bin/python tools/attack.py` (exit code 0, "All checks passed"). The full output is in
  `results/attack-output.md`.
- `.venv/bin/python -m pytest -q`: **151 passed, 0 failed** in 54.29 s.

Platform: macOS 14.3 arm64, Python 3.14.8, liboqs 0.16.0, liboqs-python 0.16.0.2.

> **Timing is NOT a constant-time analysis.** The timings are wall-clock medians from
> `time.perf_counter`. They say nothing about secret-dependent timing, and the Python reference
> implementation is not side-channel safe (spec Section 11.1).

## 1. Layer ablation

Setup: one real handshake. The attacker gets the complete public transcript (M1, M2, M3 bytes) and
uses it to compute everything public: all ciphertexts and public keys, `TH2`, `TH2s` and `TH4`. It
is also handed the shared secret of each "fully broken" KEM. For each secret it does not have, it
tries values it can actually produce:

- all-zero and all-0xFF strings;
- slices of that KEM's ciphertext and public key;
- SHA3-256 of the ciphertext, of the public key, and of both together;
- the secrets it was given, reused;
- 300 random values.

Each guess goes through the real combiner and key schedule. The result is compared with the real
`K_comb`, both traffic secrets and `sid`. The guess is also tested against the `fin_R` in M2, which
works as an offline oracle.

Positive control: given all three secrets, the attacker's pipeline reproduces `K_comb`, both traffic
secrets, `sid` and a valid `fin_R` (**PASS**). This shows the pipeline is correct, so the zero hit
counts below mean something.

| Broken (given to attacker) | Unknown | Candidates tried | K_comb hit | traffic/sid hit | fin_R oracle hit | Result |
|---|---|---|---|---|---|---|
| ss_x | ss_mlkem, ss_mce | 700 | 0 | 0 | 0 | PASS |
| ss_mlkem | ss_x, ss_mce | 700 | 0 | 0 | 0 | PASS |
| ss_mce | ss_x, ss_mlkem | 700 | 0 | 0 | 0 | PASS |
| ss_x, ss_mlkem | ss_mce | 310 | 0 | 0 | 0 | PASS |
| ss_x, ss_mce | ss_mlkem | 310 | 0 | 0 | 0 | PASS |
| ss_mlkem, ss_mce | ss_x | 310 | 0 | 0 | 0 | PASS |

The test covers each single KEM broken and also each pair broken, which is stronger than one broken
KEM. With any one secret withheld, no candidate reproduced the session keys or passed the `fin_R`
check. This is a demonstration on concrete values, not a proof: it cannot rule out a cleverer
attacker. The spec's claim rests on the random-oracle argument (Section 2.3, Q1).

Single-input sensitivity on the real handshake values: flipping one bit in each of the 10 combiner
inputs changed `K_comb` in every case (**10/10 PASS**). The inputs are `ss_mlkem`, `ss_mce`, `ss_x`,
`ct_mlkem`, `ct_mce`, `ct_x`, `ek_i`, `pkh_mce`, `pk_x_i` and `suite_id`. `tests/test_combiner.py`
repeats this at the first and last byte of every input and adds two field swaps (11 tests, all pass).

## 2. Tamper matrix

There is one mutation per region: the frame type, the frame length, every field's length prefix and
value, both inner composite-signature components (prefix and body), truncation by 1 byte, extension
by 1 byte, and a dropped body. Records get the same treatment per region, plus replay, reorder, an
`ALERT` after M3, and end of stream without `Close`. **66 cases, 66 failed closed.**

| Message | Cases | Outcome |
|---|---|---|
| M1 | 25 | 21 rejected by R at M1. 4 were accepted by R but rejected by I at M2, because R's signature and `fin_R` cover R's view of the transcript: flips in `nonce_i`, `pk_x_i`, `ek_i` (the flipped byte still passed the modulus check) and `ct_mce` (McEliece implicit rejection gave a different `ss_mce`). Of the 21 rejected by R, 1 got `ALERT(0x02)`: the flipped `pkh_mce` value. Every other case got `ALERT(0x01)`. |
| M2 | 19 | All rejected by I with `ALERT(0x01)`. The pytest version also checks that I's ephemeral secrets were wiped and its state set to dead. |
| M3 | 13 | All rejected by R with `ALERT(0x01)`. The pytest version also checks that R's `master` was wiped and its state set to dead. |
| Records | 9 | Flipping the type, generation, ciphertext or tag was fatal at once. Increasing the length delivered nothing, and end of stream was then reported as `Truncation`. Replay, reorder and an `ALERT` after M3 were fatal. End of stream without `Close` gave `Truncation`. |

The same matrix is in the pytest suite (`tests/test_handshake.py`: 25 + 19 + 13 parametrized tamper
cases, plus replay of M1, M2 and M3, an M3 from another session, timeouts and alerts) and in
`tests/test_record.py` (17 tests).

## 3. Composite-signature attacks

| Case | Verified | Expected | Result |
|---|---|---|---|
| honest signature (control, must ACCEPT) | True | True | PASS |
| strip SLH-DSA (ML-DSA only) | False | False | PASS |
| strip ML-DSA (SLH-DSA only) | False | False | PASS |
| SLH-DSA replaced by zeros | False | False | PASS |
| components swapped | False | False | PASS |
| wrong key binding: ML-DSA key replaced | False | False | PASS |
| wrong key binding: SLH-DSA key replaced | False | False | PASS |
| signature under another party's key | False | False | PASS |
| wrong ctx (handshake I) | False | False | PASS |
| ML-DSA bit flip | False | False | PASS |
| SLH-DSA bit flip | False | False | PASS |
| trailing byte | False | False | PASS |
| ML-DSA signed with empty FIPS ctx | False | False | PASS |
| SLH-DSA signed with empty FIPS ctx | False | False | PASS |
| ML-DSA signed under SLH-DSA's ctx string | False | False | PASS |

The test suite also confirms that each component signature fails standalone verification with an
empty FIPS context and under the other algorithm's context. It also confirms that signing is
randomized in both components.

## 4. Sizes and timings

Sizes measured with `ID_I = "alice"` (a = 5) and `ID_R = "bob"` (b = 3):

| Item | Measured bytes | Spec formula | Match |
|---|---|---|---|
| M1 body | 2,187 | 2,179 + a + b = 2,187 | PASS |
| M1 on wire | 2,192 | 2,184 + a + b = 2,192 | PASS |
| M2 body | 36,111 | 36,111 | PASS |
| M2 on wire | 36,116 | 36,116 | PASS |
| M3 body | 34,467 | 34,467 | PASS |
| M3 on wire | 34,472 | 34,472 | PASS |
| Composite signature | 34,427 | 34,427 | PASS |
| Composite public key | 2,664 | 2,664 | PASS |
| MKC on wire | 1,079,671 | 1,079,668 + b | PASS |
| MKC_REQUEST on wire | 80 | 77 + b | PASS |
| Handshake total | 72,780 | about 72.8 KB | PASS |

**Finding:** none on sizes. Every measured size matches the spec exactly, and `SUITE_ID` is 107 bytes.

Timings (wall clock, not constant-time analysis):

| Operation | Runs | Median ms | Min ms | Max ms |
|---|---|---|---|---|
| X25519-KEM keygen | 200 | 0.05 | 0.05 | 0.11 |
| X25519-KEM encaps | 200 | 0.14 | 0.14 | 0.23 |
| X25519-KEM decaps | 200 | 0.09 | 0.09 | 0.11 |
| ML-KEM-1024 keygen | 200 | 0.04 | 0.04 | 0.11 |
| ML-KEM-1024 encaps (incl. ek check) | 200 | 0.16 | 0.16 | 0.38 |
| ML-KEM-1024 decaps | 200 | 0.05 | 0.05 | 0.10 |
| mceliece6688128 encaps | 50 | 0.19 | 0.17 | 0.42 |
| mceliece6688128 decaps | 50 | 127.50 | 127.28 | 171.05 |
| ML-DSA-87 sign | 50 | 0.20 | 0.17 | 0.49 |
| ML-DSA-87 verify | 50 | 0.14 | 0.14 | 0.15 |
| SLH-DSA-SHAKE-256s sign | 5 | 1312.10 | 1309.50 | 1317.98 |
| SLH-DSA-SHAKE-256s verify | 20 | 1.71 | 1.69 | 1.73 |
| Composite keygen | 5 | 102.09 | 101.95 | 102.37 |
| Composite sign | 5 | 1311.83 | 1310.72 | 1439.51 |
| Composite verify | 20 | 1.85 | 1.85 | 1.93 |
| mceliece6688128 keygen | 5 | 478.21 | 281.39 | 1101.93 |
| Full handshake M1..M3 (in-process, both sides) | 3 | 2764.43 | 2762.31 | 2779.98 |

Findings from the timings:

1. **McEliece decapsulation is far slower than the spec's estimate.** Section 10.2 says
   encapsulation and decapsulation are "roughly 10^5 cycles". Encapsulation matches (0.19 ms), but
   decapsulation took a median of 127.5 ms here, on the order of 10^8 cycles. A direct liboqs call
   with a reused object gave the same 127.8 ms, so this is not wrapper overhead. On arm64, liboqs
   builds only the portable implementation of mceliece6688128; the AVX2 build is x86-only. This adds
   to R's cost before I is authenticated (Section 8.7).
2. **SLH-DSA-SHAKE-256s signing dominates.** It took about 1.31 s per signature. Each handshake
   needs two, one per party, so a full in-process handshake took about 2.76 s. R pays about 1.31 s
   (signing) plus 0.13 s (McEliece decapsulation) before I is authenticated. This is concrete data
   for Q4 and Q11.
3. **McEliece key generation took 0.28 to 1.10 s** (median 0.48 s over 5 runs). The variance fits
   the retry-on-non-systematic behaviour described in Section 10.2. That section's "can take several
   seconds" was not reached on this machine.
