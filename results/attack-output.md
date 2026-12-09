liboqs-python faulthandler is disabled
# Hydra-v1 attack harness output

Started 2026-12-09 20:06:12 +08

## 1. Layer ablation (attacker is handed broken KEM secrets + the full public transcript)

- Positive control, attacker given all 3 secrets: recomputes K_comb, both traffic secrets, sid and a valid fin_R: PASS

| Broken (given to attacker) | Unknown | Candidates tried | K_comb hit | traffic/sid hit | fin_R oracle hit | Result |
|---|---|---|---|---|---|---|
| ss_x | ss_mlkem, ss_mce | 700 | 0 | 0 | 0 | PASS |
| ss_mlkem | ss_x, ss_mce | 700 | 0 | 0 | 0 | PASS |
| ss_mce | ss_x, ss_mlkem | 700 | 0 | 0 | 0 | PASS |
| ss_x, ss_mlkem | ss_mce | 310 | 0 | 0 | 0 | PASS |
| ss_x, ss_mce | ss_mlkem | 310 | 0 | 0 | 0 | PASS |
| ss_mlkem, ss_mce | ss_x | 310 | 0 | 0 | 0 | PASS |

Interpretation: with any one secret withheld, none of the attacker-computable candidates reproduces K_comb, the traffic secrets, sid or a valid fin_R. This is a demonstration on concrete values, not a proof (spec Q1).

Single-input sensitivity on the real handshake values (1-bit flip of each combiner input):

| Input flipped | K_comb changed |
|---|---|
| ss_mlkem | PASS |
| ss_mce | PASS |
| ss_x | PASS |
| ct_mlkem | PASS |
| ct_mce | PASS |
| ct_x | PASS |
| ek_i | PASS |
| pkh_mce | PASS |
| pk_x_i | PASS |
| suite_id | PASS |

## 2. Tamper matrix (one mutation per region; every case must fail closed)

| Message | Mutation | Rejected by | Alert | Result |
|---|---|---|---|---|
| M1 | flip frame type | R at M1 | 1 | PASS |
| M1 | flip frame length | R at M1 | 1 | PASS |
| M1 | flip suite prefix | R at M1 | 1 | PASS |
| M1 | flip suite value | R at M1 | 1 | PASS |
| M1 | flip nonce_i prefix | R at M1 | 1 | PASS |
| M1 | flip nonce_i value | I at M2 | 1 | PASS |
| M1 | flip id_i prefix | R at M1 | 1 | PASS |
| M1 | flip id_i value | R at M1 | 1 | PASS |
| M1 | flip pkh_sig_i prefix | R at M1 | 1 | PASS |
| M1 | flip pkh_sig_i value | R at M1 | 1 | PASS |
| M1 | flip id_r prefix | R at M1 | 1 | PASS |
| M1 | flip id_r value | R at M1 | 1 | PASS |
| M1 | flip pkh_sig_r prefix | R at M1 | 1 | PASS |
| M1 | flip pkh_sig_r value | R at M1 | 1 | PASS |
| M1 | flip pk_x_i prefix | R at M1 | 1 | PASS |
| M1 | flip pk_x_i value | I at M2 | 1 | PASS |
| M1 | flip ek_i prefix | R at M1 | 1 | PASS |
| M1 | flip ek_i value | I at M2 | 1 | PASS |
| M1 | flip pkh_mce prefix | R at M1 | 1 | PASS |
| M1 | flip pkh_mce value | R at M1 | 2 | PASS |
| M1 | flip ct_mce prefix | R at M1 | 1 | PASS |
| M1 | flip ct_mce value | I at M2 | 1 | PASS |
| M1 | truncate 1 byte | R at M1 | 1 | PASS |
| M1 | extend 1 byte | R at M1 | 1 | PASS |
| M1 | drop body | R at M1 | 1 | PASS |
| M2 | flip frame type | I | 1 | PASS |
| M2 | flip frame length | I | 1 | PASS |
| M2 | flip nonce_r prefix | I | 1 | PASS |
| M2 | flip nonce_r value | I | 1 | PASS |
| M2 | flip ct_x prefix | I | 1 | PASS |
| M2 | flip ct_x value | I | 1 | PASS |
| M2 | flip ct_mlkem prefix | I | 1 | PASS |
| M2 | flip ct_mlkem value | I | 1 | PASS |
| M2 | flip sig_r prefix | I | 1 | PASS |
| M2 | flip sig_r value | I | 1 | PASS |
| M2 | flip sig_r ml-dsa prefix | I | 1 | PASS |
| M2 | flip sig_r ml-dsa body | I | 1 | PASS |
| M2 | flip sig_r slh-dsa prefix | I | 1 | PASS |
| M2 | flip sig_r slh-dsa body | I | 1 | PASS |
| M2 | flip fin_r prefix | I | 1 | PASS |
| M2 | flip fin_r value | I | 1 | PASS |
| M2 | truncate 1 byte | I | 1 | PASS |
| M2 | extend 1 byte | I | 1 | PASS |
| M2 | drop body | I | 1 | PASS |
| M3 | flip frame type | R | 1 | PASS |
| M3 | flip frame length | R | 1 | PASS |
| M3 | flip sig_i prefix | R | 1 | PASS |
| M3 | flip sig_i value | R | 1 | PASS |
| M3 | flip sig_i ml-dsa prefix | R | 1 | PASS |
| M3 | flip sig_i ml-dsa body | R | 1 | PASS |
| M3 | flip sig_i slh-dsa prefix | R | 1 | PASS |
| M3 | flip sig_i slh-dsa body | R | 1 | PASS |
| M3 | flip fin_i prefix | R | 1 | PASS |
| M3 | flip fin_i value | R | 1 | PASS |
| M3 | truncate 1 byte | R | 1 | PASS |
| M3 | extend 1 byte | R | 1 | PASS |
| M3 | drop body | R | 1 | PASS |
| record | flip type | receiver (HydraError) | n/a | PASS |
| record | flip generation | receiver (HydraError) | n/a | PASS |
| record | flip length | receiver (Truncation) | n/a | PASS |
| record | flip ciphertext | receiver (HydraError) | n/a | PASS |
| record | flip tag | receiver (HydraError) | n/a | PASS |
| record | replay | HydraError | n/a | PASS |
| record | reorder | HydraError | n/a | PASS |
| record | ALERT after M3 | HydraError | n/a | PASS |
| record | EOF without Close | Truncation | n/a | PASS |

Tamper cases run: 66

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

## 4. Sizes and timings

Identities: ID_I = b'alice' (a = 5), ID_R = b'bob' (b = 3).

| Item | Measured bytes | Spec formula | Match |
|---|---|---|---|
| M1 body | 2,187 | 2,187 | PASS |
| M1 on wire | 2,192 | 2,192 | PASS |
| M2 body | 36,111 | 36,111 | PASS |
| M2 on wire | 36,116 | 36,116 | PASS |
| M3 body | 34,467 | 34,467 | PASS |
| M3 on wire | 34,472 | 34,472 | PASS |
| Composite signature | 34,427 | 34,427 | PASS |
| Composite public key | 2,664 | 2,664 | PASS |
| MKC on wire | 1,079,671 | 1,079,671 | PASS |
| MKC_REQUEST on wire | 80 | 80 | PASS |
| Handshake total (M1+M2+M3) | 72,780 | 72,780 | PASS |

Platform: macOS-14.3-arm64-arm-64bit-Mach-O, arm64, Python 3.14.8, liboqs 0.16.0, liboqs-python 0.16.0.2.
Wall-clock medians via time.perf_counter. NOT a constant-time or side-channel analysis.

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

## Summary

All checks passed.
