# Hydra-v1 Python reference implementation: notes

This is the reference implementation of `HYDRA-SPEC.md`, for research and teaching only. It is
**not side-channel safe** and must not protect real data (spec Section 11.1). Zeroization is best
effort: Python `bytes` are immutable and may be copied by the runtime.

## How to run

```sh
cd hydra
python3.14 -m venv .venv
.venv/bin/pip install cryptography liboqs-python==0.16.0.2 pycryptodome pytest

# Build liboqs 0.16.0 into .venv/oqs, with the four required algorithms explicitly enabled
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs .venv/src/liboqs
cmake -S .venv/src/liboqs -B .venv/src/liboqs/build -G Ninja -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_BUILD_TYPE=Release \
  -DOQS_ENABLE_KEM_ML_KEM=ON -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
  -DOQS_ENABLE_KEM_classic_mceliece_6688128=ON -DOQS_ENABLE_SIG_ML_DSA=ON \
  -DOQS_ENABLE_SIG_SLH_DSA=ON -DOQS_ENABLE_SIG_slh_dsa_pure_shake_256s=ON \
  -DCMAKE_INSTALL_PREFIX=$PWD/.venv/oqs
cmake --build .venv/src/liboqs/build --parallel 8 && cmake --build .venv/src/liboqs/build --target install
.venv/bin/pip install -e .

.venv/bin/python -m pytest -q          # full test suite (about 1 minute)
.venv/bin/python tools/attack.py       # attack harness and measurements (about 1 minute)
.venv/bin/python tools/gen_vectors.py  # regenerate tests/vectors/kat.json
```

`src/hydra/_oqs.py` points liboqs-python at `.venv/oqs` (unless `OQS_INSTALL_PATH` is already set),
so liboqs-python never downloads or builds into `~/_oqs`. No `sudo` or `brew install` was used.

## Environment actually used

- macOS 14.3 arm64, Python 3.14.8, cmake 4.4.4 and ninja from `/opt/homebrew/bin`.
- liboqs 0.16.0 (built from the release tag as above), liboqs-python 0.16.0.2, cryptography 51.0.1,
  pycryptodome 4.7.0, pytest 9.2.0.
- All four required algorithms are enabled in this build: `ML-KEM-1024` (FIPS203),
  `Classic-McEliece-6688128` (non-"f", SUPERCOP-20221025, i.e. round 4), `ML-DSA-87` (FIPS204) and
  `SLH_DSA_PURE_SHAKE_256S` (FIPS205). Both signature schemes report context-string support.
- At import, `_oqs.py` checks every Section 4.1 size and the FIPS version strings against the
  library and refuses to load on any mismatch (Section 4.1, fail closed per Section 11.1).

## Layout

| Path | Contents |
|---|---|
| `src/hydra/encoding.py` | `SUITE_ID`, sizes, `u8/u32/u64`, `lp`, strict `Reader`, framing, `HydraError` |
| `src/hydra/kmac.py` | SP 800-185 `left_encode`, `right_encode`, `encode_string`, `bytepad`, cSHAKE256, KMAC256; `KDF`, raw KMAC, SHA3-512, `PKH` |
| `src/hydra/rng.py` | OS CSPRNG (R1, R2) and the optional R4 hedge |
| `src/hydra/kem.py` | X25519-KEM (all-zero rejection), ML-KEM-1024 (FIPS 203 ek modulus check, dk hash check), mceliece6688128 (length checks) |
| `src/hydra/combiner.py` | The exact Section 6.4 combiner call |
| `src/hydra/sig.py` | Composite ML-DSA-87 + SLH-DSA-SHAKE-256s sign/verify |
| `src/hydra/mkc.py` | MKC issue/verify, durable rollback store, MKC rate limiter |
| `src/hydra/handshake.py` | Initiator / Responder state machines, transcript, key schedule |
| `src/hydra/record.py` | ChaCha20-Poly1305 record layer, KeyUpdate, Close, truncation |
| `tests/` | pytest suite, `tests/vectors/kat.json` |
| `tools/attack.py` | Attack harness and measurements; output in `results/attack-output.md` |
| `tools/gen_vectors.py` | Consistency-vector generator |

The implementation is message-level: functions take and return framed bytes. There is no socket or
transport layer; the caller sends `encoding.alert(e.alert)` when a `HydraError` is raised.

## Decisions where the spec was ambiguous, impossible or left a choice

1. **KMAC256 / cSHAKE256 source.** Python's `hashlib` has SHAKE256 but neither cSHAKE256 nor
   KMAC256, and no stdlib API exposes Keccak with cSHAKE's domain bits. The SP 800-185 framing
   (`left_encode`, `right_encode`, `encode_string`, `bytepad`, and the KMAC construction
   `cSHAKE256(bytepad(encode_string(K),136) || X || right_encode(L), L, "KMAC", S)`) is written in
   `kmac.py`. The cSHAKE256 sponge (Keccak[512] plus the `00` domain bits, with the N/S prefix)
   comes from pycryptodome's cSHAKE256 core via its internal `cSHAKE256._new(data, custom, function)`,
   the same entry point pycryptodome's own KMAC uses. I chose this over hand-writing Keccak-f[1600]
   (a hand-rolled primitive) and over taking KMAC whole from a library (spec Section 11.1 allows
   that, but the task asked for the framing to be implemented). The function is private API, so a
   pycryptodome upgrade could break it; the tests would catch that. Validation: NIST SP 800-185
   samples cSHAKE256 #3 and #4 and KMAC256 #4, #5 and #6 all pass, and a Hydra-shaped KMAC call
   (108-byte key, 2,304-byte input) matches OpenSSL 3's independent `openssl mac KMAC256`.
2. **Fixed sizes not listed in Section 4.1.** Section 5.1 says to reject fixed-size fields whose
   length differs from Section 4.1, but nonces (32), `pkh_*` (64) and Finished values (32) appear
   only in the Section 5.5 comments. The parser enforces the Section 5.5 sizes too.
3. **Last sequence number.** Section 9.2 says to update keys before `seq` reaches 2^32, but the
   KeyUpdate record itself consumes a sequence number. The sender refuses application data at
   `seq = 2^32 - 1` and reserves that last value for KeyUpdate or Close.
4. **Generation limit.** "Max key generations per direction 2^32 - 1" is read as generations
   0 to 2^32 - 2. A KeyUpdate past that raises an error, and the caller must re-handshake.
5. **Record plaintext rules.** The Section 9.3 table says application data is 1 to 16,384 bytes
   and KeyUpdate/Close are empty, but the receiver rules do not say what to do on a violation. Empty
   application records, non-empty control records, and any record after Close are all fatal.
6. **Increased record length.** If an attacker increases the header length, the receiver waits for
   bytes that never arrive. Nothing is delivered, and end of stream is reported as truncation (tested).
   A real transport also needs a read timeout; the spec does not mention one.
7. **First MKC.** Section 10.2's rollback rule does not say what happens with no recorded epoch.
   The first verified MKC is accepted and recorded. A failed MKC records nothing. The store is
   updated only when the epoch strictly increases.
8. **Order of R's checks.** Section 8.3 lists "check all lengths" as step 5, after the McEliece-key
   lookup in step 4. Section 11.3 I1 puts every length check before any cryptographic operation.
   All fixed lengths are checked during the strict parse in step 1, so both rules hold. Step order
   2, 3, 4 is kept, so an M1 from an unpinned initiator with an unknown `pkh_mce` gets `ALERT(0x01)`.
9. **Composite `ctx` values.** `comp_sign` refuses and `comp_verify` rejects any `ctx` outside the
   four values in Section 7.2.
10. **Signature randomness.** liboqs signs with its own `randombytes`, which in this build
    (`OQS_USE_OPENSSL=OFF`) is the OS RNG. The tests confirm that two signatures of the same message
    differ in both components, which is consistent with hedged ML-DSA and randomized SLH-DSA. The
    caller cannot supply `rnd` or `opt_rand` directly.
11. **R4 hedged randomness (SHOULD), partial.** `rng.Hedge` implements the Section 11.2 formula
    exactly and is used for nonces and X25519 scalars when a `Party` is given a `hedge`. It does not
    cover randomness inside liboqs. liboqs-python 0.16 exposes only `randombytes` and
    `randombytes_switch_algorithm`, with no custom-callback hook. This is the answer to Q6 for this
    binding: the R4 hedge cannot reach ML-KEM, McEliece, ML-DSA or SLH-DSA.
12. **ML-KEM encapsulation-key check.** This is done in Python before calling liboqs (FIPS 203
    Section 7.2 modulus check on all 1,024 coefficients). liboqs 0.16 also rejects such a key on its
    own, but the Python check makes the failure a uniform `HydraError`.
13. **X25519.** `cryptography` (OpenSSL) already raises on an all-zero output. The wrapper turns that
    into `HydraError` and also runs the spec's constant-time all-zero comparison. All 14 low-order
    encodings (7 values, with and without the high bit) are rejected as `pk_x` and as `ct_x`, and a
    set high bit is masked as RFC 7748 requires.
14. **Test-only secret hook.** `Initiator(..., secrets_sink=dict)` and
    `Responder.handle_m1(..., secrets_sink=dict)` copy the shared secrets and `K_comb` out, so tests
    and the layer-ablation attack can simulate a broken KEM. Section 11.3 I6 forbids logging secrets,
    and this hook is off by default. It must never be used outside tests.
15. **Timeouts.** R discards half-open state after 30 s, and I aborts if M2 arrives more than 30 s
    after M1. The clock can be injected for tests.
16. **Alerts.** Received alerts raise `PeerAlert` and only abort. The code does not send an alert in
    reply to an alert.
17. **MKC rate limiter.** `MkcRateLimiter` is a minimal fixed-window per-source counter plus a
    global byte budget. It meets the MUST in Section 8.7 in form, but it is not a production design.

## Not implemented or only partly done

- **Deterministic full-handshake vectors (TV11) and DRBG-driven TV12.** These cannot be produced,
  because liboqs-python has no randomness hook and no deterministic encapsulation or signing API.
  `tests/vectors/kat.json` covers TV3, TV7, TV8, TV14 and TV15 with DRBG-derived inputs. These are
  this implementation's own consistency vectors, not upstream KATs. Every value in them is also
  recomputed independently in `tests/test_vectors.py` using pycryptodome's public KMAC256 and hashlib.
- **Upstream component KATs (TV1)** for ML-KEM, ML-DSA, SLH-DSA, McEliece, X25519 and
  ChaCha20-Poly1305 are not re-run here; the code relies on liboqs and OpenSSL for those. The NIST
  KMAC and cSHAKE samples are re-run.
- **Per-source handshake rate limiting** (SHOULD) and the automatic KeyUpdate interval (SHOULD:
  every 2^24 records or 1 hour) are not implemented. `RecordLayer.key_update()` is manual.
- **AEAD key commitment** (Section 9.6) is conditional in v1 and not needed for the core protocol,
  so it is not implemented. The v2 Shamir layer (non-normative) is not implemented.
- **Constant time.** Not provided anywhere (A-IMPL does not hold), as the spec warns.

## Spec bugs and findings (HYDRA-SPEC.md is unchanged)

1. **McEliece decapsulation cost (Section 10.2).** The spec says encapsulation and decapsulation are
   "roughly 10^5 cycles". Encapsulation measured 0.19 ms, but decapsulation measured about 127.5 ms
   (median of 50) with liboqs 0.16 on arm64. On non-AVX2 platforms liboqs uses the portable "clean"
   code. 127 ms is on the order of 10^8 cycles, about 1,000 times the spec figure. This matters for
   Section 8.7 DoS: before I is authenticated, R spends about 127 ms on McEliece decapsulation plus
   about 1.31 s on SLH-DSA signing. The spec should say the figure is platform-dependent and that
   decapsulation must also be measured.
2. **Section 11.1 versus the task brief.** The spec suggests taking KMAC256 from pycryptodome. The
   brief asked for KMAC built from SHAKE256/cSHAKE256, but cSHAKE256 is not in `hashlib` either.
   This is resolved as in decision 1 above. It is not a spec error, but the spec's library guidance
   and the brief disagree.
3. **Editorial: Section 5.1 points only to Section 4.1 for fixed sizes**, which leaves out the
   nonce, `pkh` and Finished sizes (decision 2).
4. **Editorial: the Section 9.2 and 9.4 sequence and generation limits** have off-by-one ambiguity
   (decisions 3 and 4).
5. **Editorial: Section 11.2 R4 encodes the counter as `lp(u64(counter))`.** That length-prefixes a
   fixed-width integer, which differs from the raw-integer convention in Section 5.1. It is harmless
   (still injective) and was implemented literally.
6. **Editorial: the Section 8.3 R step order** puts length checks after the McEliece-key lookup,
   which conflicts on its face with I1 (decision 8).

All sizes in Sections 4.1, 7.2 and 8.4 (M1, M2, M3, MKC, MKC_REQUEST, composite key and signature)
match the measured values exactly. `SUITE_ID` is 107 bytes. No size discrepancy was found.
