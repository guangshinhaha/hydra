# Hydra

**A hybrid post-quantum key exchange and signature design, built only from vetted standards.**

> ⚠️ **Research and teaching artifact. Not for production.**
> Hydra has had two review passes and no formal proof. Its Python reference implementation is not constant-time and not side-channel safe, and it has had no human cryptographer review. Do not use it to protect real data. Use [ML-KEM + X25519 hybrids](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), AES-GCM or ChaCha20-Poly1305 instead.

---

## The problem in one minute

RSA, Diffie-Hellman and elliptic-curve crypto (ECDH, ECDSA, Ed25519) are safe today because two math problems are hard for ordinary computers:

- **Factoring** a huge number `N = p × q` (RSA)
- **Discrete logarithm** (Diffie-Hellman, elliptic curves)

In 1994 Peter Shor showed that a large enough **quantum computer** solves both in polynomial time. The key step is *period-finding*: it turns factoring into finding the repeat length of `aˣ mod N`, and a quantum Fourier transform finds that period through interference. Nobody has built a machine big enough yet (estimates for RSA-2048 are around a million noisy qubits), but encrypted traffic recorded today can be decrypted later ("harvest now, decrypt later").

**Symmetric crypto is mostly fine.** Grover's algorithm only halves a key's strength, so AES-256 and SHA-3 stay strong. The weak part is the **public-key** part, which is what Hydra replaces.

## The idea: don't bet on one hard problem

NIST standardized post-quantum schemes in 2024 (ML-KEM, ML-DSA, SLH-DSA). They are believed to be quantum-safe, but they're newer, and newer assumptions have a history of breaking (the SIKE scheme was a NIST round-4 candidate when a classical attack broke it in 2022, on an ordinary laptop).

Hydra's design rule: **make an attacker break several unrelated hard problems, not one.**

| Layer | Hydra uses | Based on |
|---|---|---|
| Key exchange 1 | X25519 | Elliptic-curve discrete log (broken by Shor, kept for classical safety) |
| Key exchange 2 | ML-KEM-1024 (FIPS 203) | Module lattices (LWE) |
| Key exchange 3 | Classic McEliece (mceliece6688128) | Error-correcting codes, studied since 1978 |
| Signatures | ML-DSA-87 (FIPS 204) **and** SLH-DSA-SHAKE-256s (FIPS 205), both must verify | Lattices, and hash functions only |
| Data encryption | ChaCha20-Poly1305 | Symmetric (Grover halves a 256-bit key to ~128-bit security) |
| Key derivation | KMAC256 / SHA-3 | Keccak |

```
        three independent assumptions
   ┌───────────┬────────────┬──────────────────┐
   │ X25519    │ ML-KEM-1024│ Classic McEliece │
   │ (curves)  │ (lattices) │ (codes)          │
   └─────┬─────┴──────┬─────┴────────┬─────────┘
         └────────────┼──────────────┘
                      ▼
        KMAC256( all 3 secrets ‖ every ciphertext
                 ‖ every public key ‖ suite label )
                      ▼
                session key  ──►  ChaCha20-Poly1305
```

The key point of the design is the **combiner**: one KMAC call over all three shared secrets *and* every ciphertext and public key, with an unambiguous encoding. Hashing only the secrets is known to be unsafe for generic combiners, so everything goes in.

## What Hydra claims, and what it doesn't

**Claimed (carefully scoped):**
- Session-key secrecy holds if **at least one** of the three shared secrets stays unpredictable, assuming the KDF, AEAD, random number generator and implementation are sound, in the random-oracle model.
- Forgery needs breaking **both** signature schemes (EUF-CMA only, not strong unforgeability).

**Explicitly not claimed:**
- "Unbreakable by any quantum computer." No computational scheme can honestly say that.
- Forward secrecy from McEliece. Its responder key is semi-static (rotated per epoch, ≤ 24 hours). If the other two layers fall *and* that key is stolen in its epoch, that epoch's sessions are lost.
- Quantum-ROM security. That is a conjecture, flagged in the spec.
- Protection from implementation bugs, side channels, bad randomness, or a compromised endpoint. These are the usual real-world attack routes, and they are cheaper than any math attack.
- Independence of the hash layer. KMAC, the transcript hash, SLH-DSA-SHAKE and the SHAKE inside ML-KEM and ML-DSA are all Keccak, so a Keccak break would hit several layers at once.

## The handshake (three messages)

```
Initiator (I)                                     Responder (R)
  ephemeral X25519 + ML-KEM keys,
  McEliece ciphertext to R's epoch key   ─ M1 ─►
                                                  ciphertexts for I's ephemeral keys,
                                         ◄─ M2 ─  composite signature over the transcript
  composite signature + key confirmation ─ M3 ─►
                    ═══ record layer (ChaCha20-Poly1305) ═══
```

- Mutual authentication with composite signatures over the full transcript (suite label, identities, all public keys, all ciphertexts).
- **No negotiation.** One fixed suite. A different suite means a different label, which kills downgrade attacks.
- Forward secrecy for the X25519 and ML-KEM parts comes from fresh ephemeral keys. Against a quantum adversary, only ML-KEM contributes it.
- Sizes: about 72.8 KB per handshake, plus a ~1.08 MB McEliece key fetched once per epoch. That is the price of the code-based layer.

Full details, encodings and byte layouts are in [`HYDRA-SPEC.md`](HYDRA-SPEC.md).

## Why not just X25519 + ML-KEM?

That is what Chrome, Cloudflare and Signal ship, and for almost everyone it is the right answer. The honest reason Hydra adds McEliece:

- X25519 is assumed broken by a quantum computer, so X25519 + ML-KEM is effectively **one** assumption (lattices) against a quantum attacker.
- McEliece is a second, independent assumption with 45+ years of study.
- The cost is a ~1 MB public key and a slow key generation. It suits servers with long-lived keys, not mobile handshakes.

## Review history

Hydra was designed with a staged, adversarial process:

1. **Design review.** The first design said "secure if any one holds". The review marked it *sound with changes* and listed 10 required fixes (ciphertext and public-key binding in the combiner, key-bound composite signatures, no negotiation, an explicit threat model and more).
2. **Spec.** Written to address all 10, with a traceability table.
3. **Attack review.** An independent adversarial pass found no critical break and no reflection, unknown-key-share, KCI, downgrade or replay attack. It *did* find overclaims: the "any one of three" wording ignored the stolen-McEliece-key case; the combiner is not a single KEM, so a cited theorem didn't apply; there was no truncation defence; the MKC fetch is a bandwidth amplifier. Those were fixed or scoped down, and every finding is listed in section 15 of the spec.

These reviews are model-assisted, not a substitute for a human cryptographer. **No formal proof exists.**

## Status and roadmap

- [x] Design and spec (`HYDRA-SPEC.md`)
- [x] Reference implementation in Python (`src/hydra/`, liboqs + `cryptography`): 151 tests pass
- [x] Attack report ([`ATTACK-REPORT.md`](ATTACK-REPORT.md)): 66 of 66 tamper cases fail closed, 15 of 15 signature cases correct, no key recovery when any one or two KEMs are broken
- [ ] Deterministic full-handshake vectors, upstream component known-answer tests, per-source rate limiting, key commitment (not done; see [`IMPLEMENTATION-NOTES.md`](IMPLEMENTATION-NOTES.md))
- [ ] Hedged randomness: liboqs-python has no randomness hook, so the spec's optional hedging can't reach the library
- [ ] Formal model of the handshake (Tamarin or ProVerif)
- [ ] Security proof of the combiner
- [ ] Human cryptographer review

Open questions (liboqs API coverage, 256s vs 256f signing speed, McEliece keygen cost) are in section 14 of the spec.

## Cost and denial of service

Measured on one Apple-silicon laptop (single run of `tools/attack.py`, not a benchmark suite, and not a constant-time analysis):

| Operation | Time |
|---|---|
| McEliece decapsulation | ~200 ms |
| McEliece keygen | ~0.5 s to ~5 s (heavy tail) |
| SLH-DSA-SHAKE-256s sign | ~2.1 s |
| Composite sign | ~2.1 s |
| Composite verify | ~3 ms |
| Full handshake (both sides, in one process) | ~5.9 s |

The responder spends McEliece decapsulation and a composite signature **before the initiator is authenticated**, so a flood of fake handshakes is cheap to send and expensive to absorb. Any real deployment would need per-source rate limiting and a cheap pre-authentication check. This is **not implemented** here and is listed in the spec's open questions.

## Sizes at a glance

| Item | Bytes |
|---|---|
| ML-KEM-1024 public key / ciphertext | 1,568 / 1,568 |
| Classic McEliece 6688128 public key / ciphertext | 1,044,992 / 208 |
| ML-DSA-87 public key / signature | 2,592 / 4,627 |
| SLH-DSA-SHAKE-256s public key / signature | 64 / 29,792 |
| Composite signature | 34,427 |
| Handshake (M1 + M2 + M3) | ~72.8 KB |

## FAQ

**Is RSA broken?** Not today. No one has factored a real 2048-bit key. It is expected to fall once a large fault-tolerant quantum computer exists, which most estimates put at 2030 or later.

**Can a GPU break it?** No. A GPU is classical. Simulating n qubits takes 2ⁿ numbers of memory, so even a supercomputer tops out near 50 qubits.

**Can I patent this?** Probably not worthwhile: hybrid combiners and composite signatures are published prior art, and public disclosure (including this repo) can limit patent rights outside the US. Ask a patent attorney if it matters to you.

**Can I publish a paper on it?** You can post to [IACR ePrint](https://eprint.iacr.org) or arXiv (cs.CR). A peer-reviewed venue would need a formal proof, a protocol analysis or measurements, not just the composition.

## References

- NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA)
- Shor, *Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer* (1994)
- Gidney, *How to factor 2048-bit RSA integers with less than a million noisy qubits* (2025)
- Giacon, Heuer, Poettering, *KEM Combiners* (2018); Bindel et al., *Hybrid key encapsulation mechanisms and authenticated key exchange* (2019)
- X-Wing hybrid KEM (IETF draft); RFC 7748 (X25519); RFC 9180 (HPKE)
- Classic McEliece submission to NIST PQC

## License

- Code (`src/`, `tests/`, `tools/`): [MIT](LICENSE)
- Specification and documentation: [CC BY 4.0](LICENSE-SPEC.md)

Both come with no warranty. Do not use this to protect real data.
