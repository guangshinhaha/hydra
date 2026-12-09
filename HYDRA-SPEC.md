# Hydra v1: Hybrid Post-Quantum Authenticated Key Exchange, Signatures and Record Layer

**Status:** Draft specification, research and teaching artifact. **NOT FOR PRODUCTION USE.**
**Date:** 2026-12-09
**Suite:** `Hydra-v1` (single fixed cipher suite, no negotiation)

> **WARNING: read before using anything built from this document.**
>
> 1. The Python reference implementation is **not side-channel safe**. Python cannot guarantee constant-time execution or reliable zeroization of secrets (immutable `bytes`, garbage-collector copies, interpreter timing).
> 2. The reference implementation depends on **liboqs**. The Open Quantum Safe project states that liboqs is intended for prototyping and experimentation and does not recommend it for production use or for protecting sensitive data.
> 3. **One random-number-generator failure breaks all three KEMs at once.** The KEM layer gives redundancy against cryptanalysis of one primitive. It gives no redundancy against a bad RNG, because every ephemeral key and every encapsulation draws on the same RNG. See Section 11.2.
> 4. No security proof (pen-and-paper or machine-checked) has been produced for the composition. The claims in Section 2 are conjectures with stated reasoning.

---

## Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be read as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

Notation:

| Notation | Meaning |
|---|---|
| `a \|\| b` | Byte-string concatenation |
| `len(x)` | Length of byte string `x` in bytes |
| `u8(n)`, `u32(n)`, `u64(n)` | Unsigned big-endian integer encoded in 1, 4 or 8 bytes |
| `lp(x)` | Length-prefixed encoding: `u32(len(x)) \|\| x`. `len(x)` MUST be less than 2^32. |
| `ASCII("...")` | The ASCII bytes of the string, with no terminator |
| `SHA3-512(x)` | FIPS 202 SHA3-512 |
| `KMAC256(K, X, L, S)` | NIST SP 800-185 KMAC256 with key `K`, input `X`, output length `L` **bits**, customization string `S` |
| `""` | The empty byte string |
| `CSPRNG(n)` | `n` bytes from the RNG specified in Section 11.2 |

---

## 1. Overview and non-goals

### 1.1 What Hydra is

Hydra is a two-party protocol made of four parts:

1. **KEM layer.** Three KEMs, combined by one KDF call:
   - X25519 (RFC 7748), wrapped as a KEM in the style of DHKEM (RFC 9180) and X-Wing.
   - ML-KEM-1024 (FIPS 203).
   - Classic McEliece `mceliece6688128` (category 5).
2. **Composite signature.** ML-DSA-87 (FIPS 204) and SLH-DSA-SHAKE-256s (FIPS 205). Both components MUST verify.
3. **Handshake.** Three messages with mutual authentication. The ephemeral ML-KEM key gives per-session forward secrecy against classical and quantum adversaries. The ephemeral X25519 key gives per-session forward secrecy against a classical adversary only; against a quantum adversary X25519 gives no forward secrecy at all. The responder's McEliece key is semi-static, so McEliece gives forward secrecy only per epoch (at most 24 hours, Section 10.2).
4. **Record layer.** ChaCha20-Poly1305 (RFC 8439) with per-direction keys, implicit sequence-number nonces and key update.

All hashing and key derivation uses the SHA-3 family: KMAC256 for keyed derivation and SHA3-512 for transcript and public-key hashes.

### 1.2 Design goal

The goal is to keep session keys confidential and endpoints authenticated against an adversary that has, or will later have, a large fault-tolerant quantum computer. The design uses only vetted, standardized or standards-track primitives. The original contribution is the composition, the combiner and the protocol. There is no new mathematics.

### 1.3 Non-goals

Hydra v1 does **not** provide:

- New primitives, or any modification of the internals of the primitives used.
- Quantum key distribution.
- Production readiness, side-channel resistance in the reference implementation, or certification (FIPS 140-3 or otherwise).
- Cipher-suite negotiation or algorithm agility within a version. Section 5.2 covers how versions change.
- Identity hiding. Identities and public-key hashes travel in cleartext.
- Traffic-analysis resistance (length hiding or padding).
- 0-RTT or 0.5-RTT application data.
- A PKI. Peers' composite signature public keys are assumed to be pinned out of band (Section 3.3).
- Protection against denial of service beyond the basic guidance in Section 8.7.
- Operation over unreliable or reordering transports. Hydra assumes a reliable, in-order byte stream such as TCP.

---

## 2. Security claim and assumptions

### 2.1 Assumptions (all REQUIRED for every claim)

- **A-KDF (random oracle).** KMAC256 and SHA3-512 are modelled as independent random oracles. Domain separation comes from distinct customization strings and labels (Section 4.3). For the quantum claim, security in the quantum random oracle model (QROM) is an **explicit conjecture**: no QROM argument has been made (Q1).
  - *Standard-model alternative, stated explicitly and NOT proven:* KMAC256 behaves as a PRF when keyed by any **one** of the three length-prefixed segments of its key input, with the other two segments chosen by the adversary. This is a "split-key PRF", a three-input generalization of a dual-PRF. No published proof establishes this for KMAC. It is listed as an assumption, not a result. See Open Question Q2.
- **A-AEAD.** ChaCha20-Poly1305 is IND-CPA and INT-CTXT for the usage limits in Section 9.4. The 256-bit figure applies to the **key only**: key recovery costs about 2^256 classically and about 2^128 with Grover search. Integrity is bounded by Poly1305, not by the key length: a forgery attempt succeeds with probability about 2^-103 for a short record, and the bound grows linearly with length (about 8·⌈L/16⌉/2^106 for L bytes, roughly 2^-93 at the maximum record size). The fatal-on-failure rule (Section 9.3) allows one attempt per key.
- **A-KECCAK (common-mode dependency).** Keccak-f[1600] underlies KMAC256 (combiner, KDF, Finished MACs), SHA3-512 (transcript and public-key hashes), SLH-DSA-SHAKE-256s, and the SHAKE calls inside ML-KEM-1024 and ML-DSA-87. A structural break of Keccak would void A-KDF and could break ML-KEM and both composite-signature components at once, whatever the KEM and signature redundancy. Hydra assumes Keccak is sound. SLH-DSA-SHA2-256s would remove Keccak from one signature component (Q14).
- **A-RNG.** `CSPRNG` outputs are uniform, independent and secret from the adversary (Section 11.2).
- **A-IMPL.** The implementation is functionally correct and leaks no secret-dependent information through timing, power, faults or memory. **The Python reference implementation does not meet A-IMPL** (Section 11.1).
- **A-SIG.** At least one of ML-DSA-87 and SLH-DSA-SHAKE-256s is EUF-CMA. This assumption is used only for the authentication claims.
- **A-PIN.** Each party holds the correct composite signature public key of its intended peer.

### 2.2 Component assumptions

| Component | Security notion relied on | Hardness assumption | Quantum status |
|---|---|---|---|
| X25519-KEM (Section 6.2) | Unpredictability of `ss_x` given the transcript, in the ROM (the combiner hashes `ct_x` and `pk_x_I`) | Gap/strong Diffie-Hellman on Curve25519 | **Assumed broken** (Shor) |
| ML-KEM-1024 | IND-CCA2 (FO transform with implicit rejection) | Module-LWE | Believed secure, NIST category 5 |
| mceliece6688128 | IND-CCA2 (implicit rejection) | Decoding random binary Goppa codes / indistinguishability of Goppa codes | Believed secure, category 5 |
| ML-DSA-87 | EUF-CMA | Module-LWE / Module-SIS | Believed secure, category 5 |
| SLH-DSA-SHAKE-256s | EUF-CMA | Security properties of SHAKE256 only (hash-based) | Believed secure, category 5 |

### 2.3 Claims

The goal is **AKE key secrecy**, not IND-CCA of a KEM. The combiner of Section 6 is **not a KEM**: `ss_mce` is encapsulated by I to R's semi-static key, while `ss_mlkem` and `ss_x` are encapsulated by R to I's ephemeral keys. KEM-combiner theorems therefore do not apply to it directly.

**Claim C1: session-key secrecy against a classical adversary (conjecture, ROM).**
Assume A-KDF (in the ROM), A-AEAD, A-RNG, A-IMPL, A-KECCAK, A-SIG and A-PIN. In a Bellare-Rogaway-style AKE model, the Hydra session key (the traffic secrets of Section 8.5) is indistinguishable from random to an active network adversary under these conditions:

- **(a) Without corruption of `sk_mce`** (no theft before its scheduled deletion): provided **at least one** of `ss_x`, `ss_mlkem` and `ss_mce` is unpredictable to the adversary, that is, at least one of strong DH on Curve25519, IND-CCA2 of ML-KEM-1024 and IND-CCA2 of mceliece6688128 holds.
- **(b) With corruption of `sk_mce`** at any time before its deletion, including after the session ends: provided X25519 or ML-KEM-1024 holds, because only those keys were ephemeral.

*Rationale.* `K_comb` is the output of a random oracle whose input contains all three shared secrets, all three ciphertexts and every recipient public key (Section 6.4). If any one shared secret is unpredictable given the adversary's view, `K_comb` is indistinguishable from random in the ROM. Hashing the ciphertexts and public keys binds each shared secret to its recipient and defeats re-encapsulation and multi-target confusion. The KEM-combiner results of Giacon, Heuer and Poettering (PKC 2018) and the X-Wing analysis motivated this structure but are cited as design guidance only; they do not prove C1 (Q1).

**Claim C2: session-key secrecy against a quantum adversary (conjecture; QROM security is an explicit conjecture).**
Make the same assumptions, with A-SIG holding against quantum adversaries for real-time active attacks. Treat X25519 as broken: against a quantum adversary it contributes neither secrecy nor forward secrecy.

- **(a) Without corruption of `sk_mce`:** the session key stays secret provided **ML-KEM-1024 or mceliece6688128** holds against quantum adversaries. This covers harvest-now-decrypt-later and active quantum attackers.
- **(b) Forward secrecy against a quantum adversary rests on the ML-KEM-1024 ephemeral alone.** If `sk_mce` is stolen before its deletion, that epoch's sessions stay secret only if ML-KEM-1024 holds.
- **Stated plainly:** if X25519 and ML-KEM-1024 are both broken and `sk_mce` is stolen within its epoch (before deletion), **every session of that epoch is lost**, including sessions recorded earlier. C2 does **not** cover harvest-now-decrypt-later in that case. The 24-hour epoch cap (Section 10.2) bounds the loss to one epoch.
- The ROM argument for C1 is not claimed to carry over to the QROM.

**Claim C3: authentication.**
Assume A-SIG, A-PIN, A-KDF and A-IMPL hold. Then the composite signature is EUF-CMA (Section 7.5), and each party that completes the handshake has a matching session with the intended peer: mutual authentication with key confirmation.

**What is NOT claimed:**

- That the combiner is an IND-CCA KEM. It is not a KEM (see above).
- Security in the QROM. It is a conjecture only.
- Any secrecy for sessions of an epoch when X25519 and ML-KEM-1024 are both broken and `sk_mce` is compromised before its deletion.
- Any security if Keccak is structurally broken (A-KECCAK).
- SUF-CMA for the composite signature. Section 7.5 explains why.
- Any security if the RNG fails (A-RNG). That single point of failure breaks every KEM at once.
- Security of the Python reference implementation against side channels.
- Forward secrecy of the McEliece component *within* an epoch (Section 8.6).
- Any claim about the v2 Shamir layer beyond Section 10.5.

---

## 3. Threat model

### 3.1 Adversary capabilities (in scope)

- **Network control (Dolev-Yao).** The adversary can read, drop, delay, reorder, replay, inject and modify every message.
- **Quantum computation.** The adversary may have a cryptographically relevant quantum computer now or later. In particular it may record traffic today and decrypt it later.
- **Long-term key compromise.** The adversary may corrupt a party's long-term composite signing key, and the responder's McEliece secret key, at chosen times. It may do this after a session completes, which is the forward-secrecy setting, or before, which is the key-compromise-impersonation setting.
- **Session-key reveal.** The adversary may learn the session keys of sessions other than the target session.
- **Cryptanalytic break of a subset of primitives.** The adversary may completely break any two of the three KEMs, and any one of the two signature schemes.
- **Chosen messages.** The adversary may cause honest parties to start handshakes and send chosen application data.

### 3.2 Out of scope

- Side-channel, fault-injection and microarchitectural attacks against the reference implementation. These are explicitly *not* defended; see Section 11.1.
- A compromised endpoint: malware or memory disclosure of live secrets on a party during a session.
- RNG compromise. Its consequences are stated in Section 11.2, but it is not defended.
- Attacks on the out-of-band key-pinning process.
- Traffic analysis, identity privacy and metadata protection.
- Denial of service, beyond the basic mitigations in Section 8.7.
- Simultaneous break of ML-KEM-1024 **and** mceliece6688128 by a quantum adversary.
- Simultaneous break of ML-DSA-87 **and** SLH-DSA-SHAKE-256s.

### 3.3 Trust setup

Each party P has an identity string `ID_P` (opaque bytes, 1 to 255 bytes) and a composite signature key pair (Section 7). Each party MUST have a pinned mapping from its peer's `ID` to the peer's composite public key `pk_sig`, delivered and verified out of band. A party MUST abort if the peer's `ID` is not in its pinned set.

---

## 4. Primitives and parameters

### 4.1 Parameter table

All sizes are in bytes.

| Role | Primitive (standard) | Public key | Secret key | Ciphertext / signature | Shared secret | Notes |
|---|---|---|---|---|---|---|
| KEM 1 | X25519-KEM over X25519 (RFC 7748) | 32 | 32 | 32 (ephemeral public key) | 32 | Classical only |
| KEM 2 | ML-KEM-1024 (FIPS 203) | 1,568 | 3,168 (or 64-byte seed `d\|\|z`) | 1,568 | 32 | Category 5 |
| KEM 3 | Classic McEliece mceliece6688128 (round-4 spec; ISO standardization in progress) | 1,044,992 | 13,932 | 208 | 32 | Category 5 |
| Sig 1 | ML-DSA-87 (FIPS 204), pure mode | 2,592 | 4,896 (or 32-byte seed) | 4,627 | n/a | Category 5 |
| Sig 2 | SLH-DSA-SHAKE-256s (FIPS 205), pure mode | 64 | 128 | 29,792 | n/a | Category 5, hash-based |
| Composite sig | Section 7 | 2,664 (encoded) | implementation-defined | 34,427 (encoded) | n/a | Both must verify |
| AEAD | ChaCha20-Poly1305 (RFC 8439) | n/a | 32 (key) | +16 (tag) | n/a | 96-bit nonce |
| KDF / MAC | KMAC256 (NIST SP 800-185) | n/a | 32 bytes minimum | variable | n/a | |
| Hash | SHA3-512 (FIPS 202) | n/a | n/a | 64 | n/a | Transcript and public-key hashes |

Implementations MUST verify these constants against the version of each library they use. A mismatch is a fatal configuration error.

### 4.2 Parameter justifications

**Classic McEliece: mceliece6688128.** The three category-5 parameter sets are 6688128, 6960119 and 8192128.

- `6688128` has the same 208-byte ciphertext as `8192128`, with a public key about 23% smaller (1.04 MB against 1.36 MB). Its `n` = 6688, `mt` = 1664 and `k` = 5024 are all multiples of 8, so its encodings are byte-aligned. In `6960119`, `n` = 6960 = 8·870 is also byte-aligned; the misalignment is in `mt` = 1547 and `k` = 5413, which forces bit-level padding in its key and ciphertext encodings.
- `8192128` has a somewhat larger security margin. It was rejected here for transport and storage cost; Q3 revisits this.
- The non-"f" (systematic) key generation variant is selected. Both variants are specified. The "f" variant only speeds up key generation, which is rare in Hydra (Section 10.2), and the plain variant is the simpler, more widely implemented code path.
- Classic McEliece is not (as of this writing) a NIST FIPS. It is included because it has the longest cryptanalytic history of any post-quantum KEM (1978) and rests on a different assumption from ML-KEM. This is a deliberate trade-off (Q3).

**SLH-DSA-SHAKE-256s.**

- The SHAKE instantiation matches the SHA-3-only hash policy, so the whole suite depends on one hash family. This is a common-mode dependency, not a strength (A-KECCAK). SLH-DSA-SHA2-256s is the alternative that keeps one signature component independent of Keccak (Q14).
- The "s" (small) variant gives 29,792-byte signatures, against 49,856 bytes for "f". The cost is much slower signing (see Section 10.2). Hydra signs once per handshake per party, and bandwidth was judged the dominant cost for a teaching artifact.
- The latency and DoS trade-off is recorded in Q4.

**ML-DSA-87.** This is the only category-5 ML-DSA parameter set.

**AEAD: ChaCha20-Poly1305 (chosen over AES-256-GCM).**

- It is constant-time in straightforward software, with no dependence on AES-NI or carry-less-multiply hardware. GHASH table implementations are a known timing hazard.
- It has a 256-bit key, which is about 128-bit post-Grover. This figure covers key recovery only; forgery resistance is set by Poly1305, about 2^-103 per attempt for short records (A-AEAD).
- It is standardized in RFC 8439, and broad library support includes the Python `cryptography` package.
- AES-256-GCM would be equally acceptable on hardware with AES-NI and PCLMUL. Neither AEAD is key-committing (Section 9.6).

**KDF: KMAC256 (chosen over HKDF and over a bare SHA3 call).**

- It is a single Keccak-based primitive. HKDF would need HMAC-SHA3, which nests a sponge inside HMAC for no benefit, because SHA-3 is not vulnerable to length extension.
- It has a built-in, injectively encoded customization string `S`, used for domain separation on every call.
- It takes a native variable output length `L`, which is bound into the output, so different `L` values give unrelated outputs.
- It is a NIST-approved KDF and PRF (SP 800-185; usable under SP 800-108r1 and SP 800-56C).
- A single labelled SHA3 call, as in X-Wing, is adequate in the ROM. KMAC256 was preferred because it also offers a plausible standard-model PRF interpretation (A-KDF alternative) and gives one uniform `KDF()` function throughout.

**Hash for transcript and public keys: SHA3-512.** SHA3-512 gives 256-bit classical collision resistance, which matches the category-5 target with margin against quantum collision search. SHA3-256 would give 128-bit classical collision resistance, judged too tight for a category-5 design.

### 4.3 Key-derivation function

```
KDF(K, label, context, Lbytes) =
    KMAC256(K = K,
            X = lp(context),
            L = 8 * Lbytes,
            S = ASCII("Hydra-v1 kdf ") || ASCII(label))
```

`K` MUST be at least 32 bytes long.

KMAC256 calls made directly, not through `KDF()`, use `S = ASCII("Hydra-v1 raw ") || ASCII(name)`. The prefixes `Hydra-v1 kdf ` and `Hydra-v1 raw ` are reserved and differ before any label or name begins, so no KDF label can produce a raw-KMAC customization string, and the reverse.

| Kind | Values (each distinct within its kind) |
|---|---|
| `KDF` labels | `master`, `finished key R`, `finished key I`, `traffic I2R`, `traffic R2I`, `session id`, `key`, `iv`, `update`, `commit key` |
| Raw KMAC names | `combiner`, `finished R`, `finished I`, `commit`, `hedge` |

A new label or name MUST be added to this table and MUST NOT reuse an existing value of its kind.

---

## 5. Encodings and transcript

### 5.1 General encoding rules

- Every byte-string field in every hashed or signed structure is encoded with `lp()`, including fixed-size byte strings, so that parsing never depends on suite constants.
- Fixed-width integers are the exception and are encoded raw: the three `u64` fields in `MKC.tbs`, the `u8` message-type bytes in the transcript, the handshake framing header (`u8` type, `u32` length) and the 9-byte record header used as AEAD associated data. Each raw integer sits at a position whose width is fixed by the structure, so every encoding is still injective.
- Integers are big-endian.
- A receiver MUST reject any message in which:
  - a length prefix exceeds the remaining bytes;
  - bytes remain after the last field;
  - a fixed-size field has a length other than the one in Section 4.1.
- Identity strings: 1 to 255 bytes, compared byte-for-byte. No normalization is performed.

### 5.2 Suite identifier and versioning

```
SUITE_ID = ASCII("Hydra-v1:X25519+ML-KEM-1024+mceliece6688128:ML-DSA-87+SLH-DSA-SHAKE-256s:ChaCha20-Poly1305:KMAC256+SHA3-512")
```

`SUITE_ID` is 107 bytes; test vectors MUST check this.

- There is **no negotiation**. A party MUST abort if a received `SUITE_ID` is not byte-identical to its own.
- There is **no fallback** of any kind: not to another suite, a subset of KEMs, a single signature, or a previous version.
- A future version uses a new `SUITE_ID` and a new label prefix (for example `Hydra-v2 `). Every label, the transcript and the combiner include the version, so artifacts from different versions never collide.
- Version discovery, if needed, happens out of band. If Hydra ever runs on a port shared by several versions, the version MUST be selected before the handshake and also authenticated by its presence in `SUITE_ID` inside the transcript.

### 5.3 Public-key hashes

```
PKH(kind, pk) = SHA3-512( lp(ASCII("Hydra-v1 pk ") || ASCII(kind)) || lp(pk) )

pk_comp      = lp(pk_mldsa) || lp(pk_slh)                    # 2,664 bytes
pkh_sig_P    = PKH("composite-sig", pk_comp_P)               # 64 bytes
pkh_mce      = PKH("mceliece", pk_mce)                       # 64 bytes, computed once per McEliece key
```

`pkh_mce` is the pre-hash of the large McEliece key. It is computed once, when the key is generated (responder) or when its certificate is first verified (initiator), and cached together with the key.

### 5.4 Message framing

Each handshake message on the wire is framed as:

```
Message = u8(msg_type) || u32(len(body)) || body
```

| `msg_type` | Name | Direction |
|---|---|---|
| `0x01` | `INIT` (M1) | I to R |
| `0x02` | `RESP` (M2) | R to I |
| `0x03` | `FINISH` (M3) | I to R |
| `0x10` | `MKC_REQUEST` | I to R |
| `0x11` | `MKC` (McEliece key certificate) | R to I |
| `0x1F` | `ALERT` | either direction |

Any other type is a fatal error.

### 5.5 Message bodies

**M1, `INIT` (I to R):**

```
M1.body = lp(SUITE_ID)            # 107
       || lp(nonce_I)             # 32, CSPRNG
       || lp(ID_I)                # 1..255
       || lp(pkh_sig_I)           # 64
       || lp(ID_R)                # 1..255
       || lp(pkh_sig_R)           # 64
       || lp(pk_x_I)              # 32, ephemeral X25519 public key
       || lp(ek_I)                # 1,568, ephemeral ML-KEM-1024 encapsulation key
       || lp(pkh_mce)             # 64, identifies R's McEliece key the ciphertext targets
       || lp(ct_mce)              # 208, McEliece ciphertext to R's semi-static key
```

**M2, `RESP` (R to I):**

```
M2.core = lp(nonce_R)             # 32, CSPRNG
       || lp(ct_x)                # 32, X25519-KEM ciphertext (R's ephemeral X25519 public key)
       || lp(ct_mlkem)            # 1,568
M2.body = M2.core
       || lp(sig_R)               # 34,427, composite signature (Section 7)
       || lp(fin_R)               # 32
```

**M3, `FINISH` (I to R):**

```
M3.body = lp(sig_I)               # 34,427
       || lp(fin_I)               # 32
```

**McEliece key certificate (`MKC`, R to I):**

```
MKC.tbs = lp(ASCII("Hydra-v1 mce-key-cert"))
       || lp(SUITE_ID)
       || lp(ID_R)
       || lp(pkh_sig_R)
       || u64(epoch)
       || u64(not_before)         # Unix seconds
       || u64(not_after)          # Unix seconds
       || lp(pk_mce)              # 1,044,992
MKC.body = lp(MKC.tbs) || lp(sig_mkc)     # sig_mkc = CompSign(sk_sig_R, "mce-key-cert", MKC.tbs)
```

`MKC_REQUEST.body = lp(ID_R) || lp(pkh_sig_R)`.

**`ALERT`:** `ALERT.body = u8(code)`, where `0x01` = handshake failure (generic), `0x02` = unknown or expired McEliece key, and `0x03` = close.

- Alerts are unauthenticated. They MUST only cause an abort; they MUST NOT change any security decision.
- Code `0x02` is **never** followed by an `MKC`. R MUST NOT push an `MKC` after `ALERT(0x02)`. After receiving `ALERT(0x02)`, I obtains the current `MKC` with an explicit `MKC_REQUEST` (rate-limited, Section 8.7) or out of band, and verifies it independently.
- Alerts are valid only during the handshake. After M3, no handshake-framed message of any type, including `ALERT`, may be sent or accepted (Section 9.3); a connection is closed cleanly only by an authenticated `Close` record.
- Alert codes MUST NOT reveal which check failed beyond the categories above.

### 5.6 Transcript

The transcript `T` is a byte string built incrementally. Snapshot hashes are taken at fixed points.

```
T0  = lp(ASCII("Hydra-v1 transcript")) || lp(SUITE_ID)
T1  = T0  || u8(0x01) || lp(M1.body)
T2a = T1  || u8(0x02) || lp(M2.core)
TH2 = SHA3-512(T2a)                       # R signs this
T2b = T2a || lp(sig_R)
TH2s = SHA3-512(T2b)                      # R's Finished MAC covers this
T2  = T2b || lp(fin_R)
T3p = T2  || u8(0x03)
TH3 = SHA3-512(T3p)                       # I signs this
T3a = T3p || lp(sig_I)
TH3s = SHA3-512(T3a)                      # I's Finished MAC covers this
T3  = T3a || lp(fin_I)
TH4 = SHA3-512(T3)                        # traffic keys and session ID are derived from this
```

What the transcript covers:

- **Suite ID.** In `T0`, and again inside M1.
- **Both identities and both composite signature public keys.** `ID_I`, `ID_R`, `pkh_sig_I` and `pkh_sig_R`, all in M1.
- **All KEM public keys.** `pk_x_I` and `ek_I` in full, and `pk_mce` through `pkh_mce`.
- **All KEM ciphertexts.** `ct_mce` in M1; `ct_x` and `ct_mlkem` in M2.
- **Both nonces.**
- **Negotiation messages.** None exist. The fixed `SUITE_ID` is the only algorithm statement, and it is hashed.
- **Signatures and Finished MACs.** Each is included as it is produced.

`MKC_REQUEST`, `MKC` and `ALERT` are **not** part of the transcript. The `MKC` is self-authenticating, and its key is bound through `pkh_mce`.

---

## 6. KEM combiner

### 6.1 Component KEM interfaces

Each component provides `KeyGen() -> (pk, sk)`, `Encaps(pk) -> (ss, ct)` and `Decaps(sk, ct) -> ss`. Every `ss` is 32 bytes.

### 6.2 X25519 wrapped as a KEM (X25519-KEM)

This follows the DHKEM pattern of RFC 9180. As in X-Wing, the raw DH output is used directly, and the KEM binding (to `ct_x` and `pk_x`) is provided by the combiner, which hashes both (Section 6.4). X25519-KEM MUST NOT be used outside the combiner.

```
X25519KEM.KeyGen():
    sk = CSPRNG(32)
    pk = X25519(sk, 9)                       # RFC 7748 base point u = 9
    return (pk, sk)

X25519KEM.Encaps(pk_x):
    check len(pk_x) == 32, else abort
    (ct_x, esk) = X25519KEM.KeyGen()         # ct_x is the ephemeral public key
    ss_x = X25519(esk, pk_x)
    if ss_x == 32 zero bytes (constant-time compare): abort      # low-order / non-contributory input
    zeroize(esk)
    return (ss_x, ct_x)

X25519KEM.Decaps(sk_x, ct_x):
    check len(ct_x) == 32, else abort
    ss_x = X25519(sk_x, ct_x)
    if ss_x == 32 zero bytes (constant-time compare): abort
    return ss_x
```

Validity rules:

- Public keys and ciphertexts are decoded per RFC 7748: the most significant bit of the final byte is masked on input.
- The all-zero check is REQUIRED. It rejects every low-order point and so guarantees contributory behaviour.
- Implementations MAY additionally reject the known low-order u-coordinates before scalar multiplication.

### 6.3 Validity checks for the other components

**ML-KEM-1024 (FIPS 203):**

- `ek` MUST be exactly 1,568 bytes, and it MUST pass the FIPS 203 encapsulation-key check (Section 7.2): re-encoding the decoded coefficients mod q reproduces `ek`. The encapsulator (R) performs this check.
- `ct` MUST be exactly 1,568 bytes. The decapsulator checks this.
- `dk` MUST pass the FIPS 203 decapsulation-key hash check (Section 7.3) whenever it is loaded from storage. Hydra keys are ephemeral, so this applies only to test harnesses.
- Decapsulation uses implicit rejection and never returns an error. A tampered ciphertext produces a pseudorandom `ss` and is caught at the Finished check (Section 8). Implementations MUST NOT add an explicit decapsulation-failure signal.

**mceliece6688128:**

- `pk_mce` MUST be exactly 1,044,992 bytes. The initiator MUST check that `PKH("mceliece", pk_mce)` equals the `pkh_mce` it places in M1, and that the key came from a verified, unexpired `MKC` (Section 10.2).
- Public-key well-formedness cannot be checked efficiently in general. Trust in `pk_mce` comes from the composite signature on the `MKC`.
- `ct_mce` MUST be exactly 208 bytes.
- Decapsulation uses implicit rejection. No explicit failure signal may be added.

**Composite signature:** see Section 7.4.

### 6.4 Combiner (exact call)

All three encapsulations and decapsulations produce `ss_mlkem`, `ss_mce` and `ss_x`. Both parties then compute:

```
K_comb = KMAC256(
    K = lp(ss_mlkem) || lp(ss_mce) || lp(ss_x),                   # 3 x (4 + 32) = 108 bytes
    X = lp(SUITE_ID)
     || lp(ct_mlkem)       # 1,568
     || lp(ct_mce)         # 208
     || lp(ct_x)           # 32
     || lp(ek_I)           # 1,568   ML-KEM encapsulation key (recipient I), in full
     || lp(pkh_mce)        # 64      McEliece public key (recipient R), pre-hashed once
     || lp(pk_x_I),        # 32      X25519 public key (recipient I), in full
    L = 256,
    S = ASCII("Hydra-v1 raw combiner"))
```

`K_comb` is 32 bytes.

**Rules:**

- The combiner MUST include every ciphertext and every recipient public key as shown. Removing any input voids Claim C1.
- Fields MUST appear in exactly this order with these encodings.
- `ek_I` and `pk_x_I` are included in full because they are small. Only the McEliece key is pre-hashed.
- After computing `K_comb`, each party MUST zeroize `ss_mlkem`, `ss_mce` and `ss_x`.

### 6.5 Key schedule

```
master   = KDF(K_comb, "master", TH2, 64)
fk_R     = KDF(master, "finished key R", "", 32)
fk_I     = KDF(master, "finished key I", "", 32)
fin_R    = KMAC256(fk_R, lp(TH2s), 256, ASCII("Hydra-v1 raw finished R"))
fin_I    = KMAC256(fk_I, lp(TH3s), 256, ASCII("Hydra-v1 raw finished I"))
ts_I2R_0 = KDF(master, "traffic I2R", TH4, 32)
ts_R2I_0 = KDF(master, "traffic R2I", TH4, 32)
sid      = KDF(master, "session id",  TH4, 32)     # public session identifier, safe to log
```

`master` is therefore bound to both `K_comb`, which binds all keys and ciphertexts, and `TH2`, which binds identities, nonces and every M1 and M2 field.

After deriving the traffic secrets and `sid`, each party MUST zeroize `K_comb`, `master`, `fk_R` and `fk_I`. Finished values MUST be compared in constant time (for example with `hmac.compare_digest`).

---

## 7. Composite signature

### 7.1 Keys

A composite signature key pair is one ML-DSA-87 key pair and one SLH-DSA-SHAKE-256s key pair, generated together:

```
CompKeyGen():
    (pk_mldsa, sk_mldsa) = ML-DSA-87.KeyGen()
    (pk_slh,   sk_slh)   = SLH-DSA-SHAKE-256s.KeyGen()
    pk_comp = lp(pk_mldsa) || lp(pk_slh)
    sk_comp = (sk_mldsa, sk_slh, pkh_sig = PKH("composite-sig", pk_comp))
    return (pk_comp, sk_comp)
```

**Rules:**

- The component keys MUST be generated together, stored together as one unit, and destroyed together.
- They MUST NOT be used standalone, in any other protocol, or in any other composite.
- They MUST NOT be exported separately, and MUST NOT be certified separately.

### 7.2 Signing

```
CompSign(sk_comp, ctx, m):
    M' = lp(ASCII("Hydra-v1 composite-sig"))
      || lp(ASCII(ctx))
      || lp(sk_comp.pkh_sig)              # key binding: H(composite public key)
      || lp(m)
    s1 = ML-DSA-87.Sign(sk_mldsa, M', ctx = ASCII("Hydra-v1 ML-DSA-87"))                 # FIPS 204 pure, hedged
    s2 = SLH-DSA-SHAKE-256s.Sign(sk_slh, M', ctx = ASCII("Hydra-v1 SLH-DSA-SHAKE-256s")) # FIPS 205 pure, hedged
    return lp(s1) || lp(s2)               # 4 + 4,627 + 4 + 29,792 = 34,427 bytes
```

- Both components sign the identical `M'`, which contains the label, the context, `H(composite public key)` and the message.
- Each component additionally uses its own FIPS 204/205 context string. A component signature therefore cannot be verified as a valid standalone signature with an empty context, or under the other algorithm's context, which defeats stripping attacks.
- Hydra uses only these `ctx` values: `"handshake R"`, `"handshake I"`, `"mce-key-cert"` and, for the non-normative v2 layer only, `"share-manifest"` (Section 10.5).
- **Hedged signing is REQUIRED.**
  - ML-DSA MUST use the hedged variant: fresh 32-byte `rnd` from `CSPRNG`, never the deterministic all-zero `rnd`.
  - SLH-DSA MUST use the randomized variant: fresh `opt_rand` from `CSPRNG`.
  - In both schemes the randomness is mixed with secret key material. An RNG failure therefore degrades signing to deterministic, which is still secure, rather than leaking the key. Hedging mainly protects against fault and side-channel attacks on deterministic signing.

### 7.3 Verification

```
CompVerify(pk_comp, ctx, m, sig):
    parse pk_comp as lp(pk_mldsa) || lp(pk_slh); require lengths 2,592 and 64 and no trailing bytes
    parse sig     as lp(s1) || lp(s2);           require lengths 4,627 and 29,792 and no trailing bytes
    M' = lp(ASCII("Hydra-v1 composite-sig")) || lp(ASCII(ctx)) || lp(PKH("composite-sig", pk_comp)) || lp(m)
    v1 = ML-DSA-87.Verify(pk_mldsa, M', s1, ctx = ASCII("Hydra-v1 ML-DSA-87"))
    v2 = SLH-DSA-SHAKE-256s.Verify(pk_slh, M', s2, ctx = ASCII("Hydra-v1 SLH-DSA-SHAKE-256s"))
    return v1 AND v2
```

- Verification succeeds **only if both** components verify.
- There is **no single-signature fallback**, no "either one" mode and no tolerance for a missing component.
- Implementations SHOULD evaluate both verifications before returning. This keeps code paths uniform; verification uses no secrets, so this is not a timing requirement.

### 7.4 Validity checks

| Item | Rule |
|---|---|
| `pk_comp` | Exactly 2,664 bytes encoded, with component lengths 2,592 and 64. It MUST equal the pinned key for the peer's `ID`, and its `PKH` MUST equal the `pkh_sig` received in M1. |
| `sig` | Exactly 34,427 bytes encoded, with component lengths 4,627 and 29,792. |
| Component order | ML-DSA first, SLH-DSA second. Any other order is a parse failure. |

### 7.5 Security notion: EUF-CMA only

**Claim.** If at least one component is EUF-CMA, the composite is EUF-CMA. Suppose a composite forgery is produced on a new `(ctx, m)`. Then `M'` is new, because the encoding is injective, so the forgery contains a valid signature from the secure component on a message never signed under that component's Hydra context. The key binding through `pkh_sig` in `M'` prevents moving a component signature to a composite under a different key.

**Why not SUF-CMA:**

- SUF-CMA of the composite would require SUF-CMA of *both* components, together with a strictly canonical encoding. Hydra does not rely on SLH-DSA (randomized, hash-based) or the composite encoding having that property, and claims nothing about it.
- An adversary who could produce a second valid composite signature on an already-signed message gains nothing in Hydra. Signature bytes are never used as identifiers, nonces or replay keys.
- In the handshake, a mauled `sig_R` or `sig_I` changes `TH2s` or `TH3s`, so the Finished MAC fails and the handshake aborts. That is a denial of service, already in the adversary's power.
- The IETF LAMPS composite-signature drafts take the same position, claiming EUF-CMA rather than SUF-CMA for composites.

### 7.6 Relation to IETF composite-signature drafts

The construction follows the principles of the IETF LAMPS composite ML-DSA drafts: a fixed algorithm pair, a domain-separated message representative, key binding, and both components required. It is **not** wire-compatible with them. Those drafts pair ML-DSA with traditional algorithms and define their own prefix and encoding formats. Hydra uses its own labels and pairs ML-DSA with SLH-DSA.

---

## 8. Handshake protocol

### 8.1 Roles and keys

| Key | Owner | Lifetime |
|---|---|---|
| Composite signing key `(pk_comp, sk_comp)` | I and R | Long-term (Section 10.1) |
| McEliece key `(pk_mce, sk_mce)` | R | Semi-static, one per epoch (Section 10.2) |
| X25519 key `(pk_x_I, sk_x_I)` | I | Ephemeral, one handshake |
| ML-KEM key `(ek_I, dk_I)` | I | Ephemeral, one handshake |
| X25519-KEM encapsulation randomness | R | Ephemeral, one handshake |
| McEliece encapsulation randomness | I | Ephemeral, one handshake |

**Who authenticates whom.** Authentication is mutual:

- R authenticates to I with `sig_R` over `TH2`, plus `fin_R`.
- I authenticates to R with `sig_I` over `TH3`, plus `fin_I`.
- Both parties obtain explicit key confirmation through the Finished MACs.

### 8.2 Message flow

```
Initiator I                                                   Responder R
-----------                                                   -----------
[once per R-epoch, cached]  MKC_REQUEST  -------------------->
                            <--------------------  MKC (pk_mce, signed by R)
verify MKC, cache (pk_mce, pkh_mce, not_after)

(pk_x_I, sk_x_I) <- X25519KEM.KeyGen()
(ek_I, dk_I)     <- ML-KEM-1024.KeyGen()
(ss_mce, ct_mce) <- McEliece.Encaps(pk_mce)
nonce_I <- CSPRNG(32)
                 M1: INIT  --------------------------------------->
                                                   check M1 (8.3)
                                                   ss_mce <- McEliece.Decaps(sk_mce, ct_mce)
                                                   (ss_x, ct_x)         <- X25519KEM.Encaps(pk_x_I)
                                                   (ss_mlkem, ct_mlkem) <- ML-KEM.Encaps(ek_I)
                                                   nonce_R <- CSPRNG(32)
                                                   K_comb, TH2, master
                                                   sig_R = CompSign(sk_R, "handshake R", TH2)
                                                   fin_R over TH2s
                 <---------------------------------------  M2: RESP
check M2, decaps, K_comb, TH2, master
CompVerify(pk_R, "handshake R", TH2, sig_R)
verify fin_R (constant time)
sig_I = CompSign(sk_I, "handshake I", TH3)
fin_I over TH3s; derive traffic keys
                 M3: FINISH  ------------------------------------->
[I MAY send application records immediately after M3]
                                                   CompVerify(pk_I, "handshake I", TH3, sig_I)
                                                   verify fin_I; derive traffic keys
                 <=============  application records  ============>
```

The handshake is 1 RTT plus one flight. I can send application data with M3. R MUST NOT send application data until it has verified M3.

### 8.3 Processing rules

**R on receiving M1.** R performs these steps in order and aborts with `ALERT(0x01)` on any failure unless noted:

1. Parse the body strictly (Section 5.1). Require `SUITE_ID` to be exact.
2. Require that `ID_R` and `pkh_sig_R` match R's own values.
3. Require that `ID_I` is pinned and that `PKH("composite-sig", pinned_pk_I) == pkh_sig_I`.
4. Require that `pkh_mce` identifies a McEliece key R currently holds that is within its validity window plus grace. Otherwise send `ALERT(0x02)` and abort. R MUST NOT send an `MKC` here; I fetches it separately (Sections 5.5 and 8.7).
5. Check all lengths. Perform the ML-KEM encapsulation-key check on `ek_I`.
6. Compute everything listed in Section 8.2. The X25519-KEM zero check applies.
7. Send M2, keep the handshake state, and start a timeout timer (Section 8.7).

**I on receiving M2:**

1. Parse strictly and check lengths.
2. Compute `ss_x = X25519KEM.Decaps(sk_x_I, ct_x)` (zero check applies) and `ss_mlkem = ML-KEM.Decaps(dk_I, ct_mlkem)`.
3. Compute `K_comb`, `TH2` and `master`. Zeroize `sk_x_I` and `dk_I`.
4. Verify `sig_R` against the **pinned** `pk_comp_R`. Verify `fin_R`.
5. Only then compute and send M3.

**R on receiving M3:** parse strictly, verify `sig_I` against the pinned `pk_comp_I`, verify `fin_I`, then derive traffic keys.

**Any failure:**

- Send `ALERT(0x01)` (best effort; `ALERT(0x02)` only in R's step 4 above), abort, and zeroize all handshake secrets.
- There is no retry within the same handshake state. A new handshake uses fresh ephemerals and nonces.

### 8.4 Message sizes

`a = len(ID_I)` and `b = len(ID_R)`. Sizes include the 5-byte framing.

| Message | Body formula | Total on wire | Frequency |
|---|---|---|---|
| M1 `INIT` | 2,179 + a + b | **2,184 + a + b** (about 2.2 KB) | Per handshake |
| M2 `RESP` | 20 + 32 + 32 + 1,568 + 34,427 + 32 = 36,111 | **36,116** (about 36 KB) | Per handshake |
| M3 `FINISH` | 8 + 34,427 + 32 = 34,467 | **34,472** (about 34 KB) | Per handshake |
| `MKC` | (1,045,228 + b) (tbs) + 34,427 + 8 = 1,079,663 + b | **1,079,668 + b** (about 1.08 MB) | Once per I per R-epoch |
| `MKC_REQUEST` | 8 + b + 64 | 77 + b | Once per I per R-epoch |

The steady-state handshake is about 72.8 KB. Most of it is SLH-DSA signatures; Q4 discusses this.

### 8.5 Session outputs

The handshake outputs:

- `ts_I2R_0` and `ts_R2I_0`, the traffic secrets for the record layer;
- `sid`, a public session identifier;
- the authenticated peer identity (`ID`, `pk_comp`).

### 8.6 Forward secrecy

| Compromise after session ends | Effect on past session keys |
|---|---|
| Either party's composite signing key | **None.** Signing keys only authenticate. |
| R's McEliece secret key, **after** its epoch ended and it was zeroized | Forward secrecy holds, **provided deletion actually occurred**. The Python reference implementation cannot guarantee zeroization (Section 11.1), so for it this row is an intention, not a guarantee. |
| R's McEliece secret key **during** its epoch (before deletion) | Reveals `ss_mce` for that epoch's sessions. Those sessions stay secret only if X25519 (classical adversary only) or ML-KEM holds. If both are broken, **every session of that epoch is lost**. |
| All ephemeral secrets of a session | Not recoverable after the handshake, provided zeroization actually occurred (same caveat as above). |

Hence:

- Against a quantum adversary, per-session forward secrecy rests on ML-KEM-1024 alone. X25519 gives none.
- McEliece contributes epoch-granular forward secrecy: a past session is lost if ML-KEM is broken, X25519 is broken (always true against a quantum adversary), *and* `sk_mce` is stolen before its scheduled deletion.

The epoch-length limits in Section 10.2 bound this window.

**Key-compromise impersonation.** Stealing I's signing key does not let the adversary impersonate R to I, because R's authentication uses R's own signature key. The same holds in the other direction.

### 8.7 Replay protection, timeouts and DoS

- **No replayable handshake.** R contributes `nonce_R`, a fresh X25519-KEM ephemeral and a fresh ML-KEM encapsulation in every M2. If an adversary replays M1, R produces a new M2 that only the holder of `sk_x_I` and `dk_I` can process, and the adversary cannot produce a valid M3 for the new `TH3`. Replayed M2 or M3 messages fail because the transcripts differ.
- **No 0-RTT.** There is therefore no early-data replay window.
- **Records.** Implicit sequence numbers (Section 9.2) mean any replayed, reordered or dropped record fails authentication. That failure is fatal.
- **Timeout.** R MUST discard half-open state after at most 30 seconds. I MUST abort if M2 does not arrive within an implementation-defined limit (30 seconds is RECOMMENDED).
- **DoS.** R performs one McEliece decapsulation and one expensive SLH-DSA-256s signature before I is authenticated, and M2 is about 16 times larger than M1.
  - R SHOULD rate-limit handshakes per source.
  - Hydra MUST run over a connection-oriented transport whose setup proves return reachability (for example TCP), so it cannot be used for reflection amplification.
  - A stateless cookie exchange is left to Q11.
- **MKC bandwidth amplification.** A 77 + b byte `MKC_REQUEST`, or an M1 carrying a bogus `pkh_mce`, could otherwise draw an MKC of about 1.08 MB, an amplification of roughly 14,000 times. TCP return reachability does not prevent this, because a peer that completes TCP setup can still pull 1 MB per request.
  - R MUST send an `MKC` only in reply to an explicit `MKC_REQUEST`, never in response to `ALERT(0x02)` or a failed M1. MKC requests are unauthenticated, so this rule has no authenticated exception.
  - R MUST rate-limit `MKC` responses separately from handshakes, both per source and as a global byte budget.
  - R SHOULD distribute MKCs out of band (for example as a static file on a CDN) instead of in band.

---

## 9. Record layer

### 9.1 Per-direction keys

For each direction `d` in {`I2R`, `R2I`} and key generation `g` (starting at 0):

```
key_d_g = KDF(ts_d_g, "key", "", 32)
iv_d_g  = KDF(ts_d_g, "iv",  "", 12)
```

Each direction has independent keys, so a record can never be reflected back to its sender.

### 9.2 Nonce construction

```
nonce = iv_d_g XOR (u32(0) || u64(seq))
```

`seq` is a per-direction, per-generation record counter. It starts at 0, increments by 1 for every record sent, and is never transmitted.

- `seq` MUST NOT wrap or be reused.
- The sender MUST perform a key update (Section 9.5) before `seq` reaches 2^32.

### 9.3 Record format

```
header = u8(type) || u32(g) || u32(len(ciphertext))       # 9 bytes
record = header || ciphertext
ciphertext = ChaCha20-Poly1305.Seal(key_d_g, nonce, plaintext, aad = header)
```

| `type` | Meaning | Plaintext |
|---|---|---|
| `0x17` | Application data | 1 to 16,384 bytes |
| `0x18` | KeyUpdate | Empty |
| `0x15` | Close | Empty |

Receiver rules:

- `len(ciphertext)` MUST be between 16 and 16,384 + 16. Records outside this range are rejected before decryption.
- `g` MUST equal the receiver's current generation for that direction.
- **Any** authentication failure, unexpected `type` or `g` mismatch is fatal: close the connection and zeroize keys.
- Fatal handling makes the number of forgery attempts per key at most one per connection.
- **Truncation defence.** After M3 (for R, after M3 is verified; for I, after M3 is sent), only records of the types above are valid. Any handshake-framed message (Section 5.4), including `ALERT`, is forbidden and fatal.
- A connection closes cleanly only on a valid, authenticated `Close` record. End of stream (for example TCP FIN or reset) without one MUST be reported to the application as **truncation**, never as a clean close.

### 9.4 Usage limits

| Limit | Value | Requirement |
|---|---|---|
| Max plaintext per record | 2^14 bytes | MUST |
| Max records per key generation per direction | 2^32 | MUST update before reaching it |
| Recommended update interval | 2^24 records or 1 hour, whichever comes first | SHOULD |
| Max key generations per direction | 2^32 − 1 | MUST close and re-handshake after |
| Max connection lifetime | 24 hours | SHOULD re-handshake, which also refreshes McEliece-epoch binding |
| Forgery attempts per key | 1, because failure is fatal | MUST |

These limits are well inside the ChaCha20-Poly1305 confidentiality and integrity bounds analysed in the CFRG AEAD-limits work (`draft-irtf-cfrg-aead-limits`). The fatal-on-failure rule removes the multi-forgery term.

### 9.5 Rekeying (KeyUpdate)

To update its sending direction, a party:

1. sends a `KeyUpdate` record under `(key_d_g, seq)`;
2. computes `ts_d_{g+1} = KDF(ts_d_g, "update", "", 32)`, derives the new key and IV, resets `seq` to 0 and zeroizes `ts_d_g`, `key_d_g` and `iv_d_g`;
3. sends all subsequent records with `g+1`.

On receiving a valid `KeyUpdate`, the receiver performs the same derivation for that direction.

Properties:

- The update is one-way, so compromise of generation `g+1` does not reveal generation `g`.
- The two directions update independently.
- A new handshake, not a KeyUpdate, is required to recover from a key compromise. KeyUpdate gives no post-compromise security.

### 9.6 Key commitment

ChaCha20-Poly1305, like AES-GCM, is **not key-committing**. One ciphertext can be crafted to decrypt validly under two keys chosen by the adversary.

In Hydra this is not exploitable for the core protocol:

- Record keys are derived by honest parties from an authenticated, key-confirmed handshake.
- The adversary never chooses or influences which key a receiver tries.
- There is exactly one candidate key per direction and generation.

Partitioning-oracle and "invisible salamander" attacks need multiple candidate keys or adversarially chosen keys, so they do not apply.

**However**, if the Hydra AEAD is reused in any setting with multiple candidate keys or recipients (message franking, password-derived keys, multi-recipient encryption, or the v2 share storage in Section 10.5), the implementation MUST add key commitment. A suitable method is to append `KMAC256(KDF(ts, "commit key", "", 32), header || ciphertext, 256, ASCII("Hydra-v1 raw commit"))`, or to use a CTX-style construction. Whether to make this mandatory in v1 is Q7.

---

## 10. Key lifecycle

### 10.1 Composite signing keys (long-term)

- Generated once per identity, with `CSPRNG` from Section 11.2.
- Stored as one unit (Section 7.1). Storage SHOULD be encrypted at rest.
- Lifetime is operator-defined. A maximum of 2 years is RECOMMENDED.
- Rotation means a new pinned key distributed out of band. There is no in-band rotation protocol.
- Compromise means re-pinning. Past session keys stay safe (Section 8.6), but past McEliece key certificates signed by the compromised key MUST be treated as untrusted.

### 10.2 McEliece keys (semi-static, responder only)

| Property | Value |
|---|---|
| Owner | Responder |
| Public key size | 1,044,992 bytes (about 1.0 MiB). With certificate: about 1.08 MB. |
| Secret key size | 13,932 bytes |
| Key generation cost | Measure it; this document gives no reliable estimate. The non-"f" key generation succeeds only about 29% of the time per attempt (the systematic-form step fails otherwise and is retried), so it typically takes more than 10^9 cycles and can take several seconds, longer with reference code. Encapsulation and decapsulation are fast, roughly 10^5 cycles. Implementations MUST measure on their platform. |
| Epoch length | MUST be 24 hours or less. |
| Validity window | `not_after - not_before` equals the epoch length. I MUST reject any MKC whose `not_after - not_before` exceeds 24 hours (the epoch cap). |
| Overlap | R SHOULD publish the next epoch's MKC at least 1 hour before the current one expires. R accepts M1 for the current key and the previous key until `not_after(previous) + grace`, with grace ≤ 1 hour. |
| Destruction | R MUST zeroize `sk_mce` no later than `not_after + grace`. This deadline is what turns the epoch into a forward-secrecy boundary, provided deletion actually occurs (Section 8.6). |
| Initiator caching | I caches `(ID_R, pkh_sig_R, epoch, not_after, pk_mce, pkh_mce)` after verifying the MKC signature with `CompVerify(pinned_pk_R, "mce-key-cert", MKC.tbs, sig_mkc)`. I MUST check `ID_R`, `pkh_sig_R` and `SUITE_ID` inside `MKC.tbs`, that `not_before ≤ now < not_after`, and that `not_after - not_before` ≤ 24 hours. I MUST evict cached keys at `not_after`. |
| Rollback protection | I MUST accept an MKC only if its `epoch` is **strictly greater** than the highest epoch I has recorded for R, or if its `epoch` equals that highest epoch **and** its `pkh_mce` is identical to the one recorded with it (re-delivery of the same key). I MUST persist the highest accepted `(epoch, pkh_mce)` per `(ID_R, pkh_sig_R)` durably, and MUST NOT discard it when the cached key is evicted. |
| Residual revocation window | There is no MKC revocation. If `sk_mce` is stolen, the attacker can decrypt that epoch's McEliece component until R deletes the key, at most `not_after + grace` (24 h + 1 h = 25 h after `not_before`). An I that has never seen a newer MKC can still be steered to the compromised but unexpired key for the rest of its window. Compromise of R's signing key additionally allows forged MKCs until I re-pins (Section 10.1). |
| Distribution | Out of band (RECOMMENDED), or in band only through an explicit, rate-limited `MKC_REQUEST` (Section 8.7). The MKC is self-authenticating. |

Why the McEliece key is semi-static rather than ephemeral:

- An ephemeral McEliece key on the initiator side would add about 1 MB to every M1.
- It would also add a slow key generation (often seconds; measure it) to every handshake.
- The semi-static responder key amortizes both costs. The price is epoch-granular rather than per-session forward secrecy for the McEliece component. Per-session forward secrecy is still provided by ML-KEM against any adversary, and by X25519 against a classical adversary only (Section 8.6).

Why a responder key rather than an initiator key: the responder is the long-lived, reachable party that can publish and rotate a key, and initiators can fetch and cache it.

### 10.3 Ephemeral keys

X25519 and ML-KEM keys and all encapsulation randomness:

- MUST be freshly generated for each handshake;
- MUST NOT be reused across handshakes, even for the same peer;
- MUST be zeroized as soon as the shared secret is computed.

### 10.4 Session secrets

`K_comb`, `master` and the Finished keys are zeroized at the end of the handshake. Traffic secrets are zeroized on update or close. `sid` is public.

### 10.5 Optional v2 layer: Shamir secret sharing with share authentication (NON-NORMATIVE)

*This section is informative only. It is not part of Hydra v1 and no claim in Section 2 depends on it.*

**Purpose.** Split a long-term secret into `n` shares so that any `t` of them reconstruct it and fewer than `t` reveal nothing. Candidate secrets are a 32-byte seed from which a composite signing key is derived, or a backup hedge key.

**Sketch:**

- **Split.** Use byte-wise Shamir over GF(2^8) with the AES reduction polynomial. Share indices are `x = 1..n`, with `n ≤ 255`. Polynomial coefficients come from `CSPRNG`.
- **Share authentication.**
  - For each share `i`, the dealer draws `salt_i = CSPRNG(32)` and computes the commitment `C_i = SHA3-512(lp("Hydra-v2 share") || lp(set_id) || u8(i) || lp(salt_i) || lp(y_i))`.
  - The dealer publishes a manifest `(set_id, t, n, C_1..C_n, H_s = SHA3-512(lp("Hydra-v2 secret") || lp(set_id) || lp(s)))` signed with `CompSign(..., "share-manifest", ...)`.
  - Each holder receives `(i, salt_i, y_i)`.
  - The reconstructor checks each share against `C_i` before use, and checks the result against `H_s`.
  - Pedersen and Feldman VSS are *not* used. Feldman's commitments rely on discrete logarithms for both hiding and binding. Pedersen's hiding is information-theoretic, but its binding relies on discrete logarithms, so a quantum adversary could open a commitment to a different share and pass forged shares.

**Honest scope of claims:**

1. **The split itself is information-theoretically secure.** Fewer than `t` shares give zero information about `s`. This is the *only* information-theoretic property.
2. **Everything around it is computational.**
   - Shares are stored at rest and transported under AEAD (Hydra sessions or encrypted storage), so their confidentiality in practice rests on computational assumptions: the KEMs, the KDF and the AEAD.
   - Share authentication (hash commitments and the composite-signed manifest) is computational: SHA3-512 collision resistance and EUF-CMA.
   - `H_s` is safe only because `s` is a full-entropy 32-byte secret.
3. **Shares need authentication.** Plain Shamir has no integrity. One malicious share silently corrupts the reconstructed secret.
4. **Reconstruction is a single point of compromise.** Wherever the `t` shares are combined, the full secret exists in memory. An attacker on that host at that moment gets everything. Splitting does not remove the need to trust the reconstruction environment.
5. AEAD key commitment is REQUIRED when shares are stored under keys an adversary might influence (Section 9.6).

---

## 11. Implementation requirements and known limitations

### 11.1 Reference implementation status (prominent warning)

> **The Python reference implementation is NOT side-channel safe and MUST NOT be used to protect real data.**

- **Python.** Python gives no constant-time guarantees for integer or bytes operations or branches. `bytes` objects are immutable and may be copied by the runtime, so secrets cannot be reliably zeroized; "zeroize" in the reference code is best effort only. Error paths may leak timing.
- **liboqs.** ML-KEM-1024, mceliece6688128, ML-DSA-87 and SLH-DSA come from liboqs (via `liboqs-python`). The Open Quantum Safe project disclaims production use of liboqs. Its implementations are research-grade, and their side-channel properties vary by algorithm and build.
- **Other libraries.** X25519 and ChaCha20-Poly1305 come from the `cryptography` package (OpenSSL backend). SHA3-512 comes from `hashlib`. KMAC256 comes from a library that implements SP 800-185 (for example `pycryptodome`'s `KMAC256`). That library MUST accept keys of 32 bytes or more and MUST implement the customization string per SP 800-185.
- **Algorithm versions.**
  - The SLH-DSA implementation MUST be FIPS 205 SLH-DSA, with context-string support. Round-3 SPHINCS+ ("SPHINCS+-SHAKE-256s-simple") is **not** acceptable: its outputs differ from FIPS 205.
  - ML-DSA MUST be FIPS 204 ML-DSA with context-string support, not round-3 Dilithium.
  - ML-KEM MUST be FIPS 203, not round-3 Kyber.
  - If the available liboqs build lacks context-string APIs, the implementation MUST fail closed. It MUST NOT substitute an empty context (Q6).

### 11.2 RNG requirements

> **A single RNG failure breaks all three KEMs simultaneously.** The X25519 ephemeral, the ML-KEM ephemeral key pair, the ML-KEM encapsulation, the McEliece encapsulation and both nonces all draw from the same RNG. Hybridizing KEMs gives no protection against this.

- **R1.** `CSPRNG` MUST be the operating system CSPRNG (`getrandom(2)` / `getentropy` / `os.urandom` / `secrets.token_bytes`). Python's `random` module MUST NOT be used for anything.
- **R2.** A short read or error from the RNG MUST be fatal.
- **R3.** Processes that fork after initializing any RNG state MUST reseed in the child, or use only the OS RNG directly.
- **R4. Hedged randomness (SHOULD).** Each party SHOULD hold a long-term 32-byte secret `hedge_key`, stored with its signing key. It SHOULD derive all protocol randomness as:
  ```
  r = KMAC256(K = hedge_key, X = lp(os_random(64)) || lp(u64(counter)) || lp(context), L = 8*n, S = ASCII("Hydra-v1 raw hedge"))
  ```
  where `context` is the transcript-so-far or a per-call label. If the OS RNG fails, an outside attacker who does not know `hedge_key` still cannot predict ephemeral keys. With liboqs this needs a custom randomness callback (`OQS_randombytes_custom_algorithm`); whether `liboqs-python` exposes that is Q6.
- **R5. Hedged signing (MUST).** See Section 7.2. Deterministic ML-DSA (`rnd` = all zeros) MUST NOT be used outside test-vector generation.
- **R6. Test vectors.** Deterministic RNGs MUST be confined to test builds. A production-shaped build MUST refuse to start with a deterministic RNG.

### 11.3 Other implementation requirements

- **I1.** All length and validity checks in Sections 5.1, 6.2, 6.3 and 7.4 MUST be performed before any cryptographic operation on the field.
- **I2.** Finished MACs and the X25519 all-zero check MUST use constant-time comparison.
- **I3.** Error handling MUST be uniform. Every handshake failure produces the same `ALERT(0x01)`, with no detail about which component or check failed. The single exception is an unknown or expired `pkh_mce` (Section 8.3, R step 4), which produces `ALERT(0x02)` and is never followed by an `MKC`. ML-KEM and McEliece implicit rejection MUST be preserved.
- **I4.** Composite keys MUST be loaded and used only through the `CompSign` and `CompVerify` interfaces. There MUST be no API that exposes a component key or component signing operation.
- **I5.** Pinned peer keys MUST be compared as full `pk_comp` byte strings, or through `PKH` with SHA3-512. Truncated fingerprints are not acceptable.
- **I6.** Implementations MUST NOT log secrets, shared secrets, `K_comb`, `master` or traffic secrets. `sid` and transcript hashes MAY be logged.

### 11.4 Known limitations

1. There is no security proof of the composition (Q1).
2. The standard-model KDF assumption is unproven (Q2).
3. Classic McEliece is not a NIST FIPS (Q3).
4. Handshakes are large (about 73 KB) and signing is slow (SLH-DSA-256s), so R is DoS-exposed (Q4, Q11).
5. McEliece gives only epoch-granular forward secrecy (Section 8.6). If X25519 and ML-KEM are both broken and `sk_mce` is stolen before deletion, the whole epoch is lost.
6. There is no identity hiding and no traffic-analysis protection.
7. There is no post-compromise security beyond re-handshaking.
8. Python cannot reliably zeroize secrets, so forward-secrecy statements that depend on deletion are not guaranteed by the reference implementation.
9. Keccak is a common-mode dependency (A-KECCAK): KMAC256, SHA3-512, SLH-DSA-SHAKE-256s and the SHAKE calls inside ML-KEM and ML-DSA all rest on it. SLH-DSA-SHA2-256s is the alternative for one signature component (Q14).
10. In-band MKC delivery is a bandwidth amplifier and needs its own rate limit (Section 8.7).

---

## 12. Test-vector plan

Vectors are JSON files, one file per group, each with this skeleton:

```json
{
  "suite": "Hydra-v1:...",
  "group": "<group-name>",
  "source": "<generator version / upstream KAT reference>",
  "tests": [
    { "tcId": 1, "comment": "...", "input": { "...": "hex" },
      "expected": { "...": "hex" }, "result": "valid | invalid", "flags": ["..."] }
  ]
}
```

Deterministic generation:

- A test-only DRBG (`SHAKE256(seed || u64(counter))`) is injected as `CSPRNG`. The seed is recorded in every vector.
- For liboqs algorithms, the DRBG is plugged in through the custom-randomness hook. Where available, `derand` key generation and encapsulation APIs are used instead.

| # | Group | Contents | Valid / invalid cases |
|---|---|---|---|
| TV1 | `component-kat` | Pointers to, and a re-run of, upstream KATs: NIST ACVP vectors for ML-KEM-1024, ML-DSA-87 and SLH-DSA-SHAKE-256s; Classic McEliece round-4 KATs for 6688128; RFC 7748 §5.2 and §6.1 X25519 vectors; RFC 8439 ChaCha20-Poly1305; NIST SP 800-185 KMAC256 samples; FIPS 202 SHA3-512 | All upstream |
| TV2 | `encoding` | `lp()` edge cases; `SUITE_ID` bytes and length (107); M1, M2, M3 and MKC encode/decode round-trips | Invalid: truncated prefix, oversize prefix, trailing bytes, wrong fixed lengths |
| TV3 | `pkh` | `PKH` for composite-signature and McEliece keys | Valid only |
| TV4 | `x25519-kem` | Encaps and Decaps with fixed scalars | Invalid: every low-order u-coordinate as `pk_x` or `ct_x` produces an all-zero ss and must abort; non-canonical encodings (high bit set) are accepted per RFC 7748 |
| TV5 | `mlkem-checks` | Encapsulation-key modulus check; ciphertext length | Invalid: an `ek` coefficient ≥ q; ct ±1 byte. A tampered ct yields an implicit-rejection ss (valid decaps, different `K_comb`) |
| TV6 | `mceliece-checks` | Lengths; `pkh_mce` mismatch | Invalid: pk ±1 byte, ct ±1 byte; a tampered ct gives an implicit-rejection ss |
| TV7 | `combiner` | Fixed `(ss_*, ct_*, pk_*)` mapped to `K_comb` | Sensitivity: each of the 3 secrets, 3 ciphertexts, 3 public-key inputs and `SUITE_ID` flipped in turn (1 bit) must change `K_comb`; swapped field order must change `K_comb` |
| TV8 | `key-schedule` | `K_comb`, `TH2`, `TH2s`, `TH3s`, `TH4` mapped to `master`, `fk_*`, `fin_*`, `ts_*_0`, `sid`, `key`, `iv` | Valid only |
| TV9 | `composite-sig` | `CompSign` with fixed randomness; `CompVerify` | Invalid: ML-DSA component only; SLH-DSA component only; components swapped; one component bit-flipped; wrong `ctx`; wrong `pkh` binding (signature moved to a composite with one component key replaced); empty FIPS context on a component; trailing bytes |
| TV10 | `transcript` | Full `T0..T3` byte strings and `TH*` values for one handshake | Valid only |
| TV11 | `handshake-full` | Full I and R run from DRBG seeds: every message in hex, every intermediate, final secrets | Valid |
| TV12 | `handshake-negative` | Per-field mutation of M1, M2 and M3 (each field: 1-bit flip, truncate, extend); wrong `SUITE_ID`; unknown `ID_I`; `pkh_sig` mismatch; stale or unknown `pkh_mce`; M1 replay (R's new M2 differs, attacker cannot finish); M3 from another session | All must abort with `ALERT(0x01)` (or `0x02` for the McEliece key) and give identical external behaviour |
| TV13 | `mkc` | Valid MKC; expired; not yet valid; wrong `ID_R`; epoch rollback; equal epoch with a different `pkh_mce`; validity window over 24 hours; bad signature | |
| TV14 | `record` | Sequence of records: nonces for `seq` 0, 1, 2^32−1 (boundary); KeyUpdate chain over 3 generations; Close | Invalid: replayed record, reordered record, `g` mismatch, oversize length, tag flip, handshake-framed message after M3; each must be fatal. End of stream without `Close` must be reported as truncation |
| TV15 | `rng-hedge` | Hedged derivation (Section 11.2 R4) with a fixed `hedge_key` and fixed "OS" bytes | Valid only |

Pseudocode skeleton for the generator (structure only):

```
seed = fixed_bytes(...)
with deterministic_rng(seed):            # test builds only
    I, R = setup_identities(); mkc = R.make_mkc(epoch=1)
    m1 = I.init(R.id, mkc); m2 = R.respond(m1); m3 = I.finish(m2); R.accept(m3)
    emit("TV11", seed, m1, m2, m3, I.intermediates, R.intermediates)
    for field in fields(m1, m2, m3): for mutation in (flip, trunc, extend):
        emit("TV12", expect_abort(run_with(mutation, field)))
```

---

## 13. Traceability: required review changes

| # | Required change | Where it is addressed |
|---|---|---|
| 1 | Precise security claim: IND-CCA of the session key if at least one KEM holds, given KDF/AEAD/RNG/implementation; quantum case needs ML-KEM or McEliece; KDF assumption explicit | Addressed with corrections from review findings H1 and H2: the "IND-CCA" framing is replaced by AKE key secrecy, because the combiner is not a KEM. §2.1 (A-KDF in the ROM, QROM an explicit conjecture, unproven split-key-PRF alternative; A-AEAD, A-RNG, A-IMPL, A-KECCAK), §2.3 C1 (a) ≥1 of 3 shared secrets unpredictable **without** `sk_mce` corruption, (b) X25519 or ML-KEM with `sk_mce` corruption; C2 (quantum: ML-KEM or McEliece without `sk_mce` corruption; forward secrecy from ML-KEM alone; whole epoch lost if X25519 and ML-KEM are broken and `sk_mce` is stolen), "What is NOT claimed" |
| 2 | Combiner hashes all ciphertexts, all public keys (McEliece pre-hashed), suite label; unambiguous encoding; full transcript; exact bytes and exact KDF call | §4.3 (reserved, disjoint KDF and raw-KMAC prefixes), §5.1 (`lp` for every byte-string field, raw fixed-width integers at fixed positions; injective), §5.3 (`PKH`, McEliece pre-hash computed once), §5.5 (byte-level messages), §5.6 (transcript with suite ID, identities, all public keys, all ciphertexts; no negotiation messages exist), §6.4 (exact `KMAC256` combiner call), §6.5 (key schedule binding `K_comb` and `TH2`) |
| 3 | X25519 as a proper KEM; reject all-zero ss; length and validity checks for every component | §6.2 (X25519-KEM, zero check), §6.3 (ML-KEM ek/ct/dk checks, McEliece pk/ct checks, implicit rejection), §7.4 (signature key and signature checks), §5.1 (strict parsing), §11.3 I1 |
| 4 | Category-5 McEliece; key lifecycle (static vs ephemeral, caching, size, keygen cost) | §4.1 and §4.2 (mceliece6688128 chosen and justified), §10.2 (semi-static responder key, epoch ≤ 24 h (MUST), validity-window check, grace, zeroization, initiator caching, strict rollback protection with persisted epoch, residual revocation window, about 1.04 MB pk, keygen cost to be measured, why not ephemeral), §8.6 (forward-secrecy effect) |
| 5 | Composite, domain-separated, key-bound signatures; label \|\| H(composite pk) \|\| message in both; no fallback; no standalone keys; EUF-CMA only, with reasons | §7.1 (keys as one unit, never standalone), §7.2 (`M'` = label, ctx, `pkh_sig`, m signed by both, plus per-component FIPS contexts; hedged), §7.3 (both must verify, no fallback), §7.5 (EUF-CMA only and why not SUF-CMA), §11.3 I4 |
| 6 | One cipher suite, no negotiation; versioning via suite label | §5.2 (fixed `SUITE_ID`, no negotiation, no fallback, version through label), §5.6 (suite ID in transcript), §1.3 |
| 7 | Full handshake: flow, who authenticates whom, ephemeral vs static, forward secrecy, key confirmation, replay protection, threat model | §3 (threat model and out-of-scope list), §8.1 (roles, keys, mutual authentication), §8.2 (flow), §8.3 (processing), §8.4 (sizes), §8.6 (forward secrecy and KCI), §8.7 (replay, timeouts, DoS, MKC amplification), §9.3 (truncation defence), §6.5 (Finished = key confirmation) |
| 8 | AEAD: nonce construction, per-direction keys, limits, rekeying, key commitment | §9.1 (per-direction keys), §9.2 (nonce), §9.3 (record format, fatal failures), §9.4 (limits), §9.5 (KeyUpdate), §9.6 (key commitment analysis and when it is required). **Partial:** key commitment is conditional, not mandatory in v1 (Q7). |
| 9 | Honest Shamir scope | §10.5 (non-normative; information-theoretic only for the split; computational storage, transport and authentication; share authentication required; reconstruction is a single point of compromise) |
| 10 | Python reference not side-channel safe; liboqs disclaims production; RNG failure breaks all KEMs; hedged signing and RNG requirements | Top-of-document warning box, §11.1, §11.2 (R1–R6), §7.2, §2.3 "What is NOT claimed". **Partial:** hedged signing (R5) is MUST, but hedged randomness (R4) is only SHOULD and may be unimplementable with `liboqs-python` if it does not expose a custom-randomness hook (Q6). |

---

## 14. Open questions

Where a choice was uncertain, this document took the conservative option. The questions below record those choices for review.

- **Q1. Formal analysis.** No proof exists for the composition.
  - Planned: a Tamarin or ProVerif symbolic model of the handshake (authentication, secrecy, forward secrecy with epoch-level McEliece compromise, KCI).
  - Planned: a computational proof, or a CryptoVerif model, of AKE key secrecy in the ROM when at least one shared secret is unpredictable. The combiner is not a KEM (two directions of encapsulation), so KEM-combiner theorems do not apply directly.
  - QROM security is an explicit conjecture with no argument behind it.
  - The X-Wing proof covers a 2-way KEM combiner with a specific input layout and does not transfer.
- **Q2. Standard-model KDF assumption.** The "split-key PRF" property of KMAC256 keyed by concatenated secrets is unproven. A nested alternative, `KMAC(KMAC(KMAC(ss1, ...), ss2 ...), ss3 ...)`, makes the dual-PRF requirement more explicit but is less conventional. The decision is to keep the single call and rely on the ROM for now.
- **Q3. Classic McEliece parameters and status.**
  - 6688128 versus 8192128: 8192128 has a larger margin and a key about 30% bigger.
  - Plain versus "f" key generation.
  - NIST has not issued a FIPS for Classic McEliece, and ISO standardization is in progress. Should Hydra track the ISO text once published?
- **Q4. SLH-DSA-SHAKE-256s versus 256f.** The "s" variant's signatures are about 60% the size of "f" (29,792 against 49,856 bytes, about 40% smaller), but its signing time (potentially hundreds of milliseconds to seconds per handshake in research-grade code) worsens latency and DoS exposure. Measure both variants with liboqs and decide. Changing the variant requires a new `SUITE_ID`.
- **Q5. Full public keys versus hashes in the transcript.** Composite signature keys and the McEliece key enter the transcript as SHA3-512 hashes. The alternative is to include the full 2,664-byte signature keys. The hash is believed equivalent under collision resistance; confirm with the formal model.
- **Q6. liboqs API coverage.** Confirm the minimum liboqs and `liboqs-python` versions that provide:
  - FIPS 204 and FIPS 205 algorithms with context strings;
  - FIPS 203 ML-KEM;
  - `derand` APIs or a custom-randomness hook (needed for the R4 hedge and for test vectors).
- **Q7. Mandatory AEAD key commitment.** Should v1 always append a commitment tag (Section 9.6), at a cost of 32 bytes per record, for robustness against future misuse? Currently it is conditional.
- **Q8. Identity hiding.** Should `ID_I`, `pkh_sig_I` and `sig_I` be encrypted under handshake keys, as in TLS 1.3 or SIGMA-I? Out of scope for v1 for simplicity.
- **Q9. Epoch length.** The cap is now 24 hours (MUST), down from 7 days, after review finding H1. Is a shorter epoch worth the extra MKC fetch load (about 1 MB per initiator per epoch) and key-generation cost?
- **Q10. X-Wing reuse.** Hydra could combine `X-Wing(X25519, ML-KEM-768/1024)` with McEliece in a 2-way combiner, reusing X-Wing test vectors and analysis. The flat 3-way combiner was chosen for uniformity and category-5 ML-KEM. Revisit once the X-Wing draft stabilizes.
- **Q11. DoS cookie.** Add a stateless cookie round trip (R returns a MAC'd token before doing expensive work)? The cost is +1 RTT.
- **Q12. Zeroization in Python.** Accept best-effort zeroization, or move all secret handling into a native extension? This is relevant only if the artifact ever leaves teaching use.
- **Q13. Record padding.** Should a padding scheme be added for traffic-analysis resistance? Not in v1.
- **Q14. Keccak common mode.** Replace SLH-DSA-SHAKE-256s with SLH-DSA-SHA2-256s so that one signature component does not depend on Keccak? KMAC256, SHA3-512, ML-KEM and ML-DSA would still depend on it. This needs a new `SUITE_ID`; v1 keeps SHAKE.

### 14.1 Review resolutions that departed from the finding's wording

Where a review fix conflicted with judgment, the conservative choice was applied:

- **M4 / L3, "never push an MKC after ALERT(0x02) without authentication".** At the point R sends `ALERT(0x02)`, nothing is authenticated, so no authenticated exception is possible. Resolution: R never pushes an MKC after `ALERT(0x02)`; MKCs go out only in reply to an explicit, rate-limited `MKC_REQUEST`, or out of band. This also settles the 5.5 versus 8.3 inconsistency in the stricter direction.
- **M3, "strictly greater epoch OR identical pkh_mce".** Read as: accept a strictly greater epoch, or the same epoch with an identical `pkh_mce`. An older epoch with a matching `pkh_mce` is not accepted.
- **L7, "~60% signature size reduction".** The arithmetic gives about 40% reduction (an "s" signature is about 60% the size of an "f" signature). The accurate figure is used.
- **L7, Poly1305 2^-103.** That figure holds for a short (one-block) record. The bound grows with length, to roughly 2^-93 at the maximum record size; both are stated.
- **L2.** Beyond renaming the colliding label, all raw KMAC strings were moved under a reserved `Hydra-v1 raw ` prefix and all KDF labels under `Hydra-v1 kdf `. This changes every KMAC customization string, so any existing test vectors for TV7, TV8 and TV15 must be regenerated.
- **M1.** `ALERT(0x03)` (close) is treated as handshake-only; after M3 it is a forbidden handshake-framed message, and only the authenticated `Close` record closes cleanly.

---

## 15. Review log

| ID | Resolution |
|---|---|
| H1 | C1/C2 split into (a) no `sk_mce` corruption, any one of three; (b) forward secrecy from ML-KEM (X25519 none against quantum); whole-epoch loss stated, HNDL claim removed for that case; epoch cap 24 h MUST (§1.1, §2.3, §8.6, §10.2, §13). |
| H2 | "IND-CCA KEM" framing dropped; goal restated as AKE key secrecy if one shared secret is unpredictable, ROM; QROM marked explicit conjecture (§2.1, §2.2, §2.3, Q1). |
| M1 | Handshake-framed messages after M3 are fatal; end of stream without authenticated `Close` reported as truncation (§5.5, §9.3, TV14). |
| M2 | I MUST reject MKCs with window over 24 h; forward-secrecy table says "provided deletion actually occurred" (§8.6, §10.2, §11.4). |
| M3 | Strictly greater epoch or same epoch with identical `pkh_mce`; highest epoch persisted across eviction; residual revocation window stated (§10.2, TV13). |
| M4 | MKC amplification documented; separate MKC rate limit, out-of-band delivery recommended, no MKC push after `ALERT(0x02)` (§5.5, §8.3, §8.7, §10.2). |
| M5 | Keccak listed as assumption A-KECCAK and limitation; SLH-DSA-SHA2-256s noted as alternative (§2.1, §4.2, §11.4, Q14). |
| L1 | Encoding rule reworded: `lp` for byte strings, raw fixed-width integers at fixed positions, still injective (§5.1, §13). |
| L2 | Reserved disjoint prefixes `Hydra-v1 kdf ` and `Hydra-v1 raw `; KDF label `commit` renamed `commit key`; label table added (§4.3, §6.4, §6.5, §9.6, §11.2). |
| L3 | I3 and §8.3 now name `ALERT(0x02)` as the one exception; MKC never follows it (§5.5, §8.3, §11.3). |
| L4 | `share-manifest` added to ctx list; Pedersen reason corrected to binding-only DL dependence (§7.2, §10.5). |
| L5 | MKC size corrected to tbs 1,045,228 + b, wire 1,079,668 + b (§8.4). |
| L6 | Alignment claim corrected (`mt`, `k` of 6960119); keygen cost replaced with "measure it", about 29% success per attempt (§4.2, §10.2). |
| L7 | 256-bit figure limited to key recovery; Poly1305 forgery bound stated; "halves" replaced with about 40% smaller (§2.1, §4.2, Q4). |
| L8 | §1.1 states X25519 gives no forward secrecy against a quantum adversary. |
| L9 | §13 rows 1, 8, 10 corrected: row 1 inherits H1/H2, key commitment conditional (Q7), R4 is SHOULD and may be unimplementable (Q6). |
