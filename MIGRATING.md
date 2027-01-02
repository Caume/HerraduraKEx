# Migration Guide

This document consolidates every breaking change in the Herradura Cryptographic Suite's
history into one place. Individual `CHANGELOG.md` entries flagged each of these at the
time (search for "BREAKING" or "wire-format breaking" there for full technical detail);
this file exists so a reader doesn't have to reconstruct the list by scanning years of
changelog entries.

**Migrating to 2.0.0 itself introduces no new protocol or wire-format changes.** The
2.0.0 tag marks the CLI/PEM surface as a stable baseline going forward — see
[Migrating to 2.0.0](#migrating-to-200) below. Read the sections below for whichever of
these five breaks fall between your current version and the version you're upgrading to.
Three of them (1–3) predate 2.0.0. Of the two after it, the HKEX-RNL ring-dimension
move in v2.7.19 is the only one that leaves affected keys insecure rather than merely
incompatible — if you are on any version before v2.7.19 and use HKEX-RNL, start at
[section 4](#4-hkex-rnl-ring-dimension-256--1024-v2719).

The fifth is the reason the version is **3.0.0**. It is narrow in reach — it touches only
HKEX-RNL at a non-default `--bits N` below 256, and n = 1024 output is byte-for-byte
unchanged — but it changes what an existing `--algo` value produces, which is exactly
the surface the 2.0.0 tag froze. A break of that surface is a MAJOR bump regardless of
how few artifacts it reaches, so it gets one.

The seventh, in v3.3.0, is the only one on this list that leaves every stored artifact
readable and still breaks interoperation: `hpke-stern-kem` keys and ciphertexts are
unchanged byte-for-byte, but the *shared secret* derived from them is not. Nothing needs
regenerating; both ends simply have to be on the same side of the upgrade.

The ninth, in v5.0.0, is the widest on this list: it changes the NL-FSCX v2 round
function itself, so **five** constructions break together — `hske-nla2`, `hpke-nl`,
`hske-duplex`, `fpe` and `twk`. For the two unauthenticated ones the failure is silent,
as in section 8.
See [section 9](#9-nl-fscx-v2-round-constants-v500).

The nineteenth is the reason the version is **9.0.0**, and it is the narrowest MAJOR on
this list: it changes only what `--algo hske-nla1` ACCEPTS, and only below 256 bits, where
no two of the four language ports ever agreed in the first place. Nothing at the default
width moves by a byte. It gets a MAJOR bump anyway, because changing what an existing
`--algo` accepts is the 2.0.0 surface — the same reading that made section 5 a 3.0.0. The
failure it removes was the worst shape on this list: `dec` wrote the wrong plaintext and
**exited 0**, in 16 of the matrix's cells. See [section 19](#19-hske-nla1-refuses-any-width-but-256-v900).

The twenty-fourth is the reason the version is **10.0.0**, and it is the widest on this
list. It changes how many rounds NL-FSCX v1 runs in its three hash-like modes (n/4 = 64 to
3n/4 = 192): the **HFSCX-256 hash**, **HSKE-NL-A1's keystream and MAC key**, and the
**WOTS chain step**. Almost everything in the suite passes through HFSCX-256, so almost
every stored artifact changes: digests, signatures, password-protected private keys,
`.hkx` files and every `hske-nla1` ciphertext. **Decrypt and re-export anything you need
with a pre-10.0.0 build before upgrading**; plain `hske-nla1` ciphertexts fail silently.
See [section 24](#24-nl-fscx-v1s-modes-run-3n4-rounds-v1000).

The twenty-fifth is the reason the version is **11.0.0**, and it is a **security fix**.
From 10.0.0 to 10.0.4, HFSCX-256 had a free collision, H(b ‖ 0^32) = H(0^32 ‖ b) for every
32-byte b. 11.0.0 changes its compression function from Davies–Meyer to
Matyas–Meyer–Oseas. Every HFSCX-256 output changes, but plain `hske-nla1` ciphertexts and
key pairs do not. **Decrypt and re-export with a 10.x build before upgrading**; nothing
in this break fails silently. See [section 25](#25-hfscx-256s-compression-is-matyasmeyeroseas-v1100).

The twenty-sixth is the reason the version is **12.0.0**. The HPKS-NL / HPKS-T Schnorr
challenge and the Stern-F chain hash stop feeding attacker-chosen input to NL-FSCX v1's B
and hash with HFSCX-256-DS instead. Every `hpks-nl`, threshold, `hpks-stern`, ring and
credential signature changes, and so does the `hpke-stern` session key. **Keys do not
change; re-sign on 12.0.0+.** Old signatures are refused, not misread. See
[section 26](#26-the-schnorr-challenge-and-the-stern-hash-use-hfscx-256-ds-v1200).

The twenty-seventh is the reason the version is **13.0.0**. `hske`, `hske-nla2`,
`hske-nla3`, `fpe` and `twk` now refuse any key width but 256 in all four CLIs, as the
duplexes already did in three. Below 256 they never interoperated, and at 224 `hske-nla2`
and `hske-nla3` could not even read their own ciphertexts back. A raw `0x` hex key file
takes its width from its digit count. **At 256 bits from a PEM key nothing changes.**
Decrypt narrow artifacts with the 12.x build that wrote them first. See
[section 27](#27-the-256-fixed-symmetric-algos-refuse-other-widths-and-hex-keys-take-their-width-from-the-digit-count-v1300).

The twenty-ninth is the reason the version is **14.0.0**. `nl_v2_key_is_valid` now
refuses every NL-FSCX v2 key whose δ(K) has its set bits in a cyclic arc of n/4 bits or
fewer, not only the two affine values. So `hske-nla2` refuses more keys at `enc` and
`dec`. A key minted by `genpkey`, `kex` or any other generator is refused with
probability about 2^−96. In practice only hand-written keys are affected: a SESSION KEY
PEM or a `0x` hex key such as 1, 2^95 or 0xff…fe. **Decrypt anything under such a key
with a 13.x build before upgrading.** See
[section 29](#29-nl-fscx-v2-keys-are-screened-by-the-arc-of-delta-v1400).

The thirtieth is the reason the version is **15.0.0**, and it is a **security fix** in
two parts. `sign` and `verify` now pre-hash with HFSCX-256 by default, where the old
default signed only the first 32 bytes of the input. And `verify` / `cred-verify` refuse
a Stern-F, ring, ZKBoo, ZKB++ or HCRED artifact that declares fewer than 219
Fiat-Shamir rounds, which a forger could otherwise grind. **Keys do not change.
Re-sign on 15.0.0+, or pass `--digest none` / `--min-rounds N` on the verify side to
check an old artifact.** Nothing fails silently. See
[section 30](#30-sign-pre-hashes-by-default-and-verifiers-enforce-a-round-floor-v1500).

The thirty-first ships in the same release. Every CLI now refuses a key whose PEM label
the operation does not accept, such as an HKEX-GF key passed to `sign --algo
hpks-stern`. The GF keys (`hkex-gf`, `hpks`, `hpks-nl`, `hpke`, `hpke-nl`) stay
interchangeable, as do the two Stern keys. Only mismatched keys stop working, and they
fail with "wrong key type". See
[section 31](#31-every-cli-checks-a-keys-label-against-the-operation-v1500).

The thirty-second ships in the same release too. A PEM file with the wrong number of
DER items, or a width or size field out of range, is now refused with one line by every
CLI, where Go used to panic and Python to print a traceback. Files the CLIs write are
unaffected. See
[section 32](#32-malformed-artifacts-are-refused-not-crashed-on-v1500).

The thirty-third ships in the same release as well. Every CLI now refuses a peer value
that makes the secret a constant: a GF(2^n)\* public key or ciphertext R of 0 or 1, or an
HKEX-RNL peer C that is zero, sparse or clustered. Go and Python accepted the GF ones,
and verified a forgeable signature under a public key of 1. The C and Java CLIs now also
refuse a key width they do not run, where C used to compute a wrong answer and exit 0.
See [section 33](#33-degenerate-peer-values-and-unsupported-widths-are-refused-v1500).

The thirty-fourth ships in the same release too. Every CLI now refuses a second encoding
of a valid artifact: bytes after a PEM's DER SEQUENCE, after a raw-body PEM's last field
or after an `.hkx` file's tag; a field wider than its writer pads it to, or encoded at any
other width than the one its writer uses; and an HPKS signature whose stored challenge is
not the recomputed one. It also refuses HKEX-RNL and QC-MDPC values out of range. Files
the CLIs write are unaffected, except an HKEX-RNL response from an older Go CLI. See
[section 34](#34-one-encoding-per-artifact-v1500).

The thirty-fifth ships in the same release. `genpkey --algo hpks-zkp-nl --bits 256` used
to write an n = 8 key and exit 0 in Python, Go and Java; it is now refused, because
n = 64 is the most the PEM can carry. See
[section 35](#35-genpkey-hpks-zkp-nl---bits-means-what-it-says-v1500).

The thirty-sixth ships in the same release. The Python CLI's `genpkey --algo hcred`
writes an n = 256 key, as C, Go and Java always have; it wrote n = 32, which C and Java
refuse. See [section 36](#36-python-genpkey-hcred-defaults-to-n--256-v1500).

The eighth is the reason the version is **4.0.0**, and it is the one on this list most
likely to lose data if it is ignored. `fpe` and `twk` ciphertexts written by any earlier
build cannot be decrypted by 4.0.0+, and because both subcommands are unauthenticated
permutations the failure is **silent** — you get plaintext-shaped garbage, not an error.
If you have stored any, decrypt them with a pre-4.0.0 build first. See
[section 8](#8-fpe-and-twk-subkey-derivation-v400).

The eighteenth is the reason the version is **8.0.0**, and it is the only entry on this
list that is a **security fix rather than a format change**. No stored key changes, no
PEM field moves, and every private and public key you hold stays valid. What changed is
what `verify --algo hpks-stern` ACCEPTS — because the rule it applied before bound
nothing, and signatures could be forged from the public key alone. See
[section 18](#18-hpks-stern-f-binds-the-witness-weight-v800), and read it before
trusting any signature made by an earlier build.

---

## Summary table

| Break | Introduced in | Affects | Action required |
|---|---|---|---|
| [HKEX → HKEX-GF; HPKS/HPKE → Schnorr/El Gamal](#1-hkex--hkex-gf-hpkshpke--schnorrel-gamal-v140) | v1.4.0 | Library API only (predates the CLI/PEM format) | None — no PEM artifacts from this era exist |
| [HFSCX-256 → HFSCX-256-DM](#2-hfscx-256--hfscx-256-dm-v190) | v1.9.0 | Hash digests, pre-hashed signatures, AEAD tags | Regenerate on v1.9.0+ |
| [Stern parity-matrix (H) finalization](#3-stern-parity-matrix-h-finalization-v1935) | v1.9.35 | HPKS-Stern-F keys/signatures, HPKE-Stern-F ciphertexts | Regenerate on v1.9.35+ |
| [HKEX-RNL ring dimension 256 → 1024](#4-hkex-rnl-ring-dimension-256--1024-v2719) | v2.7.19 | HKEX-RNL private/public keys, kex responses, ZKP-RNL proofs | Regenerate on v2.7.19+ — the old keys are not just incompatible, they are insecure |
| [HKEX-RNL small-ring session-key width](#5-hkex-rnl-small-ring-session-key-width-v300) | v3.0.0 | `HERRADURA SESSION KEY` PEMs from `kex --algo hkex-rnl --bits N` with N < 256 | Redo the handshake on v3.0.0+; nothing to do at the default ring |
| [`SternSig` is heap-backed and carries its own round count](#6-sternsig-is-heap-backed-and-carries-its-own-round-count-v310) | v3.1.0 | C code using `herradura.h` directly (`SternSig`, `hpks_stern_f_sign`/`-verify`, `hcred_issue`) | Add `stern_sig_alloc`/`stern_sig_free` around each `SternSig`. **No PEM, wire-format or CLI break** — existing signatures still verify byte-for-byte |
| [HPKE-Stern-KEM session-key derivation](#7-hpke-stern-kem-session-key-derivation-v330) | v3.3.0 | Shared secrets from `--algo hpke-stern-kem` and `--algo hybrid-rnl-stern`; anything encrypted under one | Both peers must be on v3.3.0+. **No key or ciphertext format change** — existing keys and ciphertexts are still read; only the derived secret differs |
| [`fpe` and `twk` subkey derivation](#8-fpe-and-twk-subkey-derivation-v400) | v4.0.0 | Every `fpe` and `twk` ciphertext written by any earlier build | **Decrypt with a pre-4.0.0 build before upgrading.** Old ciphertexts cannot be recovered by 4.0.0+, and the failure is silent |
| [NL-FSCX v2 round constants](#9-nl-fscx-v2-round-constants-v500) | v5.0.0 | Every `hske-nla2`, `hpke-nl`, `hske-duplex`, `fpe` and `twk` ciphertext written by any earlier build | **Decrypt with a pre-5.0.0 build before upgrading.** Five constructions at once; for `fpe`/`twk` the failure is silent |
| [`nl-zkboo` and `rnl-sigma` message padding, Python CLI only](#10-nl-zkboo-and-rnl-sigma-message-padding-python-cli-only-v600) | v6.0.0 | `sign --algo nl-zkboo` / `--algo rnl-sigma` signatures produced by the **Python** CLI over a message whose length is not exactly 32 bytes | Re-sign on v6.0.0+. Those signatures never verified under the C or Go CLIs anyway — that was the bug |
| [HPKE-Stern-KEM moves to BIKE-128 parameters](#17-hpke-stern-kem-moves-to-bike-128-parameters-v700) | v7.0.0 | Every `hpke-stern-kem` key and ciphertext, and every `hybrid-rnl-stern` artifact carrying one | **Regenerate on v7.0.0+.** `r` sizes the wire format, so old artifacts are unreadable — but the row is demo-only and the old parameters were worth ~2^21 operations, so nothing with a security claim is being broken |
| [HPKS-Stern-F binds the witness weight](#18-hpks-stern-f-binds-the-witness-weight-v800) | v8.0.0 | Every `hpks-stern` signature, and every HPKS-Stern-Ring, HCRED-issuance and `hybrid-rnl-stern` artifact carrying one | **Re-sign on v8.0.0+, and treat every pre-8.0.0 signature as unverified.** Keys are unchanged and still valid; the old verification rule bound nothing, so it accepted forgeries |
| [`hske-nla1` refuses any width but 256](#19-hske-nla1-refuses-any-width-but-256-v900) | v9.0.0 | `enc`/`dec`/`encfile`/`decfile --algo hske-nla1` with a session key narrower than 256 bits | **Nothing at the default 256 bits.** A narrow-width ciphertext was only ever readable by the port that wrote it — decrypt it with a pre-9.0.0 build of THAT language and re-encrypt at 256 |
| [NL-FSCX v1's modes run 3n/4 rounds](#24-nl-fscx-v1s-modes-run-3n4-rounds-v1000) | v10.0.0 | Every HFSCX-256 digest and MAC, so every signature, password-protected private key, `.hkx` file, `--aead` tag and hash-derived session secret; every `hske-nla1` ciphertext; every `hpks-wots` / `hpks-xmss` key | **Decrypt and re-export with a pre-10.0.0 build before upgrading; regenerate WOTS/XMSS keys and re-sign.** Plain `hske-nla1` fails silently |
| [HFSCX-256's compression is Matyas–Meyer–Oseas](#25-hfscx-256s-compression-is-matyasmeyeroseas-v1100) | v11.0.0 | Every HFSCX-256 digest and MAC, so every signature, password-protected private key, `.hkx` file, `--aead` tag and hash-derived session secret; every `hpks-wots` / `hpks-xmss` key | **Decrypt and re-export with a 10.x build before upgrading; regenerate WOTS/XMSS keys and re-sign.** Plain `hske-nla1` is unchanged |
| [The Schnorr challenge and the Stern hash use HFSCX-256-DS](#26-the-schnorr-challenge-and-the-stern-hash-use-hfscx-256-ds-v1200) | v12.0.0 | Every `hpks-nl` signature and HPKS-T aggregate / signature; every `hpks-stern`, ring and HCRED credential signature; `hpke-stern` session keys | **Re-sign on 12.0.0+, and redo `hpke-stern` exchanges.** Keys, `hpke-stern-kem` and everything else are unchanged |
| [NL-FSCX v2 keys are screened by the arc of delta](#29-nl-fscx-v2-keys-are-screened-by-the-arc-of-delta-v1400) | v14.0.0 | `hske-nla2` keys with arc(δ(K)) ≤ 64: hand-written keys only (a generated key is affected with probability about 2^−96) | **Decrypt with a 13.x build and re-encrypt under a generated key.** Nothing else changes |
| [`sign` pre-hashes by default, and verifiers enforce a round floor](#30-sign-pre-hashes-by-default-and-verifiers-enforce-a-round-floor-v1500) | v15.0.0 | Every signature made with the default `--digest` (none) by an earlier build, and every `hpks-stern` / `hpks-ring` / `nl-zkboo` / `nl-zkbpp` / HCRED artifact below 219 rounds, which includes the old 32-round `hpks-stern` / `hpks-ring` default and C's 4-round `cred-prove` | **Re-sign on 15.0.0+.** To check an old signature, verify with `--digest none` and/or `--min-rounds N`. Keys are unchanged |
| [Every CLI checks a key's label against the operation](#31-every-cli-checks-a-keys-label-against-the-operation-v1500) | v15.0.0 | Any command given a key of the wrong type, e.g. an `hpke-nl` key for `hpke-nl3`, a Stern key for `hpks`, or a private key as `--pubkey` | **Pass the key the operation names** (`genpkey --algo <that algo>`). The GF keys stay interchangeable with each other, as do the two Stern keys |
| [Malformed artifacts are refused, not crashed on](#32-malformed-artifacts-are-refused-not-crashed-on-v1500) | v15.0.0 | Only hand-built or damaged PEM files: a DER SEQUENCE with missing or extra items, or an out-of-range width / ring / size field | **Nothing**, for files the CLIs wrote. A damaged file now fails with "malformed PEM '<label>': <k> DER items, expected <n>" or a one-line bound error |
| [Degenerate peer values and unsupported widths are refused](#33-degenerate-peer-values-and-unsupported-widths-are-refused-v1500) | v15.0.0 | A GF public key or ciphertext R of 0 or 1; an HKEX-RNL peer C or C_B that is zero, sparse or clustered; in C and Java, any key or artifact whose declared width is not 256 (or the compiled RNL n / QC-MDPC r) | **Nothing**, for files a CLI generated at its default width. For a 32/64/128-bit GF key, use the Go or Python CLI, which run those widths |
| [One encoding per artifact](#34-one-encoding-per-artifact-v1500) | v15.0.0 | Bytes after a DER SEQUENCE, a raw-body PEM's last field or an `.hkx` tag; a DER field wider than its writer's width or encoded another way; a non-shortest DER length; an HKEX-RNL or QC-MDPC value out of range; an HPKS signature whose stored e or n does not match | **Nothing**, for files a CLI wrote. Re-run an HKEX-RNL exchange whose response came from a pre-15.0.0 Go CLI; regenerate any artifact a tool edited by hand |
| [`genpkey hpks-zkp-nl --bits` means what it says](#35-genpkey-hpks-zkp-nl---bits-means-what-it-says-v1500) | v15.0.0 | `genpkey --algo hpks-zkp-nl --bits 256` (Python, Go, Java), which wrote an n = 8 key | Drop `--bits 256`, or pass a width from 2 to 64; existing keys are unchanged |
| [Python `genpkey hcred` defaults to n = 256](#36-python-genpkey-hcred-defaults-to-n--256-v1500) | v15.0.0 | `genpkey --algo hcred` with the Python CLI and no `--bits`, which wrote an n = 32 key | Nothing, unless you relied on n = 32: pass `--bits 32`. Existing keys still load |

---

## 1. HKEX → HKEX-GF; HPKS/HPKE → Schnorr/El Gamal (v1.4.0)

**What changed:** The original HKEX key exchange was proven broken — its shared secret
`sk = S_{r+1}·(C⊕C2)` is directly computable from the two public wire values alone, with
no private key needed (see `SecurityProofs.md` history, Theorem 7). v1.4.0 replaced it
with HKEX-GF (standard Diffie-Hellman over `GF(2^n)*`), and replaced the equally
trivially-reversible XOR-based HPKS/HPKE constructions with a Schnorr signature and El
Gamal encryption respectively.

**What's incompatible:** Nothing you need to act on. This break happened at the library
API level, years before `HerraduraCli/` (the PEM-producing CLI) existed — see TODO #25
in `TODO_DONE.md`. No PEM file was ever produced under the old HKEX/HPKS/HPKE
constructions, so there is nothing to regenerate.

**Action required:** None.

---

## 2. HFSCX-256 → HFSCX-256-DM (v1.9.0)

**What changed:** The HFSCX-256 hash's compression function was upgraded to a
Davies-Meyer construction (renamed HFSCX-256-DM): every compression step now feeds the
pre-compression state back in, `C_DM(s, m) = F_1^{64}(s, m) ⊕ s` instead of
`C(s, m) = F_1^{64}(s, m)`. This closes a fixed-point weakness — see
`SecurityProofs-6.md` §11.9.8.

> **Correction (v2.7.12, TODO #215):** this entry originally also claimed the change
> "aligns the construction with one of the 12 provably-secure PGV compression
> functions". That claim is withdrawn: the PGV results hold in the ideal-*cipher*
> model and require a per-block permutation, which `nl_fscx_v1` is not. The
> fixed-point benefit above is unaffected, and the bounds are re-derived in the
> ideal-random-function model in `SecurityProofs-6.md` §11.9.12 — where every
> previously published figure still holds. Nothing about the v1.9.0 wire-format
> change or the action required below is altered.

**What's incompatible:** Any HFSCX-256 digest, `--kdf hfscx-256` derived key,
pre-hash-signed message digest, or HSKE-NL-AEAD authentication tag computed before
v1.9.0. Because HFSCX-256(-DM) is used as the KDF on `kex --kdf hfscx-256`, as the
pre-hash for `sign`/`verify --digest hfscx-256`, and inside HSKE-NL-AEAD's tag
computation, all three of those outputs change.

**Action required:** If any of your stored digests, KDF-derived session keys,
pre-hash-signed signatures, or AEAD ciphertexts/tags were produced before v1.9.0,
regenerate them on v1.9.0 or later. Ordinary HKEX-GF/HKEX-RNL key exchange (without
`--kdf hfscx-256`) and non-AEAD HSKE encryption are unaffected — they don't invoke the
hash at all.

---

## 3. Stern parity-matrix (H) finalization (v1.9.35)

**What changed:** The HPKS-Stern-F / HPKE-Stern-F public parity-check matrix H is
generated by hashing row seeds through NL-FSCX v1. Before v1.9.35, that raw output was
truncated to n bits directly; v1.9.35 routes it through HFSCX-256-DM first (matching
what `_stern_hash` had already done since v1.6.0), fixing a range-compression weakness
that made H distinguishable from a uniform random binary matrix (~21–28% distinct rows
at n=32, predicted far worse at n=256) — see `SecurityProofs-5.md` §11.8.4.

**What's incompatible:** H changes, so **every** HPKS-Stern-F public key, syndrome, and
signature, and every HPKE-Stern-F KEM ciphertext, generated before v1.9.35 is
incompatible with v1.9.35+. This is unrelated to and independent of item 2 above —
regenerating for the HFSCX-256-DM break does not also fix this one, and vice versa.

**Also relevant:** v1.9.36 (the very next release) fixed two *separate* bugs that broke
cross-language HPKS-Stern-F signature interop (Python-signed signatures failing C/Go
verification and vice versa) — a challenge-derivation mismatch and a syndrome
byte-ordering mismatch, unrelated to the H-matrix change itself. If you're regenerating
Stern-F artifacts anyway, use v1.9.36+ rather than stopping at v1.9.35, so
cross-language verification works correctly too (`CliTest/test_stern_interop.sh`
exercises all 9 Python/C/Go sign→verify combinations).

**Action required:** If any HPKS-Stern-F or HPKE-Stern-F key material was generated
before v1.9.35, regenerate it on v1.9.36 or later.

---

## Migrating to 2.0.0

If you are already on v1.9.36 or later, **2.0.0 requires no action** — it introduces no
protocol, CLI, or wire-format changes of its own. It marks the point at which the
CLI/PEM surface (subcommands, flags, PEM boundary labels) is treated as a stable
baseline: from 2.0.0 forward, a change of this kind will bump the MAJOR version and get
its own entry in this file, rather than being buried in a PATCH-level `CHANGELOG.md`
entry as the three breaks above were.

If you're upgrading from before v1.9.35, read all three sections above in order, since
your artifacts may be affected by more than one of them.

---

## 4. HKEX-RNL ring dimension 256 → 1024 (v2.7.19)

**What changed:** The HKEX-RNL ring dimension moved from `n = 256` to `n = 1024`.
`q = 65537`, `p = 4096`, `eta = 1`, and `pp = 4` are all unchanged.

**Why:** TODO #216 computed the deployed parameters directly instead of citing them and
found HKEX-RNL was worth about **32 classical / 29 quantum Core-SVP bits**, not the
~105/~100 previously documented — and that HKEX-RNL-128 at `n = 512`, which the docs
promoted as the production-track answer, reached only ~87/~79. Neither met the 128-bit
claim. TODO #223 selected `n = 1024`, which reaches ~206 classical / ~187 quantum.

`n = 768` was considered and **rejected as unsound**: `x^768 + 1` factors over the
integers as `(x^256 + 1)(x^512 - x^256 + 1)`, so the ring CRT-splits and a short secret
stays short under projection into the 256-dimensional component — worth only ~39/~36
bits. `x^1024 + 1` is the 2048th cyclotomic polynomial, irreducible over Q, so no such
projection exists.

**What's incompatible:**

- `HERRADURA HKEX-RNL PRIVATE KEY` and `HERRADURA HKEX-RNL PUBLIC KEY` PEM files —
  the ring elements are four times as long, and the encoded `n` field changes.
- `HERRADURA HKEX-RNL RESPONSE` PEM files — both the public element and the
  reconciliation hint grow with `n`.
- ZKP-RNL (`rnl-sigma`) proofs, which are statements about an HKEX-RNL key.
- `hybrid-rnl-stern` key exchange, whose Ring-LWR half is HKEX-RNL.

A new build rejects an old key with a ring-size mismatch rather than misinterpreting it,
because `n` is carried explicitly in every RNL PEM.

**Action required:** regenerate HKEX-RNL keypairs on v2.7.19 or later:

```
herradura genpkey --algo hkex-rnl --out alice.pem
herradura pkey --in alice.pem --pubout --out alice_pub.pem
```

Unlike the earlier breaks in this document, this one is not merely a format change.
Keys generated before v2.7.19 are at ~32-bit security and any HKEX-RNL session
established with them should be treated as compromised, not merely stale. There is no
migration path that preserves an old key, and there should not be one.

**Costs of the move:** public keys grow from 384 to 1536 bytes, and a handshake costs
roughly 5x what it did (the NTT is O(n log n), so 4x the dimension is about 5x the
work). The derived session key is unchanged at 256 bits — the ring dimension and the key
width are now separate quantities, where before they were the same number.

**Small rings still work.** `--bits N` still overrides the ring dimension for interop
and testing. They were never at 128-bit security and still are not; `--bits` is not a
supported way to opt out of this migration.

> **Correction (v3.0.0, TODO #228):** this paragraph originally added that rings below
> 256 "keep deriving an N-bit key as they always did". That was never true of all four
> CLIs — they disagreed four ways — and as of v3.0.0 it is true of none of them. The
> derived session key is 256 bits at every ring dimension; see
> [section 5](#5-hkex-rnl-small-ring-session-key-width-v300).

**Not affected:** HCRED keeps its own ring at `n = 256`. It shares HKEX-RNL's ring
arithmetic but its remaining parameters are tuned for that dimension, and its security is
tracked separately; its PEM files are unchanged. The assembly, NASM, and Arduino targets
run `RNL_N = 32` and are unchanged — they were demo-only before this migration and remain
so.
---

## 5. HKEX-RNL small-ring session-key width (v3.0.0)

**What changed:** For HKEX-RNL, the derived session key is now **256 bits at every ring
dimension**. Before v3.0.0 the CLIs labelled it with the ring-dependent reconciliation
width, so at `--bits N` for N < 256 the wire format claimed an N-bit key.

**Why:** The two are different quantities and only coincide at n >= 256. Reconciliation
extracts 2 bits from each of `key_bits/2` coefficients, so an n-coefficient ring bounds
how much *raw* entropy the handshake can yield — that is genuinely n bits at a small
ring. But the contributory KDF that turns that raw value into the session key is
`HFSCX-256(K_raw || n_A || n_B)`, whose output is 256 bits regardless. Labelling the
output with the input's width made the two numbers disagree, and each CLI reconciled the
disagreement differently: Python wrote the full 256-bit digest under an `nbits=64`
label, Go truncated the digest to 64 bits to match the label, Java did a third thing, and
C — which had only ever encoded 256 here — could not read a small ring at all. Fixing it
in C's direction is the only choice that changes nothing at the deployed ring.

**What's incompatible:**

- `HERRADURA SESSION KEY` PEM files produced by `kex --algo hkex-rnl --bits N` with
  N < 256, and any HSKE ciphertext encrypted under such a key. The HSKE block width at a
  small ring goes from N bits to 256.

Nothing else. `HERRADURA HKEX-RNL PRIVATE KEY`, `PUBLIC KEY`, and `RESPONSE` PEMs are
unchanged at every ring dimension, small rings included — a RESPONSE PEM already stored
the full 256-bit derived key; only the width the reader *ascribed* to it was wrong.

**Action required:** none at the default ring. `n = 1024` output is byte-for-byte
identical before and after, and `KAT/pem/`'s n=1024 artifacts are unchanged across this
release to demonstrate it. If you kept a small-ring session key or a ciphertext under
one, redo the handshake on v3.0.0 or later:

```
herradura kex --algo hkex-rnl --their alice_pub.pem --out bob_resp.pem
herradura kex --algo hkex-rnl --our alice.pem --their bob_resp.pem --out alice_sk.pem
```

(The responder line carried `--our bob.pem` when this section was written.  Section 63
removed it in v22.0.0 and `kex` now refuses it there, so the command above is the v22
spelling -- the remediation itself is unchanged.)

**Scope note:** `--bits N` below 256 is a demo and interop facility and was never at a
security claim, so this is a correctness and interoperability fix, not a vulnerability.
No two CLIs previously agreed on the old behaviour, so there was no interoperable format
to preserve here — but it does change what an existing `--algo` value produces, and that
is a break of the surface 2.0.0 froze whether or not anything depended on it. Hence
3.0.0 rather than a patch release.

---

## 6. `SternSig` is heap-backed and carries its own round count (v3.1.0)

**This is a C source-compatibility break only.** No PEM changes, no wire-format change, no
CLI flag removed or repurposed. Signatures and HCRED credentials produced by any earlier
version still verify byte-for-byte, and the DER encoding of an existing 32-round signature
is unchanged down to the byte (`02 01 20`). If you only use the CLIs, there is nothing to
do — this release strictly *widens* what they accept.

**What changed:** `SternSig` was a fixed-size struct whose arrays were dimensioned by the
compile-time `SDF_ROUNDS`:

```c
typedef struct {
    BitArray c0[SDF_ROUNDS], c1[SDF_ROUNDS], c2[SDF_ROUNDS];
    int      b[SDF_ROUNDS];
    BitArray resp_a[SDF_ROUNDS], resp_b[SDF_ROUNDS];
} SternSig;
```

It now carries the round count as data, with heap-allocated arrays:

```c
typedef struct {
    int       rounds;
    BitArray *c0, *c1, *c2;
    int      *b;
    BitArray *resp_a, *resp_b;
} SternSig;
```

**Why:** the round count has always been on the wire — item[1] of the DER SEQUENCE — but
the C reader compared it against its own `SDF_ROUNDS` and rejected any mismatch. Two C
builds with different `SDF_ROUNDS` were therefore mutually unreadable in both directions,
and the `SDF_ROUNDS=32 -> 219` upgrade path documented for 128-bit Fiat-Shamir soundness
was unreachable from C without recompiling every peer in lockstep. It also meant
cross-language HCRED interop was only ever exercised at 32 rounds, because CI asked the
Python and Go issuers for `--rounds 32` to match C. See TODO #236.

**What's incompatible:** C code that includes `herradura.h` and declares a `SternSig`
directly. The dangerous part is that such code **still compiles**: the struct is smaller
now, and the members are pointers rather than arrays, so a bare

```c
SternSig sig;
hpks_stern_f_sign(&sig, &msg, &e, &seed, urnd);   /* undefined behaviour */
```

passes the compiler and then writes through uninitialized pointers at run time. There is
no diagnostic. Audit for `SternSig` declarations rather than relying on the build to find
them.

**Action required:**

```c
SternSig sig;
stern_sig_alloc(&sig, SDF_ROUNDS);            /* or SDF_PRODUCTION_ROUNDS (219) */
hpks_stern_f_sign(&sig, &msg, &e, &seed, urnd);
int ok = hpks_stern_f_verify(&sig, &msg, &seed, syndr);
stern_sig_free(&sig);
```

`stern_sig_load` / `stern_sig_load_label` allocate the signature themselves, from the
round count in the PEM — call `stern_sig_free` when done, and do not `stern_sig_alloc`
beforehand. `hpks_stern_f_sign` and `hpks_stern_f_verify` both follow `sig->rounds`;
`SDF_ROUNDS` is now only the default a caller passes to `stern_sig_alloc`, never a
constraint on what can be read. Decoded round counts are bounded to
`[1, SDF_MAX_ROUNDS]` (4096) so a hostile PEM cannot drive an unbounded allocation.

**Also new:** `sign --algo hpks-stern --rounds N` and `cred-issue --rounds N` in the C
CLI, matching the Go and Python CLIs. This is what makes the version bump a MINOR rather
than a PATCH; the C CLI previously took the round count only at compile time via
`-DSDF_ROUNDS=219`, which remains supported and still sets the *signing* default.

---

## 7. HPKE-Stern-KEM session-key derivation (v3.3.0)

**What changed:** `hpke-stern-kem` decapsulation gained a Fujisaki-Okamoto transform with
implicit rejection (TODO #235 Part 2), and the session key it derives changed with it:

| | before v3.3.0 | v3.3.0 onward |
|---|---|---|
| success | `HFSCX-256(e0 \|\| e1)` | `HFSCX-256-DS(0x10, e0 \|\| e1 \|\| C)` |
| failure | *error: no key* | `HFSCX-256-DS(0x11, z \|\| C)`, `z = HFSCX-256-DS(0x12, h0 \|\| h1)` |

**Why:** decapsulation used to report failure — a distinct return value in the library and
a distinct exit status plus stderr message at all four CLIs. That signal was the oracle the
GJS reaction attack consumes to recover the private key (`SecurityProofs-5.md` §11.8.7,
TODO #218 §5–§6). Removing it means decapsulation must return *something* on failure, and
the standard construction returns a pseudorandom key bound to the ciphertext. The success
path was domain-separated and bound to the ciphertext in the same change: HFSCX-256 is
Merkle-Damgard, so length extension applies, and an FO transform hashes attacker-influenced
data.

**What's incompatible:** the derived shared secret, and only that. Specifically:

- A v3.3.0 peer and a pre-v3.3.0 peer running `enc`/`dec --algo hpke-stern-kem` against
  each other will each derive a *different* 32-byte key, and — because the failure path is
  now silent — **neither will report an error.** The decryption simply produces garbage.
  The same applies to `kex --algo hybrid-rnl-stern`, whose KEM half feeds the combiner.
- Anything encrypted under a session key derived before v3.3.0 cannot be decrypted by
  re-running decapsulation on v3.3.0+. If you have stored such a ciphertext and still need
  it, decrypt it with a pre-v3.3.0 build first.

**What is *not* incompatible:** `HERRADURA QC-MDPC` private keys, public keys and
ciphertext PEMs are all unchanged byte-for-byte and are still read by both sides. The
implicit-rejection secret `z` is *derived* from `h0 || h1` rather than stored, precisely so
that no PEM field had to be added and existing private keys keep working. The CLI surface
— subcommands, flags, `--algo` values — is unchanged.

**Action required:** upgrade both ends together. There is nothing to regenerate: keep your
existing keys, and redo any handshake that spans the upgrade.

**Why this is a MINOR and not a MAJOR.** No PEM boundary label changed, no CLI flag was
renamed or removed, and no existing key, ciphertext or signature file became unreadable —
the surface the 2.0.0 tag froze is intact. What changed is a derived secret, in a protocol
classified **demo-only** in `SECURITY.md` for reasons this change does not alter. It is
recorded here anyway, because a silent wrong-key outcome is exactly the kind of break a
reader should not have to discover from a garbled plaintext.

**One further behavioural change to be aware of**, not a wire-format matter but the reason
a passing test can now be meaningless: a decoding failure (measured DFR ~0.225% per
encapsulation at the deployed toy parameters) no longer surfaces as an error. It surfaces
as a shared secret the two parties disagree on. Any script or application that treated
`dec --algo hpke-stern-kem` exiting 0 as proof of success is no longer testing the KEM —
it must compare output bytes. `CliTest/lib_dfr.sh` documents the retry policy this
implies.

---

## 8. `fpe` and `twk` subkey derivation (v4.0.0)

**What changed:** both subcommands derive their 256-bit subkey differently, and both run
more rounds.

| | before v4.0.0 | v4.0.0 onward |
|---|---|---|
| `fpe` subkey | `HFSCX-256(key ‖ ctx)` | `HFSCX-256-DS(0x20, len(key)_be8 ‖ key ‖ ctx)` |
| `twk` subkey | `HFSCX-256(key ‖ sector_be64 ‖ bidx_be32)` | `HFSCX-256-DS(0x21, len(key)_be8 ‖ key ‖ sector_be64 ‖ bidx_be32)` |
| step count | `I_VALUE` = 64 | `R_VALUE` = 192 |

Both derivations additionally reject the subkey and rehash if it lands in NL-FSCX v2's
degenerate affine class — a backstop that is effectively never taken, since the class is
about `2^-129` of the space and the subkey is a hash output.

**Why:** three defects, all found by TODO #241 and measured in `SecurityProofs-7.md`
§11.24.

1. *The two subcommands were the same function.* Neither derivation carried a
   domain-separation tag, so a 12-byte `fpe --context` equal to `twk`'s
   `sector_be64 ‖ bidx_be32` produced the identical subkey. `twk --decrypt` recovered
   what `fpe --encrypt` produced, byte-identically in the C, Go and Python CLIs. Two
   separately-advertised primitives reachable under one key were not independent.
2. *The key/tweak boundary was unencoded.* `key ‖ tweak` does not record where the key
   ends, so `(key=AB, ctx=C)` and `(key=A, ctx=BC)` collided — and the CLI takes key
   width from the session-key PEM, so key length was never fixed by the interface.
3. *The round count was a third of its parent's.* Both run HSKE-NL-A2's
   `nl_fscx_revolve_v2`, which A2 uses at 192 steps; these used 64. TODO #214's trail
   projection puts 64 rounds at `2^-119` against the 137 rounds it estimates for
   `2^-256`. Folded into this break rather than spent as a second one.

**What's incompatible:** every `fpe` and `twk` ciphertext ever written. There is no
format or length change — the files are the same 32 bytes they always were — but the
permutation that produced them is different, so a 4.0.0 build decrypts them to garbage.

**This failure is silent.** Both subcommands are unauthenticated permutations with no
tag, no checksum and no structure in the output. A 4.0.0 build handed a 3.x ciphertext
exits 0 and writes 32 plausible-looking bytes. Nothing will tell you the decryption was
wrong except comparing against the original plaintext. This is the single most important
line in this section.

**Action required — do this before upgrading:**

1. Find any stored `fpe` or `twk` output. If you have none, there is nothing to do; keys
   are unaffected, and `HERRADURA SESSION KEY` PEMs are read unchanged.
2. Decrypt it with a **pre-4.0.0** build, under the same key and tweak you encrypted it
   with.
3. Upgrade, then re-encrypt with 4.0.0+ if you still need it stored.

There is no conversion tool and no dual-read mode: the old derivation was removed rather
than kept behind a flag, because a flag that silently selects between two subkey
derivations is the same hazard in a different shape.

**What is *not* affected:** every other subcommand and protocol. `rand` is untouched.
Keys, public keys and all other PEM types are unchanged. The CLI surface — subcommands,
flags, `--algo` values — is unchanged; `fpe --context`, `twk --sector` and `twk --bidx`
all still mean exactly what they meant.

**Why this is MAJOR rather than MINOR.** It changes what an existing CLI surface
produces and makes existing files unreadable by a newer build, which is precisely what
CLAUDE.md reserves MAJOR for. That the affected protocols are classified `broken` and
`demo-only` in `SECURITY.md` does not downgrade it: the version number describes the
compatibility break, not the maturity of what broke.

**Still open after this change.** `fpe` is still not format-preserving encryption in the
SP 800-38G sense — no radix, no domain, 32 bytes in and 32 raw bytes out. TODO #242
scoped that out deliberately: renaming it, re-scoping it, or implementing a real
FF1/FF3-1 domain is a different decision from a wire-format fix, and bundling them would
have forced both at once. `SECURITY.md`'s `fpe` row records it meanwhile.

---

## 9. NL-FSCX v2 round constants (v5.0.0)

**What changed:** `nl_fscx_revolve_v2` and its inverse now XOR the 1-based round index
into the state before each step. One XOR per round.

```
before v5.0.0   for i in 1..r:   x = M(x ⊕ B) + δ(B)          every round identical
v5.0.0 onward   for i in 1..r:   x = M(x ⊕ i ⊕ B) + δ(B)      rounds differ
```

The single-step `nl_fscx_v2` is unchanged; only the revolve loops carry the constant.
`R_VALUE` stays at 192.

**Why:** without a round constant the cipher was `F_B^r` — one unvaried map iterated —
which `SecurityProofs-7.md` §11.25 and §11.26 found two consequences of. A slid pair very
nearly determines the key, and the ~`2^128` cost of finding one does not depend on the
round count, so adding rounds could never help. And `E_B` deviated measurably from an
ideal cipher on fixed points: at `n = 16` the median key had 4 where an ideal cipher has
1, and 76% of keys exceeded 1 against an ideal 37%. At some widths — 38/300 keys at
`n = 8`, 1/300 at `n = 16` — `F_B^r` was the **identity map**, though `256 ∤ 192` kept
that away from the deployed parameters.

Round constants remove all of it, and cost nothing measurable: `xdp+` is *exactly*
invariant under an XOR constant (§11.27.1), so TODO #214's differential trail bounds carry
over verbatim.

**What's incompatible — five constructions, not one:**

| affected | what breaks |
|---|---|
| `enc`/`dec --algo hske-nla2` | every ciphertext |
| `enc`/`dec --algo hpke-nl` | every ciphertext (El Gamal layer unchanged; the v2 envelope is not) |
| `enc`/`dec --algo hske-duplex` | every ciphertext |
| `fpe --encrypt`/`--decrypt` | every ciphertext |
| `twk --encrypt`/`--decrypt` | every ciphertext |

No key format changes. No PEM label changes. No CLI flag or `--algo` value changes.
`HERRADURA SESSION KEY` PEMs and every other key type are read exactly as before.

**The `fpe` and `twk` failures are silent**, for the same reason as section 8: both are
unauthenticated permutations with no tag and no structure in the output, so a v5.0.0 build
handed a 4.x ciphertext exits 0 and writes 32 plausible-looking bytes. `hske-nla2` and
`hske-duplex` go through the AEAD/PEM layer and will fail visibly.

**Action required — before upgrading:**

1. Identify any stored `hske-nla2`, `hske-duplex`, `fpe` or `twk` output.
2. Decrypt it with a **pre-5.0.0** build, under the same key and tweak.
3. Upgrade, then re-encrypt if you still need it stored.

There is no conversion tool and no dual-read mode: the constant-free path was removed
rather than kept behind a flag, because a flag selecting between two round functions is
the same hazard in a different shape.

**Not affected:** NL-FSCX **v1** and everything built on it — HSKE-NL-A1, HFSCX-256 and
every hash, signature and KEM that uses them — plus HKEX-GF, HKEX-RNL, the Stern family,
`rand`, and all classical constructions. The change is confined to the v2 revolve. The
Arduino and assembly ports were also left unchanged: their v2 is a separate 32-bit
construction with no wire compatibility to anything.

**Why this is MAJOR.** It makes existing ciphertexts unreadable by a newer build, which is
what CLAUDE.md reserves MAJOR for. That the four affected protocols are all rated
`demo-only`, `research` or `broken` in `SECURITY.md` does not downgrade it: the version
number describes the compatibility break, not the maturity of what broke.

**What it does *not* change: any rating.** `hske-nla2` and `twk` remain demo-only. The fix
removes the structural objections §11.25 and §11.26 raised, which puts the differential
trail bounds back in the binding position — and those are still key-averaged and
explicitly order-of-magnitude, with no PRP/SPRP reduction behind them. Removing an
objection is not supplying a proof.

---

## 10. `nl-zkboo` and `rnl-sigma` message padding, Python CLI only (v6.0.0)

**What changed.** The Python CLI now pads-or-truncates the message to 32 bytes before
signing and verifying with `--algo nl-zkboo` and `--algo rnl-sigma`, which is what the C
and Go CLIs have always done (`msg.b, KEYBYTES` in C; `msgPad(inBytes, 32)` in Go).

**Why this is a fix and not a design change.** The three implementations never agreed.
A signature produced by the Python CLI was rejected by the C and Go CLIs, and theirs by
Python — for both tags, for every message whose length was not exactly 32 bytes. Python's
own `nl-zkbpp` branch already carried the correction, with the comment *"Pad/truncate to
32 bytes to match C/Go behavior"*; `nl-zkboo` and `rnl-sigma` were simply missed when it
was applied. Nothing detected it because no test signed with one implementation and
verified with another for these tags — every existing cross-language test either used a
single CLI or checked each implementation against Python alone.

TODO #261 found it while porting the two tags to the Java CLI: the new Java code matched
Python, and then failed against C and Go.

**Who is affected.** Only the Python CLI, and only for messages that are not exactly 32
bytes long. Signatures over a 32-byte input (the common case, since these tags are
normally fed a digest) are unchanged and still verify.

**What to do.** Re-sign affected artifacts with v6.0.0 or later. There is nothing to
recover: an affected signature was, by construction, one that only the Python CLI would
ever have accepted.

**Direction of the fix.** Python was moved to match C and Go rather than the reverse, for
two reasons. Two of the three shipped implementations already padded, so this is the
smaller change to deployed behaviour; and truncating to the key width is this suite's
established CLI convention for signature inputs — `hpks-stern`, `hpks-ring` and the rest
do the same. `CliTest/test_zkp_hybrid_family.sh` now runs a full four-way
(signer × verifier) matrix for both tags, so the split cannot reopen silently.


## 11. `--digest` and `--kdf` value sets are now enforced in C and Go (v6.5.0)

**Who is affected:** callers of the C or Go CLI who pass a value these flags do not
recognise. Nothing stored on disk changes: no key, signature, ciphertext or session key
written by an earlier build becomes unreadable, and the bytes a valid invocation produces
are unchanged.

**What changed.** Both CLIs matched these flags with a single equality test and fell
through silently on anything else:

```c
if (digest && strcmp(digest, "hfscx-256") == 0) { /* pre-hash */ }
/* no else -- any other value, including a typo, took the raw-message path */
```

So `sign --digest hfscx256` (one missing hyphen) signed the RAW message and exited 0,
while the caller believed the input had been pre-hashed. Python rejects such a value via
argparse `choices=` and Java by name, so this was also a four-way disagreement about the
same command line. Both now fail closed:

```
sign: unsupported --digest hfscx256 (choices: none, hfscx-256)
```

`kex --kdf` moved in the other direction as well: `none` — Python's own default value —
was previously REJECTED by C and Go, and is now accepted as a no-op alias for omitting
the flag.

**What to do.** Fix any misspelled `--digest` or `--kdf` value in scripts; the new error
message names the accepted set. A script that was silently getting the raw-message path
from a typo was not doing what it appeared to, so re-check whether the signatures it
produced were meant to be over the digest. `--digest none` and `--kdf none` are now
accepted everywhere and mean exactly what omitting the flag means.

**Why this is not a MAJOR bump.** No wire format, PEM label, flag name or `--algo`
behaviour changed, and no stored artifact is affected. The change is a previously
accepted-but-meaningless input becoming an error, which follows the precedent set at
v6.4.0 (TODO #270), where C's silent 64-signer truncation was made to fail loudly under a
MINOR bump. `sp800227` remains Python-only and is rejected by name in the other three;
that divergence is recorded on the value-set axis in `spec/`'s `cli_flag_value_gaps`.

## 12. HPKST PEMs encode the trailing `n` minimally in Python and Java (v6.5.1)

**Who is affected:** nobody, for any stored artifact — but anyone who compares HPKST
PEMs byte-for-byte, or who has pinned their bytes in a test fixture, a checksum or a
golden file. Every CLI still reads both encodings, so nothing on disk becomes
unreadable and no ceremony breaks across the upgrade.

**What changed.** All five HPKS-T wire artifacts end with an `n` field carrying the key
size. Python and Java encoded it as a fixed 4-byte DER INTEGER; C and Go used DER's
minimal form:

```
Python / Java (before)   02 04 00 00 01 00      # 4-byte, non-minimal
C / Go, and all four now  02 02 01 00           # minimal
```

Both decode to 256, and every reader accepted either, so the whole 4×4 threshold interop
matrix passed for four releases while the bytes on the wire quietly depended on which CLI
wrote them. The affected labels are `HERRADURA HPKST COMMITMENT`, `HPKST NONCE`,
`HPKST AGGREGATE`, `HPKST PARTIAL` and `HPKST SIGNATURE` — the whole family, not just
the aggregate the divergence was first spotted in.

**Why minimal was the right side to converge on.** Those five encoders were the *only*
place in the Python CLI passing an explicit width for `n`; every other trailing `n` /
`nbits` in `herradura.py` — 40-odd call sites — already used the minimal form, as did
Java's other encoders. The 4-byte spelling was a local slip introduced with HPKS-T, not
a convention, so converging on minimal made HPKST consistent with the two CLIs' *own*
encoders as well as with C and Go.

**What to do.** Nothing, unless you have pinned HPKST PEM bytes somewhere outside this
repo — a fixture, a hash, a signed manifest. Those pins need regenerating; the artifacts
they pin are two bytes shorter — each label carries exactly one `n`, and the DER
SEQUENCE header absorbs the change without widening. Ceremonies that span
the upgrade are fine: a pre-6.5.1 aggregate is still accepted by every 6.5.1 CLI.

**Since 15.0.0 (TODO #373) the 4-byte form is refused**, in all four CLIs, with
`HERRADURA HPKST AGGREGATE: field 3 is encoded with a leading zero byte (expected
minimal)`; `CliTest/test_threshold_interop.sh` now asserts that refusal.  Nothing usable
is lost: a threshold round from before 12.0.0 no longer verifies anyway (section 26's
table), so such an aggregate has to be redone regardless.

**Why this is not a MAJOR bump.** No PEM label, flag name or `--algo` behaviour changed,
and — the test the 2.0.0 surface actually sets — no existing key, signature or ciphertext
becomes unreadable by a newer build: all four CLIs parse the 4-byte form exactly as they
did before, because none of them ever required a particular width. This is the narrower
class the v3.3.0 entry (section 7) describes from the other direction: there the bytes
were unchanged and the derived secret moved; here the bytes moved and everything derived
from them is unchanged.

## 13. C and Java refuse unrecognised CLI flags (v6.5.2)

**Who is affected:** callers of the C or Java CLI who pass a flag that CLI does not
implement. Nothing stored on disk changes, and no valid invocation behaves differently.
Go and Python already refused unknown flags, so they are unchanged.

**What changed.** Both CLIs scanned `argv` for the flags they wanted and said nothing
about the rest, so an unimplemented flag was accepted with exit 0 and no diagnostic.
Both now validate against a generated per-subcommand allow-list and fail closed:

```
enc: unrecognised flag --aead
```

**Two of these were fail-open on a security property**, both confirmed against pre-6.5.2
binaries rather than inferred:

- **`enc --aead` on Java** wrote format tag 1 — plain, unauthenticated HSKE-NL-A1 —
  where C, Go and Python write tag 2 with an authentication tag. Java has no `--aead`
  (TODO #273). The caller asked for authenticated encryption and got confidentiality
  only, reported as success. `--ad` was dropped equally quietly.
- **`genpkey --passphrase` on C and Java** wrote a **cleartext**
  `HERRADURA <algo> PRIVATE KEY` where Python writes `HERRADURA ENCRYPTED PRIVATE KEY`.
  Neither implements the envelope (TODO #268). The caller asked for a passphrase-
  protected key and got an unprotected long-lived secret on disk, exit 0.

Seven further flags were affected without a security consequence, all of them already
recorded in `spec/`'s `cli_surface_gaps`: `genpkey --bits` and `--kdf-iterations`,
`pkey --passphrase` and `--decrypt`, `pake-register --username`, `pake-demo --username`,
and `cred-verify --rounds`.

**What to do.** Remove any flag your scripts pass to a CLI that does not implement it —
the error names it. If a script passed `--passphrase` or `--aead` to C or Java and
appeared to work, **it was not doing what it appeared to**: check whether the keys or
ciphertexts it produced need regenerating. One in-tree caller needed this fix
(`CliTest/test_cross_lang_matrix.sh` passed `genpkey --bits 256` to C, which reached
n=256 by its compiled default rather than by the flag).

**Why this is not a MAJOR bump.** No wire format, PEM label, flag name or `--algo`
behaviour changed, and no stored artifact becomes unreadable. A previously
accepted-but-meaningless input becoming an error is the same class as section 11
(v6.5.0) and follows the precedent set there and at v6.4.0. Nothing that ever *worked*
stops working; only invocations that were silently not doing what they claimed now say
so.

---

## 14. The QC-MDPC seed expansion: C's counter placement, and the draw width (v6.6.0)

**Who is affected:** C callers who derive an `hpke-stern-kem` key from a *fixed* seed by
calling `qcprf_init` + `qcmdpc_keygen` in `herradura.h` directly. Nothing on the CLI
surface reaches this — no subcommand accepts a QC-MDPC seed, `genpkey` draws one from
`/dev/urandom` — and no PEM, ciphertext or session key changes format. Keys and
ciphertexts written by any earlier build remain readable and interoperable.

**What changed, part one: C agreed with nobody.** The PRF that expands a 256-bit seed
into private supports is `block_i = nl_fscx_revolve_v1(ROL(seed ⊕ i, n/8), seed ⊕ i, n/4)`
in counter mode. Python, Go and Java XOR the counter `i` into the **low** bits of the
seed integer; C XORed it into the **top four bytes**. Block 0 therefore agreed — `i` is 0
there, and the XOR is a no-op — and every block after it did not. One keygen draws two
blocks, so C's second private support, and every encapsulation error vector, differed
from the other three languages' for the same seed.

It survived because nothing ever asked: the seed is freshly random at every keygen, only
the resulting key travels on the wire, and no vector required one language to reproduce
another's expansion. C is now aligned with the other three (a 3–1 split resolved toward
the majority), and security test **[52]** — Java's **[34]** — pins the expansion of a
fixed seed in all four languages so the class cannot recur.

**What changed, part two: the draw is sized from its modulus.** `qcprf_uniform_idx` drew
16-bit words and rejected above `lim = floor(65536/m)·m`. Above `m = 65536` that floor is
zero, so `lim` is zero, every draw is rejected and the loop **never exits** — in C
`w >= 0` is vacuously true for a `uint16_t`, so the compiler is entitled to assume it
never does. It draws `ceil(log2(m)/8)` bytes instead, which is **2 for every modulus below
65537**: the deployed `r = 523` / `2r = 1046`, and BIKE-128's and BIKE-192's moduli,
consume the keystream exactly as before. Only a modulus past 65536 crosses a byte
boundary.

**What to do.** If you have pinned a QC-MDPC seed anywhere in C — a test fixture, a
reproducible-build script — regenerate the expected key. If you have not, there is
nothing to do; a randomly seeded keygen is unaffected in every language.

**Why this is not a MAJOR bump.** No wire format, PEM label, CLI flag or `--algo`
behaviour changed, and no stored artifact becomes unreadable or non-interoperable. What
changed is which key a *given seed* produces in one language, on a header API with no
CLI path to it. It is a MINOR bump because the Go package gains one exported function
(`QcMdpcPrfDraw`), which its security-test harness needs to reach the sampler at all.

---

## 15. `--xmss-height` out of range is now refused by Python and Java (v6.6.1)

**Who is affected:** callers who passed `genpkey --algo hpks-xmss --xmss-height N` with
`N` outside `[1, 20]` to the Python or Java CLI. Nothing stored on disk changes for any
in-range height, and no valid invocation behaves differently. C and Go already refused
these inputs and are unchanged.

**What changed.** `XMSS_MAX_H = 20` exists in all four languages. Python's `_XMSS_MAX_H`
and Java's `Codec.XMSS_MAX_H` each carry a comment calling the constant *"genpkey's
`--xmss-height` cap"* — and in both, `genpkey` was the one path that never applied it.
The decode paths (`pkey`, `verify`) did. All four now emit the same message:

```
genpkey: --xmss-height must be in [1,20]
```

**What the unbounded path actually did**, confirmed against pre-6.6.1 builds rather than
inferred:

- **Java wrapped.** `1 << 32` shifts by `32 & 31 = 0` on an `int`, so
  `--xmss-height 32` printed `Generating XMSS tree (h=32, 1 leaves)`, wrote a **one-leaf**
  Merkle tree labelled `h = 32`, and **exited 0**. The file was unreadable afterwards by
  every CLI including Java's own, whose decode path bounds `h` to `[1,20]`. Heights in
  `21..31` instead attempted up to 2^31 leaves.
- **Python did not wrap**, so the same input asked for 2^32 leaves and the process never
  returned.
- **Python also read the height as `... or 10`**, which made an explicit `--xmss-height 0`
  *falsy* and therefore silently mean 10. The other three refuse `0`.

**What to do.** Nothing, unless a script passed an out-of-range height and treated the
exit status as success. If one did, **it was not doing what it appeared to**: no usable
key was produced. Check whether any `hpks-xmss` key file that script wrote is still
referenced — a Java-written `h = 32` key is one leaf, so a second signature under it would
reuse the same one-time WOTS key. Both CLIs refuse to load such a file, so this cannot
have happened silently through the CLI; regenerate the key.

**Why this is not a MAJOR bump.** No wire format, PEM label, CLI flag or `--algo`
behaviour changed, and no artifact that ever loaded becomes unreadable. A
previously-accepted input that produced nothing usable now says so, which is the same
class as sections 11 and 13 and follows the precedent set there.

---

## 16. Envelopes with a leading-zero field are now readable by C and Go (v6.6.2)

**Who is affected:** anyone holding a `HERRADURA ENCRYPTED PRIVATE KEY` that the C or Go
CLI refused with `malformed ENCRYPTED PRIVATE KEY envelope (field width)` or
`declared plaintext length does not match ciphertext`. Roughly **one envelope in 64**,
whichever CLI wrote it. Nothing on the wire changes and no existing file needs
regenerating — files that already worked are unaffected.

**What was wrong.** The envelope carries four fixed-width byte strings — the PBKDF2 salt,
the AEAD nonce, the ciphertext and the tag — as DER INTEGERs. A minimal DER INTEGER cannot
carry a leading `0x00`, so a field whose first byte is zero is one significant byte short
of its width on the wire. C and Go stripped a sign byte unconditionally and then asserted
an exact width, so they rejected it; Python and Java recovered each field from an integer
and restored the width, so they read it. The chance that at least one of the four random
fields starts with `0x00` is about `4/256`.

Both readers now bound the length and **left-pad**, which is what every other fixed-width
DER field in these CLIs already did (C reads them through `ba_from_ra`, which zero-fills
and right-aligns).

**What to do.** If you set a file aside because C or Go called it malformed, try it again
with 6.6.2 or later — it was almost certainly valid, and Python and Java could always read
it. If you need the key before upgrading, decrypt it with the Python or Java CLI.

**Why this is not a MAJOR bump, or even a wire-format change.** No byte written by any
build changes. This widens what the C and Go readers accept to match what the writers have
always emitted and what the other two readers have always accepted, so it can only turn a
previously-failing read into a succeeding one.

---

## 17. HPKE-Stern-KEM moves to BIKE-128 parameters (v7.0.0)

**This is the reason the version is 7.0.0.** `r` sizes the wire format, so every
`hpke-stern-kem` private key, public key and ciphertext written by any earlier build is
unreadable by v7.0.0+, and so is every `hybrid-rnl-stern` artifact that carries one.

**What changed.** The KEM ran at toy parameters — `r = 523`, `d = 15`, `t = 18` — which
the source itself said were toy. TODO #276 measured what they were actually worth and
replaced them with BIKE-128, adopted verbatim:

| | through v6.7.3 | v7.0.0+ |
|---|---|---|
| `r` (block size) | 523 | 12323 |
| `d` (row weight) | 15 | 71 |
| `t` (error weight) | 18 | 134 |
| decoder iterations | 20 | 5 |
| threshold rule | affine in `d`, ignores the syndrome | affine in the **syndrome weight**, floor 36 |
| gray band | 2 | 3 |
| weak-key screen bound | 5 | 6 |
| key/ciphertext field width | 66 bytes | 1541 bytes |

**Why the decoder moved with the parameters.** They cannot be separated. BIKE's threshold
floor of 36 exceeds a `d = 15` row outright, so BIKE's rule decodes nothing at the old
parameters; and the old rule stalls at 47-of-71 as the syndrome thins, taking 114 failures
across the transition where BIKE's takes 30, at four times the iterations. The published
DFR belongs to BIKE's *decoder*, not to BIKE's `(r, d, t)` under an arbitrary one.

**What to do.** Regenerate. There is no conversion: the old and new parameter sets describe
different codes, and an old private key is not a valid key at the new ones.

```
herradura genpkey --algo hpke-stern-kem --out kem_priv.pem
herradura pkey --in kem_priv.pem --pubout --out kem_pub.pem
```

Anything encrypted under a session key derived from an old KEM ciphertext should be
re-encrypted while a pre-7.0.0 build is still available, exactly as for section 4.

**How the failure presents.** Loudly, and that is deliberate: a v6 artifact fed to a v7
build fails to decode at the PEM/DER layer, because the fixed-width fields are the wrong
size. Unlike sections 8 and 9 there is no silent-garbage path here.

**What this does *not* change.** The KEM stays **demo-only**, and the reason has changed
rather than gone away — see `SECURITY.md`. The DFR at these parameters is not measurable
here, which is precisely what the change bought, so `2^-128` is *inherited* from BIKE's
published analysis while what ships is a reimplementation of BIKE's decoder over a
suite-specific FSCX-based PRF. Promotion is a separate decision and was not taken here.
The assembly and Arduino targets keep their own `r = 32` demo parameters and are unaffected,
as they were at section 4.

**Cost.** Decapsulation is slower, as expected from a 23.6x larger `r`: measured at
roughly 33 ms in C and 170 ms in Python, against 3.8 ms in Python at the old parameters.
The Python decoder was rewritten bit-sliced in v6.7.3 specifically so that this change
would be affordable there; under the per-position decoder that preceded it the same
decapsulation takes 5.6 seconds.

**Updated at v9.5.19 (TODO #330).**  The bit-sliced decoder reached C, Go and Java too — it had
been Python-only, which is the whole of that item — so the C figure above has moved and the
Python one has not.  Measured uncontended, ABBA-interleaved against the v9.5.18 build, CLI
decapsulation of `KAT/pem/kem_ct.pem` end to end: **C `46.3 ms` to `6.1 ms`**, **Go `107.6 ms`
to `73.9 ms`**, **Java `369.1 ms` to `269.9 ms`**, and **Python `232.6 ms` to `223.1 ms`** —
Python being the control, since its decoder did not change.  Isolating the decoder: C
`27.49 ms` to `2.18 ms`, Go `58.4 ms` to `5.8 ms`, Java `148.3 ms` to `26.1 ms`.  Nothing on
the wire moves: every key, ciphertext and session key is byte-identical, which is what makes
this a note here rather than a migration step.

**Updated again at v9.5.20 (TODO #332), and the figures above are now PUBLISHED BY THE
HARNESS rather than hand-measured here.**  Every number in this section was measured by hand
and held to nothing — which is the gap that item closes: benchmark `[54]` prints the deployed
KEM's keygen, encapsulation and both decapsulation paths in C, Go and Python on every run.
Writing it turned up that **none of the figures above measured ENCAPSULATION**, and
encapsulation carried a defect in all four ports: `qcp_mul` loops over its *second* operand
and the one sparse-times-dense call site passed the sparse polynomial *first*, so the
multiply walked `h_pub`'s ~6162 set bits instead of `e1`'s ~67.  Cyclic convolution over
GF(2) commutes, so the fix is bit-identical — verified on the same PRF stream, and
`KAT/operation_replay.json`'s `qcmdpc_encap` row pins it in all four ports — and
encapsulation goes **C `7.41 ms` to `2.04 ms`**, **Go `298.7 ms` to `48.0 ms`**, **Java
`85.0 ms` to `11.3 ms`**, **Python `104.3 ms` to `76.2 ms`**, all ABBA-interleaved in one
process on one key.  Nothing on the wire moves here either.

**Updated again at v9.5.22 (TODO #334), and the row did its job: it found the KEYGEN figure
wrong too.**  `[54]`'s first run put C's `qcmdpc_keygen` at `198 ms` against interpreted
Python's `48 ms`.  Two things were behind it, and the second one is the note above
immediately needing a correction.  C's extended Euclid ran over `uint8_t[3084]` arrays and
rescanned the degree from the top of the register four times per reduction step; it is
`uint64_t` limbs with tracked degrees now, **`196.260 ms` to `4.196 ms` on the inversion
alone**, 46.8x, ABBA-interleaved in one process over 200 dense draws.  And the paragraph
above said `qcp_mul`'s surviving caller had "two dense operands, nothing to choose" — `h1`
is the private key half, of weight exactly `QCMDPC_D` = 71, so keygen, `pkey --pubout` and
`kex --our-kem` were transposed in all four ports by a further ~87x.  The generic multiply
now walks whichever operand is lighter, so the call site cannot get it wrong again.  Measured
through `[54]`, four ABBA legs against the v9.5.21 binary with the encapsulation and both
decapsulation rows as controls (all within 1.5%): **keygen `5.10` to `232.51` / `231.81`BARE
ops/sec**, i.e. **`196.2 ms` to `4.31 ms`**, and the other three ports get the multiply half
— **Go `292.3` to `36.5 ms` (8.0x)**, **Java `103.0` to `30.9 ms` (3.3x)**, **Python `47.7` to `20.9 ms` (2.3x)**, every leg reproducing the same `h_pub` as the other three ports.  Nothing on the wire moves: `KAT/operation_replay.json`'s `qcmdpc_keygen` row
reproduces in all four ports and all four CLIs re-derive `KAT/pem/kem_pub.pem` byte for byte.

---

## 18. HPKS-Stern-F binds the witness weight (v8.0.0)

**This is the reason the version is 8.0.0, and unlike every other entry here it is a
security fix.** Nothing about the stored format changed: every `hpks-stern` private and
public key you hold is still valid and still readable, and the signature PEM has the same
fields in the same places. What changed is the verification RULE — so a signature written
before v8.0.0 will not verify on v8.0.0+, and one written by v8.0.0+ will not verify on an
earlier build.

**What was wrong.** Stern's three-challenge protocol proves knowledge of a LOW-WEIGHT
preimage of a syndrome. The weight is the whole scheme: a preimage of any weight is free,
because `H` is an n/2 × n matrix over GF(2) and Gaussian elimination inverts it.

This implementation drew the per-round blinding value `r` with weight `t` and then checked,
for `b = 0`, that `wt(σ(r)) = t`, and for `b = 1`, that `wt(r) = t`. Both of those are the
prover's own blinding value. **No branch ever constrained `wt(e)`**, and `b = 2` checked no
weight at all. The statement actually proved was "I know some `e` with `H·e^T = s`", which
anyone holding the public key can satisfy:

```
# with (seed, syndrome) — the PUBLIC key — and nothing else:
#   e' = gauss_solve(H(seed), syndrome)      # weight ~n/4, not t
#   sign(msg, e')                            # verifies on any pre-8.0.0 build
```

Demonstrated against the shipped Python suite with a weight-67 `e′` at n = 256, t = 16;
the same rule is in all seven implementations (C, Go, Python, Java, ARM Thumb-2, NASM
i386, Arduino), and HPKS-Stern-Ring, HCRED issuance and `hybrid-rnl-stern` all inherit it.
See TODO #298 and `SecurityProofsCode/stern_f_weight_binding.py` §1.

**What changed.**

| | through v7.0.16 | v8.0.0+ |
|---|---|---|
| blinding value `r` | weight `t` | **uniform** |
| `b = 0` check | `wt(respA) = t` — i.e. `wt(σ(r))` | **`wt(respA ⊕ respB) = t`** — i.e. `wt(σ(e))` |
| `b = 1` check | `wt(respB) = t` — i.e. `wt(r)` | none (`r` is uniform now) |
| `b = 2` check | no weight check | no weight check |
| what is bound | the prover's blinding value | **the witness** |
| PEM fields and widths | — | unchanged |

That is textbook Stern, which this code had departed from. The departure is also what made
the second defect possible: with `r` weight-t the real `y = e ⊕ r` had weight ≈ 2t where a
ring simulator's dummy was uniform, so one `b = 0` round identified the signer of a ring
signature with certainty. Restoring uniform `r` closes both — see the 8.0.0 CHANGELOG entry.

**What to do.**

1. **Treat every `hpks-stern` signature made before v8.0.0 as unverified.** Not "expired"
   — unverified. The rule that accepted it did not establish what it was supposed to.
2. **Re-sign.** Your keys are fine, so this is a re-sign and not a re-key:

```
herradura sign --algo hpks-stern --key signer_priv.pem --in msg.bin --out msg.sig
```

3. Both ends must be on the same side of the upgrade, as in sections 7 and 17.

**How the failure presents.** Loudly. A pre-8.0.0 signature fed to a v8.0.0 verifier
returns a plain verification failure, not a parse error and not silent garbage — the b = 0
rounds fail the weight check. There is no silent-acceptance path in either direction.

**What this does *not* change.** Key generation, key formats, `hpke-stern` / `hpke-stern-kem`
(the KEM side never had this rule), the round count, and the soundness-per-round figure of
`(2/3)^rounds` — production still needs `--rounds 219`. `SDF_ROUNDS` and every parameter in
`spec/` are untouched.

---

## 19. `hske-nla1` refuses any width but 256 (v9.0.0)

> **SUPERSEDED BY SECTION 23 (v9.5.0).**  TODO #314 landed, the four ports converged,
> and this refusal was relaxed: `hske-nla1` accepts every width `BITARRAY.md` §2 permits
> again.  The section is kept as written — it is the record of what the divergence was,
> and section 23's migration table is unreadable without it.

**This is the reason the version is 9.0.0.** It changes what an existing `--algo` value
accepts, which is exactly the surface the 2.0.0 tag froze, so it gets a MAJOR bump
regardless of how few artifacts it reaches — the same rule section 5 was decided under.

**Who is affected:** anyone who ran `enc`, `dec`, `encfile` or `decfile` with
`--algo hske-nla1` against a session key narrower than 256 bits — i.e. one derived from
`genpkey --algo hkex-gf --bits N` with `N < 256`. **At the default 256 bits nothing
changes**: every key, every ciphertext and every `.hkx` container is byte-for-byte
unaffected, and the four CLIs interoperate exactly as before.

**What was wrong, and why "incompatible" understates it.** Below 256 bits the four
language ports produced **four different keystreams**, from three independent causes:

1. **The KDF domain constant was truncated at opposite ends.** `_RNL_KDF_DC_256` is
   defined at 256 bits; Python took its **HIGH** `n` bits (`DC >> (256 - nbits)`) and Go's
   `RnlKdfSeed` took its **LOW** `n` bits (`RnlKdfDC[32-n/8:]`). At `n = 128` those are
   disjoint halves of the same constant.
2. **C dropped the declared width entirely.** `load_sym_key` read the key field and
   ignored the `nbits` field beside it, zero-extending a 128-bit key into a fixed
   `KEYBITS` `BitArray` so the whole construction ran at 256 — and C then stamped
   `nbits = 256` into every ciphertext it wrote, whatever the key said. That mislabelling
   is why `c → go` recovered the plaintext while `go → c` did not.
3. **Java was 256-fixed too** and still differed from C, so the two fixed-width ports did
   not agree with each other either.

`hske-nla1` is a raw XOR keystream with **no authentication tag** — that is the whole
difference from its AEAD sibling — so a wrong keystream is not a detectable event.
**`dec` wrote garbage and exited 0.** Measured across the two narrow widths tested, 16
cells of the 4 × 4 matrix did exactly that; Java's `dec` returned an all-zero plaintext
with exit 0, which is wrong in the particularly bad way of looking like a legitimately
empty result. See TODO #313 and `CliTest/test_narrow_width_matrix.sh`.

**What changed.** All four CLIs now refuse, with the same message:

```
enc: hske-nla1 requires a 256-bit key; got 128-bit (TODO #313: below 256 the
four language ports produce four different keystreams)
```

The width is checked wherever it can arrive: on the **key** at `enc`, `dec`, `encfile` and
`decfile`, and on the **ciphertext's own declared `nbits` field** at `dec` — that second
check is what catches a foreign artifact whose label disagrees with the key, including
C's mislabelled ones.

| | through v8.3.1 | v9.0.0+ |
|---|---|---|
| `enc --algo hske-nla1`, key `n < 256` | Python/C/Go wrote a ciphertext; Java refused | **all four refuse** |
| `dec --algo hske-nla1`, key `n < 256` | wrote wrong plaintext, **exit 0** | **all four refuse** |
| `dec`, ciphertext declaring `n < 256` | read at whatever width the port preferred | **all four refuse** |
| `encfile`/`decfile`, key `n < 256` | Python/Go/Java refused; **C did not** | **all four refuse** |
| anything at `n = 256` | — | unchanged, byte-for-byte |
| `--algo hske`, `hske-nla2`, `hske-nla3` | — | unchanged — the guard is scoped to `hske-nla1` |

**What to do.** Almost certainly nothing. A narrow-width `hske-nla1` ciphertext was
readable only by the one port that wrote it, so any such artifact was already
single-port data rather than an interoperable one. If you hold one and still want its
contents, **decrypt it with a pre-9.0.0 build of the same language that wrote it**, then
re-encrypt at the default 256 bits. No other combination ever worked.

**How the failure presents.** Loudly, and at both ends. There is no silent path left: the
refusal is a non-zero exit with the message above, which is the point of the change.

**Why refusing rather than converging.** Converging the three causes on one truncation
rule is the better end state and is not available yet: C is compiled for a single
`KEYBITS` and cannot represent a 128-bit A1 operation at all, so a convergence today would
leave C differing from the other three while reporting that the divergence was closed.
That needs the variable-width `BitArray` of TODO #314, which is open. Refusing makes the
divergence **unreachable** rather than resolved, fails closed, and is what two of the four
ports already did somewhere on the path — Java at `enc`, C at `genpkey`, which has never
accepted `--bits`. If #314 lands and the convergence is done, this refusal is the thing
that gets relaxed, and relaxing a refusal breaks nothing.

*(It landed in v9.4.0 and the refusal was relaxed in v9.5.0 — section 23. The prediction
in the paragraph above held: nothing broke, and the version bump is MINOR rather than
MAJOR for exactly that reason.)*

**What this does *not* change.** `kex` still derives session keys at any width — it is
`hske-nla1` that refuses to consume a narrow one. `hske-nla1 --aead` was already 256-only
and keeps its own message. HKEX-RNL is unaffected: since TODO #228 it derives a 256-bit
session key at every ring dimension, which is why the eleven `--bits 64` invocations in
`CliTest/` are untouched by this. No PEM label, DER layout, flag or parameter changed.

---

## 20. The Go `herradura` package's BitArray API (v9.2.0)

**This is not a MAJOR bump and does not change the CLI, PEM or wire format.** Nothing an
`--algo` produces or accepts moves, no stored key, ciphertext or signature becomes
unreadable, and the four CLIs interoperate exactly as before — the 518-assertion
`CliTest/test_cross_lang_matrix.sh` passes unchanged. It is recorded here because it
**does** break Go source that imports `herradurakex/herradura`, and `CLAUDE.md`'s
versioning rule says to err toward documenting in this file regardless of which version
component changes.

**Who is affected:** Go code importing the `herradura` package directly. Nobody using the
CLI, the PEM artifacts, the C header, the Python suite or the Java port.

**What changed.** TODO #314 pass 3 replaced the type's representation:

```go
type BitArray struct { Val big.Int; size int }   // before
type BitArray struct { nbits int; b []byte }     // after — unexported, big-endian octets
```

The fields are unexported on purpose: `BITARRAY.md` §3 requires that every binary
operation reject a width mismatch, and a type whose value can be reached around cannot
enforce that. Before this change a mixed-width `Xor` returned **eight zero octets** with
no error and no panic (`BITARRAY.md` §6.1).

| before | after |
|---|---|
| `ba.Val` (read) | `ba.BigInt()`, or `ba.Bytes()` / `ba.Hex()` for the canonical octets |
| `ba.Val.Bit(i)` | `ba.Bit(i)` |
| `ba.Val.SetBit(&ba.Val, i, v)` | `ba.SetBit(i, v)` |
| `ba.Val.Uint64()` | `ba.LowUint64()` (explicit low 64 bits) or `ba.TryToUint()` (`E_RANGE` above 64 bits) |
| `x.Val.FillBytes(buf)` | `copy(buf[len(buf)-len(b):], ba.Bytes())` — the octets are **right-aligned**; a plain `copy` is not the same |
| `&BitArray{size: n}` | `NewZero(n)` |
| `GfPoly[n]` | `BaGfPoly(n)`, which returns `E_NO_POLY` for an unlisted width |
| `GfMul(a, b, poly, n)` | `GfMul(a, b)` — both `*BitArray`, width taken from the operands |
| `GfPow(base, exp, poly, n)` | `GfPow(base, exp)` — both `*BitArray`; `GfGenBA(n)` is the generator |
| `HkexGfAgree(priv, pub, poly, n)` | `HkexGfAgree(priv, pub)` |
| `HpksSign(msg, priv, poly, n)`, `HpksNlSign` | `HpksSign(msg, priv)`, `HpksNlSign(msg, priv)` |
| `HpksVerify(msg, pub, R, s, poly, n)` | `HpksVerify(msg, pub, R, s)` |
| `HpkeEncrypt(pt, pub, poly, n)` / `HpkeDecrypt(ct, R, priv, poly, n)` | `HpkeEncrypt(pt, pub)` / `HpkeDecrypt(ct, R, priv)` |
| `new(big.Int).Mod(new(big.Int).Sub(k, new(big.Int).Mul(a, e)), ord)` | `k.SubModOrd(a.MulModOrd(e))` |

**Two new widths are refused where they used to be tolerated**, and both are the contract
rather than a policy choice. A BitArray's width must be a multiple of 8 in **16..256**
(`BITARRAY.md` §2 — `fscx` reads the octet on both sides of every position and degenerates
below two octets), so an 8-bit BitArray is now `E_WIDTH`; and GF(2^n) is defined only at
32, 64, 128 and 256, so any other width is `E_NO_POLY` instead of silently running under
the 256-bit polynomial.

**Errors.** The fallible surface is `Try*` — `TryXor`, `TryFromHex`, `TryTruncate`,
`TryGfMul` and the rest — returning an `error` whose code `BaCode(err)` reports as one of
`BITARRAY.md` §5's eight. The plain names (`Xor`, `Truncate`, `GfMul`) keep their existing
signatures and **panic** on a width error, because at the protocol layer a mixed width is
a bug and not an input: that is the same two-layer split `herradura.h` uses with
`ba_try_*` and `BA_FAIL`.

**Behaviour at 256 bits is byte-identical**, measured rather than asserted: a
30-operation probe over `xor`/`rol`/`ror`/`fscx`/`fscx_revolve`/`MInv`/NL v1/v2/v2-inv/v3/
`rnl_kdf_seed`/HFSCX-256/HSKE-NL-A1/GF/HKEX-GF-agree/Stern produces the same octets before
and after, and every `KAT/` vector passes unchanged. Below 256, one thing did move on
purpose: `RnlKdfSeed` now truncates the KDF domain constant to its **HIGH** bits, where
this port took the low octets — `BITARRAY.md` §4.4, the rule section 19 was waiting on.
That width is still unreachable from the CLI, because section 19's refusal stays until all
four ports are converted.

---

## 21. The Python suite's BitArray API (v9.3.0)

**This is not a MAJOR bump and does not change the CLI, PEM or wire format**, and unlike
section 20 it barely moves the published surface either. `.uint`, `.bytes`, `.hex`,
`.copy()`, `.rotated()`, `^`, `==` and `BitArray(size, value)` all keep their exact
meaning, which is why the twenty `SecurityProofsCode/` scripts that load the suite through
`importlib` needed no edit at all. It is recorded because three things did change, and one
of them can raise where nothing raised before.

**Who is affected:** Python code importing `Herradura cryptographic suite.py` that reached
past the public accessors, or that relied on a mixed-width operation being coerced.

**1. A mixed-width binary operation now raises.** `BITARRAY.md` §3 requires it, and this
port's `__xor__` previously returned `BitArray(self._size, self._val ^ other._val)` with
the constructor masking — so `BitArray(64, x) ^ BitArray(256, y)` returned the 64-bit
operand **unchanged**, the other having been masked away entirely (§6.2). It now raises
`BaError(E_MIXED_WIDTH)`. If you were relying on that coercion you were relying on a
silent wrong answer; widen or narrow explicitly with `extend`, `truncate` or
`resize_exact`.

**2. The private attributes are gone.** `_val`, `_size` and `_mask` were the stored
fields; the type now stores `_nbits` and `_b`.

| before | after |
|---|---|
| `ba._val` | `ba.uint` |
| `ba._size` | `ba.size` (or `ba.nbits`, the name `BITARRAY.md` uses) |
| `ba._mask` | `ba._mask` — still there, now a derived property, never stored |

**3. `uint` and `to_uint()` are different operations, deliberately.** `to_uint()` is
`BITARRAY.md` §4.1's and raises `E_RANGE` above 64 bits. `uint` is unbounded and is this
port's named crossing to the objects the specification does not govern — Z_q coefficients,
QC-MDPC polynomials, syndromes, OPRF and threshold scalars, DER INTEGERs. Use `uint`
for those; use `to_uint()` when you mean "this value fits in a machine word". Likewise
`BitArray(size, value)` MASKS, where `BitArray.from_uint(value, size)` raises `E_RANGE` —
masking is how an out-of-range intermediate becomes a plausible in-range value with
nothing recording that it happened.

**New:** `BaError` plus the eight codes of §5, and §4's surface — `zero`, `from_bytes`,
`from_uint`, `from_hex`, `to_uint`, `to_bytes`, `to_hex`, `truncate`, `extend`,
`resize_exact`, `compare`, `bit`, `shl`, `shr`, `is_zero`, `popcount`, `rot_left`,
`rot_right`, `&`, `|`, `~` — and the BitArray-level `ba_gf_poly` / `ba_gf_mul` /
`ba_gf_pow`, where the WIDTH selects the polynomial and an unlisted width is `E_NO_POLY`.
The int-level `gf_mul` / `gf_pow` are unchanged and still take `poly` and `n`.

**Behaviour at 256 bits is byte-identical**, measured rather than asserted: a
30-operation probe produces the same octets before and after, and it agrees value for
value with the Go port's probe. Below 256, `rnl_kdf_seed` is unchanged in RESULT — this
port already truncated the domain constant to its high bits — but now does it through the
one named `truncate` instead of an open-coded `>> (256 - n)`.

---

## 22. The Java `herradurakex` package's BitArray API (v9.4.0)

**This is not a MAJOR bump and does not change the CLI, PEM or wire format.** Nothing an
`--algo` produces or accepts moves, no stored key, ciphertext or signature becomes
unreadable, and the four CLIs interoperate exactly as before — the 518-assertion
`CliTest/test_cross_lang_matrix.sh` passes unchanged, as do all nine
`CliTest/test_java_*.sh` scripts. It is recorded because it changes the Java package's
public API, on the same grounds as sections 20 and 21.

**Who is affected:** Java code importing `herradurakex` directly. Nobody using the CLI,
the PEM artifacts, the C header, the Go package or the Python suite.

**What changed.** TODO #314 pass 5 gave the port the `BitArray` the other three already
had. Before it, values were bare `BigInteger` against a static `Herradura.N = 256`, so a
width was a property of the whole port rather than of a value — and the mixed-width rule
`BITARRAY.md` §3 requires could not be stated, let alone enforced.

The bit-string layer — `Herradura`, `Hfscx256`, `HerraduraNl`, `Duplex`, `FpeTwk`,
`Ratchet`, `Hdrbg` — now takes and returns `BitArray`:

| before | after |
|---|---|
| `Herradura.fscx(BigInteger, BigInteger)` | `Herradura.fscx(BitArray, BitArray)` |
| `Herradura.rol(x, s)` / `ror(x, s)` | `x.rotLeft(s)` / `x.rotRight(s)` (the statics still exist, BitArray-typed) |
| `Herradura.gfMul/gfPow(BigInteger, …)` | `Herradura.gfMul/gfPow(BitArray, …)`; `Herradura.GF_GEN` is now a `BitArray`, `GF_GEN_INT` the old value |
| `hkexGfAgree`, `hskeEncrypt/Decrypt`, `hpksSign/Verify`, `hpkeEncrypt/Decrypt` | same names, `BitArray` parameters and results; `Signature.r/.s` and `Ciphertext.r/.ct` are `BitArray` |
| `HerraduraNl.nlFscx*`, `hskeNlA1/A2/A3*`, `hskeNlAead*`, `hpkeNl*`, `hpksNl*` | same names, `BitArray` |
| `Hfscx256.hash(data, BigInteger iv)` | `Hfscx256.hash(data, BitArray iv)`; `IV_CONST` and `RNL_KDF_DC_256` are `BitArray` |
| the KDF-seed expression, written out at six call sites | `BitArray.rnlKdfSeed(base)` — one named truncation (§4.4) |
| `Ratchet.init` / `advance` on `BigInteger` state | on `BitArray`; `advance()[0]` is a `BitArray` |
| `Hdrbg.resume(BigInteger, long)` / `stateValue()` | `BitArray` |

`Codec`, `Stern`, `SternRing`, `Hcred`, `Oprf`, `HpksT` and `ZkpNl` **keep BigInteger**:
DER INTEGERs, syndromes, Z_q coefficients and group scalars are integers by their own
protocol definitions, which `BITARRAY.md` does not govern. `BitArray.fromBigInteger(v, n)`
and `BitArray.toBigInteger()` are the named crossing, as `NewBitArray`/`BigInt` are in Go
and `uint` is in Python.

**THE ONE THING TO CHECK IN YOUR OWN CODE.** `equals(Object)` returns **false** for a
different type rather than failing to compile, so any comparison left mixing the two is a
silent wrong answer — a round-trip check that always fails, or a difference check that
always passes. This bit the conversion itself four times, in code that compiled cleanly,
and each was caught by a test rather than by the compiler. Grep for `.equals(` across the
boundary; compare `BitArray` to `BitArray` (which checks the width too) or unwrap one side
with `.toBigInteger()`.

**New:** `BaException` with `BITARRAY.md` §5's eight codes, unchecked because at the
protocol layer a mixed or invalid width is a bug and not an input; §4's full surface
(`zero`, `fromBytes`, `fromUint`, `fromHex`, `toUint`, `truncate`, `extend`,
`resizeExact`, `compare`, `bit`, `shl`, `shr`, `isZero`, `popcount`, `rotLeft`,
`rotRight`, `and`, `or`, `not`); the octet arithmetic `addMod2n`/`subMod2n`/`mulMod2n`;
and `Json.java`, the dependency-free reader extracted from `KatVerify` so a second
consumer could share it.

**Constant time.** The operations §4 marks CT are now branch-free over the octets, which
is what the previous header said was not worth doing *because* `BigInteger` could not
offer it. That is a structural property, not a claim about what a JIT emits; the suite
still uses `MessageDigest.isEqual` where constant time is load-bearing.

**Behaviour at 256 bits is byte-identical**, measured: a 22-operation probe produces the
same octets before and after and agrees value for value with the C, Go and Python probes.

---

## 23. `hske-nla1` is accepted at every legal width again (v9.5.0)

**This relaxes section 19.** TODO #313 refused `--algo hske-nla1` at any width but 256 in
all four CLIs, because below 256 the four ports produced four different keystreams and A1
has no authentication tag, so `dec` wrote garbage and exited 0. TODO #314 gave every port
one variable-width `BitArray`, pass 6 converged the consumers on top of it, and the
refusal is gone: **`hske-nla1` now accepts every width `BITARRAY.md` §2 permits — a
multiple of 8 from 16 to 256 — and all four CLIs agree octet for octet.**

**Who is affected.** Almost nobody, and that is the point of relaxing rather than
changing. **At 256 bits nothing moves**: every key, ciphertext and `.hkx` container is
byte-for-byte unaffected, and the four CLIs interoperate exactly as before. What changes
is that a command which *exited non-zero* since v9.0.0 now succeeds.

**Why this is MINOR where section 19 was MAJOR, since the two touch the same surface.**
The MAJOR rule exists for changes that BREAK the frozen CLI/PEM/wire surface. Section 19
broke callers: a working invocation started failing. This one breaks none — the accepted
set only grows, no artifact becomes unreadable, and no output at any previously accepted
width changes by a byte. It is new capability on an existing `--algo`, which is the MINOR
case. The entry exists anyway because there is a migration to describe, which is what this
file is for.

**What to do with an old narrow ciphertext.** If you hold one written before v9.0.0:

| written by | readable now? |
|---|---|
| Python | **yes** — Python's rule (the domain constant's HIGH bits) is the one all four converged on, and it never moved |
| Go | no — Go took the constant's LOW bits until v9.2.0; that rule is gone |
| C | no — C ran the whole construction at 256 and stamped `nbits = 256` on the artifact whatever the key said, so it is not even labelled with its own width |
| Java | no — Java was 256-fixed |

None of those were interoperable when they were written: a narrow A1 ciphertext was
readable only by the port that wrote it. Decrypt a Go/C/Java one with a pre-9.0.0 build of
that same language and re-encrypt; a Python one needs nothing.

**What is still refused, and why each refusal is about a format rather than a
disagreement.**

| case | outcome | reason |
|---|---|---|
| a width that is not a multiple of 8, or outside 16–256 | refused | `BITARRAY.md` §2 — no `BitArray` can have it |
| a ciphertext whose declared `nbits` differs from the key's | refused | `BITARRAY.md` §3 — a mixed width is never coerced |
| `encfile` / `decfile` with a narrow key | refused | the `.hkx` container has **no width field**: a 32-octet nonce, 32-octet blocks and a 256-bit HFSCX-256 MAC. Python, Go and Java refused here long before TODO #313 |
| `--algo hske`, `hske-nla2`, `hske-nla3` | unchanged | the relaxation is scoped to `hske-nla1`, exactly as the guard was |
| `hske-nla1 --aead` | unchanged | already 256-only, with its own message |

The mixed-width refusal is the one to know about. Before v9.0.0 this layer *resolved* the
disagreement by preferring one side — Go built the key at the **ciphertext's** declared
width, C stamped 256 on everything it wrote — and a reader that silently prefers either
side passes every round-trip and mis-decrypts a foreign artifact. It is an error now.

**How the failure presents.** Loudly, at both ends, with the same message in all four
CLIs:

```
dec: hske-nla1 ciphertext declares 128-bit, key is 256-bit (BITARRAY.md §3: a
mixed width is never coerced)
```

**What was actually fixed to make this possible**, recorded because two of the four ports
passed `KAT/bitarray.json` 376/376 and were still wrong here: Java's NL-FSCX v1 round
rotated by a static `Herradura.N / 4`, and C's A1 path ran at `I_VALUE` over
fixed-`KEYBYTES` arithmetic (`ba_add256`, `ba_rol64_256` and friends, now
`ba_add_mod2n`/`ba_rol_quarter`). See `BITARRAY.md` §8.4 and
`CliTest/test_narrow_width_matrix.sh`, which measures the full 4 × 4 matrix at 256, 128,
64 and 32 bits.

---

## 24. NL-FSCX v1's modes run 3n/4 rounds (v10.0.0)

**This is the reason the version is 10.0.0.** It changes what existing `--algo` values
produce, which is the surface the 2.0.0 tag froze.

**Why.** TODO #346 found that NL-FSCX v1 has an iterative differential holding with
probability exactly 1/4 per round for every key, so v1 costs at most 2 bits per round.
At n/4 = 64 rounds that put HFSCX-256's compression function exactly at the 128-bit
birthday bar, with zero margin; HFSCX-256 / -DS, HPKS-WOTS and HPKS-XMSS were demoted to
demo-only, and HSKE-NL-A1 was held under a 2^64-block per-key data limit. TODO #347
proved the 2-bit-per-round floor in the trail-weight model, showed that round constants
cannot break the cores, and sized the fix by round count. At 3n/4 = 192 rounds every
differential characteristic costs at least 384 bits in that model (3x the collision bar,
1.5x HSKE-NL-A1's full-codebook bar), and every linear trail at least 191. Those rows are
restored to production-track (conjectured), and the data limit is lifted
(`SecurityProofsCode/v1_mode_rounds.py`, SecurityProofs-10.md §11.72).

**What changed.** Three uses of `nl_fscx_revolve_v1`, in all four ports (C, Go, Python,
Java), now run `V1_MODE_STEPS = 3n/4` steps instead of n/4:

| use | before | v10.0.0+ |
|---|---|---|
| HFSCX-256 compression `C_DM(s, m) = F_m^r(s) ⊕ s` | r = 64 | r = 192 |
| HSKE-NL-A1 keystream (plain, `--aead`, `.hkx`) and MAC key | n/4 | 3n/4 |
| WOTS chain step `h(x) = F(ROL(x, n/8), x, r)` | n/4 | 3n/4 |

Every other use of v1 is unchanged, in particular the HKEX-RNL KDF, the HPKS-NL
challenge, HDRBG's state update and the ratchet. The 32-bit assembly and Arduino demo
targets are unchanged too: they share no wire format with the four ports.

**Who is affected, and what to do:**

| artifact | effect | action |
|---|---|---|
| `dgst` digests and HMACs | different values | recompute |
| signatures made with `sign --digest hfscx-256`, and every `hpks-stern`, ring, `hpks-wots`, `hpks-xmss`, ZKP and credential proof (all hash with HFSCX-256 internally) | does not verify | re-sign on 10.0.0+ |
| `hpks-wots` / `hpks-xmss` keys | public key changes (chain step and tree hash) | **regenerate the keys**, keeping the `.idx` discipline for the new ones |
| password-protected private keys (PBKDF2-HMAC-HFSCX-256) | refuse to unlock | re-export unencrypted with a pre-10.0.0 build, then re-protect on 10.0.0+ |
| `.hkx` files (`encfile`) and `--aead` ciphertexts | tag check fails | decrypt with a pre-10.0.0 build first |
| plain `enc --algo hske-nla1` ciphertexts | **decrypt to garbage and exit 0** (no tag) | decrypt with a pre-10.0.0 build first |
| HKEX-RNL sessions, `hpke-stern-kem` and hybrid shared secrets | derived secret differs | both peers on the same side of the upgrade |
| HKEX-GF, HKEX-RNL and QC-MDPC key pairs themselves | unchanged | none |

**Cost.** HFSCX-256 and HSKE-NL-A1 are about 3x slower, and so is everything built on
them; a password-protected key at the production PBKDF2 count takes about 3x longer to
unlock.

## 25. HFSCX-256's compression is Matyas–Meyer–Oseas (v11.0.0)

**This is the reason the version is 11.0.0.** It changes what every `--algo` that hashes
produces, which is the surface the 2.0.0 tag froze.

**Why: a free collision in 10.0.0–10.0.4.** NL-FSCX v1's round is affine in A when B is
0 or 2^255, and its linear part is nilpotent, so past 128 rounds the output does not depend
on A at all. The Davies–Meyer compression, `C_DM(s, m) = F_m^192(s) ⊕ s`, made the message
block B. A zero block was therefore the identity, and **H(b ‖ 0^32) = H(0^32 ‖ b) for every
32-byte b**. Section 24's raise to 192 rounds is what crossed 128. Before 10.0.0 the hash
ran 64 rounds and has no such collision (TODO #351, `SecurityProofsCode/hfscx_mmo_compression.py`,
SecurityProofs-10.md §11.75).

**What changed.** One construction, in all four ports (C, Go, Python, Java) and the 32-bit
targets' HFSCX-32:

| | 10.x | 11.0.0+ |
|---|---|---|
| HFSCX-256 compression | `C_DM(s, m) = F_m^192(s) ⊕ s` (block is B) | `C(s, m) = F_s^192(m) ⊕ m` (chaining value is B) |

The IV, padding, length block, round count, keyed form (`iv = key ⊕ IV`), `-DS` prefix and
HMAC are unchanged. So is every use of v1 that does not go through HFSCX-256, in particular
HSKE-NL-A1's keystream.

**Who is affected, and what to do:**

| artifact | effect | action |
|---|---|---|
| `dgst` digests and HMACs | different values | recompute |
| signatures made with `sign --digest hfscx-256`, and every `hpks-stern`, ring, `hpks-wots`, `hpks-xmss`, ZKP and credential proof (all hash with HFSCX-256 internally) | does not verify | re-sign on 11.0.0+ |
| `hpks-wots` / `hpks-xmss` keys | public key changes (leaf seeds and tree hash) | **regenerate the keys**, keeping the `.idx` discipline for the new ones |
| password-protected private keys (PBKDF2-HMAC-HFSCX-256) | refuse to unlock | re-export unencrypted with a 10.x build, then re-protect on 11.0.0+ |
| `.hkx` files (`encfile`) and `--aead` ciphertexts | tag check fails | decrypt with a 10.x build first |
| plain `enc --algo hske-nla1` ciphertexts | **unchanged** | none |
| HKEX-RNL sessions, `hpke-stern-kem` and hybrid shared secrets | derived secret differs | both peers on the same side of the upgrade |
| HKEX-GF, HKEX-RNL and QC-MDPC key pairs themselves | unchanged | none |

**If you relied on 10.x digests for integrity** (for example, comparing `dgst` outputs),
know that two different messages of the same length could share one digest. Recheck
anything whose integrity mattered.

**Cost.** None: MMO runs the same 192 rounds.

## 26. The Schnorr challenge and the Stern hash use HFSCX-256-DS (v12.0.0)

**This is the reason the version is 12.0.0.** It changes what `sign --algo hpks-nl`,
`threshold-*`, `sign --algo hpks-stern`, the ring signature, `cred-issue` and
`--algo hpke-stern` produce.

**Why.** Both constructions put attacker-chosen input in NL-FSCX v1's B, which section 25
showed is the one input v1 must not let anyone choose. For B = 0 or 2^255 the round is
affine with a nilpotent linear part, so v1 forgets A after 128 rounds:
- The challenge was e = v1(R, msg, 64), with msg as B.
- The Stern chain absorbed each item as h = v1(h ⊕ v, ROL(v, 32), 64), with the item as B.

At 64 rounds that cost binding margin, and the 192-round raise TODO #348 had planned would
have made it total. A message of 0 would have had one challenge for every R, and a zero item
would have erased the chain (TODO #348, `SecurityProofsCode/v1_remaining_sites.py` §7,
SecurityProofs-10.md §11.76).

**What changed.** Two constructions, in all four ports (C, Go, Python, Java):

| | 11.x | 12.0.0+ |
|---|---|---|
| HPKS-NL / HPKS-T challenge | `e = v1(R, msg, n/4)` | `e = HFSCX-256-DS(0x30, R ‖ msg)`, high n bits |
| Stern-F chain hash (commitments, Fiat–Shamir and ring challenges, HPKE-Stern-F key) | `h ← v1(h ⊕ v, ROL(v, n/8), n/4)`, then HFSCX-256 | `HFSCX-256-DS(0x31, ds ‖ item_0 ‖ … ‖ item_{k−1})` |

The 32-bit targets make the same change over HFSCX-32. They are demo-only and share no wire
format with the 256-bit CLIs.

**Who is affected, and what to do:**

| artifact | effect | action |
|---|---|---|
| `hpks-nl` signatures | does not verify (the stored `e` no longer matches) | re-sign on 12.0.0+ |
| HPKS-T threshold aggregates and signatures | does not verify | redo the round on 12.0.0+ (all signers on the same side) |
| `hpks-stern` and ring signatures | does not verify | re-sign on 12.0.0+ |
| HCRED credentials (the issuer's Stern signature) | does not verify | re-issue on 12.0.0+ |
| `hpke-stern` (demo KEM) session keys | derived key differs | both peers on the same side of the upgrade |
| every key pair (`hpks-nl`, `hpks-stern`, all others) | **unchanged** | none |
| `hpke-stern-kem`, `hybrid-rnl-stern`, HFSCX-256 digests, every other `--algo` | **unchanged** | none |

**Cost.** One HFSCX-256 call (192 rounds per 32-byte block) per challenge or Stern hash,
in place of 64 v1 rounds per item. A Stern signature's Fiat–Shamir hash costs about three
times what it did.

## 27. The 256-fixed symmetric algos refuse other widths, and hex keys take their width from the digit count (v13.0.0)

**This is the reason the version is 13.0.0.** It changes what existing `--algo` values
accept, and what a `0x` hex key file means, which is the surface the 2.0.0 tag froze.

**Who is affected:**
- anyone who ran `enc`/`dec` with `--algo hske`, `hske-nla2` or `hske-nla3`, or ran `fpe`
  or `twk`, with a key narrower than 256 bits. Such a key comes from `genpkey --algo
  hkex-gf --bits N` with N < 256 followed by `kex`, from a hand-written SESSION KEY PEM, or
  from a hex key file with fewer than 64 digits;
- anyone with a `0x` hex key file of 64 digits whose top 8 or more digits are zero (about
  one random key in 2^32), whatever the algo.

**At 256 bits from a PEM key nothing changes.** Every key and every ciphertext is
byte-for-byte unaffected, and the four CLIs interoperate as before. `hske-nla1` keeps its
own multi-width contract (section 23).

**What was wrong (TODO #356).** Below 256 the four ports did four different things. The C
CLI is compiled for one `KEYBITS` and zero-extended a narrow key into it; Python and Go ran
at the key's width; Java refused some algos and ran others. At 128 bits about half the
writer × reader cells of `hske`, `hske-nla2` and `hske-nla3` decrypted to garbage with exit 0,
and `fpe` and `twk` split two against two. At 224 bits it was worse: NL-FSCX v2's inverse
is computed as M^(n/2−1), which is M⁻¹ only at powers of two, so `hske-nla2` and `hske-nla3`
in Python and Go wrote ciphertexts that **they themselves** decrypted to garbage, still with
exit 0. See `CliTest/test_sym_width.sh`.

**What changed.**
1. All four CLIs refuse a key of any width but 256 for `hske`, `hske-nla2`, `hske-nla3`,
   `hske-duplex`, `hske-duplex3`, `fpe` and `twk`, and at `dec` they also refuse a
   ciphertext declaring a width other than 256:
   ```
   enc hske-nla2: requires a 256-bit key; got 128-bit
   dec hske-nla2: requires a 256-bit ciphertext; got 224-bit
   ```
   (Python's and Go's duplex messages keep their earlier wording.)
2. **The `0x` hex key form works in all four CLIs** (TODO #355); it was Python and Go only.
   Its width is the **digit count** rounded up to a multiple of 32, at least 32, never the
   value. Under the old value rule, `0x` + 64 digits with a zero top word was a 224-bit key.
   Digits must be hex: Python used to accept `_` separators, and that input is now refused.
3. The Python suite's `_m_inv` and the Go package's `MInv` check that the table they build
   inverts M, and refuse (`ValueError` / panic) at a width where it does not (96, 160,
   192, 224, …), so a library caller cannot reach the 224-bit failure either.

**What to do:**

| artifact | effect | action |
|---|---|---|
| `hske` / `hske-nla2` / `hske-nla3` ciphertext written below 256 bits | refused at `dec` | decrypt with the 12.x build of the **same** CLI that wrote it (no other port could read it), re-encrypt with a 256-bit key |
| `hske-nla2` / `hske-nla3` ciphertext written by Python or Go at a width that is not a power of two (96, 160, 192, 224) | was never decryptable | none possible: the plaintext was not recoverable on 12.x either |
| `fpe` / `twk` output made with a narrow key | refused | invert with the 12.x build that produced it, redo with a 256-bit key |
| a 64-digit hex key file with a zero top word | now a 256-bit key; artifacts made with it at 224 bits are refused as a mixed width | decrypt with 12.x first, or re-encrypt |
| every key pair, every 256-bit artifact, `hske-nla1` at any legal width | **unchanged** | none |


---

## 28. The Python suite takes B + 1 mod 2^n in NL-FSCX v2's delta (v13.0.1)

**Who is affected:** anyone who used the all-ones key, B = 2^256 − 1, with `hske-nla2`
through the **Python** CLI or the Python suite. No other key changes, and nothing changes
in C, Go or Java.

**What changed.** SPEC.md §8.2 defines δ(B) = ROL(B · ((B + 1) / 2) mod 2^n, n/4) with "all
arithmetic mod 2^n". C, Go and Java wrap B + 1 before the shift, so at B = 2^n − 1 it is 0
and δ = 0: the affine class, which `nl_v2_key_is_valid` refuses. The Python suite computed
B + 1 as an unbounded integer, got δ = 2^63 at n = 256, and **accepted** the key. So
`enc --algo hske-nla2` with that key succeeded in Python and was refused by the other three
CLIs. Python now wraps too, and all four refuse it with the same weak-key message.

**What to do.** Nothing, unless a Python-written `hske-nla2` ciphertext under the all-ones
key exists. It was never readable by C, Go or Java. Decrypt it with a pre-13.0.1 Python
build and re-encrypt under any other key.

**Why this is not a MAJOR bump.** No wire format, PEM label, CLI flag or `--algo` behaviour
of the specification changed: one port that disagreed with the spec and with the other
three now agrees with them. That is the class of sections 15 and 16, and follows their
precedent. For a uniformly drawn key the case has probability 2^−256.

## 29. NL-FSCX v2 keys are screened by the arc of delta (v14.0.0)

**Who is affected:** anyone with an `hske-nla2` key whose δ(K) has a short arc. In
practice that means a hand-written key. Every key the suite generates is affected with
probability about 2^−96. `hpke-nl`, `fpe` and `twk` derive their v2 key from a DH output
or a hash, so for them nothing changes in practice: `hpke-nl` encrypt and the `fpe`/`twk`
derivations already redraw past a refused key, and `hpke-nl` decrypt refuses one as before.

**What changed.** Write arc(d) for n minus the longest cyclic run of zero bits in d (arc(0)
= 0), and δ(K) = ROL(K · ⌊(K + 1)/2⌋ mod 2^n, n/4) as in SPEC.md §8.2. Until 13.x,
`nl_v2_key_is_valid` refused δ(K) ∈ {0, 2^(n−1)}, the affine class. From 14.0.0 it
refuses **arc(δ(K)) ≤ n/4**, which contains the affine class (arc 0 or 1) and the
short-arc keys TODO #257 measured weak (SecurityProofs-10.md §11.81). The rule is the
same in all seven ports. Examples now refused: K = 1 (δ = 2^64), K = 2^95 (δ = 2^253),
0x8000…0001 (arc 3), and every key from 2^256 − 2 down to 2^256 − 39. `enc` and `dec
--algo hske-nla2` fail with "NL-FSCX v2 weak key" in all four CLIs.

**What to do.** For each `hske-nla2` key you wrote by hand, try `enc` with a 14.0.0 build.
If it is refused, decrypt the ciphertexts with a 13.x build and re-encrypt them under a
key from `genpkey` or `kex`. A key that 14.0.0 accepts reads its old ciphertexts
unchanged: no wire format, PEM label or CLI flag moved.

**Why this is a MAJOR bump.** It changes what an existing `--algo` accepts, which is the
2.0.0 surface. That is the reading behind sections 5 and 19, however few keys it reaches.

## 30. `sign` pre-hashes by default, and verifiers enforce a round floor (v15.0.0)

**Who is affected:** anyone holding a signature made by an earlier build, if either:

- it was made without `--digest` (the old default, `none`), with any `sign --algo`, or
  with `threshold-aggregate`; or
- it is an `hpks-stern`, `hpks-ring`, `nl-zkboo` or `nl-zkbpp` signature, or an HCRED
  proof or credential, made at fewer than 219 rounds. That includes every `hpks-stern` and
  `hpks-ring` signature made with default flags, which used 32 rounds, and every C
  `cred-prove` proof made with default flags, which used 4.

Keys, ciphertexts and every other artifact are unchanged.

**What changed: the pre-hash (TODO #365).** An absent `--digest` now means `hfscx-256`
in `sign`, `verify`, `threshold-aggregate` and `threshold-verify`, in all four CLIs: the
whole input is hashed and the 32-byte digest signed. The old default padded or truncated
the input to 32 bytes, so a signature on one file verified for every file that shared its
first 32 bytes. `--digest none` keeps that behaviour as an explicit opt-in, for 32-byte
inputs and for checking old signatures. It must be passed on both sides.

**What changed: the round floor (TODO #364).** The round count of a Stern-F, ring,
ZKBoo, ZKB++ or HCRED artifact is carried in the artifact (TODO #236), and until 14.x
every verifier accepted any count from 1 to 4096. So the signer chose the verifier's
soundness. A cheater answers two of each round's three challenges without the witness,
and under Fiat-Shamir can grind until the challenge is one of those. A 1-round artifact
was therefore forgeable for any public key with a few hash evaluations. `verify` and
`cred-verify` now refuse an artifact declaring fewer than `--min-rounds N` rounds
(default 219, since (2/3)^219 < 2^−128), with "… declares R rounds, below the
--min-rounds floor of 219 …". Every signing default is now 219. `sign --algo hpks-stern`
and `hpks-ring` move from 32 in all four CLIs; C `cred-issue` moves from 32 and C
`cred-prove` from 4. The C CLI also stops ignoring `sign --rounds` for `nl-zkboo`,
`nl-zkbpp` and `hpks-ring`. The MCP server's verify tool has no `--min-rounds`, so it
always enforces 219.

**What to do.** Re-sign with a 15.0.0 build. To check a signature made by an earlier
build:

```bash
# made without --digest:
herradura verify --algo hpks-nl --pubkey pub.pem --in msg --sig sig.pem --digest none
# an hpks-stern signature at the old 32-round default (also made without --digest):
herradura verify --algo hpks-stern --pubkey pub.pem --in msg --sig sig.pem \
    --digest none --min-rounds 32
```

Lowering `--min-rounds` lowers the soundness of that check to (2/3)^N. Do it only for an
artifact whose signer you already trust for other reasons.

**Why this is a MAJOR bump.** It changes what an existing `--algo` produces (the
pre-hash, the round counts) and accepts (the floor), which is the 2.0.0 surface. Nothing
in this break fails silently: an old signature is refused, not misread.

## 31. Every CLI checks a key's label against the operation (v15.0.0)

**Who is affected:** anyone passing a key of one type to an operation of another. For
example:

- an `hpke-nl` key to `enc` / `dec --algo hpke-nl3`;
- an HKEX-GF, HPKS or HPKE key to `sign --algo hpks-stern`, or a Stern key to `sign
  --algo hpks`;
- an HKEX-GF key to `sign --algo hpks-wots` (Go only);
- a private key as `--pubkey`, `--their`, `--ring` or `--issuer` (HCRED's
  `cred-verify --pubkey` still takes one).

Keys, signatures and ciphertexts are unchanged. Every key keeps working with the
operations its type names.

**What changed (TODO #366).** Until 14.x no CLI compared a key's PEM label with the
`--algo` using it: each read whatever integers the file held. Over 15 key types and 47
key slots, C accepted 127 mismatched combinations, Go 100, Python 49 and Java 47. That
is cross-protocol key reuse. In the sharpest case, an HKEX-GF private exponent was used
as a Stern error vector of the wrong weight, which may leak the exponent. Now one table
(spec `key_label_acceptance`, emitted into all four CLIs) says which key types each
slot accepts:

| operation | accepted key types |
|---|---|
| `kex hkex-gf`; `enc` / `dec` `hpke`, `hpke-nl`; `sign` / `verify` `hpks`, `hpks-nl` | `hkex-gf`, `hpks`, `hpks-nl`, `hpke`, `hpke-nl` (one GF key pair) |
| `sign` / `verify` `hpks-stern`, `hpks-ring`; `enc` / `dec hpke-stern`; `cred-issue --our`; `cred-verify --issuer` | `hpks-stern`, `hpke-stern` (one Stern key) |
| `enc` / `dec hpke-nl3` | `hpke-nl3` |
| `kex hkex-rnl`, `kex hybrid-rnl-stern --our/--their`, `rnl-sigma` | `hkex-rnl` |
| `hpke-stern-kem`, `kex --our-kem/--their-kem` | `hpke-stern-kem` |
| `nl-zkboo`, `nl-zkbpp` | `hpks-zkp-nl` |
| `hpks-xmss`, `hpks-wots`; `oprf-eval`, `pake-*`; `cred-*` (HCRED) | their own type |
| `threshold-commit`, `threshold-respond` | `hpks`, `hpks-nl` (unchanged) |

Public-key slots accept public keys only, except HCRED's (`cred-verify --pubkey`,
`cred-issue --in`), which also take the HCRED private key, as they always have. A
refused key fails with:

```
sign --algo hpks-stern: wrong key type: --key holds 'HERRADURA HKEX-GF PRIVATE KEY'; accepted: hpks-stern, hpke-stern
```

A passphrase-encrypted key, an HKEX-RNL response, a session key and a `0x` hex key are
not judged by the table, and get the same errors as before.

**What to do.** Generate a key of the type the operation names (`genpkey --algo
hpks-stern`, `genpkey --algo hpke-nl3`, …) and pass that. Derive public keys with `pkey
--pubout` rather than passing the private key. Nothing that used matching keys changes.

**Why this is a MAJOR bump.** It changes what an existing `--algo` accepts, which is the
2.0.0 surface. Only misuse stops working, and it fails loudly.

## 32. Malformed artifacts are refused, not crashed on (v15.0.0)

**Who is affected:** nobody using files the CLIs write. Only hand-built, damaged or
hostile PEM files behave differently, and they now fail on purpose:

- a DER SEQUENCE with fewer or more INTEGER items than its label carries;
- an HKEX-RNL ring dimension that is not a power of two from 8 to 1024, or that differs
  from the other party's (Go accepted a peer of any ring size);
- a Stern, GF or session-key width out of range, a QC-MDPC `r` or `d` out of range, or
  a value too large for the fixed-size field it fills.

**What changed (TODO #367).** Every CLI checks each DER-SEQUENCE label's item count
(spec `pem_der_items`) in its PEM loader, and bounds the width and size fields before
using them. Before 15.0.0, over 1794 malformed variants of 90 artifact slots, Go
panicked or ran out of memory in 365 and Python printed a traceback in 299. A peer's
public key and an HKEX-RNL response were among them. C and Java failed cleanly, but C,
Go and Java ignored extra trailing items, and C accepted some keys with fields missing.
Now all four refuse with one line:

```
kex: malformed PEM 'HERRADURA HKEX-GF PUBLIC KEY': 1 DER items, expected 2
```

The HKEX-RNL keys and response still may omit their contributory nonce (3..4 and 5..6
items), which reads as a zero nonce, as before.

**What to do.** Nothing, for files any CLI wrote. If a file you built by hand is refused,
regenerate it with the CLI. A wrapper that parsed a Go panic or a Python traceback now
gets exit 1 and one line on stderr.

**Why this is MAJOR.** It changes what an existing `--algo` accepts, the 2.0.0 surface:
C, Go and Java took files with extra items, and C took some with missing ones. It ships
inside 15.0.0 so there is one migration.

## 33. Degenerate peer values and unsupported widths are refused (v15.0.0)

**Who is affected:** nobody exchanging keys a CLI generated at the default width. What
now fails:

- a GF(2^n)\* value of 0 or 1 supplied by the other party: a peer public key for
  `kex --algo hkex-gf`, a recipient key for `enc --algo hpke`/`hpke-nl`/`hpke-nl3`, the
  R of a ciphertext for `dec` of those three, a public key for `verify --algo
  hpks`/`hpks-nl`;
- an HKEX-RNL peer value C (Alice's public key, or C_B in Bob's response, for
  `hkex-rnl` and `hybrid-rnl-stern`) with fewer than n/4 non-zero coefficients or a
  coefficient range under p/4;
- in the C and Java CLIs, a key or artifact whose declared width is not the one the
  CLI runs: GF, Stern, OPRF and HPKST n other than 256, a QC-MDPC `r` other than 12323,
  a hybrid response's ring n other than 1024. In Go, a QC-MDPC `r` other than 12323,
  and a threshold commitment whose n differs from the key's.

**What changed (TODO #371).** Each of these produced an answer before:

- **The GF values.** C and Java refused them, but Go and Python accepted them. A peer
  value of 0 or 1 makes the shared secret or the HPKE key 0 or 1. Under a public key of
  1, Go and Python printed "Signature OK" for a signature anyone can make: R = g^s for
  any s verifies against any message.
- **The RNL values.** All four CLIs accepted an all-zero C. It makes K_raw a constant,
  so the session key depends only on the two nonces, which travel in the clear.
- **The widths.** C read a valid 128-bit key from the Go or Python CLI at 256 bits and
  exited 0 with a different shared key, a ciphertext the recipient could not decrypt,
  or a valid signature refused. Java failed inside its arithmetic.

Now all four refuse, with one line:

```
kex: their public key is the GF(2^n)* identity/zero element (rejected: degenerate key)
kex hkex-rnl: peer C failed entropy check (rejected: degenerate key)
PEM 'HERRADURA HKEX-GF PRIVATE KEY': n is 128 (this CLI runs n = 256)
```

Honest values clear the RNL bounds by a wide margin: over 300 genuine keys and
responses, at least 1022 of 1024 coefficients were non-zero and the range was at least
4056, against bounds of 256 and 1024. The suites gain the check as `rnl_validate_pub` /
`RnlValidatePub` / `rnlValidatePub`.

**What to do.** Nothing, for keys a CLI generated at its default width. A peer whose
key is refused here has a broken key generator or is not an honest peer. For GF keys at
32, 64 or 128 bits, use the Go or Python CLI; C and Java now say so instead of
computing a wrong answer.

**Why this is MAJOR.** It changes what an existing `--algo` accepts, the 2.0.0 surface.
It ships inside 15.0.0 so there is one migration.

## 34. One encoding per artifact (v15.0.0)

**Who is affected:** nobody whose files came from a CLI unchanged. What now fails:

- a PEM with bytes after its DER SEQUENCE (all 45 DER labels), or after the last field
  of a raw-body PEM (ZKP-NL keys and proofs, ZKP-RNL proofs, HCRED keys and proofs);
- an `.hkx` file with bytes after its auth tag, or a header length longer than the file;
- a DER field wider than its writer pads it to: a nonce or seed over 32 bytes, a GF value
  over n/8, a polynomial over its coefficient count, a width field over 2 bytes, and so
  on, per `pem_der_field_caps` in `spec/herradura-protocol-spec.json`;
- an HPKS or HPKS-NL signature whose stored challenge e is not the one the verifier
  recomputes, or whose n differs from the public key's;
- a DER field encoded at any width but its writer's (TODO #373). A fixed-width field
  (a key, nonce, seed, polynomial, ciphertext or tag) must be exactly its width; one of
  width 0, such as an empty plaintext's body, is the INTEGER 0 in its one-byte form. A scalar
  (n, rounds, a length or index) or a minimal value (a session key, a response's K) must
  carry no 0x00 its sign does not need. A DER length must be in its shortest form, and an
  INTEGER may not be negative or empty;
- a value out of range (TODO #373):
  - an HKEX-RNL private coefficient outside {0, 1, q−1}, an m_blind coefficient of q or
    more, a C or C_B coefficient of p or more, or a response hint length other than n/2;
  - a QC-MDPC public key, KEM ciphertext or hybrid syndrome with a bit at or above r;
  - a KEM private key whose support repeats an index or holds one of r or more, or whose
    h0 or h1 is not the polynomial of its support;
- an HKEX-RNL response written by a Go CLI before 15.0.0, which wrote the hint length as
  n where every other writer writes n/2 (TODO #373).

**What changed (TODO #372, #368).** All of these were accepted before, by some or all
CLIs. A trailing byte or a rewritten e left the signature, key or ciphertext working, so
one artifact had unboundedly many byte-different encodings. Anything that deduplicates,
caches or identifies artifacts by hash could be confused. An over-wide field was
truncated by one CLI, ignored by another and refused by a third. The `.hkx` length check
could also be bypassed: a crafted length sent the C CLI past its buffer and panicked Go.
Now each is one line:

```
malformed PEM 'HERRADURA HPKE PUBLIC KEY': 1 bytes after the DER SEQUENCE
malformed PEM 'HERRADURA ZKP-NL PROOF': 1 bytes after its last field
decfile: 1 bytes after the auth tag
HERRADURA HKEX-RNL PRIVATE KEY: field 3 is 33 bytes (expected at most 32)
verify: signature challenge e is not the recomputed one (rejected: non-canonical signature)
```

**What changed (TODO #373).** #372's caps counted significant bytes, so a field
re-encoded with extra leading zeros, or shorter than its writer's width, still worked.
Every writer in all four CLIs was measured and agrees on how each field is written;
`pem_der_field_caps` now records it, and every loader holds each field to it. The same
table carries value rules. Before them the CLIs disagreed on out-of-range values. Java
read an HKEX-RNL coefficient of 2^32−1 as −1 and derived a different session key. Go
decapsulated a different key from a syndrome with bits above r, and panicked on a KEM
support index of 0xffff. A KEM private key's h0 and h1 were never read, so they could be
rewritten freely. Now:

```
HERRADURA SIGNATURE: field 1 is encoded in 33 bytes (expected exactly 32)
HERRADURA HKEX-GF PUBLIC KEY: field 1 is encoded with a leading zero byte (expected minimal)
malformed PEM 'HERRADURA HPKE PUBLIC KEY': DER length not in its shortest form
HERRADURA HKEX-RNL PRIVATE KEY: field 0 coefficient 0 is 2 (expected 0, 1 or 65536)
HERRADURA HPKE-STERN-KEM PRIVATE KEY: field 2 repeats index 1503
HERRADURA HKEX-RNL RESPONSE: field 4 is 1024 (expected 512)
```

The supports of a KEM private key may be in any order: the C CLI writes them in draw
order, the others sorted, and both stay readable.

**What to do.** Nothing, for files a CLI wrote: every writer already produces exactly
these widths and encodings, and the pinned KAT PEM corpus reads back unchanged. A file
that a tool appended to, re-encoded or edited is refused; regenerate it from its source.
An HKEX-RNL response is single-use, so a refused one from an older Go CLI means re-running
that exchange with a 15.0.0+ CLI on Bob's side. A pre-6.5.1 HPKS-T artifact, whose
trailing `n` Python and Java wrote in 4 bytes (section 12), is refused too; its round had
to be redone on 12.0.0+ already.

**Why this is MAJOR.** It changes what an existing `--algo` accepts, the 2.0.0 surface.
It ships inside 15.0.0 so there is one migration.

## 35. `genpkey hpks-zkp-nl --bits` means what it says (v15.0.0)

**Who is affected:** a script that runs `genpkey --algo hpks-zkp-nl --bits 256` with the
Python, Go or Java CLI. The C CLI has no `--bits` and is unaffected.

**What changed (TODO #374).** Those three CLIs treated `--bits 256` as if the flag were
absent, because 256 is its default, and wrote an n = 8 key with exit 0. A caller asking
for a 256-bit statement got the toy width without a word. Now "absent" means absent, and
256 meets the range check every other width already met:

```
genpkey hpks-zkp-nl: --bits must be a positive even integer <= 64, got 256
```

An n = 256 ZKP-NL statement exists only in the library (a 920 KB proof); the PEM wire
format caps n at 64 (TODO #283).

**What to do.** Drop `--bits 256` to keep getting the n = 8 key it always produced, or
pass an even width up to 64. Keys already on disk are unchanged and still load.

**Why this is MAJOR.** It refuses an input an existing `--algo` accepted, the 2.0.0
surface. It ships inside 15.0.0 so there is one migration.

## 36. Python `genpkey hcred` defaults to n = 256 (v15.0.0)

**Who is affected:** a script that runs `genpkey --algo hcred` with the Python CLI and no
`--bits`. C, Go and Java are unchanged.

**What changed (TODO #369).** The same command gave different keys: n = 32 in Python
(the suite library's demo width) and n = 256 in C, Go and Java. C and Java support only
n = 256 and refused Python's default key by name. Now all four write n = 256 by default.
That is also the only width at which HCRED's other constants (row bits, ε bits, the
weight bound) are tuned. HCRED remains a research protocol (SECURITY.md).

**What to do.** Nothing, if you want keys every CLI reads. To keep the old, faster demo
width, pass `--bits 32`; such a key still works with the Python and Go CLIs. Keys
already on disk are unchanged and still load wherever they did.

**Why this is MAJOR.** It changes what an existing `--algo` produces, the 2.0.0 surface.
It ships inside 15.0.0 so there is one migration.

## 37. `twk --bidx` and `--sector` refuse values outside their fields (v16.0.0)

**Who is affected:** a script that passes `twk` a `--bidx` of 2^32 or more, a `--sector`
of 2^64 or more, or a value that is not plain decimal digits (`-1`, `+1`, `0x10`, `1e3`,
`abc`, a value with spaces). Also Java users with a block index from 2^31 to 2^32 - 1 or a
sector of 2^63 or more, which Java used to refuse.

**What changed (TODO #375).** The tweak is `sector_be64 || bidx_be32`. C and Go wrapped
`--bidx` mod 2^32, so `--bidx 4294967296` encrypted under exactly the tweak of
`--bidx 0`: two blocks the caller numbered differently shared a tweak, and equal
plaintexts gave equal ciphertexts. C also read `abc` as 0 and `-1` as the largest
value. Java parsed both flags as signed and refused valid indices. Python crashed with
an `OverflowError` traceback. Now all four accept decimal digits only, `--bidx` from 0 to
2^32 - 1 and `--sector` from 0 to 2^64 - 1, and refuse anything else before reading the key:

```
twk: --bidx must be a decimal integer from 0 to 4294967295, got '4294967296'
```

Every in-range value gives the same ciphertext as before, in every CLI that accepted it.

**What to do.** Pass the block index your scheme means, in range. If a script relied on
the wrap (for example a counter that ran past 2^32 - 1), the blocks it wrote past the
wrap share tweaks with earlier blocks. Decrypt them with the old build and re-encrypt
under distinct (sector, bidx) pairs, for instance by moving to the next sector.

**Why this is MAJOR.** It refuses input an existing subcommand accepted, the 2.0.0
surface.

## 38. An empty or missing passphrase or password is refused (v16.0.0)

**Who is affected:** a script that passes `genpkey --passphrase ''`, passes
`--kdf-iterations` without `--passphrase`, runs `pake-register` without `--password`, or
passes `pake-register --password ''` or `pake-demo --password ''`.

**What changed (TODO #376).** Before 16.0.0 the four CLIs disagreed, and in two cases
gave the caller less protection than asked for:

- `genpkey --passphrase ''`: Python and Go read `''` as no passphrase and wrote the
  private key **in the clear**, exiting 0. C and Java wrote an envelope under `''`, which
  Python and Go then could not decrypt.
- `genpkey --kdf-iterations N` alone: Python and Go ignored it; C and Java refused.
- `pake-register` with no `--password`: C and Go registered the password
  `demo-password`; Java refused; Python prompted and, with no terminal, crashed with an
  `EOFError` traceback. With `--password ''`, C, Go and Java registered the empty
  password.

All four now refuse each case by name, before any key or record is written:

```
genpkey: --passphrase must not be empty
genpkey: --kdf-iterations requires --passphrase
pake-register: --password required
pake-register: --password must not be empty
pake-demo: --password must not be empty
```

Python's `pake-register` still prompts for an omitted password when stdin is a
terminal; an empty answer is refused, and with no terminal it refuses instead of
prompting. `pake-demo` with no `--password` still runs under `demo-password`.

**What stays readable.** `pkey --decrypt --passphrase ''` is accepted by all four, so an
envelope C or Java wrote under `''` before 16.0.0 can still be decrypted, now by Python
and Go as well. Decrypt it and re-encrypt under a real passphrase:

```
herradura_cli pkey --decrypt --passphrase '' --in old.pem --out plain.pem
```

A PAKE record registered under `demo-password` or `''` by an omitted or empty
`--password` protects nothing; re-register the user with a chosen password.

**Why this is MAJOR.** It refuses input existing subcommands accepted, the 2.0.0 surface.

## 39. Numeric flags take decimal digits in a stated range (v16.0.0)

**Who is affected:** a script that passes a numeric flag a value that is not plain
decimal digits (`0x10`, `+5`, ` 5`, `1e3`, `abc`, `''`), or a value outside the flag's
range, or `0` meaning "the default".

**What changed (TODO #380).** No CLI had one strict number parser, and they disagreed:

- `rand --bytes abc` (or `''`, `1.5`, `5x`): C wrote 0 bytes and exited 0. Go read
  `--bytes 0x10` as 16 bytes. Python and Java refused.
- `sign --rounds 0`: Python and Go signed at the default 219, Java wrote a 0-round
  signature every verifier refuses, and C refused. `--rounds 5000`: Go and Java wrote a
  signature every verifier refuses (they accept at most 4096). Python crashed on
  `--rounds -1` and ran without end on `--rounds 100000`. The same parsing sat behind
  `cred-issue` and `cred-prove --rounds`.
- `genpkey --kdf-iterations 0`: Python wrote an envelope with 0 PBKDF2-HFSCX-256
  iterations, which only Python would decrypt, and took any count, however large.
- `genpkey --xmss-height abc`: C read it with `atoi`.

All four now share one rule. Each flag takes decimal digits only, in this range, and
anything else is refused before work starts:

| flag | range |
|---|---|
| `genpkey --kdf-iterations` | 1 to 100000000 |
| `genpkey --xmss-height` | 1 to 20 |
| `rand --bytes` | 0 to 33554432 (one seed's worth of DRBG output) |
| `sign`, `cred-issue`, `cred-prove --rounds`; `verify`, `cred-verify --min-rounds`; `cred-verify --rounds` (C, Go) | 1 to 4096 |

```
sign: --rounds must be a decimal integer from 1 to 4096, got '0'
```

The messages for `--xmss-height`, `rand --bytes` and `--min-rounds` changed to this
form. Python's `pkey --decrypt` now also refuses an envelope declaring an iteration
count outside 1 to 100000000, as C, Go and Java already did.

**What to do.** Write the number in decimal. Omit `--rounds` for the default rather than
passing 0. A request for more than 33554432 bytes of `rand` output was never satisfiable
from one seed; split it across reseeds. A 0-iteration envelope that Python wrote can be
decrypted only by Python 15.x or earlier; decrypt it there and re-encrypt.

**Why this is MAJOR.** It refuses input existing subcommands accepted, the 2.0.0 surface.

## 40. Single-block `enc` refuses long input; `--ad` / `--aead` only where they are used (v16.0.0)

**Who is affected:** a script that passes `enc` a message longer than one block under a
single-block `--algo`, or passes `--ad` or `--aead` to an `--algo` that does not use it.

**What changed (TODO #378).** In all four CLIs:

- `enc --algo hske | hske-nla1 | hske-nla2 | hske-nla3 | hpke | hpke-nl | hpke-nl3 |
  hpke-stern | hpke-stern-kem` encrypts one block (32 bytes; for `hske-nla1` without
  `--aead`, the key's width). Longer input was cut to its first block with exit 0, and
  `dec` returned that prefix. It is now refused:

  ```
  enc: --algo hske encrypts one 32-byte block; --in is 64 bytes (use encfile --algo hske-nla1 for longer input)
  ```

  Shorter input is still accepted and comes back from `dec` zero-padded to the block, as
  before.
- `--ad` is used only by `hske-duplex`, `hske-duplex3` and `hske-nla1 --aead`. Anywhere
  else it was dropped: `enc --algo hske --ad X` wrote the same ciphertext as no `--ad`.
  `enc` and `dec` now refuse it (`enc: --ad is only for --algo hske-duplex, hske-duplex3
  or hske-nla1, not 'hske'`). `dec --algo hske-nla1 --ad X` on a ciphertext written
  without `--aead` is refused too, since that ciphertext has no tag to bind X to.
- `--aead` is used only by `hske-nla1`; `enc` now refuses it elsewhere.
- `--ad ''` counts as given. Python and Go used to treat it as absent, so `enc --algo
  hske-nla1 --ad ''` without `--aead` was accepted by those two; all four now refuse it.

**What to do.** Encrypt a message of any length with `--algo hske-duplex` (or
`hske-duplex3`), or a file with `encfile`. With a public-key algorithm, encrypt a 32-byte
key and the message under that key with `hske-duplex`. Drop `--ad` / `--aead` where the
algorithm does not use them; if you meant to bind associated data, switch to an algorithm
that does. Ciphertexts written before this change decrypt as before.

**Why this is MAJOR.** It refuses input existing `--algo` values accepted, the 2.0.0
surface.

## 41. One rule for the shape of a command line (v16.0.0)

**Who is affected:** a script that leaves out `--in` or `--out` and relies on the Go CLI
(or, for `enc`, `dec` and `sign --out`, the C CLI) to read stdin or write stdout; that
passes a directory as `--in` to the C CLI; that leaves a stray word on the command line;
or that writes `--flag=value` for a flag that takes no value.

**What changed (TODO #381).** All four CLIs now follow one rule:

- **A directory is not input.** The C CLI read `--in DIR` as an empty file: `sign --in .`
  signed the empty message and `dgst --in .` printed the empty-input digest, exit 0.
  It now refuses, as the other three did (`error: .: Is a directory`).
- **A flag that takes a value needs one.** At the end of the command line, or followed by
  another flag of the same subcommand, it is refused (`genpkey: --out needs a value`).
  Java used to store a trailing `--out` as the string `true` and write the private key to
  a file named `true`; C wrote it to stdout; `--out --algo hpks` gave Go and C an output
  file named `--algo`. A value that merely looks like a flag but is not one of the
  subcommand's (a file named `--weird.pem`) is still a value.
- **No stray words.** A word that is neither a flag nor a flag's value is refused
  (`genpkey: unexpected argument 'extra'`). C and Go ignored it; Go stopped reading at the
  first one, so `genpkey extra --algo hpks` ran without its `--algo`. Java joined it to the
  previous value. Only the threshold path lists (`--commits a b c`) take several words.
- **`--flag=value` is `--flag value`** in all four; it used to work only in Python and Go.
  A flag that takes no value refuses one (`pkey: --pubout takes no value`), where Go read
  `--aead=false` as switching AEAD off.
- **Required flags are the same everywhere.** Where Python requires `--in` or `--out`, so
  do C, Go and Java. Go defaulted 19 of them to `-` (`kex`, `enc`, `dec`, `sign`,
  `encfile`, `decfile` and the threshold commands' `--out`; `dgst`, `enc`, `dec`, `sign`,
  `verify`, `encfile`, `decfile`, `fpe`, `twk` and `threshold-aggregate`'s `--in`), and C
  wrote `enc`, `dec` and `sign` output to stdout without `--out`.

**What to do.** To read stdin or write stdout, say so: `--in -`, `--out -` work in all
four CLIs, as before. Name a file, not a directory, as `--in`. Remove stray words, and
drop `=value` from boolean flags (`--pubout`, `--aead`, `--text`, `--hex`, `--encrypt`,
`--decrypt`, `--v3`).

**Why this is MAJOR.** It refuses command lines existing subcommands accepted, the 2.0.0
surface.

## 42. `fpe` and `twk` take exactly one 32-byte block (v16.0.0)

**Who is affected:** a script that passes `fpe` or `twk` an `--in` that is not exactly 32
bytes, or passes both `--encrypt` and `--decrypt` to the C or Go CLI.

**What changed (TODO #377).** Both subcommands map one 32-byte block to one 32-byte block.
In all four CLIs:

- Longer input was cut to its first 32 bytes with exit 0, so a 64-byte `twk --encrypt`
  lost half the data and nothing round-tripped. Shorter input was zero-padded, on the
  right in Python, C and Java but on the LEFT in Go, so Go's ciphertext for any length but
  32 differed from the other three. Any length but 32 is now refused, in both modes and
  with or without `--v3`:

  ```
  twk: --in must be exactly 32 bytes (one block), got 33
  ```
- C and Go encrypted when given both `--encrypt` and `--decrypt`; they now refuse it
  (`fpe: exactly one of --encrypt or --decrypt required`), as Java did. Python still
  refuses it through argparse.

**What to do.** Pad or split the data to 32-byte blocks yourself before calling `fpe` or
`twk`, and decide how the padding is removed after decryption. For a message of any length,
use `enc --algo hske-duplex` or `encfile` instead. 32-byte inputs give the same output as
before in all four CLIs. Ciphertext is always 32 bytes, so existing ciphertext decrypts in
every CLI as before. One that Go wrote from a short input decrypts to the zero padding
first and the data last, where the other three CLIs put the padding last.

**Why this is MAJOR.** It refuses input existing subcommands accepted, the 2.0.0 surface.

## 43. `genpkey` key sizes come from one table; new `--level` (v16.0.0)

**Who is affected:** a script that passes `genpkey --bits` a value outside the algorithm's
listed widths, passes `--bits` to `hpks-wots`, `hpks-xmss` or `hpke-stern-kem`, or relies
on Java ignoring `--bits`.

**What changed (TODO #379).** Every key size `genpkey` makes now comes from one table,
`key_parameter_sets` in the spec, generated into all four CLIs:

| `--algo` | `--bits` | `--level` |
|---|---|---|
| hkex-gf, hpks, hpks-nl, hpke, hpke-nl, hpke-nl3 | 32, 64, 128, 256 (default) | `demo` = 256; no `128`: this family is demo-only at every width |
| oprf | 256 | `demo` |
| hkex-rnl (the ring dimension) | 32, 64, 128, 256, 1024 (default) | `demo` = 256, `128` = 1024 |
| hpks-stern, hpke-stern, hcred | 32, 64, 128, 256 (default) | `demo` = 256 |
| hpke-stern-kem | none | `128` (its only set) |
| hpks-zkp-nl | any even n up to 64, as before | `demo` = 8 |
| hpks-wots, hpks-xmss | none | none |

- Anything else is refused by name before a key is generated
  (`genpkey: --bits must be one of 32, 64, 128, 256 for --algo hpks, got '100'`). Go
  used to write a 256-bit key for an unlisted classical width and panic on hkex-rnl,
  hcred and Stern; Python raised tracebacks; Java ignored the flag and wrote the default.
- `hkex-rnl --bits 512` is refused as withdrawn (SECURITY.md: about 87 classical bits).
- `--level` is new; `--bits` stays for compatibility. Giving both is refused.
- Widths below the default print a stderr warning with the estimated security.
- Widths below 256 run in Python and Go (and hkex-rnl's in Java). C and Java refuse them
  with `not yet supported by this CLI (supported here: ...; TODO #383)` (`#384` for Java)
  instead of failing later or writing the default. C now has `--bits` (for hpks-zkp-nl,
  every even n up to 64, and each default).

**What to do.** Use `--level demo` or `--level 128`, or a listed `--bits` value. Drop
`--bits` from `hpks-wots`, `hpks-xmss` and `hpke-stern-kem`. With no flag the defaults are
unchanged, and existing keys read as before.

**Why this is MAJOR.** It refuses `--bits` values existing `--algo` values accepted, the
2.0.0 surface.

## 44. C runs the GF(2^n) family at 32-128 bits; mixed widths are refused (v16.0.0)

**Who is affected:** a script that uses a GF-family key (hkex-gf, hpks, hpks-nl, hpke,
hpke-nl, hpke-nl3) narrower than 256 bits, or that passes a key of one width with a peer
key or ciphertext of another.

**What changed (TODO #383, stage 1).**

- The C CLI now runs the GF(2^n) family at 32, 64, 128 and 256 bits: `genpkey --bits`,
  `pkey`, `kex`, `enc` / `dec` and `sign` / `verify`, byte-identical with Python and Go in
  both directions. It used to refuse a narrower key with `this CLI runs n = 256`, and
  `genpkey` with `not yet supported by this CLI`. Java still runs 256 only (TODO #384).
- A key used with a peer key, ciphertext or signature of another width is refused in
  Python, Go and C, with the same text:
  `kex: their public key n is 128, our private key n is 64`,
  `dec: ciphertext n is 128, private key n is 64`,
  `verify: signature n is 128, public key n is 64` (`verify` already refused). Python and
  Go used to reduce the peer's value into the key's width and exit 0 with a key or
  plaintext nobody else derived.
- C's threshold commands refuse an hpks key narrower than 256 bits by name; HPKS-T is
  defined at 256 only (Python and Go since TODO #388, section 45).

**What to do.** Use keys of one width on both sides. Existing 256-bit keys, ciphertexts and
signatures read exactly as before.

**Why this is MAJOR.** `kex` and `dec` now refuse inputs Python and Go accepted, the 2.0.0
surface.

## 45. `kex --kdf hfscx-256` below 256 bits; narrow keys at `threshold-commit` (v16.0.0)

**Who is affected:** a script that runs `kex --algo hkex-gf --kdf hfscx-256` with keys
narrower than 256 bits, or that passes a narrower hpks / hpks-nl key to
`threshold-commit`. Nothing changes at 256 bits.

**What changed (TODO #389).** With `--kdf hfscx-256`, the session key is now the same in
every CLI at every width n:

1. the raw shared secret g^ab is serialised as exactly n/8 big-endian bytes (leading
   zero bytes kept), e.g. 8 bytes at n = 64;
2. those bytes are hashed with HFSCX-256, giving 32 bytes;
3. the SESSION KEY PEM holds that whole digest and declares `n = 256`, its own width,
   not the n of the exchange: `SEQUENCE { INTEGER digest, INTEGER 256 }`.

The key therefore keys HSKE (`enc --algo hske --key sk.pem`) like any 256-bit session key,
the same way HKEX-RNL's session key (a digest, labelled 256) always has. Before:

- Python, and C since section 44, wrote the 256-bit digest under `n = 64`, a key no CLI
  could read back (`field 0 is 32 bytes (expected at most 8)`);
- Go kept the digest's low 64 bits and declared `n = 64`, so it disagreed with the others.

Without `--kdf`, the session key is still the raw n-bit g^ab declaring `n`. The digest does
not add entropy: a 64-bit exchange still yields at most 64 bits (and the demonstration
widths far less security; see `genpkey`'s warnings).

**What changed (TODO #388).** Python and Go now refuse an hpks or hpks-nl key narrower
than 256 bits at `threshold-commit` with
`threshold: the key is 64-bit; threshold signing runs at 256 bits only`, as C does. They
used to write a commitment that their own `threshold-aggregate` then refused (Python with
a traceback). Java refuses such a key at load.

**What to do.** Re-run a narrow-width `kex --kdf hfscx-256` that wrote a Go session key;
the old Go value (the digest's low bits) is not what any CLI derives now. Use 256-bit keys
for threshold signing.

**Why this is MAJOR.** It changes what an existing `--algo` / `--kdf` combination produces
(Go's narrow session keys) and refuses input Python and Go accepted.

## 46. C runs Stern-F at 32-128 bits; mixed Stern widths are refused (v16.0.0)

**Who is affected:** a script that uses an hpks-stern or hpke-stern key narrower than 256
bits (including in an hpks-ring), or that passes a Stern signature or ciphertext of one
width with a key of another.

**What changed (TODO #383, stage 2).**

- The C CLI now runs hpks-stern, hpke-stern and hpks-ring at 32, 64, 128 and 256 bits,
  byte-identical with Python and Go in both directions. It used to refuse a narrower key
  with `this CLI runs n = 256`. Java still runs 256 only (TODO #384), and C's hcred
  issuer stays 256-bit (stage 3).
- A Stern signature or hpke-stern ciphertext whose width is not its key's is refused in
  Python, Go and C with `verify: signature n is 128, public key n is 64` /
  `dec: ciphertext n is 128, private key n is 64`. Go used to panic in `verify`, Python
  failed inside its hash, and both decrypted a mismatched ciphertext to garbage with
  exit 0.

**What to do.** Use one width for a key and its signatures and ciphertexts. Existing
256-bit keys, signatures and ciphertexts read exactly as before.

**Why this is MAJOR.** `dec` now refuses input Python and Go accepted, the 2.0.0 surface.

## 47. C runs hkex-rnl at every ring; Go's rnl-sigma at n = 64 and 128 (v16.0.0)

**Who is affected:** a script that uses an hkex-rnl key on a ring narrower than 1024
(`genpkey --algo hkex-rnl --bits 32|64|128|256`) with the C CLI, or with rnl-sigma; or
that keeps an rnl-sigma proof the Go CLI wrote with a 64- or 128-bit key.

**What changed (TODO #383, stage 4).**

- The C CLI now runs hkex-rnl, rnl-sigma and hybrid-rnl-stern at 32, 64, 128 and 256 as
  well as the deployed 1024, byte-identical with Python, Go and Java in both roles. It
  used to refuse a narrower key with `ring dimension mismatch — PEM declares n=64 but
  this build is compiled for RNL_N=1024`. A key used with a peer key or response over
  another ring is refused with `Ring size mismatch: ours n=64, theirs n=128` (`response
  n=128` at the completing step); C's hybrid-rnl-stern read neither ring before and
  failed further in.
- Go's rnl-sigma used a challenge weight of t = 16 at every ring above 32. C, Python and
  Java use t = 8 at n = 64 and t = 12 at n = 128, so at those two rings a Go proof did
  not verify in the other three CLIs, nor theirs in Go. Go now uses the same weights.
  A proof Go wrote at n = 64 or 128 before this release no longer verifies in Go either.
  At 32, 256 and 1024 nothing changes.

**What to do.** Re-sign any rnl-sigma proof the Go CLI made with a 64- or 128-bit
hkex-rnl key. Keys, responses and session keys at every ring, and every proof at 32,
256 and 1024, read exactly as before.

**Why this is MAJOR.** Go's `verify --algo rnl-sigma` now refuses a stored proof it
accepted before, which makes an existing artifact unreadable by a newer build.

## 48. Stern-F signatures above 255 rounds from the C and Go CLIs (v16.0.0)

**Who is affected:** anyone who keeps an hpks-stern or hpks-ring signature, or an HCRED
credential, that the C or Go CLI wrote with `--rounds` above 255.  The default (219
rounds) and every count up to 255 are not affected.

**What changed (TODO #390).** Each Fiat-Shamir round advances the challenge state with
`nl_fscx_v1(ch_st, i)`.  Python and Java used the whole round number `i`; C and Go used
`i & 0xFF`.  The two agree below 256 rounds, so above that a C or Go signature did not
verify in Python or Java, nor theirs in C or Go.  C and Go now use the whole round
number, as SPEC.md §11 states.  A signature or credential C or Go wrote above 255 rounds
before this release no longer verifies in C or Go either.

**What to do.** Re-sign, or re-issue, any such artifact.  Keys, and every signature and
credential at 255 rounds or fewer, read exactly as before.

**Why this is MAJOR.** C's and Go's `verify` and `cred-verify` now refuse a stored
artifact they accepted before, which makes an existing artifact unreadable by a newer
build.

## 49. `pkey --text` prints one layout in all four CLIs (v16.0.0)

**Who is affected:** anyone who parses `pkey --text` output.  No key, signature or
ciphertext changes; `--pubout` writes the same bytes as before.

**What changed (TODO #386, #387).** The four CLIs printed different text for the same
key: hkex-rnl had four layouts (Python dropped the packed values' leading zeros, C printed
`s_packed` alone, Java five coefficients); hcred three (C printed the syndrome low byte
first, Go and Java only `W`); Java's Stern-F dump printed `bits` and `syndrome` for `n` and
`e_int`; C labelled XMSS's height `height` and printed no WOTS leaf index; the ZKP-NL and
KEM dumps differed in labels and fields.  Every CLI now prints one layout per algorithm
(the fields most of them already printed), and every dump the parameter table describes
ends in two new lines, `level` (where the row has one) and `security`.  `pkey` on a PUBLIC
key is refused in every CLI with `pkey: '<label>' is a public key (pkey reads a private
key)` (Python died in a traceback; the other three said "unrecognised label").

**What to do.** Read fields by their `name :` prefix, and expect the two closing lines.
Specifically: C's XMSS `height` is now `h`, its WOTS `type : one-time` is now
`leaf_idx : <n>`, and its ZKP-NL `A_private` / `B_public` / `y_public` are now
`A (priv)` / `B (pub)` / `y (pub)`; C's hcred `syndr` is now big-endian; C's KEM `h0` /
`h1` and Java's `h_pub` lines are gone; Java's Stern-F `bits` / `syndrome` are now `n` /
`e_int`, its hkex-rnl `s[0..4]` / `C[0..4]` are now `s_packed` / `C_packed` / `n_A`, and its
ZKP-NL `B` / `y` are hex under the labels above.

**Why it is listed.** `--text` is display output, not a stored artifact, so this is not a
wire break; it is here because a script reading those fields would break.

---

## 50. PEM bodies must be valid, canonical base64 (v17.0.0)

**Who is affected:** nobody whose files came from a CLI unchanged.  What now fails, in
every subcommand that reads a PEM:

- a body with a character outside `A-Z a-z 0-9 + /`, `=` and the whitespace below,
  e.g. `!`, `-`, `_`, a vertical tab or a non-ASCII byte (C and Python skipped them);
- a body whose padding was stripped, or that is not a whole number of 4-character
  groups (C and Java read them);
- a `=` anywhere but the last one or two characters, or a third `=` (C and Python);
- a body whose last character carries non-zero bits under the padding (all four read it,
  so one key had up to sixteen byte-different bodies).

Space, tab, CR and LF between characters still read, so re-wrapped, CRLF and CR-only
files are unaffected.

**What changed (TODO #398).**  The four CLIs decoded base64 with four sets of rules, so
they disagreed on which files were PEM at all.  Each now runs one hand-written loop under
one grammar and names the refusal:

```
cannot parse PEM from: key.pem: PEM body is not valid base64: invalid character
pkey: PEM body is not valid base64: misplaced padding
error: PEM body is not valid base64: length is not a multiple of 4
```

**What to do.**  Nothing for files a CLI wrote.  A file edited by hand, or produced by a
tool that strips padding, can be re-encoded.  Python's lenient `base64.b64decode` ignores
the bits under the padding, so this one-liner writes the body back canonically (it is
written for missing padding and non-zero bits; check the result of anything stranger):

```
python3 -c 'import base64,sys; L=[l for l in open(sys.argv[1]).read().splitlines() if l.strip()]; b="".join(L[1:-1]).rstrip("="); b+="="*(-len(b)%4); print(L[0]); print(base64.encodebytes(base64.b64decode(b)).decode().strip()); print(L[-1])' old.pem > new.pem
```

---

## 51. A PEM file holds one block and nothing else (v18.0.0)

**Who is affected:** nobody whose files came from a CLI unchanged.  What now fails, in
every subcommand that reads a PEM:

- text before the `-----BEGIN` line or after the `-----END` line, such as a comment or a
  pasted note (C, Go and Java read these);
- two or more blocks in one file, e.g. `cat a.pem b.pem > both.pem` (C, Go and Java read
  the first block);
- an END line naming a different label from its BEGIN line (all four read it);
- an indented END line, a BEGIN or END line missing its closing `-----`, text after the
  BEGIN marker on its line, or a label longer than 79 characters;
- a block with no body.

Blank lines and spaces around the block, and spaces or tabs after the BEGIN marker, still
read.

**What changed (TODO #400).**  The CLIs found the markers by searching the file, so they
disagreed with Python, and with each other, on which files were PEM.  Each now runs one
scan and names the refusal:

```
cannot parse PEM from: key.pem: PEM: text after the END line
pkey: PEM: text before the BEGIN line
error: PEM: END label 'HERRADURA HPKS PRIVATE KEY' does not match BEGIN label 'HERRADURA HKEX-GF PRIVATE KEY'
```

**What to do.**  Nothing for files a CLI wrote.  Put each block in its own file, keeping
only the lines from `-----BEGIN` to `-----END` inclusive, e.g.
`sed -n '/^-----BEGIN /,/^-----END /p' old.pem > new.pem` for a file with text around a
single block.  A mismatched END label is a damaged file; regenerate it.


---

## 52. Raw-body ZKP-NL and HCRED files must be in their writer's encoding (v19.0.0)

**Who is affected:** nobody whose files came from a CLI unchanged.  Every CLI writes
these exactly; what now fails was a hand-made or re-encoded file, a valid artifact
changed in a way that some or all of the four CLIs still accepted:

- **`nl-zkboo` / `nl-zkbpp` signatures:** a ZKBoo view or ZKB++ gate field longer than
  n needs; a ZKB++ `has_share2` other than 1 for e = 0 or 1 and 0 for e = 2 (a share the
  verifier never reads); a proof whose n is not the public key's (Go and Python verified
  one of the same byte width); a bit above n in a view's share or output, in `out_e` or in
  `share2`.
- **ZKP-NL keys:** a bit above n in A, B or y (a private key with one gave the same
  public key).
- **HCRED keys and proofs:** a Z_q value not below q = 65537 or a Z_p value not below
  p = 4096, anywhere in the private key, the public key or the proof (C wrote a different
  public key from such a private key than Go, Python and Java did); a proof's `has_aux`
  other than 0 or 1.  A proof carrying an aux block its challenge does not open now FAILS
  verification in all four CLIs instead of verifying.

**What changed (TODO #408).**  #372 and #373 held DER artifacts to one encoding; the
eight raw-body PEMs had no such rule, and `CliTest/test_raw_body_diff.sh` (TODO #406)
found each case above.  Every reader now refuses them with one text, the same in all
four CLIs (SPEC.md section 10.3):

```
malformed PEM 'HERRADURA ZKP-NL PROOF': round 0 view_p1 is 48 bytes, n=12 needs 47
malformed PEM 'HERRADURA ZKP-NL-PP SIGNATURE': round 3 has_share2 is 1, e=2 needs 0
malformed PEM 'HERRADURA ZKP-NL PRIVATE KEY': A has bits above n=12
malformed PEM 'HERRADURA HCRED PUBLIC KEY': value 119245 at byte 516 is not below 65537
malformed PEM 'HERRADURA HCRED PROOF': round 2 has_aux is 2, expected 0 or 1
verify: proof n mismatch with pubkey n (13 vs 12)
```

**What to do.**  Nothing for files a CLI wrote.  A refused signature or proof is
regenerated with `sign` / `cred-prove`.  A refused key that a CLI did not write can be
reduced by hand (each field to its value mod 2^n, q or p), but regenerating it is
simpler.

The same release changes the ZKBoo transcript itself; see section 53.

## 53. ZKBoo signatures are bound to their statement (v19.0.0)

**Who is affected:** anyone holding an `nl-zkboo` signature (`HERRADURA ZKP-NL PROOF`)
made before v19.0.0.  It no longer verifies in any CLI.  ZKP-NL keys, ZKB++ (`nl-zkbpp`)
signatures and everything else are unchanged; the PAKE demos, which run ZKBoo inside one
process, need nothing.

**Why (TODO #409).**  The ZKBoo verifier, in all four ports, never related the proof's
output shares to the public y: it checked one bit of each gate byte and commitments over
the tape and output share alone.  A signature made from ANY private value A verified
under the public key (B, y), at every round count, in all four CLIs:

```
sign   --algo nl-zkboo --key key_with_another_A.pem --in m.txt --out sig.pem
verify --algo nl-zkboo --pubkey pub.pem --in m.txt --sig sig.pem   # "Signature OK" before v19.0.0
```

So a pre-v19.0.0 ZKBoo signature proves nothing about its signer.  The fix is standard
ZKBoo: each commitment covers the party's whole view, the Fiat-Shamir seed binds every
round's three output shares (the verifier infers the hidden one from y), and the
verifier checks every gate byte and both revealed output shares (SPEC.md section 10.3).
The PEM layout is unchanged, so an old signature still reads; it fails verification
(`Verification FAILED`).

**What to do.**  Re-sign with `sign --algo nl-zkboo` under v19.0.0 using the same key.
Treat any old ZKBoo signature as unauthenticated: there is no way to tell one made with
the key from one made without it, so do not "convert" old signatures by trusting them
once.  If you need a signature that was sound before v19.0.0 too, ZKB++ (`nl-zkbpp`) was
never affected.

## 54. `verify --algo hpks-t` needs the signing group's public keys (v20.0.0)

**Who is affected:** anyone who verifies HPKS-T threshold signatures.  A command
line without `--pubkey` is now refused:

```
verify: hpks-t needs --pubkey: the signing group's public keys, comma-separated
```

The signature files themselves are unchanged.  Every signature an honest group made
before v20.0.0 still verifies, against that group's keys.

**Why (TODO #412).**  An HPKS-T signature carries the aggregate key C_agg it was made
under, and the verifier used to check the signature against that embedded key and
nothing else.  It read no key from the command line, and ignored `--pubkey` when it was
given.  So a threshold signature made by ANY group of keys, an attacker's own included,
said "Signature OK".  That proved only that somebody signed.  The verifier now
recomputes C_agg from the keys you name, with the same MuSig-style coefficients the
signers use, and fails a signature that carries any other:

```
verify: the signature's aggregate key is not the one --pubkey gives
Verification FAILED
```

**What to do.**  Pass the group's public keys, comma-separated.  Their order does not
matter: the aggregate is built from them sorted.

```
pkey --in alice.pem --pubout --out alice_pub.pem      # once per member
verify --algo hpks-t --pubkey alice_pub.pem,bob_pub.pem --in msg --sig sig.pem
```

Each key must be an HPKS or HPKS-NL public key at 256 bits; a private key is refused,
as everywhere else `verify` takes a public key.  Go's `threshold-verify` subcommand
takes the same `--pubkey`.  Re-check any signature you accepted before v20.0.0 against
the group you meant: the old verifier would have accepted one from any group.


## 55. `enc` / `dec --algo hpke-stern` are removed (v20.0.0)

**Who is affected:** anyone who encrypted with `--algo hpke-stern`.  Both directions are
now refused, in every CLI and at every width:

```
enc: --algo hpke-stern was removed in v20.0.0 (TODO #413): its ciphertext carried the error vector, so anyone could decrypt it; use --algo hpke-stern-kem
```

(Python prints the same reason through argparse, exit 2.)  `hpke-stern` keys are NOT
affected: `genpkey --algo hpke-stern` still writes one, and it signs and verifies under
`--algo hpks-stern`, `hpks-ring` and the HCRED issuer slots exactly as before.

**Why (TODO #413).**  The HPKE-Stern-F ciphertext carried the error vector e′ beside its
syndrome, and the session key is K = hash(seed, e′).  The seed is in the PUBLIC key, so
anyone holding a ciphertext and the public key computed K and the plaintext.  The mode
gave no confidentiality at all; #410's wrong-secret matrix did exactly that with no
private key.  Keeping it behind a flag would have kept a ciphertext format whose only
property is that it is readable by everyone, so the mode is gone instead.

**What to do.**  Encrypt with `--algo hpke-stern-kem`, which decodes with the private
key.  It needs its own key type:

```
genpkey --algo hpke-stern-kem --out kem.pem
pkey --in kem.pem --pubout --out kem_pub.pem
enc --algo hpke-stern-kem --pubkey kem_pub.pem --in msg --out ct.pem
dec --algo hpke-stern-kem --key kem.pem --in ct.pem --out msg.out
```

**Treat every `hpke-stern` ciphertext ever written as public**, and re-encrypt anything
that needed to stay secret.  To read an old one, use a v20 build; anyone else can too.

## 56. Output paths may not be symbolic links; one-time signatures burn their leaf first (v20.0.0)

**Who is affected:** a script that points `--out` (or any other output flag) at a
symbolic link — including `--out /dev/stdout`, which is itself a link on Linux — and
anyone signing with `hpks-wots` or `hpks-xmss` where the key's `<key>.idx` sidecar cannot
be written.

**What changed (TODO #417).** Every CLI now refuses to write through a symbolic link at
the LAST component of an output path, in all four ports:

```
key.pem: is a symbolic link; refusing to write through it (use - for stdout)
```

A new path is still created 0600 and an existing regular file is still overwritten
(keeping its mode), exactly as before; symlinked directories above the last component
are still followed. Before 20.0.0 the link was followed: its target was truncated and
overwritten and, because `O_CREAT`'s mode applies only on creation, kept whatever mode it
had — so a private key written through a link to a world-readable file was
world-readable, which defeated #395's 0600 rule, and a dangling link created a file
wherever it pointed.

`sign --algo hpks-wots` / `hpks-xmss` now consume the leaf in `<key>.idx` — written,
flushed and fsync'd — BEFORE the signature exists, and stop with

```
cannot write one-time-signature state file key.pem.idx
```

if that fails. Before 20.0.0 the signature was written first and C and Go ignored a
failed burn, so an unwritable sidecar (a read-only directory, a full disk) released a
signature and left the leaf for the next `sign` to reuse — two WOTS signatures under one
key, which is a forgery. A failure AFTER the burn (say, `--out` is refused) now wastes
the leaf instead: the safe direction for a one-time key.

**What to do.** Write to stdout with `--out -` instead of `--out /dev/stdout`. Point
`--out` at the real file rather than at a link to it (`--out "$(readlink -f link)"`). Make
sure the directory holding a WOTS/XMSS key, or its `.idx`, is writable before signing.
Nothing stored changes: every key, signature and ciphertext reads as before.

**Why this is MAJOR.** It refuses invocations that existing subcommands accepted, the
2.0.0 surface (the reading section 38 applied).

## 57. A one-time-signature key must be a file, and its state file must be intact (v20.0.0)

**Who is affected:** anyone who signs with `hpks-wots` or `hpks-xmss` where the key's
`<key>.idx` sidecar is missing, empty or holds anything but one plain count; anyone who
pipes such a key into `sign --key -`; and anyone who runs `genpkey --algo hpks-wots` /
`hpks-xmss` with `--out -` or without `--out`.

**What changed (TODO #419).** `sign` reads `<key>.idx` through one strict reader in all
four CLIs. The file must exist, be a regular file (not a symlink or a directory), and
hold exactly one canonical decimal count: `0`, or digits with no leading zero, at most
10 of them, with at most one trailing newline. For WOTS the count is 0 or 1; for XMSS it
is 0 to 2^h. Anything else stops `sign` before a signature exists:

```
sign: one-time-signature state file key.pem.idx is damaged (not one canonical decimal count); refusing to sign (restore it, or generate a new key)
```

The other reasons it can give are `missing`, `not a regular file`, `unreadable` and
`damaged (count out of range)`. Before 20.0.0 every port read a file it could not parse
as `0`, meaning unused. An empty file, which is what a crash mid-write leaves, let a used
WOTS key sign again in all four CLIs. The ports also disagreed on the same bytes: Go
refused `garbage` and C refused `1x`, while Python and Java signed with both.

**What changed (TODO #420).** A one-time-signature key must be a regular file, because
its state lives beside it. `sign --algo hpks-wots|hpks-xmss --key -` (or `/dev/stdin`, a
pipe, a device) and `genpkey --algo hpks-wots|hpks-xmss` with `--out -` or no `--out` are
refused:

```
sign: a one-time-signature key must be a regular file given by --key (its state lives in <key>.idx); it cannot be read from or written to stdin, a pipe or a device
```

Before 20.0.0, C and Go derived the sidecar from the name `-`, so the state went to
`./-.idx` in the current directory. That one file was shared by every key piped in from
there, and the same key piped in from another directory signed again. Java kept no
state for a stdin key, so a WOTS key read from stdin signed twice. Python already
refused, but only because its PEM reader did.

**What to do.** Keep WOTS/XMSS keys in files and pass `--key FILE`. Generate them with
`--out FILE`, which writes `FILE.idx` beside the key. A key generated to stdout before
20.0.0 has no state file; treat it as burned and generate a new one.

If a `.idx` is lost or damaged, do **not** recreate it as `0`. Restore it from wherever
the key was last used, or set it to a count at least as large as any ever used: `1` for
WOTS (that is, the key is spent), or for XMSS one past the highest leaf index that
appears in any signature it made. If in doubt, generate a new key. Nothing stored
changes: every key and signature reads and verifies as before, and `verify` is
untouched.

**Why this is MAJOR.** It refuses `sign` and `genpkey` invocations that existing
subcommands accepted, the 2.0.0 surface (the reading section 38 applied).

## 58. An HPKS-Ring challenge byte must be 0, 1 or 2 (v20.0.0)

> **Superseded within v20.0.0 by section 61.** The challenge byte bound applied to the
> OR-composition, whose signatures the release no longer accepts at all.

**Who is affected:** only someone holding an HPKS-Ring signature whose per-round challenge
byte is outside {0, 1, 2}. No signer in this repository writes one: every port's
`sign --algo hpks-ring` emits trits. A signature of that shape was made or altered by
hand.

**What changed (TODO #421).** Each (member, round) entry of an `HERRADURA HPKS-RING
SIGNATURE` carries its challenge `b` as one byte. Every verifier sent any `b` other than
0 or 1 to the `b = 2` check, while the per-round consistency check summed the raw value
mod 3. So rewriting a `b = 2` round as 5 (or 8, …, 254) changed neither, and the result
still verified. An honest signature therefore had many byte encodings that all verified.
That is malleability, not forgery: the responses are still the signer's. It affected all
four short-form (N = 256) verifiers and Python's long-form (N = 2304) verifier; the C,
Go and Java long-form checkers already refused such a byte. Every ring verifier, in the
suite libraries and so in every CLI, now refuses a signature with any challenge outside
{0, 1, 2}.

**What to do.** Nothing, for signatures produced by these tools. A hand-altered one can be
made canonical by reducing each challenge byte mod 3. Nothing else about the format
changes. HPKS-Ring itself is rated broken (SECURITY.md, TODO #415); this change only
closes the encoding gap.

**Why this is MAJOR.** It refuses signature files that existing builds verified. That is
the reading section 50 applied to non-canonical base64.

## 59. `sign` and `verify --algo hpks-ring` are refused (v20.0.0)

> **Superseded within v20.0.0 by section 61.** The refusal described here was an
> interim step on `devtest`; the release ships the redesigned ring instead, and what it
> refuses is the old signature format.  Read section 61 for the migration.

**Who is affected:** anyone who signs or verifies HPKS-Ring signatures with any of the
four CLIs, or calls them through the MCP server.

**What changed (TODO #422).** HPKS-Ring is existentially forgeable with no member's
secret key (TODO #415; SECURITY.md rates it broken). So `sign` and `verify --algo
hpks-ring` now refuse in all four CLIs, before reading any file:

```
sign: --algo hpks-ring is disabled: a ring signature can be forged without any member's secret key (TODO #415, SECURITY.md); use --algo hpks-stern for a single-signer signature
```

A ring verifier that accepts a signature tells the relying party nothing, because anyone
could have produced it, and a signer has nothing worth producing; that is why both are
refused, not just signing. The suite library functions (`hpks_stern_ring_sign` /
`_verify` and the long forms) stay, for the redesign #415 tracks. `hpks-stern` keys are
unaffected.

**What to do.** Stop relying on HPKS-Ring signatures. Treat any you hold as unauthenticated:
it cannot be told apart from a forgery. Use `hpks-stern` where one signer may be named.
There is no replacement for anonymous group signing in this suite until #415 lands.

**Why this is MAJOR.** It removes what an existing `--algo` value does (CLAUDE.md's
version policy).

## 60. An HPKS / HPKS-NL scalar must lie below the order of g (v20.0.0)

**Who is affected:** anyone holding `hpks` or `hpks-nl` signatures made at `--bits 32` or
`--bits 128` with an earlier build. Signatures at `--bits 64` and `--bits 256` (the
default) are unaffected.

**What changed (TODO #423).** `g = 3` generates the whole of GF(2^n)* at n = 64 and 256,
but only a subgroup of index 15 at n = 32 and index 3 at n = 128. `g^s` depends on
`s mod ord(g)` only. Signers reduced `s` mod `2^n − 1`, so a signature with
`s + ord(g) < 2^n` had a second encoding that every verifier accepted (malleability, not
forgery; about 2/3 of n = 128 signatures and almost all n = 32 ones). Signers now reduce
`s` mod `ord(g)`, and every verifier refuses `s ≥ ord(g)`:

```
verify: signature scalar s is not below the order of g (rejected: non-canonical signature)
```

Signatures from earlier builds at those widths are refused whenever their `s` was at or
above `ord(g)`: about 2/3 of n = 128 signatures and 14/15 of n = 32 ones. Keys do not
change.

**What to do.** Re-sign at `--bits 32` / `--bits 128` with this build. Or reduce an old
signature's `s` mod `ord(g)`: `(2^32 − 1)/15 = 0x11111111` and
`(2^128 − 1)/3 = 0x5555…5555`. The result is the same signature in its canonical encoding.

**Why this is MAJOR.** It refuses signature files that existing builds verified (the
section 50 reading).

## 61. HPKS-Ring is one Stern proof over the ring; v1 ring signatures are refused (v20.0.0)

**Who is affected:** anyone holding `hpks-ring` signatures made before v20.0.0, anyone who
scripts `sign` / `verify --algo hpks-ring`, and code calling the ring functions of the
suites directly.  `hpks-stern` keys are unaffected: the same keys form the new rings.

**What changed (TODO #415).** The ring signature was an OR-composition of k Stern proofs,
and it was existentially forgeable with no member's secret key (SECURITY.md).  It is
replaced by ONE Stern proof over the ring's block-diagonal statement (SPEC.md §11.2), so
every artifact and API changes:

- **Signature PEM.**  `HERRADURA HPKS-RING-V2 SIGNATURE`, `SEQ(n, k, rounds, D, body)`,
  where the old label was `HERRADURA HPKS-RING SIGNATURE`, `SEQ(k, rounds, n, blob)`.
  Every CLI names the old label and refuses it:

  ```
  verify: this is a version-1 HPKS-Ring signature (HERRADURA HPKS-RING SIGNATURE), which is forgeable without any member's key (TODO #415) and is no longer accepted; re-sign it with this release
  ```

- **The ring.**  1 to 1024 members (it was 2 to 64), in any order: the signature binds
  the ring sorted, so `--ring` may list the members differently at `verify`.  A ring
  that lists a member twice is refused.  The signer is found by seed AND syndrome (it
  was the seed alone).
- **The message.**  The 32-octet pre-hash at every width.  Below n = 256 the old ring
  signed only the first n bits.
- **Size.**  About half the old size for the same ring: ~57 KiB for 4 members at
  N = 256 and 219 rounds, where it was ~138 KiB.  It still grows linearly with the ring.
- **Library API.**
  - The signature is now a byte string: C `stern_ring_sign` returns a malloc'd buffer,
    Go `HpksSternRingSign` a `[]byte`, Python `hpks_stern_ring_sign` `bytes`, Java
    `SternRing.sign` a `byte[]`.
  - Verify takes the round count.
  - Members are `(seed, syndrome)` octet strings (Go `RingMember`, Java `RingKey(seed,
    syndrome, n)`).
  - The message is 32 octets.
  - One implementation covers both widths.  The long-form ring functions are gone:
    `stern_l_ring_*`, `HpksSternLRing*`, `SternL.ringSign` / `ringVerify` and
    `hpks_stern_l_ring_*`.
  - So are the OR-composition's simulator and trit helpers.

**What to do.**  Re-sign with this release.  Treat every v1 ring signature ever written
as unverified: anyone could have produced it.  Code calling the library moves to the
signatures above.

**Why this is MAJOR.**  It changes what `--algo hpks-ring` produces and accepts, and it
makes every existing ring signature file unreadable (CLAUDE.md's version policy).


## 62. HPKE-Stern-KEM uses BIKE's transform; its ciphertexts and hybrid responses change (v21.0.0)

**Who is affected:** anyone holding `hpke-stern-kem` ciphertexts or `hybrid-rnl-stern`
responses made before v21.0.0, anyone mixing CLIs across that version, and code calling
the QC-MDPC KEM functions of the suites directly.  **Keys are unaffected:** every
`hpke-stern-kem` and `hkex-rnl` key keeps working.

**What changed (TODO #447).** The sender used to choose the error vector, and
decapsulation checked only its weight, so no IND-CCA2 proof covered the KEM (TODO #445,
SecurityProofs-5.md §11.8.11).  It now uses BIKE's transform, with the hashes TODO #450
chose (§11.8.12):

| | before v21.0.0 | v21.0.0 |
|---|---|---|
| error | sampled by the sender | `e = H(m)` for a random 32-byte `m` |
| ciphertext | `syn = e0 + e1·h_pub` | `(c0, c1) = (e0 + e1·h_pub, m XOR L(e))` |
| key, success | `HFSCX-256-DS(0x10, e0 \|\| e1 \|\| syn)` | `HFSCX-256-DS(0x15, m \|\| c0 \|\| c1)` |
| key, rejection | `HFSCX-256-DS(0x11, z \|\| syn)` | `HFSCX-256-DS(0x15, z \|\| c0 \|\| c1)` |
| accepted when | the decoder succeeds and `wt(e') = t` | the decoder succeeds and `H(m') = e'` |

- **Ciphertext PEM.**  `HERRADURA CIPHERTEXT` is `SEQUENCE(syn, E, c1, r)`, four items
  where it was `SEQUENCE(syn, E, r)`; `c1` is exactly 32 bytes.  A three-item KEM
  ciphertext is refused with a field-width message before decapsulation runs.
- **Hybrid response PEM.**  `HERRADURA HYBRID-RNL-STERN RESPONSE` gains `c1` before
  its trailing `r`: nine items where it had eight.  The combiner binds `c1` after
  `syn` and its tag is now `HERRADURA-HYBRID-RNL-STERN-v2`, so a v21 session key
  differs from a v20 one even on the same inputs.
- **Library API.**
  - Encapsulation returns `c1` as well: C `qcmdpc_encap(c0, c1[32], K, pub, prf)`, Go
    `QcMdpcEncap` → `(syn, c1, K)`, Python `qcmdpc_encap` → `(syn, c1, K)`, Java
    `QcMdpcEncapResult.c1`.
  - Decapsulation takes it: C `qcmdpc_decap_bgf(K, c0, c1, priv)`, Go
    `QcMdpcDecapBgf(syn, c1, sup0, sup1)`, Python
    `qcmdpc_decap_bgf(syn, c1, sup0, sup1, h0)`, Java
    `Stern.qcmdpcDecapBgf(syn, c1, sup0, sup1)`.
  - The pre-#447 key function is gone (`qcmdpc_kem_key`, `_qcmdpc_kem_key`,
    `qcMdpcKemKey`), and so are tags `0x10` and `0x11`.  `H`, `L` and `K` are
    `qcmdpc_fo_h` / `qcmdpc_fo_l` / `qcmdpc_fo_k` in C (`_qcmdpc_fo_*` in Python,
    `QcMdpcFoL` / `QcMdpcFoK` in Go, `Stern.qcmdpcFo*` in Java).

**What to do.**  Decrypt any stored `hpke-stern-kem` ciphertext with a v20 build first,
then re-encrypt it with this release.  Re-run any `hybrid-rnl-stern` exchange with both
sides on v21.  Upgrade every CLI in a deployment together: a v20 CLI refuses a v21
ciphertext and a v21 CLI refuses a v20 one, and the hybrid fails the same way.

**Why this is MAJOR.**  It changes what `--algo hpke-stern-kem` and
`--algo hybrid-rnl-stern` produce and accept, and makes every existing KEM ciphertext
and hybrid response unreadable (CLAUDE.md's version policy).

---

## 63. `kex` takes no `--our` on the HKEX-RNL responder step (v22.0.0)

**Who is affected:** anyone whose scripts run the HKEX-RNL (or HYBRID-RNL-STERN) responder
step — the one whose `--their` is a PUBLIC KEY and whose `--out` is a RESPONSE PEM —
and the MCP server's `herradura_kex` callers.  **No stored data changes:** every key, every
response and every session key keeps its format, and the initiator's side is untouched.
**No re-encryption, and no key regeneration.**

**What changed (TODO #456).** The responder publishes `hint[i]`, a 2-bit readout of
`(s_B * lift(C_A))[i]` for `n/2` coefficients, and `C_A` comes from the peer.  A REUSED
responder key is therefore recovered outright: two handshakes with a crafted `C_A`, or
three whose `C_A`'s are each individually uniform over `Z_p^n` — the structure living in
their difference, where no per-element guard can see it
(`SecurityProofsCode/rnl_key_reuse.py`, `rnl_uniform_differential.py`; SecurityProofs-5.md
§11.8.13–§11.8.14).  The responder never needed a stored key: `C_B = round_p(m_A * s_B)` is
derived from the initiator's `m_blind`.  So it now samples `(s_B, C_B)` per handshake and
`--our` is **refused** there, rather than ignored — a script that keeps passing one fails
loudly instead of quietly handing over a key that is no longer read.

| | before v22.0.0 | v22.0.0 |
|---|---|---|
| responder (`--their` = PUBLIC KEY) | `kex --algo hkex-rnl --our bob.pem --their alice_pub.pem --out resp.pem` | `kex --algo hkex-rnl --their alice_pub.pem --out resp.pem` |
| initiator (`--their` = RESPONSE) | `kex --algo hkex-rnl --our alice.pem --their resp.pem --out sk.pem` | unchanged |
| `--algo hkex-gf` | `--our` required | unchanged |
| responder's key file | a long-lived `genpkey --algo hkex-rnl` key | none; sampled per handshake |

- **What to change.**  Delete `--our <key>` from responder invocations.  Nothing replaces
  it, and the responder needs no `genpkey` at all — only the initiator does.  In the MCP
  server, omit `our` for that call; it is no longer a required property of
  `herradura_kex`.
- **`hybrid-rnl-stern`.**  The same change on its RNL half: its responder step drops
  `--our` and keeps `--their-kem`.  Its initiator step keeps `--our` and `--our-kem`.
- **What did not change.**  `genpkey --algo hkex-rnl` still mints initiator keys, in the
  same format; `pkey --pubout` still derives the public key; wire artifacts are
  byte-compatible across the change, so a v21 initiator and a v22 responder interoperate
  in both directions.
- **Library callers** are not affected by the CLI change, and are now responsible for the
  same property themselves: a secret handed to `rnl_agree` in the responder role must be
  used once.  `SECURITY.md`'s HKEX-RNL row says so.
- **The responder's ring width now comes from the peer.**  It used to come from the
  responder's own key, and a peer key at another width was refused (TODO #383).  With no
  responder key there is nothing to compare against, so the responder answers at the
  width of the public key it is given — including a demonstration width such as
  `n = 256`, which `genpkey` warns about when the INITIATOR mints the key.  An initiator
  can therefore only downgrade itself, since it holds the only long-lived key in the
  exchange; a deployment that wants a floor must check the peer's public key before
  invoking `kex`, as it would any other peer-supplied parameter.

## 64. `fpe` is renamed to `twk --context` (v22.0.0)

**What changed (TODO #443).**  The `fpe` subcommand is gone from all four CLIs.  The
construction it named is reached as `twk --context STR`, and `fpe` itself now exits
non-zero naming the replacement.

**Nothing you stored needs re-encrypting.**  Only the command name changed: the same
subkey derivation, the same domain tags (`0x20`, and `0x22` under `--v3`), the same 192
steps.  `twk --context` reproduces and decrypts every ciphertext `fpe` ever wrote,
which `CliTest/test_fpe_twk.sh` pins against vectors produced by the v21 build.

| before (v21 and earlier) | after (v22.0.0) |
|---|---|
| `fpe --key K --context STR --encrypt --in P --out C` | `twk --key K --context STR --encrypt --in P --out C` |
| `fpe --key K --context STR --decrypt --in C --out P` | `twk --key K --context STR --decrypt --in C --out P` |
| `fpe --key K --context STR --v3 --encrypt ...` | `twk --key K --context STR --v3 --encrypt ...` |
| `fpe --key K --encrypt ...` (no context) | `twk --key K --context "" --encrypt ...` |

- **Why the name was wrong.**  It was never format-preserving encryption in the
  SP 800-38G (FF1/FF3-1) sense: no radix, no length, no domain.  It maps exactly 32
  bytes to 32 raw bytes, so a 16-digit card number came back as 32 bytes of binary.
  TODO #242 (v4.0.0) fixed everything about it except the name.
- **`--context` is refused together with `--sector`/`--bidx`.**  They are two different
  permutations under two different tags (`0x20` against `0x21`), so no one value of the
  tweak could serve both.  An empty `--context ""` is the former `fpe` with no context,
  and still selects the context form.
- **The library did NOT change.**  `fpe_encrypt` / `FpeEncrypt` / `FpeTwk.fpeEncrypt`
  keep their names in C, Go, Python and Java, as do the 32-bit `fpe` demos: TODO #443
  renamed the CLI surface, and renaming the API is a separate decision.  A caller
  linking the library needs no change at all.
- **SECURITY.md has two fewer rows.**  FPE and FPE-V3 are merged into the `twk` and
  `twk --v3` rows, and with them the verdict "Broken as named -- do not use", which was
  a judgement on the NAME.  **This is a rating change**: the context form is now carried
  at `twk`'s rating (production-track, conjectured) at both versions.  No code changed
  to earn it -- the construction has been twk's own derivation under a separate tag
  since v4.0.0, with the key length-prefixed so `key || tweak` is unambiguous at any
  tweak length, which is what makes twk's STPRP argument carry over to an
  arbitrary-length context.  If you relied on the FPE row to keep this construction out
  of a deployment, read the merged `twk` row before taking the new rating.

## 65. `threshold-respond` takes the message, and refuses an aggregate it cannot recompute (v23.0.0)

**What changed (TODO #462).**  `threshold-respond` now requires `--in`, the message
being signed, and takes `--digest` (default `hfscx-256`), which must match the value
`threshold-aggregate` was run with.  Before consuming its nonce it recomputes what the
aggregate claims and refuses a mismatch:

| check | refusal (identical in all four CLIs) |
|---|---|
| `C_agg` from the `--commits` member keys | `threshold-respond: the aggregate's C_agg is not the key the --commits members aggregate to` |
| this signer's commitment carries `R_j = g^k_j` for its `--nonce` | `threshold-respond: our commitment in --commits does not carry this nonce's R_j = g^k_j` |
| `R = Π R_j` over `--commits` | `threshold-respond: the aggregate's R is not the product of the --commits R_j` |
| `e = H(R, message)` for `--in` under `--digest` | `threshold-respond: the aggregate's challenge e is not H(R, message) for --in; it signs a different message (or --digest differs)` |

A refused respond writes no partial and leaves the nonce unused.

| before (v22 and earlier) | after (v23.0.0) |
|---|---|
| `threshold-respond --key K --commits C... --aggregate A --nonce N --out P` | `threshold-respond --key K --commits C... --aggregate A --nonce N --in MSG --out P` |
| (aggregate made with `--digest none`) | add `--digest none` to `threshold-respond` as well |

- **Why.**  The signer used to read `e` from the coordinator's aggregate and sign it
  without seeing the message, so it could not tell what it authorised, and a
  coordinator could obtain a group signature on any message.
- **Nothing stored changes.**  Commitment, nonce, aggregate, partial and signature PEMs
  are byte-for-byte the same, and every signature made before still verifies.  A round
  in progress across the upgrade works as soon as each signer passes `--in`.
- **Each signer needs the message.**  A deployment that sent signers only the
  aggregate must now also send them the message (or its HFSCX-256 digest file, under
  `--digest none` on both sides).
- **Still open:** concurrent sessions with an untrusted co-signer are not safe (ROS;
  TODO #466, SECURITY.md's HPKS-T row).

## 66. HPKS-T commits to two nonces per signer (MuSig2); commitment and nonce files change (v24.0.0)

**What changed (TODO #466).**  `threshold-commit` draws two nonces `k_j1, k_j2` and
writes both commitments, and the session nonce becomes `R = R1 · R2^b` with
`b = HFSCX-256-DS(0x34, C_agg ‖ R1 ‖ R2 ‖ msg)`, where `R1 = Π R_j1` and `R2 = Π R_j2`.
A signer answers with `s_j = k_j1 + b·k_j2 − a_j·μ_j·e mod (2^n − 1)`.

| file | before (v23 and earlier) | after (v24.0.0) |
|---|---|---|
| `HERRADURA HPKST COMMITMENT` | `SEQUENCE { R_j, C_j, n }` (3 items) | `SEQUENCE { R_j1, R_j2, C_j, n }` (4 items) |
| `HERRADURA HPKST NONCE` | `SEQUENCE { k_j, n }` (2 items) | `SEQUENCE { k_j1, k_j2, n }` (3 items) |
| `HERRADURA HPKST AGGREGATE` | `SEQUENCE { R, C_agg, e, n }`, `R = Π R_j` | same layout; `R = R1 · R2^b` |
| `HERRADURA HPKST PARTIAL`, `HERRADURA HPKST SIGNATURE` | unchanged | unchanged |

Two of `threshold-respond`'s refusal messages change; the other two are as in section 65:

| check | refusal (identical in all four CLIs) |
|---|---|
| this signer's commitment carries both of its nonces | `threshold-respond: our commitment in --commits does not carry this nonce's R_j1 = g^k_j1 and R_j2 = g^k_j2` |
| `R = R1 · R2^b` over `--commits` and the message | `threshold-respond: the aggregate's R is not R1 * R2^b for the --commits nonces and the message (--in, --digest)` |

Because `b` hashes the message, a substituted message or a mismatched `--digest` is now
refused by the `R` check, not the `e` check.

- **Why.**  With one nonce in the clear, a co-signer running 256 sessions at once
  with an honest signer could forge one more group signature than the signer made
  (the ROS attack; SECURITY.md's HPKS-T row, `SecurityProofsCode/hpkst_ros_attack.py`).
- **Signatures are unchanged.**  `verify --algo hpks-t` is the same, and every
  signature made before v24.0.0 still verifies.
- **Sessions in progress do not cross the upgrade.**  A v23 commitment or nonce file
  is refused by a v24 CLI (`malformed PEM 'HERRADURA HPKST COMMITMENT': 3 DER items,
  expected 4`), and a v24 file by a v23 CLI.  Run `threshold-commit` again after
  upgrading; every signer in a session must run the same version.
- **The command lines do not change.**
- **Nonce reuse.**  Three answers under one nonce pair reveal the signer's key (two did
  before).  `threshold-respond` still consumes the nonce file (TODO #461), so this
  needs a copied file.

## 67. A bare CLI call on a terminal starts the interactive shell (v24.1.0)

**Not a break of anything scripted, so not a MAJOR bump.**  It is recorded here because
two command lines behave differently on a terminal, in all four CLIs (TODO #467, #471),
and because a bare call off a terminal now exits 2 in every CLI:

| command | before (v24.0.0) | after (v24.1.0) |
|---|---|---|
| `python3 HerraduraCli/herradura.py`, stdin AND stdout terminals | usage on stderr, exit 2 | the interactive shell |
| the same, from a pipe, a redirect, CI or the MCP server | usage on stderr, exit 2 | unchanged |
| `genpkey` / `pkey --decrypt` `--passphrase`, or `pake-register` / `pake-demo` `--password`, given WITHOUT a value, on a terminal | argparse error, exit 2 | prompts with echo off (twice where the secret is being set) |
| the same off a terminal | argparse error, exit 2 | refused by name, exit 1; nothing is read from stdin |

- **Scripts are unaffected.**  A script that runs the bare command with its stdout
  captured or redirected still gets usage and exit 2.  Code that checked for exit 2 from
  a secret flag without a value now sees exit 1 and the message `--passphrase was given
  without a value and stdin is not a terminal to prompt on`.
- **`herradura.py shell`** is a new subcommand (also `-i`), refused off a terminal.  It
  writes `~/.herradura_history` (mode 0600; `$HERRADURA_HISTORY` moves it), which
  never holds a line with a typed secret.
- **The C CLI changes the same way (TODO #468).**  A bare `herradura_cli` on a terminal
  starts the shell; off a terminal it now prints usage on **stderr** and exits **2**
  (v24.0.0: usage on stdout, exit 0).  `--help` / `-h` still print on stdout and exit 0.
  Its secret flags given without a value prompt or are refused as above; before, C
  refused them as `needs a value` (exit 2), at the end of a line or followed by a flag
  the subcommand knows.
- **The Go CLI changes the same way (TODO #469).**  A bare `herradura_cli_go` on a
  terminal starts the shell; off a terminal it prints usage on stderr and now exits **2**
  (v24.0.0: exit 1).  Its secret flags given without a value prompt or are refused as
  above, where it refused them as `needs a value` (exit 2).
- **The Java CLI changes the same way (TODO #471).**  A bare `herradurakex` on a
  terminal starts the shell; off a terminal it prints usage on stderr and now exits **2**
  (v24.0.0: exit 1).  Its secret flags given without a value prompt or are refused as
  above, where it refused them as `needs a value`.  An omitted `pake-register --password`
  now prompts on a terminal; v24.0.0 refused it with `interactive prompting is not
  supported by this Java CLI`.  Off a terminal it is refused with `pake-register:
  --password required (stdin is not a terminal to prompt on)`.
- **The secret prompts read the same in every CLI.**  They print `CMD --FLAG: ` and
  `CMD --FLAG (again): `.  The Python CLI's `pake-register` asked `Password for 'USER': `
  before v24.1.0; a script driving that prompt through a pty must now wait for
  `pake-register --password: `.

## 68. Every file moves to a by-language layout; the CLIs are `bin/herradura_<lang>` (v25.0.0)

**A MAJOR bump: every documented path changes, with no compatibility shim** (TODO #472,
a clean break by decision).  No wire format, PEM file, KAT byte, flag or test number
changes: a key, ciphertext or signature written by v24 reads the same in v25.  What
changes is where the files are and what the programs are called.

**The CLIs.**  Build first (`./scripts/build_c.sh`, `./scripts/build_go.sh`); the two
interpreted CLIs need no build and run from their tracked launchers.

| v24.1.1 | v25.0.0 |
|---|---|
| `python3 HerraduraCli/herradura.py` | `bin/herradura_py` (or `python3 src/python/herradura_cli.py`) |
| `HerraduraCli/herradura_cli` (C) | `bin/herradura_c` |
| `HerraduraCli/herradura_cli_go` | `bin/herradura_go` |
| `java -cp bindings/java herradurakex.HerraduraCli` | `bin/herradura_java` (or `java -cp bin/java herradurakex.HerraduraCli`) |
| `HerraduraCli/herradura_cli_asan`, `HerraduraCli/codec_selftest_c`, `…_asan` | `bin/herradura_c_asan`, `bin/codec_selftest_c`, `bin/codec_selftest_c_asan` |

The programs name themselves the same way: the `--help` header is
`Usage: herradura_<lang> <command> [options]` in C, Go and Java (it was `Herradura
Cryptographic Suite CLI`, `Usage: herradura_cli_go` and `usage: herradurakex`), Python's
argparse prog is `herradura_py` (was `herradura`), and the shell's `↳` echo of each
action's one-shot command starts `herradura_<lang>`.  The shell still accepts a line
typed with a leading `herradura`.  The pip-installed command is still `herradurakex`.

**Sources** (`git log --follow` traces each across the move):

| v24.1.1 | v25.0.0 |
|---|---|
| `Herradura cryptographic suite.c` / `.go` / `.py` | `src/c/herradura_suite.c`, `src/go/herradura_suite.go`, `src/python/herradura_suite.py` |
| `herradura.h` | `src/c/herradura.h` |
| `HerraduraCli/*.c`, `*.h` | `src/c/` |
| `HerraduraCli/*.go` | `src/go/cli/` (the package `herradurakex/cli`; its own `go.mod` is gone) |
| `HerraduraCli/herradura.py`, `codec.py`, `primitives.py`, `herradura_shell.py` | `src/python/herradura_cli.py`, `codec.py`, `primitives.py`, `herradura_shell.py` |
| `go.mod`, `go.sum`, `herradura/` | `src/go/go.mod`, `src/go/go.sum`, `src/go/herradura/` (module path still `herradurakex`) |
| `herradurakex/` (pip package) | `src/python/herradurakex/` (`_vendor/` now flat: `_vendor/herradura_cli.py`, …) |
| `bindings/java/herradurakex/` | `src/java/herradurakex/` (classes compile to `bin/java/`) |
| `bindings/java/build.sh` | `scripts/build_java.sh` |
| `demos/arm/`, `demos/i386/`, `demos/arduino/` | `src/arm/`, `src/i386/`, `src/arduino/` |
| `HerraduraCli/CLAUDE.md`, `demos/README.md` | `src/CLAUDE.md`, `src/README.md` |

**Tests, scripts and outputs:**

| v24.1.1 | v25.0.0 |
|---|---|
| `CryptosuiteTests/Herradura_tests.{c,go,py,s,asm,ino}` | `tests/suite/herradura_tests.{c,go,py,s,asm,ino}` |
| `CryptosuiteTests/Herradura_tests_{c,go,arm,i386,avr.elf,asan}` | `bin/herradura_tests_{c,go,arm,i386,avr.elf,c_asan}` |
| `CliTest/`, `Fuzz/` | `tests/cli/`, `tests/fuzz/` |
| `KAT/verify_kat.go`, `KAT/verify_kat_c.c`, `KAT/verify_bitarray_*` | `tests/kat/verify_kat_go.go`, `tests/kat/verify_kat_c.c`, `tests/kat/verify_bitarray_*` |
| `build_*.sh`, `run_*.sh`, `docker-entrypoint.sh` (repo root) | `scripts/build_*.sh`, `scripts/run_*.sh`, `scripts/docker-entrypoint.sh` |
| `Herradura cryptographic suite_c` / `_go` / `_asan` | `bin/herradura_suite_c`, `bin/herradura_suite_go`, `bin/herradura_suite_c_asan` |
| `demos/<target>/<name>_arm`, `_i386`, `<name>/<name>_avr.elf` | `bin/demos/<name>_arm`, `_i386`, `_avr.elf` |
| `bindings/ffi/libherradura_ffi.so` | `bin/libherradura_ffi.so` |

- **Go.**  The module root is `src/go/`: build from there (`cd src/go && go build ./cli`),
  or use `scripts/build_go.sh`.  Code that imports `herradurakex/herradura` keeps its
  import path; a `replace herradurakex => <checkout>` must now point at
  `<checkout>/src/go`.  A Go program outside the module (`tests/kat`, `tests/fuzz`,
  `docs/examples/go`, `benchmarks`) has a `go.mod` of its own, so `go run` it from its
  directory.
- **Python.**  A script that loaded `Herradura cryptographic suite.py` by path loads
  `src/python/herradura_suite.py`; one that imported the CLI as `import herradura`
  imports `herradura_cli` with `src/python` on `sys.path`.
- **Every build output is in `bin/`** and `.gitignore` ignores `bin/*` (except the two
  launchers), so a stale binary from v24 in an old path is untracked, not ignored: delete
  it.

## 69. Stern-F, HPKS-Ring and HCRED credential signatures grind 8 bits and sign at 206 rounds (v26.0.0)

**A MAJOR bump: a signature format changes** (TODO #500).  The Fiat-Shamir challenge of
`hpks-stern` (both the short form and `--level 128`), `hpks-ring` and the HCRED
credential that `cred-issue` writes is now ground: the signer searches the smallest
32-bit counter whose work hash has 8 zero top bits, the challenges are derived from a
seed hash of that counter, and the verifier checks the work before anything else
(SPEC.md §11).  Each challenge vector a forger tries then costs 2^8 hashes, so 206
rounds reach the 128 bits that 219 reached before; signatures are 5.9% smaller.

| | v25.4.6 | v26.0.0 |
|---|---|---|
| `HERRADURA SIGNATURE` (hpks-stern) | `SEQ(n, rounds, commitments, challenges, responses)` | `SEQ(n, rounds, grind, commitments, challenges, responses)` |
| `HERRADURA HCRED CREDENTIAL` | the same five items | the same six items |
| `HERRADURA HPKS-RING-V2 SIGNATURE` | `SEQ(n, k, rounds, D, body)` | `SEQ(n, k, rounds, D, grind, body)` |
| `sign --algo hpks-stern` / `hpks-ring`, `cred-issue` default `--rounds` | 219 | 206 |
| `verify` / `cred-verify` default `--min-rounds` for those three | 219 | 206 |
| `SDF_PRODUCTION_ROUNDS` (and its ports' names) | 219 | 206 |

**What breaks.**  A signature or credential written before v26.0.0 is refused, by
name, by every CLI: `verify: this hpks-stern signature was made before v26.0.0 and
has no grinding counter (TODO #500); re-sign it with this release` (and the same for
an HPKS-Ring signature or, under `cred-verify`, an HCRED credential).  Re-sign with
v26.0.0; keys are unchanged, so nothing else needs regenerating.  A signature made
by v26.0.0 does not verify under v25, which reads the counter as the commitments.

**Library callers.**  The Python `hpks_stern_f_sign` / `hpks_stern_l_sign` return
`(commits, challenges, responses, grind)` and their verifiers want that 4-tuple;
C's `SternSig` / `SternLSig` and Go's `SternSig` / `SternLSig` gain a `grind`
field, Java's `Stern.SternSignature` a `grind` field and a constructor argument.
A ring signature's bytes are `D ‖ grind (4 octets, big-endian) ‖ body`, so code
that walked one from offset 32 starts at 36 and derives its challenges from
`seed(D, grind)`.  Anything that signed at `SDF_PRODUCTION_ROUNDS` keeps working
and now signs at 206.

**Unchanged.**  `nl-zkboo` / `nl-zkbpp` signatures and the HCRED presentation proof
(`cred-prove`) do not grind and keep their 219 floor; the 32-bit assembly and Arduino
demos keep their 4-round signatures; no key format changes.
