# Formal Cryptographic Analysis of the Herradura Cryptographic Suite

> **New to the suite, or landed on this page from a search or citation?** This is the
> formal proofs index — it assumes graduate-level algebra and the notation defined in
> [`docs/CRYPTOGRAPHY_BASICS.md`](docs/CRYPTOGRAPHY_BASICS.md) and
> [`docs/INTRODUCTION.md`](docs/INTRODUCTION.md). Read those first if any of the section
> titles below are unfamiliar; `docs/INTRODUCTION.md` links back into these same
> Part files at the point where each concept is introduced.

> **What these analyses are for.** Every section here measures this suite against the best
> known technique and records the result, including where that result is bad. The
> vocabulary — adversary, attack, forgery, key recovery — is used in its formal sense from
> the cryptographic literature, where an adversary is the party quantified over in a
> security definition and an attack is an algorithm with a stated cost; it does not
> describe anything this project does to third-party software or systems. Each finding is
> backed by a script in `SecurityProofsCode/` that re-derives it on the deployed parameters
> and exits non-zero if it stops reproducing, so these documents and the code behind them
> are defensive: they are what keeps the fixes fixed. The deployment ratings that follow
> from them are in [`SECURITY.md`](SECURITY.md).

**This document has been split into ten parts to avoid GitHub's per-page math rendering limit (~750 expressions):**

- **Part 1 — §1** (SecurityProofs-1.md): Algebraic Foundations (300 math expressions)
- **Part 2 — §2–§8** (SecurityProofs-2.md): Protocol Analysis · Security Analysis · Summary Tables · Quantum Attack Analysis · Experimental Code Index (409 math expressions)
- **Part 3 — §9–§10** (SecurityProofs-3.md): Non-Linear Proposals · v1.4.0 Migration (409 math expressions)
- **Part 4 — §11–§11.8.2** (SecurityProofs-4.md): Non-linearity and Post-quantum Extensions · NL-FSCX v1/v2 · HKEX-RNL (683 math expressions)
- **Part 5 — §11.8.3–§11.8.14** (SecurityProofs-5.md): PQ Signature Options · HPKE-Stern-KEM (693 math expressions)
- **Part 6 — §11.9** (SecurityProofs-6.md): HFSCX-256-DM (131 math expressions)
- **Part 7 — §11.10–§11.13, §11.15–§11.33** (SecurityProofs-7.md): Zero-Knowledge Proof Extensions · Research-Review Sections (701 math expressions)
- **Part 8 — §11.34–§11.36** (SecurityProofs-8.md): NL-FSCX v3 — Exact Row Analysis · Asymptotic Trail Slopes (436 math expressions)
- **Part 9 — §11.37–§11.42** (SecurityProofs-9.md): The Width Residue · The Annealed Threshold at n = 256 · The Pair Correlation · The Quenched Check · The Certified Ladder · The Exact Slope (726 math expressions)
- **Part 10 — §11.43–§11.100** (SecurityProofs-10.md): The Local Certificate · The Local Certificate at n = 256 · The Linear Hull, Measured · Where the Cycles Pay · Two Routes Without a Potential · The Coupled Ladder · The Period Exponent · The Period Series to n = 19 · The Period Series to n = 20 · The v3 Trail Criterion · The v3 Linear Slope · The v2 Measurement Audit · The Period Series Over Keys · The Implicit Solver · The Transient Over Keys · The Quantiles Over Keys · The Short-Window Class · The Discount as a Share · The Long-Window Keys · The Series at n = 22 · The Tail and the Arc · The Arc Curve · The Gap Curve · The Gap at n = 23 · The Series at n = 23 · The v2 and v3 Rating Review · NL-FSCX v1 in Its n/4-Round Modes · The Floor Under v1's Cores · Breaking the Cores · v1's Modes at 3n/4 Rounds · v1's Remaining Sites · 32-bit Targets at 3n/4 · HFSCX-256 Moves to MMO · Schnorr and Stern Leave v1 · Who Sets v2's Key · The n = 22 Fail Share · The Fail-Share Fall · The Fall Within a Class · Would an Arc Screen Help? · The v3 Worst Class at n = 17 · The Literature, June–November 2026 · Stern-L Against Sieving ISD · The v3 Row Windows · The v3 Wide Windows · The v3 Slope at n = 20 · CIAT Randomness Tests · The v3 Slope at n = 22 and 25 · A v3 Floor for Every Key · A Sharper v3 Floor per Key · A Coupled v3 Floor for Every Key · Pair Rows for the v3 Floor · The Row Below the Top · The v2 Sweep Bound · The v2 Linear Certificate · The Period Series to n = 22 · Exact Trail Search at n = 256 · A KEM on HKEX-RNL’s Ring · HQC, Evaluated (255 math expressions)

---

<details>
<summary><b>Version history</b> (implementation status by version — expand if you need it)</summary>

**Status:** Formal proof of insecurity complete; HKEX-GF fix implemented in v1.4.0.  NL-FSCX non-linearity and PQC extensions implemented in v1.5.0 (§11).  Full quantum algorithm analysis in §6 of SecurityProofs-2.md (merged from PQCanalysis.md, v1.4.1).  Deployed-parameter verification and §6 NL-protocol rows added in v1.5.1.  HKEX-RNL secret sampler upgraded to CBD(eta=1) in v1.5.3 (§11.4.2, §11.6).  HKEX-RNL polynomial multiplication replaced with negacyclic NTT over $\mathbb{Z}_{65537}$ in v1.5.4 (O(n log n), ~32× speedup at n=256).  Peikert 1-bit reconciliation deployed in v1.5.16 (§11.4.2, §11.6) — HKEX-RNL correctness now guaranteed.  HFSCX-256 finalizer added to stern_hash in v1.6.0; domain-separation parameter added in v1.6.1.  KDF domain constant added in v1.8.0.  N=128 HPKS-Stern-F implemented in v1.8.7.  ZKP extensions (Ring-LWR Σ-protocol + NL-FSCX ZKBoo) prototyped in v1.9.4 (§11.10, SecurityProofs-7.md).  NL-FSCX v2 affine weak-key guard ported to the ARM Thumb-2, NASM i386, and Arduino targets in v1.9.144 (§11.19.2, SecurityProofs-7.md).

**Last updated:** 2026-08-03 (v1.9.144)

</details>
