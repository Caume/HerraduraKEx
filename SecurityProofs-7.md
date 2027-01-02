# Formal Cryptographic Analysis of the Herradura Cryptographic Suite — Part 7

**Status:** See Part 1 (SecurityProofs-1.md) for full status header.

> **This is Part 7 of a split document.**
>
> - **Part 1 — §1** (SecurityProofs-1.md): Algebraic Foundations
> - **Part 2 — §2–§8** (SecurityProofs-2.md): Protocol Analysis · Security Analysis · Summary Tables · Quantum Attack Analysis · Experimental Code Index
> - **Part 3 — §9–§10** (SecurityProofs-3.md): Non-Linear Proposals · v1.4.0 Migration
> - **Part 4 — §11–§11.8.2** (SecurityProofs-4.md): Non-linearity and Post-quantum Extensions · NL-FSCX v1/v2 · HKEX-RNL
> - **Part 5 — §11.8.3–§11.8.14** (SecurityProofs-5.md): PQ Signature Options · HPKE-Stern-KEM
> - **Part 6 — §11.9** (SecurityProofs-6.md): HFSCX-256-DM
> - **Part 7 — §11.10–§11.13, §11.15–§11.33** (this file): Zero-Knowledge Proof Extensions · Research-Review Sections
> - **Part 8 — §11.34–§11.36** (SecurityProofs-8.md): NL-FSCX v3 — Exact Row Analysis · Asymptotic Trail Slopes
> - **Part 9 — §11.37–§11.42** (SecurityProofs-9.md): The Width Residue · The Annealed Threshold at n = 256 · The Pair Correlation · The Quenched Check · The Certified Ladder · The Exact Slope
> - **Part 10 — §11.43–§11.100** (SecurityProofs-10.md): The Local Certificate · The Local Certificate at n = 256 · The Linear Hull, Measured · Where the Cycles Pay · Two Routes Without a Potential · The Coupled Ladder · The Period Exponent · The Period Series to n = 19 · The Period Series to n = 20 · The v3 Trail Criterion · The v3 Linear Slope · The v2 Measurement Audit · The Period Series Over Keys · The Implicit Solver · The Transient Over Keys · The Quantiles Over Keys · The Short-Window Class · The Discount as a Share · The Long-Window Keys · The Series at n = 22 · The Tail and the Arc · The Arc Curve · The Gap Curve · The Gap at n = 23 · The Series at n = 23 · The v2 and v3 Rating Review · NL-FSCX v1 in Its n/4-Round Modes · The Floor Under v1's Cores · Breaking the Cores · v1's Modes at 3n/4 Rounds · v1's Remaining Sites · 32-bit Targets at 3n/4 · HFSCX-256 Moves to MMO · Schnorr and Stern Leave v1 · Who Sets v2's Key · The n = 22 Fail Share · The Fail-Share Fall · The Fall Within a Class · Would an Arc Screen Help? · The v3 Worst Class at n = 17 · The Literature, June–November 2026 · Stern-L Against Sieving ISD · The v3 Row Windows · The v3 Wide Windows · The v3 Slope at n = 20 · CIAT Randomness Tests · The v3 Slope at n = 22 and 25 · A v3 Floor for Every Key · A Sharper v3 Floor per Key · A Coupled v3 Floor for Every Key · Pair Rows for the v3 Floor · The Row Below the Top · The v2 Sweep Bound · The v2 Linear Certificate · The Period Series to n = 22 · Exact Trail Search at n = 256 · A KEM on HKEX-RNL’s Ring · HQC, Evaluated

---

## 11.10 Zero-Knowledge Proof Extensions (TODO #76)

This section surveys and prototypes zero-knowledge proof (ZKP) constructions for the two PQC hardness pillars not yet covered by existing ZKP infrastructure.  The third pillar (B2, syndrome decoding) is already covered by the Stern identification protocol + Fiat-Shamir (§11.8.4, Theorem 17, SecurityProofs-5.md).

Full prototype code with completeness and soundness tests: `SecurityProofsCode/zkp_pqc_exploration.py`.

### 11.10.1 Applicability Matrix

| Hardness assumption | ZKP framework | Status |
|---|---|---|
| B2: Syndrome decoding SD(N,t) | Stern identification + Fiat-Shamir | **Implemented** v1.5.18, §11.8.4 |
| B2: Syndrome decoding | MPC-in-the-head (ZKBoo) | **Implemented** v1.9.x, §11.10.3 |
| B1: Ring-LWR (HKEX-RNL) | Lyubashevsky $\Sigma$-protocol | **Implemented** v1.9.x, §11.10.2 |
| B1: Ring-LWR | BDLOP commitments + linear proof | Option (linear relations) |
| A: NL-FSCX OWF/PRF | MPC-in-the-head (ZKBoo) | **Implemented** v1.9.x, §11.10.3 |
| A: NL-FSCX OWF/PRF | ZKB++ / Picnic variant | Option (smaller proofs) |

Primary use case for §11.10.2: **anonymous credentials** — prove knowledge of an HKEX-RNL private key matching a given public key without revealing the key, enabling privacy-preserving authentication.  The Stern construction (§11.8.4) applies to syndrome decoding witnesses only and does not directly extend to Ring-LWR keys.

### 11.10.2 Ring-LWR $\Sigma$-Protocol

**Statement.** A pair $(m, C)$ where $m \in \mathbb{Z}_q^n$ is the blinding polynomial and $C \in \mathbb{Z}_p^n$ is the public key (HKEX-RNL output).

**Witness.** $s \in \{-1,0,1\}^n$ satisfying $C = \text{round-p}(m \cdot s \bmod q)$ in $\mathbb{Z}_q[x]/(x^n+1)$.

**Parameters (toy/production).** $n \in \{32, 256\}$, $q = 65537$, $p = 4096$, $\gamma \in \{4096, 8192\}$, challenge weight $t \in \{4, 16\}$.

**Protocol (one Fiat-Shamir round).**

1. **Commit.** Sample mask $y$ with each coefficient uniform in $[-\gamma, \gamma]$.  Compute $w = m \cdot y \bmod q$ (centred coefficients in $(-q/2, q/2]$).
2. **Challenge.** Derive $c = H(m, C, w)$ via Fiat-Shamir — a sparse ternary polynomial with $t$ nonzero $\pm 1$ terms.
3. **Respond.** Compute $z = y + c \cdot s$ (ring multiplication in $\mathbb{Z}_q[x]/(x^n+1)$).  If $\|z\|_\infty > \gamma - t$, restart from step 1 (rejection sampling).  Otherwise send $z$.
4. **Verify.** Accept iff all three hold:
   - $\|z\|_\infty \leq \gamma - t$,
   - $c = H(m, C, w)$ (Fiat-Shamir check),
   - $\|m \cdot z - w - c \cdot \text{lift}(C)\|_\infty \leq t \cdot \lceil q/(2p) \rceil$ (rounding slack $\leq 32$ for $t=4$).

**Completeness proof sketch.** $m \cdot z = m \cdot y + c \cdot (m \cdot s) = w + c \cdot \text{lift}(C) + c \cdot \varepsilon$, where $\varepsilon = m \cdot s - \text{lift}(C)$ satisfies $\|\varepsilon\|_\infty \leq q/(2p)$ by the definition of rounding.  Hence $\|m \cdot z - w - c \cdot \text{lift}(C)\|_\infty \leq t \cdot q/(2p)$.

**Soundness (relaxed special soundness, TODO #94).** Under the Fiat-Shamir ROM assumption, one round suffices for computational soundness.  An earlier version of this argument extracted $(z - z') \cdot (c - c')^{-1} \approx s$, implicitly assuming the challenge difference is invertible in $\mathcal{R}_q$.  That assumption is **not justified** for the suite parameters: $q = 65537$ gives $q - 1 = 2^{16}$, so $2n \mid q - 1$ for every power-of-two $n \leq 256$ and $x^n + 1$ splits into $n$ linear factors over $\mathbb{F}_q$.  The ring $\mathcal{R}_q \cong \mathbb{F}_q^n$ (CRT) therefore contains zero divisors, and a nonzero sparse ternary difference $c - c'$ is non-invertible whenever it vanishes at one of the $n$ roots of $x^n + 1$.  Empirically (`zkp_pqc_exploration.py` §2.6): 3 of 2000 random challenge pairs at $n = 32$ produced a nonzero non-invertible difference (heuristic expectation $n/q \approx 0.0005$, i.e. 0.05 %), so strict special soundness fails with small but nonzero probability.

The argument is therefore restated in the standard *relaxed* form [Lyubashevsky 2012]: given two accepting transcripts $(w, c, z)$ and $(w, c', z')$ with $c \neq c'$, the extractor outputs the pair $(\bar{z}, \bar{c}) = (z - z', c - c')$ **without inverting** $\bar{c}$.  This pair satisfies $\bar{c} \neq 0$ with $\lVert \bar{c} \rVert_\infty \leq 2$ and at most $2t$ nonzero coefficients, $\lVert \bar{z} \rVert_\infty \leq 2(\gamma - t)$, and (subtracting the two verification equations) $\lVert m \cdot \bar{z} - \bar{c} \cdot \text{lift}(C) \rVert_\infty \leq 2t \lceil q/(2p) \rceil$ — a *relaxed witness* for the statement $(m, C)$.  Producing such a short relaxed witness without knowledge of $s$ would distinguish $C$ from rounding noise, contradicting Ring-LWR hardness; the honest witness $s$ itself yields one via $\bar{z} = \bar{c} \cdot s$.  The relaxation widens the extracted-witness norm by a factor of 2, which is accounted for in the security margin discussion (open direction 1, §11.10.6).

**Zero-knowledge.** Rejection sampling ensures $z$ is statistically close to $\text{Unif}([-\gamma+t, \gamma-t]^n)$, independent of $s$.  The triple $(w, c, z)$ can be simulated without $s$ by choosing $z$ uniformly and setting $w = m \cdot z - c \cdot \text{lift}(C)$.

**Empirical results** (`zkp_pqc_exploration.py §2`, $n=32$):

| Test | Trials | Result |
|---|---|---|
| Completeness (honest prover) | 1 000 | 0 failures [PASS] |
| Soundness (naive cheat: random $z$, no $s$) | 200 | 0 passes [PASS] |
| Soundness (wrong-key witness $s' \neq s$, §2.4b) | 200 | 0 passes [PASS] |
| Soundness (tampered $w$ — Fiat-Shamir check, §2.4b) | 200 | 0 passes [PASS] |
| Soundness (perturbed $z$ — residual-norm check, §2.4b) | 200 | 0 passes [PASS] |
| Soundness (challenge grinding, 64 attempts/trial, §2.4b) | 200 | 0 passes [PASS] |
| Challenge-difference invertibility in $\mathcal{R}_q$ (§2.6) | 2 000 pairs | 3 nonzero non-invertible differences — strict special soundness fails; relaxed form required |

The wrong-key, tampered- $w$, perturbed- $z$, and grinding cheats are also exercised in the
language test suites (`tests/suite/herradura_tests.py` test [21]) against the deployed
`_rnl_sigma_sign` / `_rnl_sigma_verify` implementation at both $n = 32$ and $n = 256$.

**Proof sizes:**

| $n$ | $w$ (bytes) | $c$ (bytes) | $z$ (bytes) | Total |
|---|---|---|---|---|
| 32 | 68 | 8 | 56 | **132 B** |
| 256 | 544 | 32 | 480 | **1 056 B** (1.03 KB) |

These rows are a bit-packed lower bound (17-bit w, 1-bit c and 15-bit z coefficients), not the wire format.  The CLIs run the deployed HKEX-RNL ring, n = 1024, and write each coefficient as a 32-bit integer, so a `HERRADURA ZKP-RNL PROOF` is 4 + 3 × 4,096 = **12,292 B** (TODO #374).  Bit-packed, n = 1024 would still be 4 × 1,056 = 4,224 B — larger than ML-DSA-44 (2,420 B).  The claim that ZKP-RNL undercuts ML-DSA-44 held only at $n=256$, which no CLI generates.

**Honest limitation.** The security reduction is heuristic: it relies on the Ring-LWR hardness assumption for the suite's specific blinding polynomial $m$ (derived from the HKEX-RNL session) rather than a provably-secure reduction to a standard lattice problem.  See Lyubashevsky 2012 for the standard-model reduction template.

### 11.10.3 NL-FSCX ZKP via MPC-in-the-Head (ZKBoo)

**Statement.** Public values $(B, y)$ with $B, y \in \{0,\ldots,2^n-1\}$.

**Witness.** $A \in \{0,\ldots,2^n-1\}$ satisfying $F_1(A, B) = y$ (one step of NL-FSCX v1).

**Circuit decomposition.** With $B$ public, the circuit has two parts:

- *Linear part* $\text{FSCX}(A, B)$: all XOR and rotation gates — free in ZKBoo (each party applies locally).
- *Carry chain* for $(A + B) \bmod 2^n$: $n-1$ AND gates (one per carry bit $c_1, \ldots, c_{n-1}$, each gating two secret wires: $A_i$ and $c_i$).

At $n=8$: 7 AND gates per $F_1$ step.  At $n=256$: 255 AND gates per step; $n/4 = 64$ steps for $F_1^{n/4}$ yield 16 320 AND gates total.

**ZKBoo 3-party AND gate** (Giacomelli et al. 2016).  Secret bits $x$ and $y$ are XOR-shared across three parties: $x = x_0 \oplus x_1 \oplus x_2$, $y = y_0 \oplus y_1 \oplus y_2$.  Each party $i$ holds a random coin $r_i = \text{PRF}(k_i, \text{gate-id})$ and computes:

$$z_i = (x_i \wedge y_i) \oplus (x_i \wedge y_{i+1}) \oplus (x_{i+1} \wedge y_i) \oplus r_i \oplus r_{i+1}$$

where indices are taken mod 3.  One verifies $z_0 \oplus z_1 \oplus z_2 = x \wedge y$.

**Protocol ($R$ rounds, Fiat-Shamir).**  Each round: (1) share $A = s_0 \oplus s_1 \oplus s_2$ with random $s_0, s_1$; (2) evaluate the circuit recording per-party gate views; (3) commit $\text{com}_i = H(j, i, \text{view}_i)$ for each party $i$, over its whole view (input share, tape, output share, gate bytes); (4) derive challenge $e \in \{0,1,2\}$ via $H(\text{all commitments}, \text{all output shares}, B, y)$; (5) reveal views of parties $(e+1) \bmod 3$ and $(e+2) \bmod 3$.

**Verification.** For each round the verifier: (a) re-derives party $(e+1)$'s AND gate outputs from the two revealed views (using shares of parties $e+1$ and $e+2$, both known), and requires every gate byte of both views to be exactly what the shares and carries give; (b) recomputes both revealed parties' output shares from their views; (c) checks commitments for the two revealed parties; (d) infers the hidden output as $\text{out}_e = y \oplus \text{out}_{e+1} \oplus \text{out}_{e+2}$ and recomputes the challenge over it, which is what ties the proof to `y`.

**TODO #409 (v19.0.0).** Before v19.0.0 the shipped verifiers, in all four languages, did (a) for one bit of each gate byte and (c) over the tape and output share alone, and computed the hidden output in (d) but never used it: no output share was related to `y`, so a proof made from any `A` verified, at every round count, in every CLI.  Every bit of a view the verifier did not read could also be changed.  Steps (a)-(d) and the commitment and challenge in (3) and (4) are what v19.0.0 ships; the transcript layout is unchanged, and signatures made before it no longer verify.

**The relation is not hard (TODO #493, v25.4.4).**  The statement is one step of NL-FSCX v1, and one step falls to an off-the-shelf SAT solver: z3 returns an `A'` with `F_1(A', B) = y` from the public `(B, y)` alone in under 0.2 s at n = 8, 16, 32, 64 and 256, and every answer checks against the shipped function.  `F_1` is not injective (SecurityProofs-4.md), so `A'` need not be the key's `A`, and it does not have to be: the proof shows knowledge of *a* preimage, so `A'` signs.  `SecurityProofsCode/zkp_nl_key_recovery.py` gates it end to end: a 64-bit key from the CLI, its public key read back, `A'` solved, a private-key PEM written with it, and `nl-zkboo` and `nl-zkbpp` signatures at the default 219 rounds that the Python, C, Go and Java CLIs accept under the original public key.  The soundness argument below is therefore not the binding one: it bounds a prover who knows no preimage, and finding one costs under a second.

What the script does not show: anything about more steps.  Its information-only probe inverts 3 steps at n = 16 and 2 at n = 32 inside 5 s, and times out at 3 steps for n = 32; a solver timing out is a statement about the solver.  Moving the relation to many steps (or to v2/v3) multiplies the AND gates by the step count and is TODO #497.

**Soundness.** A cheating prover without $A$ can prepare at most two consistent view-pairs out of three.  Soundness error per round: $2/3$.  For 128-bit soundness: $R = \lceil 128 / \log_2(3/2) \rceil = 219$ rounds — identical to the HPKS-Stern-F threshold (§11.8.4).

**Empirical results** (`zkp_pqc_exploration.py §3`, $n=8$, $R=4$):

| Test | Trials | Result |
|---|---|---|
| Completeness (honest prover) | 1 000 | 0 failures [PASS] |
| Soundness (wrong $A$, FS mismatch) | 200 | $\approx (1/3)^R \times 200 \approx 1$–$2$ coincidental [PASS] |

The Fiat-Shamir seed takes every round's three output shares, the hidden one as the verifier infers it from $y$; a cheating prover running honestly on a wrong $A$ (so $F_1(A,B) \neq y$) committed shares that do not XOR to `y`, so it faces a different challenge in re-derivation, causing failure in all but $\approx (1/3)^R$ trials by coincidence.  Until TODO #409 this table was measured on a model whose verifier, like the shipped ones, never related the output shares to `y`: its cheat failed only because it hashed `F1(A, B)` in place of `y`, and the same cheat hashing `y` verified in 297 of 297 trials.

**Proof sizes (ZKBoo):**

| $n$ | AND gates | $R=219$ proof | vs HPKS-Stern-F |
|---|---|---|---|
| 8 (toy) | 14 | 35.5 KB | — |
| 32 | 248 | 49.2 KB | — |
| 256, $r=64$ | 16 320 | **920 KB** | 35 KB (Stern-F, measured; TODO #374) |

At production parameters ($n=256$, $R=219$), basic ZKBoo yields approximately 920 KB.  ZKB++ (Chase et al. 2017) re-encodes each round — input shares from 16-byte seeds, a single online party's AND-gate broadcast (the dominant term drops from $2\times$ to $1\times$), and only the hidden party's commitment.  The often-quoted $5\times$ reduction assumes the per-round *overhead* (commitments, tapes) dominates; for the NL-FSCX circuit the AND-gate broadcast dominates instead (2 040 B/round vs ~224 B overhead/round at $n=256$), so the realistic reduction is governed by the $2\times{\to}1\times$ gate term.  A first-principles accounting (`zkp_pqc_exploration.py` §3.7) gives **≈457 KB at $n=256$, a $2.0\times$ reduction** — not 180 KB.  Reaching ~180 KB would require reducing the AND-gate count itself (e.g. a LowMC-like sparse circuit), a circuit redesign separate from the ZKB++ transcript encoding.

**Honest limitation.** The NL-FSCX OWF assumption (§11.8.3) must hold.  The rotational-structure open concern (§11.8.3, TODO #75) affects two-sided rotation only (WOTS hash chain); one-sided rotation (all PRF uses, including the carry-chain circuit) gives coincidence probability $\approx 0$, so the ZKBoo construction is unaffected.

### 11.10.4 Suite Implementation

Both constructions are now fully implemented in the Herradura Cryptographic Suite — not prototype-only.  The function table below maps each operation to the corresponding symbol in each language target.

| Operation | C (`herradura.h`) | Go (`herradura` pkg) | Python (suite module) |
|---|---|---|---|
| ZKP-RNL keygen | `rnl_keygen` (shared with HKEX-RNL) | `RnlKeygen` | `hkex_rnl_keygen` |
| ZKP-RNL sign | `rnl_sigma_sign` | `RnlSigmaSign` | `_rnl_sigma_sign` |
| ZKP-RNL verify | `rnl_sigma_verify` | `RnlSigmaVerify` | `_rnl_sigma_verify` |
| ZKP-NL keygen | `zkp_nl_keygen` | `ZkpNlKeygen` | `_zkp_nl_keygen` |
| ZKP-NL prove | `zkp_nl_prove` | `ZkpNlProve` | `_zkp_nl_prove` |
| ZKP-NL verify | `zkp_nl_verify` | `ZkpNlVerify` | `_zkp_nl_verify` |

ARM Thumb-2 and NASM i386 targets implement ZKP-RNL only (`rnl_sigma_sign_32`, `rnl_sigma_verify_32`) at n=32.  The Arduino target includes both ZKP-RNL (n=32) and ZKBoo (n=8, R=4 demo).

**Implemented proof sizes:**

| Construction | $n$ | $R$ | Proof size | Targets |
|---|---|---|---|---|
| ZKP-RNL | 32 | — | proportional to $n$ | all (ARM/NASM at n=32) |
| ZKP-RNL | 1024 (deployed ring) | — | **12,292 B** as written by every CLI (4,224 B bit-packed) | C, Go, Python, Java |
| ZKP-NL | 8 | 4 | demo (toy) | all |
| ZKP-NL | 8 | 219 | 40,085 B as written by every CLI (35.5 KB analytic) | C, Go, Python, Java |
| ZKP-NL | 256 | 219 | 920 KB | library only — the PEM wire cap is n ≤ 64 |

**Comparison with HPKS-Stern-F and ML-DSA-44 (from §4):**

A ZKP-RNL proof as the CLIs write it (n = 1024, 32-bit coefficients) is 12,292 B — about a third of an HPKS-Stern-F signature at 219 rounds (35,118 B), and about five times ML-DSA-44 (2,420 bytes).  It is therefore the most compact PQC signing option in the suite for Ring-LWR keys, at the cost of heuristic rather than tight security, but it is not smaller than ML-DSA-44: the 1,056-byte figure this paragraph used to quote is the bit-packed n = 256 estimate of §11.10.2 (TODO #374).  The 78 KB Stern-F figure it quoted dated from v1.9.4, before the TODO #184 encoding.

ZKP-NL at n=256 and R=219 yields 920 KB, which exceeds practical limits for most use cases.  The CLI defaults to n=8 (40,085 B as written) for this reason, and accepts at most n = 64.  The ZKB++ encoding (`zkp_nl_prove_pp`, implemented v1.9.81 — §11.10.6 direction 3) reduces the n=256 revolve proof to 464 KB ($1.98\times$, gate-broadcast-dominated — see §11.10.4 size breakdown), not the generic $5\times$/180 KB; the implemented single-step circuit drops to 31 KB ($5.5\times$, overhead-dominated).  The Ligero-lite IOP prototype (v1.9.87 — §11.10.6 direction 3) further reduces the revolve statement to 219 KB unpruned / 163 KB pruned at $\lambda = 128$ with no parallel repetition, reaching the Picnic-range target.

CLI integration is documented in `docs/TUTORIAL.md §ZKP Protocols`.  Cross-language interop is verified by `tests/cli/test_zkp_interop.sh` (14-way test: 6 signing directions per protocol, plus 2 tamper-rejection checks).

### 11.10.5 Comparison and Recommendations

| Use case | Recommended construction | Proof size | Notes |
|---|---|---|---|
| PQC signature | HPKS-Stern-F (§11.8.4) | 35 KB | **Demo parameters** ($N=256$, ~24–38 bits security); 128-bit requires $N \geq 2240$ (TODO #382, #429) |
| Ring-LWR key proof / anonymous cred | Ring-LWR $\Sigma$-protocol (§11.10.2) | 12 KB | Implemented v1.9.x; heuristic security |
| NL-FSCX witness proof | ZKBoo (§11.10.3) | 920 KB | Implemented v1.9.x; CLI defaults to n=8 |
| NL-FSCX with ZKB++ encoding | ZKB++ (§11.10.3, `zkp_nl_prove_pp`) | 464 KB extrapolated ($1.98\times$); 34 KB for the implemented single-step circuit | Implemented v1.9.81 (Python) |
| NL-FSCX with sparse circuit | ZKB++ + LowMC-like circuit | ruled out (~15% savings only) | Analysed v1.9.83 (`nl_fscx_sparse_circuit.py`): share size, not gate count, dominates |
| NL-FSCX IOP argument | Ligero-lite over $\text{GF}(2^{16})$ (`nl_fscx_ligero.py`) | 219 KB (163 KB with path pruning) at $n=256$, $r=64$; 96 KB (39 KB pruned) single-step | Prototyped v1.9.87; argument of knowledge (ZK randomizer rows pending) |

For anonymous credential applications on HKEX-RNL keys, the Ring-LWR $\Sigma$-protocol is the most practical option: its 12 KB proof is a third the size of a Stern-F signature, though about five times ML-DSA-44 (2.4 KB).

### 11.10.6 Open Research Directions

1. **Formal Ring-LWR reduction.** *(Addressed v1.9.65 — conditional reduction in §11.10.7.)*  A reduction from relaxed $\Sigma$-protocol soundness to Ring-LWR is given via an intermediate approximate Ring-SIS step; the rounding slack enters as the SIS modulus $4t \lceil q/(2p) \rceil$ (= $36t$ for the suite's $q, p$).  It remains conditional on the hardness of approximate Ring-SIS for the HKEX-RNL blinding polynomial $m$ (itself implied by Ring-LWR for $m$), so it is not yet a fully tight standard-model reduction.

2. **NTT-accelerated $\Sigma$-protocol.** *(Resolved v1.9.64.)*  The prover and verifier polynomial products in the reference suite (`rnl_poly_mul` / `_rnl_poly_mul` / `RnlPolyMul`) use the negacyclic NTT over $Z_q[x]/(x^n+1)$ (the same path as HKEX-RNL, §11.4.2) at the production degree $n=256$, giving $O(n \log n)$ prover and verifier; the $O(n^2)$ schoolbook multiply is retained only for the $n=32$ didactic demo, where NTT twiddles are not precomputed and the cost is negligible.  `SecurityProofsCode/zkp_pqc_exploration.py` §2.7 cross-checks the NTT result against schoolbook and measures the speedup ($\approx 6.8\times$ at $n=256$, $\approx 12.7\times$ at $n=512$ in pure Python).

3. **ZKB++ on NL-FSCX.** *(Encoding implemented v1.9.81 Python suite + v1.9.82 C/Go ports and CLI — `zkp_nl_prove_pp` / `zkp_nl_verify_pp` (Python), `zkp_nl_pp_prove` / `zkp_nl_pp_verify` (C), `ZkpNlProvepp` / `ZkpNlVerifypp` (Go); `sign/verify --algo nl-zkbpp` in all three CLIs; 10-way interop verified (`tests/cli/test_zkbpp.sh`); sparse circuit redesign remains open.)*  Chase et al. 2017's optimised MPC-in-the-head decomposition is implemented with all four transcript optimisations: PRG-derived input shares for parties 0/1 (16-byte seeds), explicit offset share for party 2, single-online-party AND-gate broadcast (bit-packed), and hidden-commitment-only transmission with a Picnic-style challenge recomputation.  Empirical validation (§3.8) confirms the §3.7 first-principles accounting: the $n=256$, $r=64$ revolve circuit drops from 920 KB to **464 KB ($1.98\times$)** — the AND-gate broadcast dominates, so only the $2\times{\to}1\times$ online-party term helps.  For the implemented single-step circuit (255 AND gates), where fixed overhead dominates, the measured reduction is larger: 170.9 KB → 31.0 KB ($5.5\times$) at $n=256$, $R=219$ against the byte-packed basic-ZKBoo transcript.  Reaching ~180 KB for the revolve circuit additionally required a different proof system: the sparse-circuit analysis (v1.9.83, `nl_fscx_sparse_circuit.py`, SecurityProofs-4.md §11.8.2) showed that cutting AND gates saves only ~15% of ZKB++ bytes because the 32-byte per-party share dominates.  The **Ligero-lite IOP prototype** (v1.9.87, `SecurityProofsCode/nl_fscx_ligero.py`) closes the direction: over $\text{GF}(2^{16})$ the NL-FSCX circuit arithmetizes with XOR/rotation as *linear* maps (only the carry-chain AND gates and input booleanity are quadratic), and a single Reed-Solomon-encoded, Merkle-committed witness matrix replaces all parallel repetitions — soundness comes from $t$ column queries (conservative $e < d/3$ regime of Ligero Thm 4.2) plus $\sigma = \lceil \lambda/16 \rceil$ field-sized algebraic-combo repetitions.  Measured results: byte-exact size-model validation at two scales including a real $\lambda = 128$ proof at $n=64$, $r=8$ (102 KB, prove 2.1 s, verify 7.0 s pure Python); at $n=256$, $r=64$, $\lambda = 128$ the modeled proof is **219 KB unpruned / 163 KB with Merkle path pruning** — below the 180 KB Picnic-range target and a further $2.1{-}2.8\times$ under ZKB++'s 464 KB; the single-step statement drops to 96 KB (39 KB pruned).  Remaining production gaps: zero-knowledge randomizer rows (a few KB), a hardened soundness analysis, and constant-time implementation (TODO #122 closed; production hardening would be a new item).

4. **Hybrid credential scheme.** *(Scoped v1.9.67 — design sketch in §11.10.8; binding map resolved v1.9.73 — §11.10.9.)*  Combine the Ring-LWR $\Sigma$-protocol with HPKS-Stern-F to prove "I hold a Ring-LWR private key $s$ matching public key $C$ AND a code-based credential bound to $s$" — an AND-composition glued by a binding commitment to $s$, single Fiat-Shamir challenge, estimated proof size $\approx 80$ KB (Stern-F-dominated).  The formerly unresolved crux — the binding map $\phi$ relating the ternary ring secret to the low-weight binary Stern witness with a cheap gadget — is resolved in §11.10.9: the positive-support bitmap makes the binding relation algebraic of degree 3 over $\mathbb{Z}_q$ (512 multiplication gates at $n=256$, no bit decomposition).  Implementation promotion is tracked as TODO #128.

### 11.10.7 Conditional Reduction of Relaxed Soundness to Ring-LWR (TODO #94 item 3a)

This subsection makes open direction 1 concrete: it reduces the relaxed special soundness of the §11.10.2 $\Sigma$-protocol to the hardness of Ring-LWR, routing through an intermediate *approximate Ring-SIS* problem, and quantifies exactly how the rounding slack enters the security margin.  The reduction is conditional (stated assumptions below) rather than a fully tight standard-model reduction, matching the honest limitation already recorded in §11.10.2.

**Hardness assumptions.**  Work in $\mathcal{R}_q = \mathbb{Z}_q[x]/(x^n+1)$ with $q = 65537$, $p = 4096$.

- **(R-LWR) Decision Ring-LWR with rounding.**  For $m \xleftarrow{R} \mathcal{R}_q$ and ternary $s \xleftarrow{R} \{-1,0,1\}^n$, the pair $(m, \text{round-p}(m \cdot s))$ is computationally indistinguishable from $(m, u)$ with $u \xleftarrow{R} \mathbb{Z}_p^n$.  Write the distinguishing advantage bound as $\epsilon_{\text{RLWR}}$.
- **(aR-SIS) Approximate Ring-SIS for the suite modulus.**  Given $m \xleftarrow{R} \mathcal{R}_q$, it is hard to find a nonzero $v \in \mathcal{R}_q$ with $\lVert v \rVert_\infty \leq \beta$ and $\lVert m \cdot v \rVert_\infty \leq \mu$ for the parameters $(\beta, \mu)$ derived below.  For $m$ sampled as in HKEX-RNL this is implied by R-LWR (a short kernel-like relation for a pseudorandom $m$ would itself distinguish $m \cdot s$ from uniform).

**Extracted relaxed witness (from §11.10.2).**  Forking a cheating prover that succeeds with probability $\delta$ over $Q_H$ random-oracle queries yields, with probability at least $\delta^2/Q_H - \text{negl}$, two accepting transcripts $(w, c, z)$ and $(w, c', z')$ with $c \neq c'$.  Setting $\bar{z} = z - z'$ and $\bar{c} = c - c'$, subtracting the two third verification equations gives

$$\lVert m \cdot \bar{z} - \bar{c} \cdot \text{lift}(C) \rVert_\infty \leq 2t \lceil q/(2p) \rceil, \quad \bar{c} \neq 0, \quad \lVert \bar{z} \rVert_\infty \leq 2(\gamma - t).$$

**Reduction to aR-SIS.**  By definition of rounding, $\text{lift}(C) = m \cdot s - \varepsilon$ with $\lVert \varepsilon \rVert_\infty \leq \lceil q/(2p) \rceil$.  Substitute:

$$m \cdot \bar{z} - \bar{c} \cdot \text{lift}(C) = m \cdot \bar{z} - \bar{c} \cdot (m \cdot s - \varepsilon) = m \cdot (\bar{z} - \bar{c} \cdot s) + \bar{c} \cdot \varepsilon.$$

Let $v = \bar{z} - \bar{c} \cdot s$.  Then $\lVert m \cdot v \rVert_\infty \leq 2t \lceil q/(2p) \rceil + \lVert \bar{c} \cdot \varepsilon \rVert_\infty$.  Since $\bar{c}$ has at most $2t$ nonzero coefficients each of magnitude $\leq 2$ and $\lVert \varepsilon \rVert_\infty \leq \lceil q/(2p) \rceil$, we have $\lVert \bar{c} \cdot \varepsilon \rVert_\infty \leq 2t \lceil q/(2p) \rceil$, hence

$$\lVert m \cdot v \rVert_\infty \leq 4t \lceil q/(2p) \rceil =: \mu, \qquad \lVert v \rVert_\infty \leq 2(\gamma - t) + 2t = 2\gamma =: \beta.$$

**Two cases.**

- **$v \neq 0$:** the pair $v$ is a valid aR-SIS solution for $m$ with slack $\mu$ and norm $\beta$ — directly contradicting (aR-SIS), hence (by the stated implication) R-LWR.
- **$v = 0$:** then $\bar{z} = \bar{c} \cdot s$, so the extractor has recovered a nonzero ring multiple $\bar{c} \cdot s$ of the secret from public data alone.  Recovering a $\bar{c}$-multiple of $s$ given only $(m, C)$ contradicts the pseudorandomness of $C$ under R-LWR (a simulator that learns $\bar{c} \cdot s$ for known sparse $\bar{c}$ can test it against $C$ and so distinguish $C$ from uniform).

In both cases a successful cheating prover breaks R-LWR, up to the forking loss $\delta \mapsto \delta^2/Q_H$ and the $2\times$ witness-norm widening inherent to relaxed soundness.

**Rounding-slack quantification.**  The slack modulus is

$$\mu = 4t \lceil q/(2p) \rceil = 4t \lceil 65537/8192 \rceil = 4t \cdot 9 = 36t.$$

Numerically $\mu = 144$ at $t = 4$ ($n = 32$) and $\mu = 576$ at $t = 16$ ($n = 256$), against $q = 65537$.  The ratio $\mu/q$ is 0.22% and 0.88% respectively — the extracted relation $m \cdot v$ is genuinely short relative to $q$, so the aR-SIS instance is non-trivial (a random $v$ of norm $\beta = 2\gamma$ would give $\lVert m \cdot v \rVert_\infty \approx q/2$).  Relative to the Lyubashevsky 2012 template — prime $q$ and a challenge ring chosen so that $\bar{c}$ is always invertible, yielding an *exact* ($\mu = 0$) inhomogeneous-SIS witness — the suite trades exactness for the rounding slack $\mu = 36t$.  This is the precise quantitative gap requested by open direction 1; it scales linearly in the challenge weight $t$ and is independent of $n$, so wider challenges (stronger soundness per round) cost proportionally more slack.

### 11.10.8 Hybrid Ring-LWR + Stern-F Credential — Design Sketch (TODO #94 item 3d)

This subsection scopes open direction 4: a single compound zero-knowledge proof asserting *"I hold a Ring-LWR secret $s$ matching public key $C$ **and** a code-based credential bound to $s$,"* without revealing $s$ or the credential.  The construction is an AND-composition of the two $\Sigma$-protocols the suite already provides — the §11.10.2 Ring-LWR protocol and the Stern identification protocol underlying HPKS-Stern-F (§11.8.4) — glued by a commitment that forces both to speak about the same secret.

**Statement and witness.**

- *Public:* the Ring-LWR pair $(m, C)$ with $C = \text{round-p}(m \cdot s)$; a binary parity-check matrix $H \in \mathbb{F}_2^{(N-k) \times N}$ and a syndrome $y = H e^{\top}$ (the Stern statement).
- *Witness:* the ternary $s \in \{-1,0,1\}^n$ and a low-weight $e \in \mathbb{F}_2^N$ with $\text{wt}(e) = t_{\text{S}}$, subject to a binding relation $e = \phi(s)$ for a fixed public map $\phi$ (below).

**Binding the two witnesses.**  The two relations live in different algebras — $s$ is ternary in $\mathcal{R}_q$, $e$ is binary in $\mathbb{F}_2^N$ — so "the same $s$" must be enforced explicitly.  The design commits to $s$ once with a binding commitment $\text{cmt}(s; r)$ (a BDLOP-style lattice commitment, or a hash commitment to the bit-decomposition of $s$) and runs both sub-protocols against that single commitment:

1. the Ring-LWR $\Sigma$-protocol proves $C = \text{round-p}(m \cdot s)$ for the committed $s$;
2. a bit-decomposition gadget proves $e = \phi(s)$ (e.g. $\phi$ maps the sign pattern of $s$ to a fixed-weight binary word) for the committed $s$, after which the Stern protocol proves $H e^{\top} = y$ with $\text{wt}(e) = t_{\text{S}}$.

**AND-composition (non-interactive).**  Run both sub-protocols in parallel with independent prover randomness and derive a single Fiat-Shamir challenge $\text{ch} = H_{\text{FS}}(\text{cmt}(s), \text{transcript}_{\text{RLWR}}, \text{transcript}_{\text{Stern}}, m, C, H, y)$, then split $\text{ch}$ into the per-protocol challenges.  Hashing both commitment phases together binds the two proofs to one prover and one $s$.

**Security.**

- *Completeness* follows from the completeness of each sub-protocol.
- *Soundness:* AND-composition of two sound $\Sigma$-protocols is sound — an extractor that rewinds the shared challenge recovers a relaxed Ring-LWR witness (§11.10.7) **and** a Stern witness; the binding of $\text{cmt}(s)$ forces the extracted $s$ to be consistent across both, so a prover lacking either secret fails one branch.  Soundness error is the max of the two per-round errors; both are driven to $2^{-128}$ by their existing round counts ($R = 219$ for Stern; one relaxed FS round for Ring-LWR).
- *Zero-knowledge:* parallel composition with independent randomness preserves honest-verifier ZK; the commitment is hiding, so $\text{cmt}(s)$ leaks nothing.

**Proof size (estimate).**  Additive minus the shared commitment: ZKP-RNL ($\approx 1.03$ KB at $n=256$, §11.10.2) $+$ Stern-F ($\approx 78$ KB at $N=256$, $R=219$) $+$ the bit-decomposition gadget and commitment ($\approx 1$–2 KB) $\approx$ **80 KB**, dominated by the Stern-F component.

**Open problem.**  *(Resolved v1.9.73 — see §11.10.9.)*  The crux is the binding map $\phi$ and its gadget: a sound, ZK proof that a committed ternary ring element and a committed fixed-weight binary word are related requires either (a) an arithmetic-circuit proof of the bit-decomposition (expensive), or (b) choosing $\phi$ so the relation is linear over a common ring (restrictive).  Designing $\phi$ so that $\text{wt}(\phi(s)) = t_{\text{S}}$ holds for honest $s$ while keeping the gadget cheap is the main unresolved question; §11.10.9 shows the dichotomy was a false choice — a third route (polynomial identities over $\mathbb{Z}_q$) is both cheap and exact.

### 11.10.9 Resolution of the Binding Map φ (TODO #123)

The dichotomy posed in §11.10.8 — bit-decomposition circuit (expensive) versus common-ring linearity (restrictive) — omits a third route that is both cheap and exact.  Choose the **positive-support bitmap**

$$\phi_A(s)_i = 1 \iff s_i = +1.$$

For ternary $s_i \in \{-1, 0, 1\}$ the entire binding relation is then a system of *polynomial identities over the Ring-LWR base field* $\mathbb{Z}_q$, requiring no bit decomposition at all:

$$s_i^3 - s_i = 0 \qquad \text{(ternary membership)}, \qquad e_i = (s_i^2 + s_i) \cdot 2^{-1} \bmod q \qquad \text{(support extraction)}.$$

Both constraints follow from evaluating the polynomials at the three ternary points: $s_i^3 = s_i$ holds exactly on $\{-1,0,1\}$, and $(s_i^2+s_i)/2$ equals $1$ at $s_i = 1$ and $0$ at $s_i \in \{0,-1\}$.  The gadget circuit is two multiplication gates per coefficient ($a_i = s_i \cdot s_i$, $b_i = a_i \cdot s_i$) — **512 multiplication gates at $n = 256$**, all native $\mathbb{Z}_q$ arithmetic, directly compatible with any MPC-in-the-head proof system or lattice product argument over the same modulus.

**Weight leakage.**  Under $\phi_A$ the Stern witness weight becomes $w = \text{wt}_+(s) \sim \text{Binomial}(256, 1/4)$ — mean 64, standard deviation 6.93 — and is revealed to the verifier.  The exact entropy of the weight is 4.84 bits against the 384-bit secret entropy of $s$ (256 coefficients at 1.5 bits each): a 1.3% leak, negligible.  Empirical confirmation over 100 000 CBD(1) samples: mean 64.00, observed range $\lbrack 37, 96 \rbrack$ (`hybrid_credential_phi.py` §2).

**Many-solutions regime — a new security finding.**  Raising the Stern weight from the deployed $t = 16$ to $w \approx 64$ moves the SDP instance from the unique-solution regime into a many-solutions regime.  For the $(N{=}256, k{=}128)$ demo code the expected solution count per syndrome is $2^{203.6 - 128} \approx 2^{75.6}$, and Prange's per-iteration success probability is multiplied by that count: finding *some* weight-64 solution of $H e^{\top} = y$ takes $\approx 2^{3.8}$ iterations.  This enables a **self-registered-key forgery**: an attacker finds any weight-64 solution $e'$, sets $s' = e'$ (which is valid ternary with $\phi_A(s') = e'$), registers $C' = \text{round-p}(m \cdot s')$, and proves the compound statement honestly.  Two mitigations, either sufficient:

1. **Issuer-bound pair** (recommended, zero cost): the credential is an issuer *signature over* $(C, y)$, so a forger must match an existing issued pair — find $s'$ satisfying both $\text{round-p}(m \cdot s') = C$ and $H \phi_A(s')^{\top} = y$ simultaneously, a 128-bit targeted preimage condition on top of Ring-LWR key recovery.  Credentials are issuer-signed in any deployment of §11.10.8, so this constraint is free.
2. **Fixed-weight variant $\phi_D$** (first-16-positives selection): keeps $w = t_{\text{S}} = 16$ and the unique-solution regime, at the cost of a prefix-sum selection circuit ($\approx 2{,}800$ additional Boolean AND gates, $\approx 5.5\times$ the $\phi_A$ gadget).  $\Pr\lbrack \text{wt}_+(s) < 16 \rbrack = 2^{-50.6}$, so the selection never fails for honest keys.

**Gadget cost at $n = 256$, $2^{-128}$ soundness** (`hybrid_credential_phi.py` §4):

| Proof system for the 512-gate gadget | Size | Assumptions |
|---|---|---|
| BDLOP product argument | $\approx 2$ KB | lattice commitment (new primitive for the suite) |
| KKW 64-party MPC-in-the-head, $\tau = 22$ | $\approx 40$ KB | hash-only — **recommended** |
| ZKBoo-(2,3) over $\mathbb{Z}_q$ (prototype) | $\approx 850$ KB | hash-only, unoptimised transcript |
| Boolean-PRF route (candidate B, two NL-FSCX circuits) | $\approx 1.8$ MB | rejected |

Hybrid credential totals: $\approx 81$ KB with the BDLOP gadget (matching the §11.10.8 estimate) or $\approx 120$ KB with the hash-only KKW gadget — Stern-F-dominated either way.

**Prototype verification.**  `SecurityProofsCode/hybrid_credential_phi.py` §5 implements the $\phi_A$ gadget as a ZKBoo-style (2,3)-decomposition over $\mathbb{Z}_q$ with Fiat-Shamir challenges: completeness 30/30 at $n=32$ and end-to-end at $n=256$; false statements ($e \neq \phi_A(s)$) and non-ternary witnesses rejected 500/500 each (unconditional output-sum check); corrupted-view cheating survives at the expected $(1/3)^R$ rate (24 observed vs 18.5 expected at $R=3$ over 500 trials).

**Conclusion.**  The open problem of §11.10.8 is resolved: $\phi = \phi_A$ with issuer-bound $(C, y)$ and a KKW (hash-only) or BDLOP gadget.  Promotion to a suite implementation — the compound prover/verifier, the linkable commitment, and CLI surface — is tracked as TODO #128.

### 11.10.10 HCRED Implementation Notes (TODO #128, Batches 1–2 — v1.9.74/v1.9.75)

The Python suite implements the credential as `hcred_phi`, `hcred_user_keygen`, `hcred_syndrome`, `hcred_issue`, `hcred_cred_verify`, `hcred_prove`, and `hcred_verify`.  Three design refinements emerged during implementation, each departing from the §11.10.8 sketch in ways worth recording; the current architecture (after Batch 2) is a *single unified MPC-in-the-head proof* over $\mathbb{Z}_q$ anchored by an HPKS-Stern-F issuer signature over $H(m \Vert C \Vert \text{seed-H} \Vert y)$ — the issuer binding is what defeats the §11.10.9 self-registered-key forgery.

**Refinement 1 — the Stern sub-protocol is replaced by a single MPC-in-the-head circuit.**  The §11.10.9 gadget prototype treated $e = \phi_A(s)$ as *public*, but in the credential $e$ must stay secret: it reveals the positive support of $s$, halving the secret entropy from 384 to 192 bits.  Rather than proving $e = \phi_A(s)$ against a committed $e$ and separately running Stern on the same commitment (the linkable-commitment problem §11.10.8 deferred to BDLOP), Batch 1 merges the gadget and the syndrome check into one ZKBoo-(2,3) arithmetic circuit over $\mathbb{Z}_q$ in which the $e$-wires are internal linear wires that are never opened:

- ternary membership and support extraction as in §11.10.9 ($2n$ multiplication gates);
- the revealed weight $W = \sum_i e_i$ (linear output, verifier checks $1 \leq W \leq w_{\max}$ with $w_{\max} = \lfloor n/4 + 4\sqrt{3n/16} \rfloor$, i.e. 91 at $n = 256$);
- the syndrome rows as *integer* sums $S_r = \sum_i H_{ri} e_i \leq n < q$ (no wraparound), reduced mod 2 through auxiliary witness bits: $S_r = \sum_t 2^t \beta_{r,t}$ with $\beta_{r,t}^2 = \beta_{r,t}$ ($\lceil \log_2(n{+}1) \rceil$ bit-check gates per row — 1152 gates at $n = 256$) and the public output $\beta_{r,0} = y_r$.

Total: $2n + (n/2)\lceil \log_2(n{+}1) \rceil$ multiplication gates (1664 at $n = 256$).  The mod-2 reduction via bit decomposition is the only structural cost the merge adds over the §11.10.9 gadget, and it eliminates both the standalone Stern branch (35 KB) and its linkage gadget.  The weight bound replaces Stern's exact-weight check; at the demo code $(N{=}256, k{=}128)$, forging a syndrome preimage of weight $\leq 91$ costs roughly $2^{24}$ by multiplicity-adjusted Prange — the same order as the deployed Stern-F demo parameters, and production still requires the longer codes of TODO #91/#126.

**Refinement 2 (Batch 1, superseded) — sequential Fiat-Shamir binding.**  Batch 1 ran the §11.10.2 Ring-LWR $\Sigma$-protocol as a separate branch, bound to the MPCitH branch only through the shared Fiat-Shamir transcript.  That left the collusion-splitting gap: a compound proof demonstrated knowledge of *some* $s'$ for $C$ and *some* $s''$ for $y$, not the same witness.  Batch 2 (v1.9.75) eliminates the gap — and the $\Sigma$-protocol branch itself — as follows.

**Refinement 3 (Batch 2, v1.9.75) — the Ring-LWR relation moves inside the circuit; one witness by construction.**  The key observation: $m \cdot s$ is *linear* in the $s$-wires because $m$ is public, so the Ring-LWR relation $C = \text{round-p}(m \cdot s)$ enters the MPCitH circuit at the cost of only a range check on the rounding error.  Writing $m \cdot s = \text{lift}(C) + \varepsilon$ with honest $\lVert \varepsilon \rVert_\infty \leq \lceil q/(2p) \rceil = 8$, each $\varepsilon_i$ is witnessed by 5 auxiliary bits $\delta_{i,t}$ ($\varepsilon_i = \sum_t 2^t \delta_{i,t} - 16$, range $\lbrack -16, 15 \rbrack$) with bit checks $\delta_{i,t}^2 = \delta_{i,t}$ and the linear public output $\lbrack m \cdot s \rbrack_i - \sum_t 2^t \delta_{i,t} = \text{lift}(C)_i - 16$.  This adds $5n$ multiplication gates (total $2n + (n/2)\lceil \log_2(n{+}1) \rceil + 5n$ — 4224 at $n = 256$, 384 at $n = 32$) and removes the separate $\Sigma$-protocol entirely: the whole compound statement is one proof with one witness, so same-$s$ linkage holds *by construction* and no BDLOP commitment is needed.  The empirical rejection tests confirm both directions: a prover holding $s_2$ (valid for $C_2$) cannot produce a proof against $(C_2, y_1)$, and a prover holding $s_1$ cannot prove against $(C_2, y_1)$ either.

**Relaxed rounding soundness.**  The 5-bit range admits $\lVert \varepsilon \rVert_\infty \leq 15$ rather than the honest 8, so the proven relation is $\lVert m \cdot s - \text{lift}(C) \rVert_\infty \leq 15$ — a cheating witness may sit up to one rounding-bucket boundary away from $C$.  This is the standard LWR-proof relaxation and is *tighter* than the §11.10.2 $\Sigma$-protocol's own aggregate slack $t \lceil q/(2p) \rceil = 144$ at $t = 16$; the security-margin accounting of §11.10.7 absorbs it unchanged.

**Transcript-format soundness note.**  The ZKBoo transcript ships all three parties' cleartext output shares: they must be bound into the Fiat-Shamir hash before the challenge, and shipping only the unopened party's outputs is unsound because the verifier cannot reconstruct the opened parties' outputs before knowing the challenge.  Demo parameters are $n = 32$, $R = 4$ ($R = 219$ for $2^{-128}$ soundness).

**Statement-bound commitments (v1.9.77).**  The presentation nonce enters the statement hash, and the statement hash is bound into *every per-round commitment* — not only into the challenge.  Without this, a proof replayed against a different statement (nonce, key, or syndrome) is caught only when the re-derived challenge trit differs in some opened round, a $(1/3)^R$ false-accept chance ($1/81$ at the demo $R = 4$).  With the statement in the commitment domain, the verifier's recomputation of any opened party's commitment fails deterministically under a changed statement, so replay, wrong-key, and wrong-syndrome are all rejected at every $R$.  The KKW variant is already deterministic here — its cut-and-choose subset derives from a statement-bound preprocessing hash, so a changed statement selects a different subset than the one the proof opens.

**Refinement 4 (Batch 3, v1.9.76) — KKW preprocessing-model transcript.**  `hcred_prove_kkw` / `hcred_verify_kkw` encode the same circuit and statement in the KKW paradigm (Katz-Kolesnikov-Wang 2018): $N$-party additive masking with per-emulation seed trees, cut-and-choose over $M$ preprocessing emulations (opening $M - \tau$ root seeds forces the product-share corrections "aux" to be honest), online broadcasts for the $\tau$ surviving emulations with one hidden party each, and a *batched output check* — all $K$ output wires fold into a single random linear combination with Fiat-Shamir coefficients $\rho \in \mathbb{Z}_q^K$ drawn after the broadcasts are bound, so each party broadcasts one combined mask share instead of $K$ values (the per-emulation escape probability gains only $1/q \approx 2^{-16}$, negligible against the $1/N$ party-hiding term).  Soundness: a prover cheating in $k$ preprocessing emulations survives with probability $\binom{M-k}{M-\tau}/\binom{M}{M-\tau} \cdot (1/N)^{\tau-k}$; the production parameter set $(N, M, \tau) = (64, 343, 27)$ (Picnic2) gives $2^{-128}$.

**Honest size revision.**  TODO #123 projected "$\approx 40$ KB ($20\times$)" for KKW — but that estimate was for the original 512-gate $\phi$-only gadget.  After the Batch-2 unification the circuit is 4224 gates at $n = 256$, and the per-emulation transcript is dominated by three unavoidable 4224-element vectors (hidden party's broadcasts, aux, and the 2688 masked inputs): $\approx 33.6$ KB per online emulation, $\approx 0.9$ MB total at production parameters — an $\approx 11\times$ cut over the ZKBoo transcript ($\approx 9.2$ MB at $R = 219$), not $20\times$.  Measured at the demo scale ($n = 32$): KKW 11.7 KB vs ZKBoo 18.9 KB.  Reaching tens of kilobytes would require a circuit-level change (fewer multiplication gates — e.g. packing the bit checks into polynomial constraints) rather than a better transcript encoding.

**Remaining #128 work.**  C/Go ports (with the unified security test added to all three languages simultaneously), CLI surface, and tutorial.

**References.**
- Lyubashevsky 2012. *Lattice Signatures Without Trapdoors*. Eurocrypt 2012, LNCS 7237, pp. 738–755.
- Giacomelli, Madsen, Orlandi 2016. *ZKBoo: Faster Zero-Knowledge for Boolean Circuits*. USENIX Security 2016, pp. 1069–1083.
- Chase et al. 2017. *Post-Quantum Zero-Knowledge and Signatures from Symmetric-Key Primitives*. CCS 2017, pp. 1825–1842. (ZKB++)
- Baum, Damgård, Lyubashevsky, Oechsner, Peikert 2018. *More Efficient Commitments from Structured Lattice Assumptions*. SCN 2018, LNCS 11035, pp. 368–385. (BDLOP)
- NIST FIPS 204 (ML-DSA / Dilithium, 2024). NIST FIPS 205 (SLH-DSA / SPHINCS+, 2024).
- Katz, Kolesnikov, Wang 2018. *Improved Non-Interactive Zero Knowledge with Applications to Post-Quantum Signatures*. CCS 2018, pp. 525–537. (KKW)
- Prange 1962. *The Use of Information Sets in Decoding Cyclic Codes*. IRE Trans. IT-8, pp. 5–9.

---

### 11.10.11 HCRED-KKW's seed tree against 2026's MPC-in-the-head key recoveries (TODO #494, v25.4.4)

Three 2026 preprints recover MPC-in-the-head signing keys through seed handling, not through the proof system: MQOM v2 from an unsalted, repeatable root expansion (ePrint 2026/1542), MQOM v2.1 from a correlated seed tree whose hidden leaf follows from the opened path (arXiv 2608.09699), and SDitH v2 across signatures (ePrint 2026/1808).  Their claims were not taken on trust.  `SecurityProofsCode/kkw_seed_tree_audit.py` rebuilds each mechanism with this suite's own code, shows that it works, and then asks whether the shipped prover gives it anything to work with.

| mechanism | reproduced | does the shipped code expose it? |
|---|---|---|
| correlated tree (2608.09699) | a toy tree whose right child is its left child XOR a constant gives up the hidden leaf from the opened path | **No.**  A child is HFSCX-256 of its parent under a tag, the opened path never contains an ancestor of the hidden leaf (checked for N = 2 to 64 and every hidden index), and the toy's rule recovers nothing.  A structure check, not a proof |
| repeated root (2026/1542) | with the shipped `hcred_prove_kkw`, two proofs of one statement made with the same roots: an emulation online in one has its root revealed in the other, and `s` is recovered from `zin` minus the rebuilt input masks, matching the key | **No.**  Every root is a fresh 32-octet draw: in Python each draw is recorded and none repeats within or across proofs; in C `fread(roots[e], 1, KEYBYTES, urnd)` (`herradura.h` `hcred_prove_kkw`), in Go `rand.Read(root)` (`HcredProveKkw`), in Java `rng.nextBytes(root)` (`Hcred.proveKkw`), whose callers pass `new SecureRandom()`.  C, Go and Java were read, not run: no CLI reaches KKW in any port |
| many proofs at once (the reason SDitH and FAEST salt their trees) | an unsalted, position-free expansion lets one guess be tested against every proof's hidden nodes | **Bounded.**  With 32-octet seeds, 2^64 proofs at the production (N, M) = (64, 343) give 2^79.4 targets and a 176.6-bit bound.  Adding a salt and node position would change every proof and pinned vector for no gain at that margin, so it is not done |

The same freshness check covers the ZKBoo and ZKB++ tapes and seeds.  ZKB++'s seeds are 16 octets, which an amortised attack would bring to 54.6 bits over 2^64 proofs; it does not apply, because a ZKB++ commitment also covers the proof's own gate bits and output share, so a guess is tested against one proof at a time.  That is an argument, printed by the script, not a measured result.

**What this establishes:** that the three mechanisms are real, that a repeated root would cost the credential key, and that the shipped Python prover does not repeat one.  **What it does not:** C, Go and Java at run time, and anything about the proof system's soundness.

### 11.11 Constant-Time Audit of Core Arithmetic Primitives (TODO #129)

**Background.** TODO #126's status note flagged "production gaps (constant-time C, weak-key
rejection)" for the Stern-F/BIKE path specifically. This item extends the check to
`herradura.h` broadly and puts it on empirical footing with a statistical timing-leakage
test rather than code inspection alone. A prior manual audit (SA-01 through SA-09, v1.7.4 —
CHANGELOG.md) already replaced the variable-time `gf_mul_ba`/`gf_pow_ba`/`ba_mul_mod_ord`
with bitmask-select constant-time versions and fixed a `memcmp` early-exit in `ba_equal`;
this section confirms those fixes empirically and extends coverage to `ba_fscx_revolve` and
the protocol entry points.

**Method (Batch 1 — v1.9.94).** `SecurityProofsCode/dudect_timing_audit.c` implements a
simplified dudect (Reparaz et al. 2017) fixed-vs-random test: for each primitive, the
secret-position operand is either held fixed (all-zero) or freshly randomized on every call;
timings are interleaved (fixed/random order alternates per round, both measured every round
to cancel drift) with a 50-call warmup discarded, and a Welch's t-test is computed over the
two distributions. `|t| >= 4.5` is dudect's standard leak-detection threshold.

**Results — audited and clean (empirically confirmed, no timing leak detected at 4000 rounds):**

| Function | Secret-dependent input | \|t\| | Verdict |
|---|---|---|---|
| `gf_mul_ba` | operand `a` (private key material in `gf_pow_ba`) | 0.16 | clean |
| `gf_pow_ba` | exponent (private key / nonce) | 0.63 | clean |
| `ba_mul_mod_ord` | operand `a` (Schnorr scalar) | 0.13 | clean |
| `ba_fscx_revolve` | key operand `b` (HSKE/HPKE/HPKS symmetric key) | 0.55 | clean |

All four are branchless: `gf_mul_ba`/`gf_pow_ba`/`ba_mul_mod_ord` use bitmask select (SA-02
through SA-04), and `ba_fscx` itself (the per-step body of `ba_fscx_revolve`) is a fixed
sequence of XOR/rotate operations with no data-dependent control flow or memory access by
construction — there is no branch to make constant-time in the first place.

**Audited and clean by inspection — protocol entry points (`hkex_`, `hske_`, `hpks_`,
`hpke_` core four).** `hkex_gf_pubkey`, `hkex_gf_agree`, `hske_encrypt`, `hske_decrypt`,
`hpks_sign`, `hpks_verify`, `hpke_encrypt`, `hpke_decrypt` (herradura.h) contain exactly one
class of branch each: the TODO #131 `gf_pub_is_valid()` degenerate-key rejection in
`hkex_gf_agree`/`hpke_encrypt`/`hpke_decrypt`, and the final `ba_equal` comparison in
`hpks_verify`. Both branch on **public** values (the peer's public key; the recomputed
commitment vs. the received one) — a timing difference here reveals no private key material,
only whether a public input was malformed, so these are not leaks. Every call into the
constant-time primitives above uses private key material as the documented secret operand,
with no additional branching in between.

**Not yet audited at the end of Batch 1 — deferred.** `stern_`/`hpks_stern_f_*`/
`hpke_stern_f_*` (Stern ZKP and Niederreiter KEM) and `hpks_wots_*`/`hpks_xmss_*` were
flagged here as plausible leak surfaces and picked up in Batch 2 below, with one confirmed
finding. The `SecurityProofsCode/*.py` prototypes (`nl_fscx_*`, `hkex_rnl_*`) remain out of
scope: they are explicitly non-constant-time reference code (CHANGELOG.md: "the Python
reference implementation is intentionally not constant-time").

**Batch 2 — Stern-F permutation/error handling and WOTS/XMSS (v1.9.95).** Extends
`dudect_timing_audit.c` with three more targets and confirms one real leak:

| Function | Secret-dependent input | \|t\| | Verdict |
|---|---|---|---|
| `hpks_wots_sign` | `master_seed` | 0.06 | clean |
| `stern_gen_perm` | `pi_seed` | 180.85 | **leak confirmed** |
| `stern_apply_perm` (incl. `stern_gen_perm`) | `pi_seed` | 177.26 | **leak confirmed** |

**WOTS-F/XMSS-F — audited and clean.** `_wots_chain_ba`'s iteration count is
`WOTS_W - 1 - digits[i]`, and `digits[]` comes from `_wots_msg_to_digits(msg_hash)` — the
*message* hash, which is public in both sign and verify by construction (the verifier must
know it to recompute the same digits). The chain-hash values themselves never branch or
index memory by secret data (`_wots_h_ba` is a fixed `nl_fscx_revolve_v1_ba` call). So the
data-dependent loop count here leaks only public information, consistent with WOTS's
published design, not the earlier "plausible leak surface" concern this section flagged for
it in Batch 1. `hpks_xmss_sign`/`hpks_xmss_verify` call only `hpks_wots_sign`/
`hpks_wots_recover_pk` plus the already-constant-time-audited `haccum_*` accumulator
(TODO #83, CHANGELOG.md), so no separate finding.

**Stern-F — confirmed leak in `stern_gen_perm`.** The function draws 32-bit words from an
NL-FSCX-keyed PRNG stream and rejects any draw `>= threshold` before reducing mod `range`
(Fisher-Yates with rejection sampling for exact uniformity). The number of state advances
and rejected draws is a function of the PRNG output stream, which is keyed on the *secret*
`pi_seed` — so the number of loop iterations, and hence wall-clock time, varies with
`pi_seed`. The measured effect is large and systematic (fixed all-zero seed: 5195.6 ns;
random seed: 5886.2 ns; a ~12% difference, `|t| = 180.85`, far past the 4.5 threshold) —
this is a real, exploitable-in-principle timing channel, not benign rejection-sampling
noise. `stern_apply_perm` inherits the same signal because every call in the signature
path first regenerates `perm` via `stern_gen_perm`; `stern_apply_perm`'s own body remains
branchless (confirmed by inspection — `herradura.h`'s existing comment on the function),
but it addresses `out->b[]` at a `perm[i]`-dependent byte offset for every `i`, which is a
*memory-access-pattern* leak (cache-timing) that a wall-clock t-test cannot characterise or
rule out either way — that requires cache-timing instrumentation (e.g. `libFLUSH+RELOAD` or
a cache-simulator harness), which is out of scope for this batch.

**Severity in context.** `pi_seed` is a fresh, ephemeral per-round value, not the signer's
long-term secret error vector `e` — and in the `b ∈ {1,2}` response branches it is revealed
in the signature anyway (`resp_a[i] = pi[i]`), so this specific leak does not expose the
long-term Stern-F private key directly. It could still let a *local* or *co-located*
attacker distinguish signing rounds or bias timing-based side-channel attacks against the
challenge/response protocol during signing, and HPKS-Stern-F is already flagged demo-only
at N=256 (SecurityProofs-4.md §11.7) pending TODO #126's production decoder — but "demo
only for cryptanalytic reasons" is a different claim than "the C implementation is
side-channel safe," so this is recorded as a genuine, open finding rather than downgraded.

**Fix scoped, not applied this batch.** The standard fix is to replace the rejection-sampled
modulo reduction with a fixed-cost, single-draw multiply-shift map (Lemire's method:
`j = ((uint64_t)v * range) >> 32`), which removes the `do { } while` entirely — loop count
becomes a fixed function of `N` only, at the cost of a relative modulo bias
`< range / 2^32`, negligible at `range <= 256`. This is *not* applied in this batch because
`stern_gen_perm` (or its Go/Python equivalents) must stay bit-for-bit identical between
signer and verifier, and between all three CLI language implementations, for a signature to
verify at all — changing the sampling algorithm in `herradura.h` alone would silently break
cross-language interop (`tests/cli/test_c_interop.sh`, `test_go_interop.sh`) until the same
change lands in the Go and Python suites simultaneously and the 9-way interop tests are
re-run. Tracked as follow-up scope for TODO #129 Batch 3, alongside the `stern_apply_perm`
memory-access-pattern question.

**Batch 3 — CT-01 fix applied across C/Go/Python (v1.9.96).** `stern_gen_perm` (`herradura.h`,
`src/go/herradura/herradura.go`, `src/python/herradura_suite.py`) is changed identically in all
three implementations: the rejection-sampling `do { } while` is replaced with a single
32-bit draw per swap mapped to `[0, range)` via Lemire's multiply-shift,
`j = (v * range) >> 32`. This makes the loop count and PRNG-state-advance count a fixed
function of `N` alone — independent of `pi_seed` — closing the structural rejection-sampling
leak that Batch 2 found. The relative modulo bias this introduces is `< range / 2^32`,
unmeasurable at `range <= 256`. `stern_apply_perm` is unchanged (it was already branchless);
it now inherits whatever timing profile `stern_gen_perm` has.

Because `stern_gen_perm`'s output must be bit-identical between signer and verifier and
across all three language CLIs for a Stern-F signature to verify at all, the three
implementations were changed together and re-validated against `tests/cli/test_stern_interop.sh`
(9/9 pass across all C/Go/Python signer↔verifier pairs), `tests/cli/test_stern_kem.sh` (9/9),
and `tests/cli/test_ring.sh` (21/21, OR-composed Stern ring signatures) — all still pass, so
the change is behavior-preserving at the protocol level even though it changes which
concrete permutation a given `pi_seed` produces.

**Re-measurement.** At 4000 rounds the mean-time gap between fixed and random `pi_seed`
collapsed from 690.6 ns (12.0% of the 5195.6 ns fixed-case mean, Batch 2) to 53.9 ns (1.3%
of the 4126.6 ns fixed-case mean) for `stern_gen_perm` — a ~13x reduction in absolute leak
size. `|t|` dropped from 180.85 to 5.22 at that sample size. However, at 20 000 rounds `|t|`
rises to 30.67 (`stern_gen_perm`) / 38.73 (`stern_apply_perm`) — Welch's t-statistic grows
with sample count for *any* nonzero true mean difference, so this confirms a real, if much
smaller, residual timing difference rather than closing the leak outright.

**Residual leak — likely hardware, not the rejection-sampling structure.** With the
rejection loop removed, control flow (iteration count, state-advance count, branch pattern)
is now provably identical between the fixed all-zero `pi_seed` and any random one. The
remaining ~54 ns/call difference is consistent with data-dependent latency in the
underlying hardware rather than the software algorithm: the fixed all-zero seed drives
`nl_fscx_v1_ba`'s internal state to a degenerate all-zero fixed point (XOR/rotate of zero is
zero), so every draw for the fixed class operates on identical all-zero words, while the
random class touches varying data on every call — a pattern consistent with power-gated or
early-terminating multiply/ALU units on low-power ARM cores (this suite's dudect runs were
taken on an aarch64 SBC), not with a leftover branch. `gf_mul_ba` and `ba_mul_mod_ord`
(Batch 1) also perform 8/32-bit multiplies but stayed clean (`|t| < 1`) under the same
methodology, which weighs against a blanket "this CPU's multiplier always leaks" explanation
and toward something specific to the all-zero degenerate PRNG fixed point used as the test's
"fixed" class — a known dudect methodology wrinkle (an all-zero secret is a valid but
extreme input, and some primitives behave atypically at that one point without implying a
leak across the realistic secret space).

**Disposition.** The rejection-sampling leak item 3 asked to close is closed: the dominant,
easily-measured 12%-magnitude structural leak from Batch 2 is gone, verified by both the
absolute-gap collapse and the interop re-test. The much smaller residual signal is recorded
here rather than hidden, but chasing it further requires cache/power-timing instrumentation
(e.g. hardware performance counters or a controlled non-degenerate "fixed" class) that is
out of scope for a wall-clock dudect harness, and `stern_apply_perm`'s separate
memory-access-pattern question (flagged in Batch 2) remains unaddressed for the same reason.
Both are left open for a future batch alongside the still-unaudited HKEX-RNL/ZKP-RNL/HCRED
functions that TODO #129's original item 2 scope covers but which no batch so far has
touched.

**Batch 4 — HKEX-RNL / ZKP-RNL / HCRED audited by inspection (v1.9.97).** Covers the
remaining item-2 scope: the Ring-LWR key-exchange and ZKP layers, and the HCRED hybrid
credential.

*Audited and clean.* `rnl_keygen`, `rnl_agree`, `rnl_hint`, `rnl_reconcile_bits`, and
`rnl_cbd_poly` (the CBD(eta=1) secret sampler) contain no branch on secret polynomial
coefficients — `rnl_cbd_poly` derives each coefficient from two fresh random bits via
arithmetic only (`(a - b + RNL_Q) % RNL_Q`), and `rnl_agree`'s only branch
(`hint_in == NULL`) selects the *public* reconciler-vs-receiver protocol role, not secret
data.

*Rejection sampling by design — not a new finding.* `rnl_sigma_sign` (the ZKP-RNL
Fiat-Shamir Σ-protocol prover) retries with a variable number of `attempt` iterations
(bounded by `SIGMA_MAX_ATTEMPTS`) until the response `z` falls inside the public rejection
bound — this is Lyubashevsky's Fiat-Shamir-with-aborts construction (2012), the same
abort-and-retry pattern used by the ML-DSA/Dilithium reference implementation, and it is
accepted practice in the lattice-signature literature: the masking value `y` is drawn fresh
per attempt and the accept/reject decision is designed so the *distribution* of accepted
transcripts is (statistically close to) independent of the secret `s`, which is the whole
point of the rejection step. The per-coefficient `do { } while` sampling `y[i]` uniformly in
`[-gamma, gamma]` draws from `/dev/urandom` only, with no dependence on `s`. Recorded here as
audited, not flagged as a leak to close, because "fewer/more Fiat-Shamir aborts" is the
scheme's designed behavior, not an implementation bug — matching how NIST's own ML-DSA
reference code is treated.

*Low-severity finding — `_hcred_witness`'s early-return on syndrome mismatch.*
`herradura.h:4278`, `if ((sr & 1) != syndr_bit) return -1;` inside the per-row syndrome
consistency loop, breaks out as soon as a row disagrees — a data-dependent (secret-witness
dependent) iteration count, structurally the same shape as the SA-08 `ba_equal` finding
this suite already fixed elsewhere. Unlike SA-08, though, `_hcred_witness` is called exactly
once, at the very start of `hcred_prove` (`herradura.h:4484`), directly on the *prover's own*
long-term-valid witness — never on attacker-supplied or externally-timeable input. In
honest operation the syndrome always matches (it is the prover's own consistent secret), so
the early-return path is an assertion against a corrupted local witness, not a check any
other party can trigger or observe the timing of across a trust boundary — there is no
remote or co-tenant oracle here the way there is for, say, `hpks_stern_f_verify`'s
commitment checks. Recorded as a low-severity finding rather than fixed in this batch: fixing
it (unconditional accumulation instead of early return) is low-cost and can be folded into a
future batch's cleanup pass, but it does not block closing #126's "production gap" note the
way the Stern-F permutation leak did.

**Cumulative status after Batch 4.** All eight core `hkex_`/`hske_`/`hpks_`/`hpke_` entry
points, the four core arithmetic primitives, WOTS-F/XMSS-F, and the HKEX-RNL/ZKP-RNL/HCRED
layer are now audited (clean, or — for `_hcred_witness` — a documented low-severity finding).
The Stern-F permutation's structural rejection-sampling leak is closed (Batch 3); the
residual hardware-level signal on `stern_gen_perm`/`stern_apply_perm` and the
memory-access-pattern question for `stern_apply_perm` remain open pending cache/power-timing
instrumentation, which is out of scope for a wall-clock harness. TODO #126's Stern-F
"production gap" note can be narrowed to that residual/cache-timing scope specifically.

**Batch 5 — CT-02: `_hcred_witness` early-return cleanup fixed (v1.9.98).** The two
secret-witness-dependent early returns flagged in Batch 4
(`if ((sr & 1) != syndr_bit) return -1;` and `if (v < 0 || v >= (1 << HCRED_EPS_BITS)) return
-2;`) are replaced with unconditional-iteration loops that accumulate `syndrome_ok`/
`range_ok` flags checked once after each loop completes, so both loops always run to their
full `HCRED_ROWS`/`HCRED_N` length regardless of the witness. The `v` used for the
bit-decomposition into `delta[]` is clamped into `[0, 2^HCRED_EPS_BITS)` when out of range so
the shift/store never goes out of bounds; the caller discards `delta[]` on a nonzero return
code, so the clamped bits are never used. `d = ms[i] - lift_c[i]`'s sign-reduction branch
(`if (d > hq) d -= q;`) is unchanged — it is a fixed-cost per-iteration select, not an
early-loop-exit, so it doesn't change the *iteration count*, only which of two O(1) paths one
iteration takes; left as a possible future micro-hardening item rather than folded into this
fix. Re-verified with `tests/cli/test_cred.sh` (5/5) and the suite's `[44]`/`[45]` HCRED and
weak-key rejection tests (both `[PASS]`, including the `synd_reject`/`key_reject` paths that
exercise this exact function's error returns) — behavior is unchanged for all inputs, only
the timing profile of the rejection path changes.

**Cumulative status after Batch 5.** All eight core `hkex_`/`hske_`/`hpks_`/`hpke_` entry
points, the four core arithmetic primitives, WOTS-F/XMSS-F, HKEX-RNL/ZKP-RNL, and HCRED are
audited and either clean or fixed. Two items remain open, both requiring cache/power-timing
instrumentation rather than a code change: the residual hardware-level timing signal on
`stern_gen_perm`/`stern_apply_perm` (Batch 3) and `stern_apply_perm`'s
permutation-index-dependent memory-access pattern (Batch 2). TODO #126's Stern-F "production
gap" note narrows to exactly that scope.

**Batch 6 — CT-03: `stern_apply_perm` made memory-access-oblivious (v1.9.99).** Closes the
memory-access-pattern question Batch 2 flagged as out of a wall-clock harness's reach, with
a structural code fix rather than measurement. The old implementation touched every output
byte exactly once, at address `perm[i]`, for each input bit `i` — the *addresses*, and their
order, varied with the secret permutation. The new implementation instead scans every
candidate output position `j` in `[0, N)` for every input bit `i` and writes into it under a
constant-time `j == perm[i]` mask (`d = pi ^ j; iszero = ((d | (0 - d)) >> 31) ^ 1`, a
standard 8-bit-in-32-bit zero test), so the address sequence touched is always the full
`[0, KEYBYTES) x N` grid regardless of `perm[]` or `v` — fully oblivious, at the cost of
`O(N^2)` instead of `O(N)` masked writes (`<= 65536` at `N = KEYBITS = 256`, negligible next
to the surrounding Stern-F round cost — `test_stern_interop.sh` still exercises 9/9
signer/verifier pairs and `test_ring.sh` 21/21 OR-composed rounds with no observable slowdown
in the demo-parameter benchmarks). This is a pure implementation change: the byte-level
`out` value for any given `(perm, v)` is identical to before, so — unlike the `stern_gen_perm`
fix in Batch 3 — this did **not** need synchronized Go/Python changes for interop; verified
directly with `tests/cli/test_stern_interop.sh` (9/9), `test_stern_kem.sh` (9/9), and
`test_ring.sh` (21/21), all unchanged.

**Re-measurement.** At 4000 rounds, `stern_apply_perm`'s own `|t|` (which calls
`stern_gen_perm` internally, so it always carries that residual too) converges onto
`stern_gen_perm`'s number rather than exceeding it: `16.75` vs. `stern_gen_perm`'s `16.65`
(previously `11.78` vs. `5.22` in Batch 3 — a visibly larger apply-specific gap). At 20 000
rounds the same pattern holds: `stern_apply_perm` `|t| = 24.76` against `stern_gen_perm`'s
own `|t| = 44.74` — `stern_apply_perm` no longer shows a *larger* signal than the function it
wraps, consistent with its own memory-access-pattern contribution having been eliminated and
only the inherited `stern_gen_perm` residual (Batch 3, attributed to hardware-level timing at
the degenerate all-zero test point) remaining.

**Status after Batch 6.** Of the two items left open after Batch 5, one — `stern_apply_perm`'s
memory-access-pattern leak — is now closed by a real code fix, confirmed by both the address
argument above and by the disappearance of its independent wall-clock signal. The other —
the hardware-level residual shared by `stern_gen_perm`/`stern_apply_perm` — remains open;
it is intrinsic to `stern_gen_perm`'s PRNG draws hitting a degenerate all-zero fixed point
under the dudect harness's "fixed" test class, not a control-flow or addressing bug, and
closing it further would need cache/power-timing instrumentation (hardware performance
counters, or a non-degenerate "fixed" class methodology) rather than another code change.
TODO #126's Stern-F "production gap" note narrows accordingly: constant-time C is now
addressed at the control-flow and memory-access level; what remains is a documented,
small-magnitude, hardware-attributed residual.

**Batch 7 — CT hypothesis test: is the residual specific to the all-zero test point?
(v1.9.105).** Batch 3/6 attributed the residual `stern_gen_perm`/`stern_apply_perm` signal
to the dudect harness's "fixed" class being the *degenerate all-zero* `pi_seed`, not to a
real secret-dependent code path — but that was an inference from indirect evidence (the
control-flow proof plus a comparison against unrelated multiply primitives), not a direct
test. This batch tests it directly: `SecurityProofsCode/dudect_timing_audit.c` gains a
second "fixed" class, a non-zero, non-degenerate constant bit pattern (`0xA5` repeating,
`10100101` — chosen to have no long runs of identical bits, unlike `0x00` or `0xFF`), run
against the same `setup_rand` random class used throughout this section.

| Function | Fixed secret | \|t\| (4000 rounds) | Verdict |
|---|---|---|---|
| `stern_gen_perm` | all-zero (`0x00`) | 16.11–16.27 | **residual signal** |
| `stern_apply_perm` | all-zero (`0x00`) | 16.04–16.26 | **residual signal** |
| `stern_gen_perm` | `0xA5` pattern | 1.44 | clean |
| `stern_apply_perm` | `0xA5` pattern | 3.54 | clean |

(All-zero rows re-measured in this batch on the same run for a same-session comparison;
consistent with the 5.22–16.65 range recorded in Batches 3 and 6 at this round count across
different runs/hardware.)

**Disposition.** This confirms the Batch 3/6 attribution directly rather than by inference:
swapping only the *value* of the fixed secret — same code path, same loop structure, same
call sequence — takes both functions from a clearly-suspected leak (`|t| > 16`, well past
the 4.5 threshold) to clean (`|t| < 4.5`) with nothing else changed. The residual is
therefore a property of the all-zero `pi_seed` specifically (most plausibly the all-zero
fixed point it drives `nl_fscx_v1_ba`'s internal PRNG state to, per the Batch 3 hardware
hypothesis — identical words on every "fixed" call vs. varying words on every "random"
call), not a secret-dependent control-flow or memory-access leak in `stern_gen_perm` or
`stern_apply_perm` as implemented: a real leak would reproduce at *any* fixed secret value,
not vanish when the fixed value is merely changed to something non-degenerate. TODO #126's
"production gap" note can treat this residual as characterized and low-priority: it is not
evidence of an addressable code-level constant-time bug, and the practical exposure was
already limited (`pi_seed` is ephemeral and revealed in 2 of 3 Stern response branches
regardless, per Batch 4's severity discussion). Cache/power-timing instrumentation to
further characterize the exact hardware mechanism remains out of scope for a wall-clock
dudect harness and is not required to close this item.

**Status after Batch 7.** No further code changes are needed for the items TODO #129
originally scoped (work items 1–4 are all satisfied: leakage tooling exists and was run
against every listed primitive plus the broader `hkex_`/`hske_`/`hpks_`/`hpke_`/`stern_`
surface; two real leaks (Batches 2, 4) were found, fixed (Batches 3, 5, 6), and
re-verified; the one remaining signal is now positively attributed to the dudect
methodology's degenerate test point rather than left as an open hardware guess). TODO #129
is closed as **DONE**, with the residual documented here as a permanent methodology note
for anyone re-running or extending this audit — future batches should prefer a
non-degenerate fixed class (e.g. this batch's `0xA5` pattern) over an all-zero one when
adding new dudect targets, to avoid re-discovering the same artifact.

**Batch 8 — HKEX-RNL reconciliation (TODO #182, v2.0.4).**  Recorded here late: this batch
shipped and is described in `TODO_DONE.md` #182, but was never written into this section,
which stopped at Batch 7 (found by TODO #249).  Recent PQC literature targets the
message-decoding/reconciliation step of LWE/LWR schemes with single-trace power analysis and
template attacks, and Peikert cross-rounding reconciliation was exactly the operation Batches
1–7 had not covered empirically — Batch 4 audited it by *inspection* only.

`dudect_timing_audit.c` gains a parallel `run_test_poly` harness, since the RNL secret operand
is `rnl_poly_t` (`int32_t[RNL_N]`) rather than a `BitArray`.  It audits `rnl_hint`,
`rnl_reconcile_bits`, and the reconciler path of `rnl_agree` end-to-end.  Each is tested
against a zero secret and, for the two hint/reconcile functions, additionally against a fixed
pattern with **every coefficient pinned exactly at the `q/4` rounding threshold** — the value
most likely to expose a division or comparison the compiler did not actually make branch-free,
mirroring Batch 7's `0xA5` rationale.  All five tests clean.

**Batch 9 — verification pass and scope statement (TODO #249, v5.0.8).**  TODO #249 was filed
asserting three items still open from #129's item-2 scope.  **All three were already closed**,
and re-running the harness confirms it rather than taking the write-up's word for it:

| #249's claim | Actual state |
|---|---|
| `stern_apply_perm`'s memory-access pattern unaddressed | Closed by **Batch 6** (CT-03, v1.9.99); the shipped function scans all `N` positions under a constant-time equality mask |
| Residual signal needs instrumentation, or a non-degenerate fixed class — "decide" | **Batch 7** already took the second option and executed it; the decision #249 asks for was made |
| HKEX-RNL, ZKP-RNL and HCRED "entirely unaudited" | **Batch 4** audited all three; **Batch 5** fixed the one finding (CT-02); **Batch 8** covers HKEX-RNL reconciliation empirically |

#249 also cited this material as §11.16, which is the HKEX-RNL/Stern-KEM combiner.  The item
was filed from a stale reading, and the harness output today reproduces every published
figure: `stern_gen_perm` `|t| = 17.53` and `stern_apply_perm` `|t| = 12.73` under the
all-zero fixed class, against `0.65` and `1.00` under the `0xA5` class — the Batch 7 result
exactly, on current hardware, with every other target clean.

*What was genuinely missing*, and is #249's own closing point rather than any of its bullets:
**`SECURITY.md` said nothing whatsoever about side channels** — zero mentions, so a reader had
to infer the posture from silence.  It now carries a *Side-Channel Posture* section stating,
per target, what is audited and what is not: C audited for timing; assembly branchless by
construction but never leakage-tested; Go not audited; Java not achievable as written
(`BigInteger` offers no constant-time guarantee); Python explicitly not constant-time.  Cache
and power channels are out of scope for every target, and `docs/TUTORIAL.md`'s constant-time
note is corrected to match — it had omitted Java entirely and implied the assembly targets
were audited when only C ever has been.

*Disposition.*  No code change is required and none is made.  The audit's technical scope was
complete at Batch 8; what #249 correctly identified is that the *result* had never been stated
where a user would look for it.

**Batch 10 — the QC-MDPC BGF decoder (TODO #330, v9.6.0), and the first target in this
section that is NOT clean.**  Batches 1-9 audit arithmetic primitives, the Stern permutation,
WOTS signing and HKEX-RNL reconciliation.  `qcmdpc_bgf_decode` — the trapdoor of
`hpke-stern-kem`, the suite's deployed post-quantum KEM — appeared in **none** of the fourteen
registered cases, in no batch above, in no row of §11.13's physical register, and in no line of
`SECURITY.md`'s C-row enumeration.  Batch 8's own framing is the diagnosis: it was "recorded
here late", and the gap that time was a *write-up* gap.  This one was an audit gap, in a
section whose opening sentence is that the posture is stated per target "so it is not inferred
from silence."

*What was and was not missing.*  `herradura.h` has always documented the decoder as
non-constant-time inline, so the **status** was not undocumented; what was missing is a
measurement, a place that records one, and a justification that survives the parameters.  The
justification did not: SecurityProofs-5.md §11.8.7 says timing is "not the binding constraint
*at these parameters*", written at v3.3.0 / TODO #235 when the instance was worth about `2^21`
classical operations, and TODO #276's adoption of BIKE-128 **inverted** that argument four
majors later without moving the sentence.  It is withdrawn there rather than re-pointed.

*Two axes, because the second is the one that breaks QC-MDPC.*  Every case above asks the
fixed-vs-random question about a **secret operand**.  A KEM attacker does not choose the
secret; he chooses the **ciphertext**, and the observable that matters is whether decoding
succeeded — the GJS reaction signal, which recovers the private key from the decoder's failure
behaviour and whose statistic §11.8.7's own table measures.  So Batch 10 runs one key against
two ciphertext classes:

| Axis | classes | mean A | mean B | `\|t\|` | decoded |
|---|---|---|---|---|---|
| **A — error pattern** | one fixed decodable syndrome vs. freshly drawn decodable ones | `1.99 ms` | `2.09 ms` | `7.07` | 133/133 vs 133/133 |
| **B — GJS reaction** | a decodable syndrome vs. an undecodable one | `1.99 ms` | `3.46 ms` | `3281.20` | 133/133 vs **0/133** |

*Axis B is not a statistical finding, and that is the point.*  The two classes differ by the
whole iteration count, so the **means** separate by `1.47 ms` — about `74%` — and a single
trace distinguishes them.  Quoting `|t| = 3281` would understate it by implying the channel
needs averaging.  Axis A is the statistical one and is also positive: even among *decodable*
syndromes the time depends on which error was encapsulated, by `0.10 ms` against a resolution
of `0.004 ms` at this round count.

*What the port changed and what it did not.*  TODO #330 made the decoder **bit-sliced in all
four languages**, so the unsatisfied-parity pass no longer indexes memory on secret data at
all: it is `QCMDPC_D` whole-register rotations and carry-save adds, the same instruction
sequence for every syndrome, where the per-position predecessor did `QCMDPC_D × QCMDPC_R` =
`874 933` secret-indexed reads per plane per iteration.  That removes the *address* channel.
What remains is the **iteration count** — `qcmdpc_bgf_decode` breaks out early once the running
syndrome reaches zero, and BIKE's threshold rule is a function of the syndrome weight — which
is exactly what both axes measure.  A **fixed** iteration count is the standard route to an
oblivious BIKE decoder and is deliberately not taken, because it changes the failure rate
TODO #285 §2-§3 and TODO #250 measure and that §11.8.9's `QCMDPC_MAX_MULT` is recorded
against: adopting it inside a performance port would settle a posture question the port
happens to expose, which is TODO #312's rule.

*Its own round count, and the price stated rather than implied.*  One decode is milliseconds
where every case above is nanoseconds, so `qc_rounds` is `rounds / 30` with a floor of 40 —
the Testing section's standing rule that a sub-check with a different cost gets its own count,
and derived from `rounds` so a reduced invocation still reduces it.  The price is **power**,
and each line prints it: at `n` rounds the test resolves a mean shift of about
`4.5·σ·sqrt(2/n)`, so a *clean* verdict in this batch would be a bound and not a proof of
constant time.  Neither axis returned one.  The undecodable class is **asserted, not assumed**
— the decode count is printed per class, so a draw that started succeeding would be visible
rather than quietly turning axis B into axis A.

**Batch 10 closed in C (TODO #448).**  The decoder and decapsulation now do the same work for every ciphertext.  Removing the iteration count's early exit was not enough on its own.  Each fix exposed the next channel, and the table records each step at `n = 133` per class:

| step | axis A `\|t\|` | axis B means | axis B `\|t\|` |
|---|---|---|---|
| before (v20.1.2) | `17.00` | `2.37` vs `3.47 ms` | `1227.41` |
| no early exit when `s = 0` | `7.68` | `2.84` vs `3.47 ms` | `1007.39` |
| plus every carry plane in `qcp_upc_planes` | `1.36` | `2.80` vs `2.79 ms` | `5.31` |
| plus branch-free `qcp_mask_ge` | `0.34` | `2.82` vs `2.82 ms` | `0.25` |

*Why each step was needed.*
- *The early exit.*  Removing it evened out the iteration count, but the gap barely moved: decodable syndromes got slower and undecodable ones did not.
- *The carry-save adder.*  `qcp_upc_planes` stopped propagating a carry once it died out, which happens sooner the sparser the syndrome is.  A decodable syndrome thins as it decodes; an undecodable one stays dense.
- *The threshold.*  The last `5.31` came from `qcp_mask_ge` branching on the threshold's bits.  BIKE's threshold follows the syndrome weight, so it is itself a function of the class.

None of the three changes an output.  Once `s = 0` every counter is 0, below the floor of 36, so further iterations flip nothing.  A zero carry adds nothing.  The branch-free mask equals the branching one for every threshold in `[1, 127]`, checked exhaustively over 300 random plane sets against a ground-truth counter comparison.

*The decoder was not the whole channel: axis C.*  `qcmdpc_decap_bgf` branched on the decoder's verdict into two different hash computations: one HFSCX-256 call over `e0 ‖ e1 ‖ syn`, or two over the rejection inputs.  So a clean decoder still left decapsulation separating success from failure.  Batch 10 now has a third case, axis B's classes timed through the whole decapsulation.  Run against the old branching decapsulation, it fires at `|t| = 27.46` with only 40 samples per class.  The decapsulation now computes both keys and selects with a mask.  The decoder's success flag is OR-accumulated over the syndrome, so it has no early-returning word scan.  The weight check is folded into the same mask.  The pinned PEM KATs, including `kem_reject_ct.pem`, verify both paths in every CLI.  An inverted select fails them.

| final | axis A `\|t\|` | axis B `\|t\|` | axis C means | axis C `\|t\|` |
|---|---|---|---|---|
| `n = 133` | `0.25` | `0.99` | `4.24` vs `4.24 ms` | `0.08` |
| `n = 266` | `0.70` | `0.55` | `4.21` vs `4.21 ms` | `0.99` |

All three axes read clean at both sample sizes.  The resolvable shift is `1`–`3 µs` against a `2.8 ms` decode, so this is a bound, not a proof, as the batch's opening paragraph says.

*Cost.*  A decodable ciphertext's decode goes from `2.37` to `2.79 ms` (+18%), and an undecodable one's falls from `3.47 ms` to the same `2.79 ms`.  Decapsulation pays one extra HFSCX-256 pair on the success path.

*Scope.*  C only.  The early exit is gone from all four ports, but Go, Python and Java keep their carry-propagation break.  Their big-integer arithmetic is variable-time regardless, so removing it there would buy nothing (`SECURITY.md`'s Go, Java and Python rows).

*#330's reason for deferring this does not hold.*  #330 deferred the fixed iteration count because it "changes the failure rate TODO #285 §2-§3 and TODO #250 measure".  It changes nothing, since every added iteration is a no-op.  The new and old Python decoders agree on all 200 inputs of a mixed set (80 decoded, 120 failed).  A copy with one iteration instead of five disagrees on 5 of 5 keys, which shows the comparison can see a difference.

*One observation about the OTHER rows, recorded and deliberately not acted on.*  Nothing in
TODO #330 touches any target above, and the eleven clean rows are clean in the same run
(`gf_mul_ba` `0.13`, `gf_pow_ba` `0.04`, `ba_mul_mod_ord` `0.93`, `ba_fscx_revolve` `0.38`,
`hpks_wots_sign` `0.73`, and all five Batch 8 rows between `1.16` and `3.18`).  The
`stern_gen_perm`/`stern_apply_perm` pair reproduces Batch 7's *direction* — `16.53` and `16.16`
under the all-zero fixed class, falling to `4.78` and `4.87` under `0xA5` — but **not** Batch 7's
magnitude: this subsection and `SECURITY.md` both say the `0xA5` class takes `|t|` "under 1.5",
and on this host at `rounds = 4000` it lands just over the `4.5` threshold, so the row still
prints `LEAK SUSPECTED`.  The qualitative attribution is intact (a real leak would not move by
3.4x with only the fixed test point changed) and the figure is a cross-host comparison, which
TODO #327's rule says is not a comparison at all.  It is noted here rather than resolved
because it predates this item, belongs to Batch 7's attribution, and a change must not settle a
question it happens to expose (TODO #312).

**Reproduce:**
```bash
gcc -O2 -o /tmp/dudect_timing_audit SecurityProofsCode/dudect_timing_audit.c -lm
/tmp/dudect_timing_audit 4000          # or a larger round count for higher power
```

## 11.12 LLM-Assisted Cryptanalysis Stress-Testing Pass (TODO #159)

**Motivation.** TODO #159 records that LLM-driven cryptanalysis moved from a research
curiosity to a credible methodology in 2026 (Claude's HAWK finding leading to that
scheme's NIST-track withdrawal), distinct in kind from this repo's existing manual/
scripted `SecurityProofsCode/` proofs. This section documents the first bounded pass:
reading HPKS-Stern-Ring's OR-composition (herradura.h `stern_ring_sign`, the equivalent
Python/Go suite code) — chosen as one of the "less battle-tested" constructions per work
item 1 — against its own Fiat-Shamir soundness argument, looking for gaps the existing
manual review missed.

**Finding: modulo-3 bias breaks the signer-slot / non-signer-slot symmetry (now TODO
#164).** The C and Python non-signer challenge simulators each draw one random byte and
reduce mod 3 to choose $b \in \{0,1,2\}$ for every ring member other than the real
signer. Since $256 \not\equiv 0 \pmod 3$, this draw is biased: $\Pr[b=0] = 86/256 \approx
33.59$% versus $\Pr[b=1]=\Pr[b=2]=85/256\approx 33.20$%. Crucially, the real signer's
own displayed challenge is *not* drawn this way at all — the OR-composition forces it as
$b_j = (\text{joint} - \sum_{i \neq j} b_i) \bmod 3$, where `joint` is the Fiat-Shamir
hash-derived challenge (effectively uniform, independent of the simulator's random
draws). A uniform value minus anything, reduced mod 3, is itself exactly uniform — so
the signer's own slot has **zero** skew round to round, while every non-signer's slot
carries the $\approx 0.39$% bias. This is not merely a "modulo bias" in the sense TODO
#2 already fixed elsewhere (which only mattered for the uniformity of a secret value);
here the asymmetry it creates between the signer's slot and every other slot is exactly
the kind of statistical distinguisher a ring signature's anonymity property is supposed
to rule out.

`SecurityProofsCode/stern_ring_challenge_bias.py` confirms the exact $86/85/85$-out-of-
$256$ distribution analytically and by $5{,}000{,}000$-trial Monte Carlo, and estimates
the attack cost: at 3-sigma confidence, distinguishing a non-signer's biased slot from
the signer's uniform slot requires on the order of $2.9 \times 10^5$ challenge draws for
residue $0$ alone; at `SDF_ROUNDS = 32` per signature, that is roughly **9,000+
signatures from the same ring**. This makes it a genuine but narrow anonymity concern:
it does not threaten a single signature or even a handful, but it is a real,
previously-undocumented leak for the long-lived/reused-ring use case (anonymous
credentials, whistleblowing channels) that ring signatures specifically target. Go's own
implementation is unaffected — it reduces a full 32-bit random value mod 3 (bias
$\approx 2^{-32}$, negligible) rather than a single byte, so this is a C/Python-specific
implementation gap, not a flaw in the OR-composition protocol design itself. The fix
(rejection sampling, mirroring TODO #2's `_rnl_rand_poly` pattern, or simply widening the
draw to match Go's approach) was tracked as TODO #164 rather than applied inline here,
per TODO #159's own instruction to treat findings as leads requiring the same
verification standard as any other TODO before being folded into a fix.

**Fixed (TODO #164, v1.9.127).** Both `herradura.h`'s `stern_ring_sign` and the Python
suite's `hpks_stern_ring_sign` now reject the single out-of-range byte value (255)
instead of reducing every byte mod 3 — the retained 255 values split exactly 85/85/85
across the three residues, eliminating the skew. Go and the Arduino ring-signature code
needed no change (already draw a wide 32-bit value, bias $\approx 2^{-32}$).
`tests/cli/test_ring.sh` (21/21) and `tests/cli/test_stern_interop.sh` (9/9) both re-verified
passing after the fix.

**Corrected and superseded (TODO #297, #299).** The sentence above about Go and Arduino
was wrong in both halves, and is retained only so the correction has something to point
at.  Go did not draw "a wide 32-bit value": it drew a whole n-bit `NewRandBitArray(n)`
and reduced that mod 3, so at n = 256 the bias was ~2^-256 rather than ~2^-32 and each
trit cost 32 bytes of CSPRNG output.  The Arduino ring code draws no challenge trit at
all — its simulated member is hardcoded to b = 0 — so it had nothing to bias and "needed
no change" for a different reason than the one given.  Java, which did not exist when
this was written, drew `Random.nextInt(3)`: unbiased by a third route again.  TODO #297
found all four and replaced them with one named rejection sampler per port
(`stern_ring_trit` / `sternRingTrit` / `_stern_ring_trit` / `ringTrit`), on the ground
that a sampler written inline in four places is one no manifest can compare.  TODO #299
then re-anchored `stern_ring_challenge_bias.py` §4's source check on those helpers, after
#297's extraction removed the literal byte sequence the check had been grepping for and
failed the gate — the fix was still shipped, but the sentence defending it had become
unverifiable.  Note that §4 remains a SOURCE check: it reads syntax, so it cannot see
whether the helper it finds is still CALLED.  What covers that is
`KAT/operation_replay.json`'s ring row, whose pinned stream makes a changed consumption
order a failure.

**Outcome for the remaining scope.** Work item 1 named three candidate targets; only
HPKS-Stern-Ring's OR-composition has been passed over so far. NL-FSCX v2's CSP-based
construction and the HFSCX-256-DM finalizer remain for a future pass — TODO #159 stays
open for those two. A hit rate of one real (if narrow) finding out of one target reviewed
is consistent with CryptanalysisBench's own observation that LLM cryptanalysis findings
are the exception rather than the rule; the point of this pass was to check whether the
technique surfaces anything at all against this suite's own constructions, and on this
first target, it did. *Superseded: TODO #159 closed in v1.9.139, when a second pass covered both: HFSCX-256-DM came out clean, and NL-FSCX v2's affine weak-key class was filed as TODO #168.*

## 11.13 Physical Side-Channel (Power/EM) Risk Register (TODO #160)

**Scope.** §11.11 (TODO #129) covers *timing* side-channels only —
`dudect_timing_audit.c` measures wall-clock leakage, which is testable on any host. Power
and EM side-channels are a different physical-leakage channel entirely: they require
either real target hardware and an oscilloscope/ChipWhisperer-class capture setup, or a
cycle-accurate power simulator, neither of which this repo has. TODO #160 scopes what is
actually achievable without that hardware: (1) a literature-grounded risk register mapping
this suite's PQC operations to published power-analysis attacks against structurally
similar operations elsewhere, and (2) a static-analysis check for the one class of bug
that *would* be discoverable without physical measurement — secret-dependent branches or
table lookups that create an unmistakable power/EM signature — as a cheap first filter
before deciding whether a genuine hardware-in-the-loop side-channel effort is warranted.

**Published attacks reviewed (2025-2026 review window).**

| Attack | Target operation | Hardware/method | Result |
|---|---|---|---|
| CPA on ML-DSA [Azarderakhsh et al., HOST 2025, ieeexplore.org/document/11050056] | Modular reduction immediately following NTT-domain polynomial pointwise multiplication, in an industry-grade hardware root-of-trust (Caliptra) | Correlation power analysis against a specific reduction algorithm's leakage, aided by the register-zeroization step | First published side-channel break of an industry-grade (not academic-reference) PQC hardware implementation |
| SPA on HQC [Velek-Rabas-Buček, arXiv:2601.07634] | Polynomial multiplication at the start of HQC decryption | Single-trace simple power analysis, ChipWhisperer-Lite | 99.69% private-key recovery over 10,000 attempts |
| Single-trace attack on ML-KEM keygen ("Avengers assemble!", TCHES 2025) | CRYSTALS-Kyber/ML-KEM key generation (NTT-domain secret polynomial sampling/encoding) | Supervised learning + lattice reduction from one power trace | >96% average success rate across all three ML-KEM security levels |

**Mapping to this suite's operations (work item 1).** All three attacks target the same
structural pattern: an NTT-domain (or NTT-adjacent) arithmetic operation that processes a
*secret* polynomial coefficient-by-coefficient, where each coefficient's power/EM trace
leaks Hamming-weight or value information about the secret. HKEX-RNL's closest analogue is
`rnl_ntt`/`rnl_poly_mul` (`herradura.h`): `rnl_poly_mul` computes `ms = m_blind * s` and
`k_poly = s * c_lifted`, both NTT-domain products where `s` (or `s_out`) is the private
CBD($\eta=1$) secret — structurally the same shape as the attacked ML-KEM/HQC
polynomial-multiply step. HPKS/HPKE-Stern-F's closest analogue is the permutation/response
machinery (`stern_gen_perm`, `stern_apply_perm`, the `stern_ring_simulate`/`stern_sign`
response-selection branches) operating on the secret error vector `e`/`r` and permutation
seed `pi_seed`.

**Static-analysis check (work item 2, feasible-without-hardware scope) — no new pattern
found (work item 4 not triggered).** `rnl_ntt`/`rnl_poly_mul`'s control flow (loop bounds,
array indices, butterfly structure) depends only on the public size parameter `n` and
loop counters — never on a secret coefficient's value — so there is no secret-dependent
*branch* or *table-index* pattern to fix at the code level; the residual risk is purely
in the physical power/EM trace of otherwise data-independent arithmetic (each multiply-
accumulate's power draw still correlates with the operand's Hamming weight, which no
amount of branch removal changes). The Stern-F permutation/response code was already
carried through a dedicated constant-time pass under TODO #129 (§11.11, Batches 2-6):
`stern_gen_perm`'s rejection-sampling loop was made branchless with a fixed loop/PRNG-
advance count independent of `pi_seed`, and the `stern_sign`/`stern_ring_sign` response
branches (`if (bv == 0) ... else if (bv == 1) ... else ...`) switch on the Stern
*challenge* `b`, which is public (revealed as part of the signature/proof), not secret —
so branching on it leaks nothing. No clearly-analogous secret-dependent-branch bug was
found in either target; work item 4's conditional follow-up TODO is therefore not opened.

**Residual risk and what remains genuinely open.** The three published attacks all
required either real silicon or a ChipWhisperer-class capture rig running against an
actual implementation — none are reproducible as a pure code-review finding, and this
repo has no such hardware or simulator. The honest state of this risk is: HKEX-RNL's
`rnl_poly_mul` (and, if implemented at production Stern-F parameters some day, any
QC-MDPC polynomial arithmetic per TODO #91/#126) would need masking or blinding
countermeasures before deployment on any platform where power/EM measurement is a
realistic adversary capability (embedded/smart-card/IoT targets — less relevant for a
server-side KEX, more relevant for the Arduino/ARM targets this suite also ships). No
masking scheme is implemented in any language target today. This is recorded here as a
known-risk register entry rather than closed with a fix, consistent with work item 3's
instruction to document the risk even without implementing a countermeasure in this pass.

### 11.13.1 Single-trace attacks on shuffles and fixed-weight samplers (TODO #495, v25.4.5)

Two 2026 lines of work reach samplers this suite uses.  What they report about their own devices is cited as reported; **none of it has been measured on our targets**, which would need the power setup this repo lacks.  What a leak would cost us is ours to prove, and is proved.

| Leak (as reported) | Where the suite has the same operation | What it gives (here) | What would close it (as reported) |
|---|---|---|---|
| Fisher–Yates permutation from one power trace (ePrint 2026/2658, on an ML-DSA shuffler) | Every Stern round's permutation: `stern_gen_perm` in C, its Go, Python and Java ports, `stern_gen_perm_32` in the ARM and i386 cores, and the Arduino library's | **Demonstrated: the private key.**  A round with challenge 0 publishes the permuted r and y; with that round's permutation, both invert and e is r XOR y.  Which rounds have challenge 0 is public.  For HPKS-Ring it also names the signer | Shuffling the swap order or masking the PRNG output and indices |
| Fixed-weight vector from power (ePrint 2026/1462, HQC on a Cortex-M4), from sparse-vector load/store (2026/1491), and against a masked sampler (2026/2591) | Stern's weight-t key sampler and the QC-MDPC KEM's error sampler | Immediate by construction: the sampled vector is the private key, or the encapsulation's error, from which the shared key follows | Masking, as 2026/2591 evaluates, or a sampler whose memory accesses do not depend on the positions |

`SecurityProofsCode/stern_perm_leak_key_recovery.py` (a findings gate) demonstrates the first row with the shipped Python signers.  It records the permutations the generator outputs while signing, and from the signature, the public key and ONE recorded permutation of ONE challenge-0 round it:

- recovers e, with the public syndrome;
- signs a new message with it that verifies.

It does this for the short form at n = 64 and 256, the long form at N = 512 and 2304, and HPKS-Ring with three members at n = 64 and 256, at the CLIs' 219 rounds.  Its control, another round's permutation, gives a vector of the right weight but the wrong syndrome, so weight alone proves nothing and the check is not vacuous.  C, Go and Java generate the same permutation bit for bit (KAT/operation_replay.json), so the consequence carries; they are not run.

**Where it matters:** the Arduino and ARM Thumb-2 targets, where a power trace is realistic.  No target has a countermeasure, and none is added here: this is a register entry, like §11.13's.

### 11.13.2 Would parallel noise hide the shuffle? A simulated leakage model (TODO #498, v25.4.5)

TODO #498 asks whether *hiding* stops §11.13.1's attack: random processing noise run in parallel with the operation.  The literature's other two families are shuffling, a random order for independent work, and masking, random shares of every secret.  There is no power setup here, so `SecurityProofsCode/sca_hiding_model.py`, a findings gate, builds a simulated one.  What it shows holds **in the model, not on silicon**.

**The model.**
- **The shuffle:** an instrumented copy of the shipped `_stern_gen_perm`, checked equal to it.
- **What leaks:** each Fisher–Yates step leaks its swap index j and the value x it moves into place.  Each value leaks in K time samples, each a fixed bit-weighted sum of its bits plus Gaussian noise.
- **The attacker:** knows the weightings, and ranks every step's x-leak against each position of the public weight-t vector of a challenge-0 round.  The work is the product of the true ranks, in bits.  This is one attack, not the best one, so the work figures are upper bounds on what noise buys.
- **The noise:** m random bytes processed in the same samples as x, the same dummies in every sample.

| n (blind work) | no noise | m = 1 | m = 4 | m = 16 |
|---|---|---|---|---|
| 64 (24 bits) | 2.0 | 12.7 | 19.2 | 19.5 |
| 256 (128 bits) | 16.4 | – | 95.7 | – |

Median bits of work, at K = 4 and noise sigma 0.25.

**What it finds.**
1. **The unprotected shuffle is broken in the model**: 2 bits at n = 64 and 16 bits at n = 256.  This is the positive control; a model in which the shipped code survives would be wrong.
2. **Noise on the moved values helps a single-trace attacker less and less.**  One dummy word adds about 11 bits at n = 64; four bring n = 256 to about 96 of 128.  Further words add little.
3. **It leaves the index channel open.**  The swap index j is computed from the PRNG and used as an address; noise added to the data does not reach it.  The permutation follows from the j sequence alone: with K = 16 samples per value, decoding j recovers the n = 256 key in 30 of 30 trials.
4. **It does not survive averaging.**  Fresh noise hides a value processed once, as each round's permutation is.  But the long-term key e enters every round (y = e XOR r).  With m = 16 dummies, one trace never identifies a byte (0 of 40), and the mean of 4096 traces does (19 of 20).
5. **Code polymorphism does not close the index channel either.**  This is several functionally equal variants of the step, with different instruction sequences and costs, one chosen per step.  If their costs differ, the trace shows which variant ran, and the attacker uses that variant's template.  If they do not, the attacker matches against all the variants' templates at once.  With 16 hidden variants and K = 16, the j leaks still give the n = 256 key in 8 of 8 trials.
   - **Why:** every variant still processes the same value j.  Variants help only if they process j under a different random encoding, and that is masking.
   - **Choosing the variant:** taking it from a secret input, such as the permutation seed, would leak that input through the variants' different costs, the timing channel TODO #129 closed.  Taking it from a public input and a fixed seed repeats the same choice for the same input.  Fresh randomness avoids both.
   - At K = 4 the hidden variants lower the per-step accuracy on j from 0.76 to 0.45 in the prototype, a gain against a poorly equipped attacker only.
6. **Masks defined by polymorphic code do close it, in the model.**  Variant v computes on j XOR c_v, where c_v is a constant in its code, and the variant is chosen at random per step.

   | Variants (n = 256, K = 16) | j right per step | key from j |
   |---|---|---|
   | 16, identical code apart from the constant | 0.22 | 0 of 6 |
   | 16, different code per variant | 0.99 | 5 of 6 |

   - **Different code gives the variant away:** the attacker identifies which variant ran, and with it the mask.
   - **Averaging needs every mask value.**  In a first-order fixed-vs-random t-test over 4000 traces a class, 16 constants leak a value used in every trace (the t-value is 10.4), and 256 constants, one per mask value, do not (1.2).
   - **Compared with an ordinary random mask:** in the scratchpad prototype, a fresh 8-bit mask held as a data share fell to a single-trace attack on both shares, 2 of 2.  The polymorphic mask avoids that only because its share is an instruction constant.
   - **The untested assumption:** that the constant, and the address of the variant's code, never leak.  It cannot be tested without hardware, and it is known to fail on cores whose instruction fetch leaks.  The masks must also be carried through the non-linear Lemire multiply and the NL-FSCX PRNG, which the model does not cover and which needs fresh randomness in a masked gadget.  So it is a candidate for TODO #499, not a result.

**Consequence for the fix.**  On a scalar CPU, software noise can only share a time sample with the data it is computed alongside.  So it would protect the moved values while leaving j, the PRNG that makes j, and every use of e exposed.  Shipping it as a countermeasure would overstate what it does.  What the model points to instead:
- masking the index computation and the PRNG together;
- masking e in `stern_apply_perm` and the syndrome;
- or noise from hardware that covers every sample.

These choices, and their cost on the embedded targets, are TODO #499.  No shipped code changes here.

### 11.13.3 Masking the shuffle, prototyped and measured (TODO #499, v26.0.0)

TODO #499 chose option 3: a deployment requirement now, and first-order masking prototyped behind a future build option.  Nothing shipped changes here.  Two files hold the prototype and its tests:
- `SecurityProofsCode/masked_shuffle32.h`: the masked shuffle for the 32-bit ports, which no port includes;
- `SecurityProofsCode/masked_shuffle32.py`: a findings gate that holds it to the shipped functions, and measures it on AVR with `--avr`.

`sca_hiding_model.py` §8 tests the same design, on the host shuffle, in the leakage model.

**The design.**  Every intermediate value and every address is meant to be independent of the permutation seed, to first order:
- **The PRNG.**  The NL-FSCX v1 state and key are held as two Boolean shares, refreshed with a fresh mask every draw.  NL-FSCX's linear part runs on each share separately.  Its addition goes through Goubin's conversions from Boolean to arithmetic shares and back (CHES 2001).
- **The index.**  The host shuffle's multiply-shift (Lemire) runs on arithmetic shares, and the result returns to Boolean shares.  The index is then split into two shares modulo the range R: the value is masked with r, drawn uniformly from [2^b, 2^63), where b is its bit length.  Since r always exceeds the value, the relation to the arithmetic share is exact, and each share is within 2^-31 of independent of the index.  The 32-bit ports take the index as the state modulo R, so they enter this step directly.
- **The swap.**  The unsettled part of the permutation is rotated by the first share, the two entries are swapped at positions that each depend on only one share, and the rotation is undone.  No address depends on the index itself.  Entries are stored XOR-masked.
- **Applying the permutation.**  The output word is built at the masked positions, then each bit is moved to its true position with five delta swaps.  Outputs equal the shipped ones.

**What the tests find.**

| Test | Result |
|---|---|
| Masked output against shipped, 32-bit ports (gate, host) | 0 mismatches in 100000 seeds; a build with one share corrupted mismatches, so the comparison fires |
| The same on the AVR itself, under simavr | 0 mismatches in 200 seeds, and in each of option 1b's 16 copies |
| Masked output against shipped `_stern_gen_perm`, host shuffle | equal at n = N = 32, 64 and 256 |
| First-order t-test, unprotected host shuffle, 3000 traces a class | largest t-value 140.0 over 155 points: leaks |
| The same, masked | 3.3 over 14714 points, under the threshold of 5.40: no first-order leak |
| Masked, with the index recombined once | 60.5: the test catches a single unmasked point |
| Masks from 16 fixed streams (option 1b) | 32.0: leaks |

The model's leakage is the Hamming weight of every value, with Gaussian noise of variance 1.  The threshold is Bonferroni-corrected for all points at a family-wise error of 1e-3.

**A flaw the t-test caught in the prototype.**  The first version drew the index mask with one bit forced to 1, to guarantee that it exceeded the value.  That fixes a window in the low bits of the arithmetic share that moves with the index, a first-order leak.  At 4000 traces it showed as t-values around 5 at the same operation across different runs.  The gate keeps it as a control: at 20000 traces the forced-bit draw gives 12.3 and the uniform draw 1.4, against a threshold of 3.91.

**Cost on the ATmega2560** (simavr, 16 MHz, avr-gcc 14.3 at -O2):

| | Shipped | Masked (1a) | Ratio |
|---|---|---|---|
| Shuffle, cycles | 22916 | 249847 | 10.9 |
| Apply permutation, cycles | 8729 | 9660 | 1.1 |
| Shuffle, flash bytes | 472 | 3904, plus 132 bytes of tables | 8.3 |
| Shuffle, stack bytes | 16 | 128 | 8.0 |

A 4-round Arduino signature's shuffles and permutation applications go from about 10 ms to about 67 ms.
- **Where the time goes:** each step spends about 2000 cycles in the masked NL-FSCX, of which 690 are the arithmetic-to-Boolean conversion.  On top come two byte-wise remainders and about 1900 cycles of fresh mask randomness.
- **The remainder step:** the first version took 64-bit remainders through libgcc, at 2600 cycles each.  The prototype uses a table-driven multiply-shift instead, which is exact for every operand it forms (checked by the gate) and branch-free.
- **Memory:** the tables sit in RAM, where a shipped version would move them to flash.

**Option 1b, masks from polymorphic code, measured.**  Each of 16 copies seeds its mask generator from constants in its own code, with one copy chosen at random per call.
- **Flash:** each copy takes 2800 bytes, 44.8 KB for 16.  256 copies, the number §11.13.2 found averaging needs, would take about 699 KB, nearly three times the ATmega2560's 256 KB of flash.
- **The copies are not identical:** one compiled copy is 2 bytes shorter than the others, and the compiler chose different instructions for some constants.  So the identical-code condition of §11.13.2 would need hand-written assembly.
- **Leakage:** with 16 fixed mask streams, the model's t-test leaks (32.0).

So 1b is not pursued further.

**Limits.**
- **First order only.**  Two leaks combined, such as the two index shares, give the index.  Higher-order masking costs more again.
- **The mask generator is a placeholder.**  The prototype's xorshift is not a source of masks.  A deployment needs a hardware random source, or a CSPRNG seeded from one.
- **Values outside the shuffle stay unmasked.**  The long-term key e is not yet held in shares; y = e XOR r would be computed as (r XOR e1) XOR e2.  The permuted vectors are unmasked at the end, because they are hashed into the commitments; masking the hash is out of scope.
- **The host long form is not covered.**  At N = 2304 the XOR mask on entries needs N to be a power of two, so it would need an arithmetic mask instead.
- **A model is not a device.**  Hamming-weight leakage with added noise is not a measurement.  On silicon the prototype needs a real fixed-vs-random t-test with a probe.

**The deployment requirement (option 2).**  Until a masked build ships, a device whose power or EM emissions an attacker can measure must not sign with Stern-F, HPKS-Ring or HCRED credentials from the shipped embedded code, unless the device itself supplies the countermeasure: a noise generator covering the whole operation, or a secure element that signs.  `SECURITY.md` states it.

**Next, with a go-ahead:** port the masked shuffle behind a build option, off by default, with outputs unchanged, to `Herradura32.h` and the ARM and i386 cores.  Move its tables to flash, hold e in shares, and take masks from a hardware source.

---

## 11.15 NIST SP 800-227 (September 2025) Audit of KEM Usage (TODO #161)

**Scope.** NIST finalized SP 800-227 ("Recommendations for Key-Encapsulation
Mechanisms") in September 2025, giving general implementation and usage guidance for any
KEM — independent of, and broader than, algorithm-specific standards like FIPS 203
(ML-KEM). This section walks HKEX-RNL (this suite's actual KEM), HKEX-GF (DH-based
analogue), and HPKE-Stern-F (Niederreiter-KEM-based analogue) against SP 800-227's
concrete recommendations, extracted directly from the published PDF
(nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf) rather than a summary.
This repo already has narrower items in the same space — TODO #141 (CLI degenerate-key
rejection) and TODO #144 (Go/Python library-level weak-key rejection) — both of which this
audit's checklist item on input validation folds into rather than duplicates.

**Checklist extracted from SP 800-227 §3–§4, with this suite's status against each.**

| # | SP 800-227 requirement | Section | This suite's status |
|---|---|---|---|
| 1 | Approved cryptographic elements: RBGs per SP 800-90A/B/C; hash functions of adequate strength | §3.1 | **Out of scope by design.** This is a research suite using custom, non-NIST-approved primitives (FSCX/NL-FSCX, HFSCX-256) throughout — not a FIPS-140/CAVP-validated module, and not claiming to be one. RNG source itself is sound in practice: Python uses `os.urandom` (OS CSPRNG), C/Go read `/dev/urandom` directly — acceptable entropy quality even though not a "SP 800-90-approved" DRBG in the formal validation sense. |
| 2 | Input checking on KeyGen/Encaps/Decaps; reject invalid/degenerate keys | §3.2 | **Covered by TODO #131/#141/#144** (degenerate/identity public-key rejection in `herradura.h`, the C CLI, and the Go/Python suite libraries). No new gap found beyond what those items already close. |
| 3 | Destroy intermediate values (seeds, private randomness) as soon as unneeded | §3.2 | **Partial, language-dependent.** C explicitly reads directly from `/dev/urandom` per-use with no long-lived buffers to zero. Python and Go rely on garbage collection for `int`/big-number secrets — neither language offers a real zeroization guarantee (a known, generic limitation of managed-runtime crypto code, not specific to this suite). Not filing a new TODO: no practical fix exists in pure Python/Go without a C extension, and this matches the honest, already-documented tradeoff of implementing crypto in managed languages. |
| 4 | Data at rest: private keys stored securely against leakage/modification | §3.2 | **Gap found and closed (opt-in).** Exported private-key PEM files were always written in cleartext with no passphrase-based encryption option. Filed and resolved as **TODO #166** (§11.18): a new opt-in `genpkey --passphrase`/`pkey --decrypt` pair, without changing the existing default cleartext behavior. |
| 5 | Failures/aborts must not leak information about the cause outside the module | §3.3 | **Verified sound.** Checked the CLI's decrypt/AEAD-tag-mismatch paths (`src/python/herradura_cli.py` `dec`/`decfile`): both use a single uniform `"authentication tag mismatch — file corrupt or wrong key"` message regardless of which specific check failed, rather than distinguishing sub-causes — the correct behavior per this requirement. HPKE-Stern-F has no adversarial-ciphertext decapsulation-failure path to audit yet, since its decoder is demo-only (known-`e'`, no real QC-MDPC decoder) — this is already tracked under TODO #91/#126, not a new finding. |
| 6 | Side-channel protection (timing, memory leakage) | §3.3 | **Already tracked**: TODO #129 (timing, `dudect`) and TODO #160 (power/EM risk register). No new finding here. |
| 7 | Key derivation via an approved KDM (SP 800-56C one-step/two-step); `OtherInput`/`FixedInfo` should include a domain separator, and combiners should bind ciphertexts/encapsulation keys/party identities | §4.5–§4.6 | **Gap found and closed (opt-in).** HKEX-RNL's default contributory KDF binds per-session nonces but not the public transcript. Filed and resolved as **TODO #165**: a new opt-in `--kdf sp800227` mode (§11.17) binds the full transcript ($C_A$, $m_A$, $C_B$, hint) per SP 800-227's example combiner shape, without changing the existing default's wire format. |
| 8 | Composite/hybrid KEM key combiners should generically preserve IND-CCA if at least one component is IND-CCA (naive `KDF(K1,K2)` does **not** suffice per Giacon et al., cited in §4.6.3) | §4.6.2–§4.6.3 | **Directly relevant to TODO #162** (the hybrid HKEX+Stern-F combiner item next in the backlog) rather than this suite's current single-KEM constructions — cross-referenced there so #162's design work starts from SP 800-227's own recommended combiner shape (`H(K1, K2, c1, c2, ek1, ek2, domain_sep)`) instead of the naive concatenation form the standard explicitly warns against. |

**Outcome.** Two genuine, previously-undocumented gaps were found and filed as their own
follow-up items per this item's own instruction not to fix inline: **TODO #165** (KDF
context binding) and **TODO #166** (private-key-at-rest encryption). Everything else
checked either already has dedicated tracking (TODO #91/#126/#129/#141/#144/#160/#162) or
is an explicit, reasonable non-goal for a research suite that has never claimed FIPS-140
validation.

---

## 11.16 Hybrid HKEX-RNL + HPKE-Stern-KEM Combiner (TODO #162)

**Motivation.** "Hybrid-by-default" — running a lattice-based and a code-based PQC
algorithm in parallel so an attacker must break both — is now the mainstream
post-quantum deployment pattern, matching NIST's own March 2025 rationale for
selecting HQC alongside ML-KEM to diversify away from a single PQC assumption family.
This is distinct from TODO #123/#128's hybrid **Ring-LWR + Stern-F credential** (a
compound ZKP/proof construction for anonymous credentials): this item combines
**HKEX-RNL** (lattice-based key exchange) with **HPKE-Stern-KEM** (the QC-MDPC/Niederreiter
KEM from TODO #126) as two independent KEMs feeding one combined session key, exposed
as `kex --algo hybrid-rnl-stern` in the Python CLI.

**Combiner construction.** TODO #161's SP 800-227 audit (§11.15, item 7/8) found that a
naive `KDF(K1, K2)` combiner does **not** generically preserve IND-CCA security if only
one component KEM is IND-CCA (Giacon et al., cited in SP 800-227 §4.6.2) — the combiner
must bind the shared secrets to the full public transcript. This construction follows
SP 800-227's own worked example shape directly:

$$K = \mathrm{HFSCX\text{-}256\text{-}DS}\bigl(0x05,\ K_1 \| K_2 \| C_A \| m_A \| C_B \| \mathrm{hint} \| h_{\mathrm{pub}} \| \mathrm{syn} \| c_1 \| \texttt{"HERRADURA-HYBRID-RNL-STERN-v2"}\bigr)$$

where $K_1$ is HKEX-RNL's own fully-processed session key (including its existing
contributory-KDF step, §11.4 — reused unmodified, not just the raw DH-style output),
$K_2$ is HPKE-Stern-KEM's shared secret from `qcmdpc_encap`/`qcmdpc_decap_bgf`, $(C_A,
m_A)$ is Alice's HKEX-RNL public transcript, $C_B$/$\mathrm{hint}$ is Bob's HKEX-RNL
response, and $h_{\mathrm{pub}}$ and $(\mathrm{syn}, c_1)$ are the KEM's public key and
ciphertext.  ($c_1$, BIKE's 32-byte mask, and the `-v2` tag came with TODO #447; before
it the ciphertext was $\mathrm{syn}$ alone and the tag ended `-v1`.) The `0x05` tag is a new `HFSCX-256-DS` domain-separation value (§11.9.7),
distinguishing this combiner from every other suite call site that reuses the same
underlying hash. Binding every public transcript element (not just $K_1, K_2$) is what
gives the IND-CCA-preservation property SP 800-227 requires: an adversary who breaks one
component KEM still cannot forge a consistent combined key without also controlling the
corresponding transcript element, which the honest protocol run fixes independently for
each party.

**Protocol shape.** Alice holds *two* persistent keypairs — an existing HKEX-RNL keypair
and an existing HPKE-Stern-KEM keypair (both from their own unmodified `genpkey`); no new
key-generation algorithm or PEM key format was introduced. Bob is ephemeral per session
(a fresh HKEX-RNL keypair, matching HKEX-RNL's own existing two-round pattern):

1. **Bob** (no `--our`: since v22.0.0 the responder's HKEX-RNL private key is sampled for
   the handshake and `kex` refuses a key file there, TODO #456 -- which is this shape's
   per-session assumption made structural rather than conventional; `--their` = Alice's
   HKEX-RNL public key,
   `--their-kem` = Alice's HPKE-Stern-KEM public key): computes $K_1$ exactly as plain
   `hkex-rnl` would, encapsulates against Alice's KEM public key to get $(K_2,
   \mathrm{syn})$, combines, and writes a new `HYBRID-RNL-STERN RESPONSE` PEM containing
   the combined session key (for his own local use, mirroring the existing
   `HKEX-RNL RESPONSE` convention) plus the public transcript ($C_B$, hint, $\mathrm{syn}$)
   Alice needs.
2. **Alice** (`--our` = her HKEX-RNL private key, `--our-kem` = her HPKE-Stern-KEM
   private key, `--their` = Bob's response): completes $K_1$ exactly as plain `hkex-rnl`
   would, decapsulates $\mathrm{syn}$ with her KEM private key to recover $K_2$
   (recomputing $h_{\mathrm{pub}} = h_1 \cdot h_0^{-1}$ from her stored private key
   fields, matching `qcmdpc_keygen`'s own derivation — no separate own-pubkey file
   needed), and combines identically.

A KEM decapsulation failure (corrupt ciphertext or, in principle, a genuine QC-MDPC
decoding-failure-rate event, §11.8.4) used to be rejected with a clean, distinct error.
As of TODO #235 it is deliberately *not*: that error was the GJS reaction oracle
(§11.8.7), so decapsulation now applies implicit rejection and silently produces a
divergent key instead. `tests/cli/test_hybrid_kex.sh` verifies the inverted property — a
wrong KEM private key completes without complaint and yields a session key that does not
agree — alongside the missing-flag misuse cases, whose clean rejection is unaffected.

**Security argument.** The combined scheme is secure if *either* HKEX-RNL or
HPKE-Stern-KEM is secure, by the combiner construction above (SP 800-227 §4.6.2-style
argument, modeling HFSCX-256 as a random oracle — the same modeling assumption this
suite's other HFSCX-256-based reductions already use, e.g. Theorem 17). This gives the
intended "diversify away from a single PQC assumption family" property: a break of
Ring-LWR does not compromise sessions as long as syndrome decoding remains hard, and vice
versa. HPKE-Stern-KEM's own concrete security still tracks TODO #126's QC-MDPC parameters
(BIKE-derived $r=12323$, $w=142$, $t=134$ for 128-bit classical security) — the combiner
adds diversity of assumption, not additional margin on either individual component.

**Implementation status.** Implemented in all three CLI targets: Python
(`src/python/herradura_cli.py`, TODO #162) and, per TODO #167, Go (`herradura_cli.go`) and
C (`herradura_cli.c`/`herradura_codec.h`), with bit-for-bit identical serialization
across all three. Verified with `tests/cli/test_hybrid_kex.sh` (Python-only combiner
behavior, 6/6 passing) and `tests/cli/test_hybrid_kex_interop.sh` (full 3x3 cross-language
matrix — every Bob/Alice language pairing derives a byte-identical session key), with no
regressions in `test_vectors.sh`/`test_keygen.sh`/`test_stern_kem.sh`.

---

## 11.17 SP 800-227-Style Context Binding for Plain HKEX-RNL (TODO #165)

**Gap addressed.** TODO #161's SP 800-227 audit (§11.15, item 7) found that HKEX-RNL's
existing contributory KDF (`_rnl_contributory_kdf` = `HFSCX-256(K_raw \| n_A \| n_B)`,
used by every plain `kex --algo hkex-rnl` session) binds the raw shared secret to both
parties' per-session *nonces*, but not to the public *transcript* — the exchanged
polynomials $C_A$, $m_A$, $C_B$, and reconciliation hint. SP 800-227 §4.5–§4.6
recommends binding the KDF's `OtherInput` to the ciphertext/encapsulation-key material
as well as a domain separator.

**Construction.** A new opt-in `--kdf sp800227` mode (Python CLI, alongside the existing
`none`/`hfscx-256` choices):

$$K' = \mathrm{HFSCX\text{-}256\text{-}DS}\bigl(0x06,\ K \| C_A \| m_A \| C_B \| \mathrm{hint} \| \texttt{"HERRADURA-HKEX-RNL-SP800227-v1"}\bigr)$$

applied after the existing contributory KDF, using the same `HFSCX-256-DS` domain-tag
mechanism as TODO #162's hybrid combiner (§11.16) — tag `0x06`, distinct from the
hybrid combiner's `0x05`. Both parties can independently reconstruct the identical
$(C_A, m_A, C_B, \mathrm{hint})$ transcript before applying it: Bob has $C_A$/$m_A$ from
Alice's public key and computes $C_B$/hint himself; Alice has $C_B$/hint from Bob's
response and recomputes $C_A$ from her own private key via `_rnl_derive_C` (the same
technique used in §11.16's hybrid combiner).

**Design choice: opt-in, not a default-behavior change.** Rather than modifying
`_rnl_contributory_kdf` itself (which would silently break wire-compatibility with every
existing HKEX-RNL session and interop test), this is exposed as an explicit `--kdf`
choice both parties must agree to use — matching the CLI's existing pattern for optional
post-processing (`--kdf hfscx-256` already existed as an opt-in plain re-hash). `--kdf
sp800227` is rejected cleanly on `--algo hkex-gf`, where it isn't defined.

**Verification.** `tests/cli/test_rnl_sp800227_kdf.sh` (4/4 pass): Alice and Bob derive
the same session key when both opt into `--kdf sp800227` (verified via cross-party
encrypt/decrypt round-trips in both directions); mismatched `--kdf` flags between the
two parties produce genuinely different keys rather than silently agreeing (confirming
this isn't a no-op); and `--kdf sp800227` is rejected on `hkex-gf`. No regressions in
`test_vectors.sh`/`test_hybrid_kex.sh`.

**Scope.** Implemented in the Python CLI only, matching TODO #162's own Python-first
precedent (TODO #25). `herradura.h`'s `ba_rnl_kdf_seed`/`_RNL_KDF_DC` (used by HSKE-NL-A1/
AEAD and HPAKE, not plain HKEX-RNL's own session-key derivation) is a separate, lower-level
helper and was not in scope for this item — the actual target was `_rnl_contributory_kdf`
(C's copy lives in `herradura.h`; Python's and Go's live in their own CLI files,
`src/python/herradura_cli.py` and `src/go/cli/herradura_cli.go`, not the shared suite
files — the plain-`kex` CLI path, not a suite-internal primitive), all of which still use
the unmodified (nonce-only) contributory KDF as their default; `--kdf sp800227` exists in
Python only, tracked as a Go/C follow-up if this construction is adopted more broadly.
*Superseded: TODO #442 (v20.1.0) ported `--kdf sp800227` to the C, Go and Java CLIs,
byte-identical with Python; `tests/cli/test_rnl_sp800227_kdf.sh` is now a four-CLI matrix.*

**TODO #263 (v5.8.4): the same nonce-binding construction, missing from aPAKE in three
of four languages.** `hpake_login_demo`'s (and its Go/Java equivalents') inline ephemeral
HKEX-RNL exchange draws its own blinding polynomial the same way plain `kex --algo
hkex-rnl` does, and so faces the identical TODO #89 threat — a weak or backdoored RNG on
one side silently weakening the session. C's copy of `hpake_login_demo` already applied
the fix, reusing `rnl_contributory_kdf` to bind the ZKBoo auth message and the session key
to fresh `n_A`/`n_B` nonces before deriving either. Go's `HpakeLoginDemo`, Python's
`hpake_login_demo`, and Java's `Hpake.loginDemo` did not — all three authenticated and
derived the session key straight off the raw HKEX-RNL shared secret, silently reverting to
the pre-#89 exposure for this one code path. Found during a TODO #261 (four-language
parity) sweep, not a dedicated audit of this code. Ported: Go gained
`hpakeContributoryKdf` (mirroring C's construction); Python gained
`_hpake_contributory_kdf`; Java reused its existing `HerraduraNl.rnlContributoryKdf`
(already correct and used by its own plain-`kex` path). Does not change aPAKE's
SECURITY.md rating — Demo-only for two larger, independent reasons (§9.2.4's ~2^36.5 OPRF
key recovery; demo-grade ZKBoo rounds) — but closes a real four-language behavioral
divergence in a security-motivated construction. Guarded going forward by
`spec/check_language_parity.py`'s `hpake-contributory-kdf` entry.

---

## 11.18 Passphrase-Encrypted Private-Key PEM Export (TODO #166)

**Gap addressed.** TODO #161's SP 800-227 audit (§11.15, item 4) found that all three
CLIs wrote exported private-key PEM files in cleartext only, with no passphrase-based
encryption option — unlike OpenSSL's `-aes256`/PKCS#8-encrypted-key convention. SP
800-227 §3.2 requires private data at rest to be "secure against both leakage and
unauthorized modification."

**Construction.** `genpkey --algo X --passphrase PASS [--out priv.pem]` wraps the
*entire* generated cleartext PEM (any algorithm, unmodified) as opaque bytes inside a
new `HERRADURA ENCRYPTED PRIVATE KEY` envelope:

1. **Key derivation:** $K = \mathrm{PBKDF2}\text{-}\mathrm{HMAC}\text{-}\mathrm{HFSCX}\text{-}256(\mathrm{password}, \mathrm{salt}, \mathrm{iterations})$ — PBKDF2's standard iterated-PRF structure (RFC 8018), substituting this suite's own already-implemented `HMAC-HFSCX-256-DM` (§11.9.6) for HMAC-SHA256. Chosen over inventing a bespoke password-hashing scheme (the other option work item 1 considered) specifically *because* PBKDF2's construction is well-studied — only the underlying PRF is suite-native, keeping the suite free of external dependencies while avoiding an unreviewed novel KDF shape. An arbitrary-length password is first hashed to a fixed 32 bytes via plain `HFSCX-256` before use as the HMAC key, matching standard HMAC over-length-key handling.
2. **Encryption:** the resulting 256-bit $K$ encrypts the cleartext PEM's UTF-8 bytes using the already-implemented, already-tested `HSKE-NL-AEAD` construction (§11.3.1) — a fresh random nonce, key-committing authentication tag, verify-then-decrypt.
3. **Envelope:** `DER-SEQUENCE(salt, iterations, nonce, ciphertext, tag, plaintext_length)`, wrapped under the new PEM label.

**Fail-closed by construction.** The new label doesn't match any existing
`_PRIV_ALGOS` entry, so any code path that reads a private-key PEM and doesn't
explicitly handle `HERRADURA ENCRYPTED PRIVATE KEY` raises immediately — `_decode_privkey`
gives a specific, actionable error naming `pkey --decrypt` rather than misinterpreting
the encrypted bytes as key material or crashing obscurely. A wrong passphrase is
rejected by the AEAD tag check (`_decrypt_pem` raises `ValueError`, never returns
partial or garbage plaintext).

**Iteration count: demo default vs. production guidance.** NIST SP 800-132 recommends
$\geq 200{,}000$ PBKDF2 iterations as of 2026. A pure-Python `HMAC-HFSCX-256` call runs
at only $\approx 300$/sec, so 200,000 iterations would take roughly 10-12 minutes per
`genpkey`/`decrypt` invocation — impractical as a CLI default. Following this repo's
established demo-vs-production-parameter convention (Stern-F: 32 demo / 219 production
rounds; ZKP-NL: 4 demo / 219 production rounds), the Python CLI's default is
`--kdf-iterations 1000`, with a stderr warning when it is used, and the flag exposed so
a caller can opt into the SP 800-132 floor (or higher) at the cost of a multi-minute
wait. This is an explicit, documented tradeoff specific to the pure-Python reference
implementation, not a claim that 1000 iterations is adequate for production key
storage. The compiled C, Go and Java CLIs default to 20000 (about 1 s on an aarch64
SBC) since TODO #464; the count travels in the envelope, so any reader opens any
writer's file.

**Since this only recovers the byte-for-byte original PEM, it composes with everything
else.** `pkey --decrypt --in enc.pem --passphrase PASS --out plain.pem` recovers the
exact original cleartext PEM regardless of which algorithm it holds; the result can be
piped into any other existing subcommand (`kex`, `sign`, `enc`/`dec`, `pkey --pubout`,
etc.) completely unmodified — no other command needed passphrase-awareness wired in.

**Verification.** `tests/cli/test_encrypted_pem.sh` (7/7 pass): distinct PEM label,
clean rejection of direct (non-decrypted) use with an actionable error message,
correct-passphrase round-trip recovering the exact original label/content, the
recovered key working normally with `pkey --pubout`, wrong-passphrase rejection, a
larger-key (`hkex-rnl`) round-trip, and confirmation that omitting `--passphrase`
leaves the existing cleartext default entirely unchanged. No regressions in
`test_keygen.sh`.

**Scope.** Implemented in the Python CLI only, matching this session's established
Python-first precedent (TODO #25, #162, #165). The Go and C CLIs still only support
cleartext private-key export; porting this construction to them is future work if
adopted, not filed as a separate TODO given this item's own "Low" priority.

---

## 11.19 Carry-Degeneracy Pass over NL-FSCX v1/v2 Constructions (TODO #159)

TODO #159's second stress-testing pass covered the two targets its work item 1 named but
the first pass did not reach: HFSCX-256-DM's compression and NL-FSCX v2's CSP
construction.  Both NL-FSCX variants buy their non-linearity from exactly one place — the
carry chain of a modular addition; the FSCX map $M = I \oplus \mathrm{ROL} \oplus
\mathrm{ROR}$, the rotations and the XORs are all GF(2)-linear.  That suggests one
question to ask of each construction: **for which inputs does the addition stop producing
carries?**  Wherever the answer is a non-negligible set, the round function collapses to
an affine map.  Reproduced by
`SecurityProofsCode/nl_fscx_carry_degeneracy_2026.py`.

### 11.19.1 HFSCX-256-DM under an all-zero message block — clean, but load-bearing

With $B = 0$ the sum $A + 0$ produces no carries, so the Davies-Meyer inner function
degenerates to the GF(2)-linear map $L^{n/4}$ with

$$L = 1 + X + X^{n/4} + X^{n-1} \text{ over } \mathrm{GF}(2)[X]/(X^n + 1)$$

Its rank is exactly $n/2$ at every size tested — so at the deployed $n = 256$ the inner
"block cipher" crushes the 256-bit chaining value onto a $2^{128}$ subspace, a
$2^{128}$-to-1 compression:

| $n$ | 16 | 32 | 64 | 128 | 256 |
|---|---|---|---|---|---|
| rank $F(\cdot, 0)$ | 8 | 16 | 32 | 64 | 128 |
| rank $C_{\text{DM}}(\cdot, 0)$ | 16 | 32 | 64 | 128 | 256 |

Collision resistance survives only because the Davies-Meyer feed-forward makes the
compression $C_{\text{DM}}(s, 0) = L^{n/4}(s) \oplus s$, and **that** map is invertible.
Proof: over GF(2), $X^n + 1 = (X+1)^n$, so writing $Y = X + 1$ the quotient ring is local
with maximal ideal $(Y)$.  Expanding, $L = Y^2 u$ for a unit $u$; hence $L^{n/4} =
Y^{n/2} u^{n/4}$, and $L^{n/4} + 1$ has constant term $1$ — a unit in a local ring, and
therefore invertible.  The table above confirms full rank $n$ at every deployed size, and
a brute-force check at $n=16$ finds $|\text{image } F(\cdot,0)| = 256$ against
$|\text{image } C_{\text{DM}}(\cdot,0)| = 65536$.

§11.9.8 already credits Davies-Meyer with ruling out "a structural speed-up from the
non-bijectivity of $F_1$" in general terms.  This sharpens that to a concrete, verified
statement: for the all-zero block the underlying keyed map is not merely non-bijective but
*linear with a kernel of dimension $n/2$*, and the feed-forward is precisely what
prevents cheap zero-block collisions.  **No weakness — but the feed-forward is
load-bearing, and removing it would be catastrophic rather than merely unproven.**

*Superseded at 192 rounds (TODO #351, v11.0.0, SecurityProofs-10.md §11.75).* At 3n/4 = 192 > n/2 rounds the inner map is L^192 = 0, so C(s, 0) = s, the identity, and the bijection argument no longer protects anything: a zero block commuted with every block, so H(b ‖ 0^32) = H(0^32 ‖ b). That held from v10.0.0 to v10.0.4. HFSCX-256 is Matyas–Meyer–Oseas since v11.0.0.

### 11.19.2 NL-FSCX v2 — an affine weak-key class (TODO #168)

NL-FSCX v2's offset $\delta(K)$ enters as an additive **constant**:
$\pi_K(A) = (M(A \oplus K) + \delta(K)) \bmod 2^n$.  Addition of a constant $c$ is
GF(2)-affine for *every* input exactly when $c \in \{0, 2^{n-1}\}$ — for $c = 0$
trivially, and for $c = 2^{n-1}$ because the top carry is discarded mod $2^n$, making the
addition pure XOR.  Since $M$ is invertible at every power-of-two $n$, $M(A \oplus K)$ is
a bijection, giving the exact characterisation

$$\pi_K \text{ is GF(2)-affine} \iff \delta(K) \in \lbrace 0, 2^{n-1} \rbrace$$

verified exhaustively at $n = 8$ and $n = 16$.  (At $n = 12$ the characterisation differs
because $M$ is singular there, rank $10/12$ — but $n=12$ is outside the design regime;
every deployed size is a power of two.)

Such keys exist at the deployed size.  Since $\delta(K) = \mathrm{ROL}(K \lfloor (K+1)/2
\rfloor \bmod 2^n, n/4)$, any even $K = 2^j K'$ with $K'$ odd gives $K \lfloor (K+1)/2
\rfloor = 2^{2j-1} K'^2$, so $\delta(K) = 0$ whenever $2j - 1 \geq n$ — i.e. for **every
$K$ divisible by $2^{129}$** at $n = 256$, a class of $2^{127}$ keys.  Separately
$K = 2^{96}$ gives $\delta(K) = 2^{255}$.  For any such key HSKE-NL-A2 and HPKE-NL
degenerate to an affine map, recoverable in full from a handful of known plaintexts by
linear algebra alone — the script demonstrates this at $n = 16$, predicting 500/500
random inputs from $16$ basis images plus a constant.

**Severity.** The class density is about $2^{-129}$ at $n = 256$, so a uniformly random
256-bit key is not at risk and this is **not** a break of the deployed construction.  It
is a genuine weak-key class that matters if keys are ever structured, low-entropy, or
attacker-influenced, and costs one line to reject.

**Density scales with word size.**  The $\delta = 0$ class is every $K$ divisible by
$2^{\lceil (n+1)/2 \rceil}$, giving density $2^{-\lceil (n+2)/2 \rceil}$.  The second class,
$\delta = 2^{n-1}$, is non-empty exactly when $8 \mid n$ and is smaller but not always
negligible.  Exhaustive counts over the full key space at $n \leq 32$:

| $n$ | 16 | 20 | 24 | 28 | 32 | 256 |
|---|---|---|---|---|---|---|
| $\delta = 0$ keys | $128$ | $512$ | $2048$ | $8192$ | $32768$ | $2^{127}$ |
| $\delta = 2^{n-1}$ keys | $128$ | $0$ | $1024$ | $0$ | $8192$ | $\approx 2^{97}$ |
| total affine keys | $256$ | $512$ | $3072$ | $8192$ | $40960$ | $\approx 2^{127}$ |
| affine density | $2^{-8.0}$ | $2^{-11.0}$ | $2^{-12.4}$ | $2^{-15.0}$ | $2^{-16.7}$ | $\approx 2^{-129}$ |

At $n = 256$ the $\delta = 0$ class dominates ($2^{127}$ against $\approx 2^{97}$), so the
deployed density is $\approx 2^{-129}$ either way.  At small $n$ the two classes are
comparable and the total is what matters.

This matters for the assembly and Arduino targets, which implement NL-FSCX v2 and
HSKE-NL-A2 on **32-bit** operands: there the affine density is $2^{-16.7}$ — roughly 1 key
in $105{,}000$, far more reachable than the deployed 256-bit case.  Those targets are
explicitly demo-only (§11.8.4 records the same $N=32$ toy scoping for Stern-F), which is
why porting the guard was tracked separately as **TODO #169** rather than attempted blind
under TODO #168 — the development host had no ARM cross-toolchain to build or test it
against at the time.

**Resolved (TODO #168, v1.9.140).**  A `nl_v2_key_is_valid` predicate is now exported by
all three suites (Python, `herradura.h`, Go), following the repo's existing
`gf_pub_is_valid` precedent: the predicate is enforced at the **protocol** layer, not
inside the primitive.  That placement is deliberate — `nl_fscx_v2` is also invoked
internally by the FPE, tweakable wide-block, and duplex-sponge constructions with
hash-derived keys, and the suite's own non-linearity tests call it with degenerate
operands, so a primitive-level rejection would change a total function's contract across
three languages for a $2^{-129}$ event.  All three CLIs reject an affine key on
`enc`/`dec --algo hske-nla2` and on `dec --algo hpke-nl`; `enc --algo hpke-nl` instead
resamples its own ephemeral $r$, since that value is the sender's to choose and failing an
honest encryption would be the wrong behaviour.  Test `[45]` covers the class in all three
languages.

Note this is a strictly stronger statement than §11.8.5's existing $\delta$-injectivity
measurement, which records that $\delta$ collides but does not identify the $\delta = 0$
preimage as a class on which the construction's entire claimed non-linearity vanishes.

**Resolved (TODO #169, v1.9.144).**  The ARM cross-toolchain (`arm-linux-gnueabi-gcc`,
`qemu-arm`) was confirmed present on the development host, unblocking the port left open
above.  A `nl_v2_key_is_valid` predicate matching `herradura.h`'s semantics exactly
(returns invalid iff $\delta(K) \in \lbrace 0, 2^{31} \rbrace$ at $n = 32$) is now defined
in the 32-bit suites (since TODO #425 their cores, `src/arm/core.s`,
`src/i386/core.asm` and the Arduino `Herradura32` library), and duplicated in the
corresponding `tests/suite/herradura_tests.{s,asm,ino}` files, which have no shared
header to import it from. Since these targets have no CLI — the enforcement boundary used
by Python/C/Go — the predicate is a plain return-code function, uncalled from the
`nl_fscx_v2`/`nl_fscx_revolve_v2` hot path, consistent with the reference suites (which
likewise only invoke the guard from their CLI's `genpkey`, never from inside the
primitive). It is exercised by a new test `[18]` (`v2_weak_key_reject`) in all three test
harnesses, checking that $K = 2^{17}$ (which has $\delta = 0$ at $n = 32$, per the
$2^{\lceil (n+1)/2 \rceil}$ divisibility rule above) is rejected while an ordinary key is
accepted — verified passing under `qemu-arm`, `qemu-i386`, and `simavr` alongside the
existing tests `[1]`–`[17]`.


## 11.20 Exact Differential Trail Bounds for NL-FSCX v1/v2 (TODO #214)

Both NL-FSCX variants carry exactly one modular addition per round, which puts them
in the ARX family where exact tools replace sampling.  Coverage before this item
(`nl_fscx_rot_analysis.py`, `nl_fscx_rx_exact_search.py`,
`nl_fscx_rx_differential_2025.py`, `nl_fscx_prf_analysis.py`) was sampling and
small-width exhaustive search; this section reports proven bounds.  It is backed by
`SecurityProofsCode/nl_fscx_exact_trail_search.py`, which validates its xdp+ model
exhaustively before using it and pins its round functions against the deployed suite.

### 11.20.1 Both variants reduce to the same core

Writing `M` for the linear FSCX map, so that `fscx(A,B) = M(A xor B)`:

- **v1**: `Y = M(A xor B) xor ROL((A + B) mod 2^n, n/4)`.  A difference `alpha` in `A`
  with none in `B` contributes `M(alpha)` through the linear part exactly, and the
  addition contributes an xdp+ difference: `dY = M(alpha) xor ROL(delta, n/4)` where
  `delta` follows `xdp+(alpha, 0 -> .)`.
- **v2**: `Y = M(A xor B) + delta(B) mod 2^n`.  Since `delta(B)` depends only on the
  key it is a constant offset, and adding a constant to two values differing by
  `M(alpha)` gives `dY ~ xdp+(M(alpha), 0 -> .)`.

So the variants differ only in where `M` sits relative to the addition — v1 mixes
`M(alpha)` back in by XOR *after* it, v2 feeds `M(alpha)` *into* it.  Both are covered
by one model, verified at 6 000 random (difference, key, input) triples with zero
mismatches.

**A consequence worth stating separately:** in v2 the rotation `n/4` is applied to
`delta(B)`, a per-key constant, so it never enters the differential at all.  Rotation
tuning is a v1-only lever.  §11.20.3's table confirms this — every rotation amount
yields identical v2 trail weight.

### 11.20.2 Proven trail weights

Weight is minus the base-2 log of the trail probability.  The search asks "is there a
trail of weight at most `w`?" for increasing `w` rather than minimising directly, so
each UNSAT is a proven lower bound and a search that exhausts its budget still leaves
a usable statement.  Widths are powers of two, matching the deployed `n = 256`: `M` is
invertible exactly when `x^2 + x + 1` does not divide `x^n + 1`, which holds for every
power of two and fails at `n = 24` (measured rank 22), where v2 is not even a
bijection — the same trap TODO #215 hit at `n = 12`.

| rounds | v1 n=8 | v1 n=16 | v1 n=32 | v2 n=8 | v2 n=16 | v2 n=32 |
|---|---|---|---|---|---|---|
| 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| 2 | 2 | 3 | 3 | 2 | 2 | 2 |
| 3 | 4 | 6 | 6 | 4 | 4 | 4 |
| 4 | 6 | 12 | >= 10 | 7 | 7 | 7 |

**v2 is the differentially weaker variant, and its weight does not improve with
width.**  At four rounds v2 sits at weight 7 for every width tested while v1 reaches
12 at `n = 16`.  Structurally this follows from §11.20.1: v2 sets the next state
difference to the addition output directly, so a light trail persists, whereas v1's
XOR of `M(alpha)` forces additional diffusion each round.  This matters because v2 is
the variant deployed for HSKE-NL-A2 and HPKE-NL, chosen for bijectivity and a
closed-form inverse — properties orthogonal to differential strength.

The one-round weight of 0 in both variants is the familiar MSB-difference transition,
which passes an addition with probability 1.

### 11.20.3 The rotation amount

At `n = 16` over three rounds, v1 trail weight by rotation: 2 at rotation 1, 4 at 2,
**6 at 4 (the deployed n/4)**, 6 at 5, 6 at 6, 5 at 8, 2 at 15.  The deployed choice
sits at the optimum, tied with 5 and 6.  v2 gives weight 4 at every rotation, as
§11.20.1 predicts.

No parameter change is recommended.  The table is computed at one small width and
round count, the ordering is not guaranteed to survive to `n = 256`, and changing the
rotation would break the wire format for every stored ciphertext and signature.

### 11.20.4 The bounds are key-averaged, and NL-FSCX has no key schedule

This is the finding that most limits everything above.

xdp+ averages over *both* operands of the addition.  Standard ARX trail analysis then
multiplies per-round probabilities, justified by the Markov-cipher assumption of
independent, uniformly random round keys.  NL-FSCX has no key schedule at all:
`nl_fscx_revolve_v1(A, B, steps)` and its v2 counterpart hold the same `B` constant in
every round, so the hypothesis licensing that multiplication does not hold.

Measured at `n = 8` over all 256 keys and 24 input differences each, comparing true
fixed-key differential probability against key-averaged xdp+: the median key has some
differential running **32x** its xdp+ value (max 128x), and **all 256 of 256 keys**
have some differential at least 8x above it.  A large gap for a single addition is
ordinary and is precisely why the Markov assumption exists.  What is not ordinary is
that the same `B` is reused in all 64 deployed rounds, so per-round deviations
correlate rather than averaging out across a schedule.

The weights in §11.20.2 are therefore a key-averaged design-comparison quantity — the
standard currency of ARX trail analysis, and the right basis for the rotation table
and the v1-vs-v2 comparison.  They are **not** a per-key security guarantee, and no
additional solver time would make them one.

### 11.20.5 Cross-checks and scope

The carry-degenerate key class of §11.19.2 appears in the trail model exactly as
predicted: for keys with `delta(B)` in `{0, 2^(n-1)}` the addition cannot generate a
crossing carry, every differential becomes deterministic, and the round contributes
zero weight.  All sampled affine-class keys at `n = 8` and `n = 16` are
difference-transparent.  `nl_v2_key_is_valid` already rejects them.

> **Corrected in v5.0.2 (TODO #253).**  This paragraph originally concluded "so this is
> a cross-check that passes rather than a new finding."  That conclusion does not
> follow.  The affine keys are a *proper subset* of the keys admitting a zero-weight
> trail: the full class is `tz(delta(B)) >= 4`, at every width including `n = 256`, and
> everything strictly between the two endpoints `nl_v2_key_is_valid` rejects is
> accepted by it.  See §11.28.3.  The class is quantitatively harmless at the deployed
> width (§11.28.4), but it was not a passing cross-check.

What this section does **not** establish:

- **No bound at `n = 256`.**  The search does not scale there.  Projecting the measured
  slopes (v1 about 2.2 bits per round, v2 about 1.9) would put 64 deployed rounds near
  `2^-141` and `2^-119` respectively, but the slopes are read off widths 8-32, each
  width closed at a different round count, and per-round weight is not constant in the
  round index — v1 at `n = 16` jumps from 6 at three rounds to 12 at four.  This is an
  order-of-magnitude indication, not a bound.
- **No per-key guarantee**, for the reason in §11.20.4.
- **The Walsh-spectrum sub-item of TODO #214 is not attempted.**  As written it asks to
  resolve a bias of `2^-16` by sampling, which needs roughly `2^32` evaluations per
  functional.  The tractable substitute is an exact Walsh-Hadamard transform at small
  width rather than sampling at 256, and that deserves its own item.

Recommended follow-ups: a MILP formulation with better scaling toward `n = 256`, and a
fixed-key differential treatment, which for a construction with no key schedule is the
open question this analysis surfaces rather than settles.

---

## 11.21 Seed-Masked FSCX Revolve (MFSCX) as a Key Exchange — a Negative Result (TODO #224)

Every HKEX variant shipped so far draws its hardness from `GF(2^n)*` discrete log
(HKEX-GF) or Ring-LWR (HKEX-RNL).  TODO #224 asked whether a third construction could
lean on symmetric/hash-style hardness instead, using FSCX itself as the mixing
function: add a per-step, seed-derived injection to the revolve loop and hope the
resulting map is no longer the affine object that `hkex_classical_break.py` breaks.

The proposed primitive, with `M = I xor ROL xor ROR` as today:

```
MFSCX_REVOLVE(A, B, i; S):
    for j = 0 .. i-1:
        A <- FSCX(A, B) xor u_j,      u_j = S_j and mask_j
```

in two regimes — *static* (`mask_j` published, identical every session) and *dynamic*
(`mask_j` derived from the seed or from the running state `A`).

It does not work, in either regime, and the reason is not a parameter choice.  This
section records why, and what survives.  It is backed by
`SecurityProofsCode/mfscx_kex_analysis.py`.

### 11.21.1 A static mask only moves the constant term

Measured at `n = 32/64/128/256` over 400 random triples each, with zero mismatches:

$$\text{MFSCX-REVOLVE}(A, B, i; S) = M^i \cdot A \oplus T_i \cdot B \oplus \sigma_i(S)$$

where `T_i = M . S_i` is the *unchanged* classical key map of §1.3.1 and

$$\sigma_i(S) = \bigoplus_{j < i} M^{i-1-j} \cdot u_j$$

is a constant in `(A, B)`.  Nothing in the linear part changed.  A static injection is
an affine translation, and affine translations are exactly what the FSCX constructions
already tolerate.

### 11.21.2 The classical break generalises verbatim

Running the honest two-party exchange with both parties using the published schedule,
the cancellation identity `M . S_n = 0` still removes `B`, `A_2` and `B_2`, and Eve's
recovery picks up one extra public constant:

$$sk = S_{r+1} \cdot (C \oplus C_2) \oplus \kappa(S), \qquad \kappa(S) = \sigma_r(S') \oplus M^r \cdot \sigma_i(S)$$

Over 10 000 sessions across the four widths: agreement 10 000/10 000, Eve's recovery
10 000/10 000, at the same `O(n^2)` cost as the unmasked break.  `kappa` is public by
definition of the static regime, and even if it were not, *both parties add the same
`kappa`*, so it never enters the `C xor C2` relation that determines the session key.
The static branch is closed.

Making the P-box seed secret-but-shared does not rescue it either: the residue
`sk xor S_{r+1}.(C xor C2)` took exactly one value across 2 000 sessions, so one known
session key recovers `kappa` for all future ones.  A construction that needs a
pre-shared secret is HSKE, not a key exchange.

### 11.21.3 The mask does not repair the co-rank leak

Because the injection contributes no columns to the key map, the TODO #210 co-rank
table carries over unchanged — 30, 62 and 126 lost dimensions at `n = 64`, `128` and
`256`, in both the encrypt and decrypt directions.  This is a second, independent
reason to reject the static branch.

One positive result does fall out.  The map from a *secret* subkey schedule
`(u_0, ..., u_{i-1})` to `sigma_i` is surjective: `m(1) = 1`, so `M` is a unit in
`GF(2)[X]/(X^n+1)` and every `M^{i-1-j}` is invertible (measured: `min_k rank(M^k) = n`
for all `k < i`, at all three widths).  A secret per-step injection therefore *does*
close the 126-dimensional plaintext leak §1.3.1 found in HSKE and HPKE.  That is a
statement about the pre-shared-key setting — TODO #224's option 1 — not about key
agreement.

### 11.21.4 A dynamic mask destroys agreement

With `mask_j` following the running state, the two parties inject different subkeys
from step 0 onwards.  Over 2 000 trials per width, `sk_A = sk_B` in 0 cases, and the
two derived values differ by `n/2` bits on average — the rate two unrelated values
would show.  The homomorphism that made `C_A xor C_B` a shared quantity at all is gone
along with the affinity.

### 11.21.5 The middle ground does not exist

`hkex_nonce_impossibility.py` proves that no *nonce* rescues HKEX.  The same algebra
covers an entire injection schedule, because the injections reach the session key
through a single accumulator:

$$sk_A = M^r \cdot (C \oplus C_2) \oplus S_r \cdot N \oplus L_A, \qquad L_A = \bigoplus_{j < r} M^{r-1-j} \cdot u_{A,j}$$

and symmetrically for Bob.  Correctness for all independently drawn key pairs forces
`L_A = L_B`, and a value that is equal across two independent private inputs can depend
only on what is common to them — the wire values `C` and `C2`.  Hence `L = h(C, C2)`,
and the session key is once again a function of the transcript alone.

The seed may enter `u_j` through any non-linear map whatsoever; the argument never
differentiates it.  What matters is only whether `u_j` depends on per-party private
data.  Both halves of the dichotomy are exhibited at `n = 128`:

| schedule | agreement | `sk` equals the classical public formula |
|---|---|---|
| private `u_0`, with cancelling partner `u_1 = M . u_0` | 1000/1000 | 1000/1000 |
| private `u_0`, no cancelling partner | 0/1000 | — |

So an injection schedule is either invisible to the session key or fatal to agreement.
"Non-linear in the seed while remaining commutative in the two parties' contributions",
the middle ground TODO #224 asked about, does not name a third case: commutativity here
*is* the requirement that the private part cancel, and a part that cancels contributes
nothing.

For completeness, the seed-derived schedule was also checked for orbit collapse, since
a mask that lands in a short cycle silently degenerates to a static one.  It does not
collapse — iterating NL-FSCX v1 gives mean cycle lengths of 146, 640 and 2264 at
`n = 16`, `20` and `24` against a random-function expectation of 160, 642 and 2567.
Orbit collapse is not what kills the dynamic branch; §11.21.4 and this subsection are.

### 11.21.6 The hash-only ceiling, tabulated

Impagliazzo-Rudich caps black-box key agreement relative to a random oracle at Merkle's
quadratic gap, so "hash-based key exchange" is not a free substitution for a trapdoor —
hash-based *signatures* work (HPKS-WOTS-F, HPKS-XMSS-F) because signing needs no
trapdoor.  Honest work to reach a `2^128` adversary bound, at 32 bytes of puzzle:

| setting | gap | honest oracle calls | wire bytes |
|---|---|---|---|
| classical honest, classical Eve | `N^2` | `2^64` | `2^69` |
| classical honest, quantum Eve | `N^(13/12)` | `2^118` | `2^123` |
| quantum honest, quantum Eve | `N^(3/2)` | `2^85` | `2^90` |

The quadratic row is a ceiling, not merely the best known construction; plain Merkle
falls to `N` against a Grover-equipped Eve, and the two quantum rows are the
Brassard-Hoyer-Kalach-Kaplan-Laplante-Salvail constructions.  `2^64` 32-byte puzzles is
roughly `5.9 x 10^8` TB per handshake.  The middle exponent has been nudged upward since
2011 and may move again; nothing between 1 and 2 changes the conclusion.

### 11.21.7 What survives

| branch | verdict |
|---|---|
| static P-box | closed — affine, break generalises (§11.21.2), co-rank unchanged (§11.21.3) |
| secret shared P-box | not a key exchange — `kappa` recovered from one known session key |
| dynamic P-box | closed — agreement destroyed (§11.21.4), and §11.21.5 leaves no alternative schedule |
| hash-only (Merkle) | provable and unshippable (§11.21.6) |
| MFSCX as PRF/KDF inside a structured KEM | alive, and the only one |

The surviving branch is the one that never needed a trapdoor: MFSCX as a KDF, ratchet,
or error-sampler over an already-shared secret, or as the symmetric layer inside the
QC-MDPC or Ring-LWR path, where hardness comes from the code or lattice and MFSCX only
has to mix.  §11.21.3's surjectivity result is the useful piece there.

TODO #224's success criterion was "either a construction with a written hardness
assumption that is not restatable as *FSCX is affine*, or a clear negative result
saying why seed-masked FSCX cannot give key agreement".  This is the second.  No
`--algo` tag, PEM boundary label, or `spec/` entry follows from it.

---

## 11.22 Every Step Function That Admits HKEX Agreement Is Broken (TODO #230)

TODO #224 closed the seed-masked revolve; TODO #230 asked whether the same result
extends to a substitution layer.  It does — but not by extension.  #224's
impossibility theorem quantifies over *additive* injections, values `u_j` that enter
the step by XOR and reach the session key only through the accumulator
`L = xor_j M^(r-1-j).u_j`.  That linear factoring is the whole engine of the proof,
and an S-box does not factor out of the iteration at all, so #224 is **silent** on the
S-box rather than dispositive.  Measured: the class #224 covers is exactly the set of
step functions with `G(A,B) xor G(A',B)` independent of `B`, which every additive
injection satisfies on 100% of random triples and a nibblewise S-box fails on 100%.

What closes the S-box case is a stronger statement that needs no linearity, no
affineness, and no assumption about the step function whatsoever.  It is backed by
`SecurityProofsCode/sbox_kex_extension.py`.

### 11.22.1 The characterization theorem

Let the public phase iterate `F_B` and the derivation phase iterate `G_B` — both
public — with `i + r = n`.  HKEX-style agreement is the identity

$$G_B^r\bigl(F_{B_2}^i(A_2)\bigr) \oplus A = G_{B_2}^r\bigl(F_B^i(A)\bigr) \oplus A_2$$

required for all `A, B, A_2, B_2`.

**Theorem.** Agreement holds **if and only if** for every pair the composite
`G_B^r . F_B2^i` is the translation `x -> x xor d(B,B2)`.

*Proof.* Fix `(B, B2)` and write `P(A2)`, `Q(A)` for the two composites.  The identity
says `P(A2) xor A2 = Q(A) xor A` for all `A, A2`.  The left side depends only on `A2`
and the right only on `A`, so both equal a constant `d(B,B2)`; exchanging the parties'
roles gives `d(B,B2) = d(B2,B)` for free. □

Four more lines extract the structure.  Fix any `B0` and set `Psi = (G_B0^r)^{-1}`.
The theorem at `B = B0` gives `F_B2^i(x) = Psi(x xor e(B2))` with `e(B2) = d(B0,B2)`.
Substituting that back into the general case gives `G_B^r(y) = Psi^{-1}(y) xor g(B)`
with `e(B2) xor d(B,B2) = g(B)` independent of `B2`, and symmetry of `d` then forces
`g(B) = e(B) xor c` for a single constant `c`.  Hence `Psi^{-1}(C) = A xor e(B)` and
`Psi^{-1}(C2) = A2 xor e(B2)`, so

$$sk = G_B^r(C_2) \oplus A = A \oplus A_2 \oplus e(B) \oplus e(B_2) \oplus c = \Psi^{-1}(C) \oplus \Psi^{-1}(C_2) \oplus c$$

**Corollary (universal attack).** For any construction of this shape,

$$sk = G_{B_0}^r(C) \oplus G_{B_0}^r(C_2) \oplus c, \qquad c = G_{B_0}^r\bigl(F_{B_0}^i(0)\bigr)$$

for an eavesdropper's arbitrary choice of `B0`.  Cost: `2r + i` applications of the
public step function, no private value and no algebraic structure required.

The content of the theorem is that agreement forces the entire key-dependence of the
`i`-fold iterate into an input XOR translation — the family `{F_B^i}` lies in a single
coset of the translation group.  That is the precise sense in which any such
construction is a disguised XOR homomorphism, and it is why the hardness assumption is
always vacuous.

Verified at `n = 32/64/128/256`, 300 sessions each: agreement 300/300, the composite is
a translation 50/50, the universal attack recovers `sk` 300/300, and its output equals
`hkex_classical_break.py`'s `S_(r+1).(C xor C2)` 300/300 — while never evaluating `M`
as a linear map.  §1.3.1, `hkex_nonce_impossibility.py` and §11.21 are all special
cases: `Psi^{-1} = M^r`, the nonce as a public step parameter, and the additive
injection respectively.

### 11.22.2 A linear S-box: not a new construction, but a better co-rank

With `L` linear the step becomes `(L.M).(A xor B)`, i.e. FSCX with `M` replaced by
`M' = L.M`.  Writing `Y = M' + I`, the agreement conditions `M'^n = I` and
`M'.S'_n = 0` are together equivalent to `Y^(n-1) = 0`, and for `i` a power of two the
binomial sum collapses by Lucas' theorem to `S'_i = Y^(i-1)`, giving

$$\text{co-rank}(T_i) = \dim \ker Y^{2^{v_2(i)} - 1}$$

This recovers §1.3.1's `2(2^{v_2(i)} - 1)` as the special case `v(M+I) = 2`.  **The
factor 2 in TODO #210's closed form is exactly the valuation of `M+I`** — a property
of this particular `M`, not of the construction — and a different linear box removes
it.  Measured at `n = 256`, `i = 64`:

| Jordan type of `Y` | agreement | co-rank `T_i` | co-rank `T_r` |
|---|---|---|---|
| single block `(n)` | **no** | 63 | 63 |
| `(n-1, 1)` | yes | **64** | 64 |
| `(n-2, 2)` | yes | 65 | 65 |
| `(n/2, n/2)` | yes | 126 | 126 |
| classical `M` | yes | 126 | 126 |

The first two rows must be read together.  A regular nilpotent `Y` reaches co-rank 63,
but there `Y^(n-1) != 0`, so it **fails agreement**: the unconstrained optimum is
unreachable by any protocol.  The constrained optimum is Jordan type `(n-1, 1)` at
exactly 64, and since `dim ker Y^(i-1) = sum_j min(lambda_j, i-1)` is minimized by the
fewest and largest blocks, 64 is a floor rather than the best found by search.

So a linear box takes the plaintext leak from **126 to 64 of 256** — a real
improvement, and still never 0, because `Y` is nilpotent and `Y^(i-1)` is therefore
singular for every even `i`.  No linear box repairs the leak; none makes the exchange
secure either, since §11.22.1 applies verbatim (agreement 100/100, attack 100/100 at
the `(n-1,1)` box).  This is a finding about HSKE and HPKE, not a licence to change
them.

### 11.22.3 Non-linear S-boxes: unrelated, not noisy

An affine box is the linear case plus §11.21's `kappa`, which both parties add
identically — agreement and the attack are unchanged for a zero, random or all-ones
constant.

For genuinely non-linear boxes, the measurement that matters is not the pass/fail rate
but the *distance distribution*.  A pass/fail count cannot tell a dead construction
from a noisy one: HKEX-RNL also fails exact agreement and is rescued by Peikert
reconciliation (§11.4.2), which needs a small Hamming distance to work with.

| box (applied nibblewise) | agreement, `n = 64` | mean HW | agreement, `n = 128` | mean HW |
|---|---|---|---|---|
| identity (linear) | 300/300 | 0.0 | 300/300 | 0.0 |
| 1 transposition | 0/300 | 32.3 | 0/300 | 64.3 |
| 2 transpositions | 0/300 | 31.5 | 0/300 | 64.5 |
| 4 transpositions | 0/300 | 32.1 | 0/300 | 64.1 |
| PRESENT 4-bit S-box | 0/300 | 32.1 | 0/300 | 63.8 |

A *single transposition* inside one 4-bit box — the smallest departure from linearity
that exists — already saturates the `n/2` random-function baseline and is
indistinguishable from a real S-box.  The two derived values are unrelated, not noisy,
so there is nothing for reconciliation to reconcile.  The one branch that could have
survived this item is measured shut rather than assumed shut.  A `B`-keyed box, which
additionally destroys the shared-box symmetry, behaves the same way.

### 11.22.4 The conjecture was wrong, and the theorem does not need it

TODO #230 conjectured that an agreeing step function must be affine over an abelian
group.  It is **false**.  For the family `G(A,B) = S(A xor B)` with `i = 1`, the
characterization collapses to the single equation `(S.tau_B)^n = tau_c` with one `c`
for every `B`, verified exhaustively to be equivalent to full agreement — which makes
the sweep cheap enough to be genuinely exhaustive:

- all permutations at `n = 2` (24) and `n = 3` (40 320) — `n = 3` admits nothing at
  all, affine included, so it is a degenerate width rather than evidence;
- all 322 560 affine permutations at `n = 4`, of which 25 216 agree;
- all 3 025 920 boxes one transposition away from an agreeing affine box at `n = 4`.

That last family yields **15 360 distinct non-affine permutations that admit full
agreement**, confirmed over all 65 536 tuples for a 40-box sample.  The smallest is the
identity with `0` and `1` swapped.  A sample of 200 000 uniform random permutations at
`n = 4` yields none, so the agreeing set is sparse — but it is not contained in the
affine boxes.

The universal attack wins on every one of them.  Affineness was simply the wrong
invariant; the translation-coset condition is the right one, these boxes satisfy it,
and that is what the theorem is stated in terms of.  The conjecture turning out false
costs the item nothing, which is the point of not having built the argument on it.

### 11.22.5 Scope

All four sub-cases the item named are closed, and closed by one theorem rather than
four measurements.  What the theorem does *not* say: it constrains constructions of the
HKEX template — two parties, one round each, agreement by exact equality.  It says
nothing about multi-round protocols, about constructions whose agreement is approximate
by design (HKEX-RNL, where reconciliation is part of the specification, not a rescue),
or about hardness that lives outside the step function (the lattice and code paths).
Those remain exactly as analysed elsewhere in this document.

No `--algo` tag, PEM boundary label or `spec/` entry follows from this item.
§11.22.2's co-rank result is a finding about HSKE/HPKE and would need its own item,
with wire-format and `MIGRATING.md` analysis, before anything shipped.

---

## 11.23 The Co-Rank Improvement Is Real and Should Not Be Shipped (TODO #232)

§11.22.2 left a loose end: a linear box takes TODO #210's plaintext leak from 126 to
64 of 256, and 64 is a proved floor.  TODO #232 asks whether the suite should act on
it.  It should not, and the reasons are worth recording, because two of them are
positive results in their own right.  Backed by
`SecurityProofsCode/corank_linear_box_decision.py`.

### 11.23.1 The classical `M` is optimal among rotation-based steps

FSCX is built from rotations, so the natural replacement space is the circulants —
polynomials in the rotation `X` over `GF(2)[X]/(X^n + 1)`.  With `n` a power of two
that ring is local with maximal ideal `(Y)`, `Y = X + 1`, so every nilpotent is `Y^v`
times a unit and `dim ker Y^m = min(n, v.m)`.  Agreement needs `Y^(n-1) = 0`, hence
`v.(n-1) >= n`, hence `v >= 2`; and then

`co-rank(T_i) = min(n, v.(i-1)) >= 2(i-1)`

The bound is met exactly at `v = 2`, which is `v(M + I)` for the classical `M`.
Exhaustively over every circulant at `n = 8` (64 admit agreement) and `n = 16` (16 384
admit agreement), the best co-rank found is 2 and 6 — equal to the classical `M`'s, and
equal to the predicted `2(i-1)`.

So **TODO #210's 126 is simultaneously a defect and a floor**: it is the best any
rotation-based step admitting HKEX agreement can do.  §11.22.2's improvement is not a
matter of choosing better shift amounts; it requires leaving the rotation class, which
means the "Full Surroundings" construction the suite is named for stops being what is
implemented.

### 11.23.2 The cheap realisation is worse than what it replaces

§11.22.2 measured a Jordan *type*, not a shipped matrix.  In the standard bit basis
that type is a broken non-cyclic shift, `Y(x) = (x >> 1) & ~(1 << (n-2))` and
`M'(x) = x ^ Y(x)` — three word-ops against FSCX's five.  It satisfies `M'^n = I` and
`Y^(n-1) = 0`, and its co-rank is 64 as advertised.  The expected cost objection does
not materialise; it is *cheaper* than what ships.

The objection is that co-rank counts leaked dimensions and says nothing about how
concentrated the leak is.  Splitting the kernel by functional weight at `n = 256`,
`i = 64`:

| step function | co-rank | raw plaintext bits | min weight found |
|---|---|---|---|
| classical `M` (circulant) | 126 | **0** | 4 |
| Jordan `(n-1, 1)`, bit basis | 64 | **64** | 1 |
| Jordan `(n-1, 1)`, conjugated | 64 | 0 | 75 |

The `(n-1, 1)` box makes 64 ciphertext bits key-independent, and every one of them is a
plaintext bit verbatim: `E[192] = P[192]` through `E[255] = P[255]`.  A quarter of the
plaintext is transmitted in the clear.  The classical `M` leaks 126 dimensions and zero
raw bits — all of its leaked functionals are spread XORs.  **Co-rank is the wrong
figure of merit on its own.**

### 11.23.3 The sound realisation costs cross-target parity

Raw-bit exposure is basis-dependent and co-rank is not, so conjugating by a random
invertible `S` keeps the Jordan type, keeps co-rank 64, and scatters the leak — third
row above, minimum weight 75 against the classical 4.  That box is genuinely better on
both security axes.  It is also dense: ~`n/2` ones per column against 3 for `M`, so a
step costs ~`n` XOR-and-mask operations instead of five rotate/XOR ops, and the matrix
itself is 8 KB at `n = 256`.  The Arduino/AVR target already overflowed SRAM once
(TODO #155) and would not fit it, so the suite would lose the property that every
protocol runs on all six language/architecture targets.

### 11.23.4 It is dominated, and it cannot change a rating

Three routes reach the same leak, and the box is last on every axis:

| route | co-rank | cost | source |
|---|---|---|---|
| odd `i` (65 / 191) | **0** — `T_i` invertible | one parameter | §11.9 companion, TODO #211 |
| secret per-step injection | **0** — `sigma_i` surjective | a subkey schedule | §11.21.3, TODO #224 |
| linear box, cheap | 64, plus 64 raw bits | 3 word-ops | §11.23.2 |
| linear box, conjugated | 64 | ~128x, 8 KB, no AVR | §11.23.3 |

It is also the only route that does not reach 0, and the only one costing a wire-format
break — in fact two, since HPKS's Schnorr challenge `e = fscx_revolve(R, msg, i)` lives
in a subspace of dimension `rank(T_i)`, which the box moves from 130 to 192.  That is a
real gain and a separate MAJOR bump from the HSKE/HPKE one.

And no option touches the affine two-time break.  For any linear `M'` whatsoever, two
messages under one key give `E1 ^ E2 = M'^i.(P1 ^ P2)` — measured 200/200 for both the
classical `M` and the `(n-1, 1)` box, recovered with no key at all.  The fix for
multi-use is the NL quartet, which already ships.  Finally, `SECURITY.md` already rates
HSKE (key-only) "Not suitable for production" and HPKE "Demo-only", each disqualified
by something the co-rank does not reach: a single known-plaintext pair recovers the
HSKE keystream, and HPKE falls to the ~2^36.5 Pohlig-Hellman recovery of §9.2.4.  A
MAJOR break moving 126 to 64 buys no rating change.

### 11.23.5 What the leak actually looks like

One finding here is independent of the decision and applies to what ships today.  "126
dimensions" understates TODO #210: the lightest functional in the kernel has weight 4,

`E[0] ^ E[2] ^ E[128] ^ E[130]  ==  P[0] ^ P[2] ^ P[128] ^ P[130]`

under every key, on the same bit positions on both sides.  Verified 300/300 against the
shipped `fscx_revolve` with a fresh random key each time — four ciphertext bits give
four plaintext bits' parity, with no key and no known plaintext.  `SECURITY.md`'s HSKE
and HPKE rows cite the dimension count; this is the concrete form of it.

### 11.23.6 Verdict

Deprecate.  Document the result, ship nothing, and keep two things from the
investigation: §11.23.1's circulant floor, which reframes #210's 126 as the best an
FSCX-shaped primitive can achieve, and §11.23.5's weight-4 functional, which is the
usable statement of the leak.

---

### 11.24 `rand`, `fpe` and `twk` — the unclassified CLI surface (TODO #241)

Three subcommands ship in the C, Go and Python CLIs and reach no protocol entry in `spec/`, no `SECURITY.md` row, and no section here: `rand` (HDRBG byte generator, TODO #96), `fpe` (TODO #78.A) and `twk` (TODO #78.B).  TODO #238 Part C recorded them in `spec/`'s `unfiled_cli_surface` so the gap was at least enumerable; this section is the analysis that lets them be filed.  Backed by `SecurityProofsCode/rand_fpe_twk_analysis.py`, which fails rather than prints if any finding below stops reproducing.  (Written with code spans rather than math spans throughout, as §11.8.7 is, for the reason given there.)

Two of TODO #241's own premises did not survive contact with the code.  Both are recorded rather than worked around, because each one changes what the item costs.

**§11.24.1 `fpe` and `twk` are the same function.**  #241 states the three "have no such parent" — no existing analysis whose verdict could be propagated.  For `rand` that holds.  For the other two it does not: each is the other's parent, and both are HSKE-NL-A2's.

Both derive a 256-bit subkey and hand it to the same permutation at the same step count:

| | subkey derivation | permutation |
|---|---|---|
| `fpe` | `B = HFSCX-256(key ‖ ctx)` | `nl_fscx_revolve_v2(P, B, I_VALUE)` |
| `twk` | `B = HFSCX-256(key ‖ sector_be64 ‖ bidx_be32)` | `nl_fscx_revolve_v2(P, B, I_VALUE)` |

Neither derivation carries a domain-separation tag.  So whenever `twk`'s `sector_be64 ‖ bidx_be32` equals `fpe`'s `ctx` — twelve bytes, the natural size, every byte of which can be printable ASCII — the subkeys are equal and the two subcommands compute the identical function.  Reproduced at the CLI in all three implementations that ship these subcommands, against one `HERRADURA SESSION KEY` PEM:

```
$CLI fpe --context '0123456789:;'                          --encrypt --in pt --out a
$CLI twk --sector 3472611983179986487 --bidx 943274555     --encrypt --in pt --out b
cmp a b                                        # identical, in C, Go and Python
$CLI twk --sector 3472611983179986487 --bidx 943274555 --decrypt --in a  # recovers pt
```

All three agreed byte-for-byte on the colliding value, which made this a property of the construction rather than a bug in one port.  Two separately-advertised primitives, reachable under one key, were therefore not independent: either subcommand decrypted the other's output.  A caller who believes they are using distinct primitives for distinct purposes — the only reason to ship both — did not get that.  The suite already had the machinery to prevent it: `hfscx_256_ds` (TODO #93) and `hmac_hfscx_256` both exist, and neither was used here.

**Fixed in v4.0.0 (TODO #242).**  Each primitive now derives its subkey as `HFSCX-256-DS(tag, len(key)_be8 ‖ key ‖ tweak)`, with tag `0x20` for `fpe` and `0x21` for `twk`.  `tests/cli/test_fpe_twk.sh` holds the CLI-level regression across all three implementations — including that `twk --decrypt` no longer undoes `fpe --encrypt` on exactly the input above — and test `[46]` in the C, Go and Python harnesses holds the library-level one.  Wire-format breaking; see `MIGRATING.md` §8.

**§11.24.2 `fpe` is not format-preserving encryption.**  As the term is used in SP 800-38G (FF1, FF3-1), FPE is a cipher on an arbitrary domain: given a radix and a length it maps a radix-`radix` string of length `n` to another of the same radix and length, so that a 16-digit card number encrypts to a 16-digit card number and ciphertext survives format validation.

The shipped `fpe` has no radix parameter, no length parameter and no domain.  It maps 32 bytes to 32 bytes — the block width of the underlying permutation, which every block cipher preserves and none calls FPE.  The CLI makes the mismatch concrete rather than terminological: input shorter than 32 bytes is zero-padded and output is always 32 raw bytes, so a 16-digit input returns 32 bytes of binary.  Nothing in the help text (`Format-preserving encrypt/decrypt a 256-bit block`) corrects the expectation the name sets.

This is a naming defect rather than a break of the permutation, but a classification that omitted it would be classifying something other than what users reach for.

**§11.24.3 The tweak derivation.**  Three problems sit in the one line `HFSCX-256(key ‖ tweak)`.  The first is §11.24.1.  The second is that the concatenation boundary was unencoded, so `fpe(P, key=AB, ctx=C)` and `fpe(P, key=A, ctx=BC)` collided — and the CLI takes key width from the session-key PEM, so key length was never fixed by the interface either.  The correct pattern was already in use two hundred lines away: `drbg_seed` length-prefixes its entropy, and TODO #235's KEM work length-prefixes for exactly this reason.  v4.0.0 adopts it: an 8-byte big-endian key length now precedes the key.

The third points the other way and is worth stating in the same breath.  Neither subcommand calls `nl_v2_key_is_valid` on the derived subkey, which `SECURITY.md`'s HSKE-NL-A2 row says "all three CLIs reject it via" — true for A2, not true here.  But because `B` is a hash output rather than user-supplied, the degenerate class (about `2^-129` of the space) is unreachable by chance and cannot be steered without the key.  Deriving `B` is what makes it unreachable, so on this specific axis `fpe`/`twk` are in a *better* position than the A2 they inherit from.  It was a missing defence-in-depth check, not a live break.  v4.0.0 adds it anyway, as a rejection loop that rehashes until the subkey is non-degenerate — a backstop rather than a fix.

**§11.24.4 The round count is where the inheritance stops.**  `fpe` and `twk` are HSKE-NL-A2 with a derived rather than a supplied subkey — same permutation, same primitive, same width.  The step count is not the same:

| | steps |
|---|---|
| HSKE-NL-A2 | `R_VALUE = 3n/4 = 192` |
| `fpe` / `twk` | `I_VALUE = n/4 = 64` |

A factor of three, and the reason the classification cannot be inherited: `SECURITY.md` rates HSKE-NL-A2 "Production-track (conjectured)", and whatever confidence that carries is a statement about 192 rounds.  TODO #214 (`nl_fscx_exact_trail_search.py`) is the relevant measurement — an exact Lipmaa-Moriai `xdp+` model of one v2 round, searched for optimal differential trails with an SMT backend.  Its §4, for v2 at the deployed rotation: mean slope `1.87` bits of trail weight per round, `137` rounds to reach `2^-256`, and 64 rounds reaching `2^-119`.

So A2's 192 rounds clear the 137-round bar and `fpe`/`twk`'s 64 do not.  Two caveats, both #214's own and both load-bearing: that projection is explicitly the weakest step in #214, with the slope read off widths 16–32 rather than 256; and a trail probability is not a security level — `2^-119` describes the best trail the model finds, not a demonstrated attack.  What survives both is comparative, and comparative is enough here: on the only quantitative handle the repository has for this permutation, these two sit on the wrong side of a line the identical primitive clears at A2's round count.  Nothing in the code or history records a reason for the smaller count; `I_VALUE` appears to have been taken as a default rather than chosen.

**Fixed in v4.0.0 (TODO #242).**  `fpe` and `twk` now run at `R_VALUE` = 192, matching HSKE-NL-A2, folded into the same wire-format break as the domain separation rather than spent as a second one.  The comparative argument above is what motivated it: the identical primitive sat on opposite sides of #214's line depending only on a step count nothing recorded a reason for.

One inconsistency to fix when #214 is next revisited: it frames "the deployed step count is n/4 = 64 rounds at n = 256", which was right for HFSCX-256's v1 compression and for `fpe`/`twk` before v4.0.0, and wrong for HSKE-NL-A2 at 192.

**§11.24.5 `rand` is already analysed; it was never filed.**  #241 says the `DRBG_MAX_BLOCKS = 2^20` bound has "nothing anywhere saying what that bound is for."  It has a derivation, it is reproducible, and the suite source cites it three lines above the constant: `nl_fscx_v1_ratchet_collision.py` §5.  Re-run on the deployed construction, that section gives `|Im(F^64)|` extrapolating to `2^218.79`, an expected walk-collision distance of `2^109.7` output blocks, and a collision probability within `2^20` blocks of `2^-179.8` against a `2^-128` requirement.  The bound is the point at which the state walk stays roughly fifty bits below target.  For `rand`, #241's work is filing, not deriving.

One new observation falls out of the same numbers.  The walk is non-bijective, so its image contracts: the reachable state space after one revolve is about `2^218.8`, making the generator's effective state entropy roughly 219 bits rather than the 256 its state width suggests.  Far above any practical threshold, not a weakness — but a reader entitled to assume "256-bit state, 256-bit security" would be assuming slightly wrong, and no document said so.

Measured against SP 800-90A, the gaps are the ones the suite's own comment already names as non-goals: no health tests (§11 of the standard), so a stuck state is never detected; no prediction-resistance request path; no entropy-source assessment, so `rand --seed` consumes whatever file it is handed with no minimum length check; and no reseed counter against wall-clock or request count, only the output-block bound.  Stated positively, it is a deterministic expander for seed material that is already full-entropy, with forward secrecy from the fast-key-erasure ratchet resting on the same OWF conjecture as the #78.C ratchet.  Used that way it is sound; used as a general-purpose RNG by a system expecting SP 800-90A semantics it is not, because four of that standard's mechanisms are absent rather than weak.  Backtracking resistance in the Python port is best-effort — erasure of an immutable int cannot be guaranteed — which the suite states and the C port does not share.

**§11.24.6 Verdicts.**  #241 predicted at least one of the three would land worse than demo-only and named `fpe` first.  Correct, for a different reason than the one it gave — not an undocumented tweak schedule, but a name promising a primitive the code does not implement.

As originally filed: `fpe` **broken as named** — not format-preserving in the SP 800-38G sense (§11.24.2), the same function as `twk` at twelve-byte contexts (§11.24.1), and as a deterministic tweakable permutation A2 at one third the rounds (§11.24.4).  `twk` **demo-only** — the right shape for its stated purpose, with per-tweak determinism an expected XTS-style property rather than a defect, but the collision, the round count and the unencoded key boundary together more than a caveat.  `rand` **demo-only** and closest of the three to sound.

**After TODO #242 (v4.0.0)** the two fixable defects are closed and the verdicts move as follows.  `fpe` stays **broken as named**, unchanged and deliberately: #242 fixed the collision and the derivation but scoped the naming out, so the construction is now sound-shaped while still not being the thing it is named after.  `twk` stays **demo-only**, but for a different reason — all three of its listed blockers are closed, and what remains is the absence of a positive result rather than a defect list: no reduction to a standard tweakable-cipher definition (no STPRP argument), and NL-FSCX v2's security conjectural with only key-averaged trail bounds behind it.  Reclassifying it on the strength of "the defects found are fixed" would be exactly the reasoning TODO #237 and #238 were filed to undo, so it gets a deliberate review of its own: TODO #243.  `rand` is untouched by #242 and its verdict stands.

None of the three is removed — #241 puts that out of scope and they are shipped surface.  The domain-separation collision is a live defect rather than merely an unanalysed one, and fixing it changes what both subcommands produce, breaking the CLI surface 2.0.0 froze; that is TODO #242 rather than a silent edit inside an analysis item.

**§11.24.7 A coverage gap found while checking the above.**  `rand` has `tests/cli/test_rand.sh` (20 assertions, including a `HERRADURA HDRBG STATE` PEM round-trip).  `fpe` and `twk` had no `tests/cli` script at all — no CLI-level test, and no cross-language interop test, in a repository whose CI otherwise runs a four-language compatibility matrix over every other protocol family.  That the C, Go and Python CLIs agree byte-for-byte on both subcommands, including on the colliding value of §11.24.1, was established by hand for this analysis and was guarded by nothing.  That gap is why the §11.24.1 defect survived as long as it did.

The suite-level tests are a more mixed picture, and an earlier draft of this section overstated it.  `test_fpe_correctness` and `test_twk_correctness` exist in the C, Go, Python and Arduino harnesses.  The C harness calls the shipped `fpe_encrypt` from `herradura.h` and the Go harness calls the shipped `FpeEncrypt` from the `herradura` package, so both do exercise the real code.  The **Python** harness does not: it is standalone by design and re-implements the construction locally, so its copy could drift from the original undetected.  What is true of all of them is that the property they assert — encrypt-then-decrypt round-trip under the same derived subkey — is a tautology for any bijection, so they would have passed unchanged even with the subkey derivation removed entirely.  None of them could have caught §11.24.1.

**Out of scope throughout, and worth naming so it is not mistaken for coverage.**  The Arduino/AVR harness has its own `fpe`/`twk` at 32 bits, deriving the subkey with `nl_fscx_revolve_v1` rather than HFSCX-256 and with a different mixing shape for each.  It is a reduced-width demonstration of the primitives, not a compatible implementation — nothing interoperates with it and no PEM it could read exists — so neither #241's analysis nor #242's fix applies to it, and #242 deliberately left it alone rather than push an HFSCX-256-based derivation onto a target with a known SRAM ceiling (TODO #155).  Its two derivations are not obviously collision-free in the way the 256-bit ones now are; that is a question for whoever next revisits the AVR target, not a live exposure.

**Closed in v4.0.0 (TODO #242).**  `tests/cli/test_fpe_twk.sh` covers both subcommands across the C, Go and Python CLIs (38 assertions): round-trips, cross-implementation byte-for-byte agreement, cross-implementation decrypt in both directions on each pair, tweak separation within each primitive, and the §11.24.1 regression itself.  Test `[46]` in the C, Go and Python harnesses asserts the non-collision and the length-encoded boundary at the library level, and the Python one additionally cross-checks its local copy against the shipped suite, so drift is now detected.

### 11.25 Should `twk` move off demo-only? (TODO #243)

TODO #241 rated `twk` demo-only and named exactly three reasons; TODO #242 closed all three.  The row was deliberately not moved at the same time, because reclassifying a protocol because the specific defects someone found have been fixed mistakes "no known problems" for "analysed" — the reasoning §11.24's predecessors, TODO #237 and #238, were filed to undo.  This section is the review a promotion would need.  Backed by `SecurityProofsCode/twk_stprp_review.py`, whose reduced-width model is pinned 200/200 against the shipped `nl_fscx_v2` before any measurement is taken.  (Code spans throughout, as §11.8.7 and §11.24.)

**§11.25.1 The definition, and a reduction that settles what the question actually is.**  A tweakable block cipher's standard target is STPRP — strong tweakable pseudorandom permutation, with both encryption and decryption oracles.  "Strong" is the right variant because `twk --decrypt` is a shipped subcommand.  Nothing in the repository has ever argued `twk` meets it.

Model `HFSCX-256-DS` as a random oracle.  Distinct tweaks then yield independent uniform subkeys `B` that an adversary cannot steer without the key, since the derivation is length-prefixed and domain-separated (§11.24.3).  Under that model `twk` is exactly one independent instance of `nl_fscx_revolve_v2` under a uniform key, per tweak, so

`twk is an STPRP  ⟺  F_B^r under uniform B is an SPRP`

The reduction is the easy half.  It has two immediate consequences pointing opposite ways: `twk` cannot be rated *above* whatever `v2`-revolve deserves, since its own machinery adds isolation rather than strength; and it should not be rated *below* it either, since all three of #241's defects were in the derivation and all are gone.  The honest question is therefore not "has `twk` earned a promotion" but "what is `v2`-revolve worth" — which is the question HSKE-NL-A2's rating already purports to answer.

**§11.25.2 A structural property neither #241 nor #242 recorded.**  Read off the shipped code in all three languages, the loop index never enters the round function, there is no round constant, and there is no key schedule — the same `B` is the XOR mask in every one of the 192 rounds.  The cipher is `F_B^r` for a single fixed bijection `F_B(x) = M(x ⊕ B) + δ(B) mod 2^n`.

Iterating one unvaried round is a property block ciphers deliberately avoid, and round constants exist precisely to avoid it.  TODO #214 noticed the key reuse and flagged its trail bounds as key-averaged for that reason; what follows is what the structure costs beyond the bounds.

*Does `F_B^r` degenerate?*  If `ord(F_B)` divides `r` the cipher is the identity map.  Exhaustive cycle decomposition:

> **Corrected in v5.0.0 (TODO #245 §0).**  The `n = 12` row below was void: `M = I ⊕ ROL ⊕ ROR` is *singular* at `n = 12`, so `F_B` is not a bijection there and the cycle decomposition this table used produces nonsense.  TODO #214 avoided this by choosing widths where `M` is invertible and said so; this section did not check.  The `n = 12` row is withdrawn, and the `n = 16` row's 10-key sample was too small — remeasured at 300 keys, the identity case **does** occur at `n = 16`.  The table and the paragraph below are the corrected versions.  `M` is invertible at the deployed `n = 256`, so the construction is a genuine bijection where it ships.

| `n` | keys | `F^192 = identity` | note |
|---|---|---|---|
| 8 | 300 | **38/300** (12.7%) | small width |
| 16 | 300 | **1/300** | rare but real — the earlier 10-key sample missed it |
| 32 | 200 | 0/200 | Arduino / assembly width (probed) |
| 256 | 200 | 0/200 | **deployed** (probed) |

At `n = 8`, one key in eight encrypts to the identity map.  It persists at `n = 16`, where the collapsing key found (`B = 22464`) has *every* cycle of length exactly 16 — a structured class, not a fluke, and `16 | 192`.  It does **not** reach the deployed parameters, for a structural reason rather than luck: that class needs `ord(F_B) = n` and `256 ∤ 192`.  The Arduino and assembly ports at `n = 32` are clear too.  So this was never a live exposure — but it was reachable at two of the widths anyone might test at, and this section originally asserted it was not.

*Self-similarity.*  Because every round is the same map, `E_B = F_B^r` commutes with `F_B`, and a slid pair `(P, F_B(P))` propagates through the whole cipher to `C' = F_B(C)`.  Brute-forcing `B` at `n = 16` against such a pair: **one slid pair leaves a mean of 1.7 candidate keys out of 2^16, and two leave 1.08.**  A slid pair therefore very nearly determines the key, and the information-theoretic barrier to a slide attack is only the birthday cost of *finding* one — about `2^(n/2)` known plaintexts under a single tweak, `2^128` at `n = 256`.

Two qualifications, because this is where it would be easy to overclaim.  `2^128` data under one tweak is not a practical attack, and at `n = 256` it sits *at* rather than below the 128-bit target.  And "a slid pair determines `B`" is measured by brute force; that is not an efficient algorithm for extracting `B`, which would mean solving `M(P ⊕ B) + δ(B) = P'` for `B`, with `δ` quadratic in `B` over a mixed XOR/add structure.  Whether the slide attack costs `2^128` or is blocked at that step is open, and this analysis does not claim to settle it.

*What this means for the round count.*  A slide attack's cost does not depend on `r` at all.  So TODO #214's "137 rounds to reach 2^-256" is a statement about differential trails and only those; and TODO #242's move from 64 to 192 rounds, which was right and closed a real gap against that class at no cost, bought exactly nothing against self-similarity.  Nothing in #214, #241 or #242 says so.

**§11.25.3 Where `twk` is genuinely stronger than HSKE-NL-A2.**  Both are `F_B^192` over the same primitive, so §11.25.2 applies to both equally.  They differ in where `B` comes from, and the difference favours `twk` on three axes.  In A2, `B` *is* the caller's key, so recovering it is total key compromise across every message.  In `twk`, `B = HFSCX-256-DS(0x21, … ‖ key ‖ sector ‖ bidx)`, so recovering it compromises one (sector, block index) and does not yield the key — inverting the derivation is a preimage problem.  The degenerate affine key class is unreachable for the same reason (§11.24.3), where A2 needs `nl_v2_key_is_valid` as a live check.  And `twk`'s determinism is per-tweak and expected, where A2's is a documented constraint on multi-message use.

None of that is evidence that `F_B^192` is an SPRP.  It is evidence that the consequences of it not being one are contained.  Confining the blast radius of an unproven assumption is worth documenting; it is not production-track.

**§11.25.4 Verdict, and the inconsistency it exposes.**  **`twk` stays demo-only** — not because #241's blockers are open, but because the positive result a promotion needs does not exist.  By §11.25.1 the whole question is whether `F_B^r` is an SPRP, and the evidence is: key-averaged trail bounds that #214 itself labels an order-of-magnitude indication rather than a bound; no reduction to any standard definition anywhere; and now a self-similar structure against which the one parameter anybody has tuned does nothing.  The right verdict on that evidence is "unproven", and the right label for unproven is demo-only.

HSKE-NL-A2 was rated **"Production-track (conjectured), with two constraints"** and rests on the same unproven claim about the same permutation at the same round count, with strictly worse consequences if the claim fails.  Those two ratings could not both be right, and #243 anticipated exactly this outcome: the honest conclusion is that A2's rating is the one needing re-examination, not that `twk` needs promoting.  §11.26 carried that out and **downgraded A2 to demo-only**.

That re-rating is not done here — it deserves its own item, and A2's row carries two specific constraints a re-rating must re-derive rather than inherit.  Filed as TODO #244.  It is more contained than it sounds: four SECURITY.md entries rest on NL-FSCX v2 — HSKE-NL-A2, HSKE-Duplex, `fpe` and `twk` — and three are already research, broken or demo-only.  **HSKE-NL-A2 is the only production-track rating in the suite that depends on this permutation.**  HPKS-NL / HPKE-NL name NL-FSCX but their demo-only rating comes from Pohlig-Hellman on the GF(2^n)* group, independent of v2's strength, so #244 cannot make them worse.

### 11.26 Is HSKE-NL-A2 production-track? (TODO #244)

§11.25 refused to promote `twk` because `nl_fscx_revolve_v2` has no SPRP result and a self-similar structure the round count cannot improve.  HSKE-NL-A2 is the same permutation at the same round count, with strictly worse consequences if the assumption fails — there `B` *is* the caller's key — and is rated "Production-track (conjectured), with two constraints".  Both ratings cannot be right.  This section is the re-examination §11.25 called for, backed by `SecurityProofsCode/hske_nl_a2_rating_review.py`, pinned 200/200 against the shipped `nl_fscx_v2` before measurement.

**§11.26.1 The evidence for, stated fairly.**  The rest of this section is negative, so the positives come first and they are real.  Bijectivity is *proven*, not conjectured — `nl_fscx_v2` is invertible in `A` for every `B` with a closed-form inverse, which is more than several `SECURITY.md` rows can say.  A weak-key class is identified and excluded: keys with `δ(K) ∈ {0, 2^(n-1)}` collapse to a GF(2)-affine permutation, the class is ~`2^-129` of the space, and all three CLIs reject it via `nl_v2_key_is_valid` (TODO #159/#168).  Differential trail bounds exist and are real cryptanalytic work (TODO #214's exact `xdp+` model under an SMT backend).  And **no practical attack on A2 at n = 256 is known** — not from #243, not from this section, not anywhere in the repository.  A demo-only rating is not a claim that A2 is broken; it is a claim about what has been established.

**§11.26.2 A theorem, not a conjecture.**  §11.25.2 established that `v2`-revolve is one unvaried round iterated 192 times: `E_B = F_B^r`.  That has a consequence needing no conjecture at all.

For a uniform random permutation the expected number of fixed points is 1.  But `E_B` is not a random permutation — it is the `r`-th *power* of one, and `F^r(x) = x` exactly when `x` lies on an `F`-cycle whose length divides `r`.  For uniform random `F` the expected number of points on cycles of length exactly `d` is 1 for every `d ≤ N`, so

`E[ #fixed points of F^r ] = Σ_{d | r} 1 = τ(r)`

with `τ` the divisor-counting function.  `τ(192) = 14`.  Measured by exhaustive cycle decomposition:

> **Corrected in v5.0.0 (TODO #245 §0).**  Two things were wrong here.  The `n = 12` row was void — `M` is singular at that width, so `F_B` is not a bijection (see §11.25's correction).  And "13.84 confirming τ = 14 almost exactly" was a small-sample artefact: the statistic is heavy-tailed, and over 300 keys the mean is an order of magnitude higher with a standard error exceeding it, because a few keys contribute enormously.  τ(r) is the mean for a *uniform random* permutation, and `F_B` is not one.  The robust statistics below replace it, and they support the same conclusion more honestly.

| variant | median | mean | max | fraction > 1 |
|---|---|---|---|---|
| deployed, no round constant | 4.0 | 9.04 | 77 | 76.0% |
| **with round constants** (v5.0.0) | **1.0** | **0.84** | **3** | **16.0%** |
| ideal cipher | 1.0 | 1.00 | — | 37.0% |

Measured at `n = 16`, `r = 192`, 25 keys.  The honest form of the claim is not "τ(r) predicts 14" but **the median key deviates and most keys deviate** — 76% exceed one fixed point where an ideal cipher gives 37% — and with a round constant they stop deviating.

**What this does and does not establish.**  It does *not* break PRP security against a bounded adversary: at `n = 256` the excess is a handful of points out of `2^256`, so finding even one costs on the order of `2^252` queries and no efficient distinguisher follows.  What it establishes is that the construction is provably distinguishable from an ideal cipher by a statistic requiring no assumption to compute — the ideal-cipher idealisation is false for `E_B` as a matter of arithmetic, not of cryptanalytic opinion.  That matters for a *rating* rather than for a threat model: a reader who sees "production-track" will not infer "provably not an ideal cipher, by a factor of 14, for a reason inherent to the design".  Real block ciphers do not have this property, and the reason is round constants.

**§11.26.3 The round count is the worst available choice for it.**  The excess is `τ(r)` — it depends on the *divisor count* of the round count, not its size.  The deployed `r = 192 = 2^6·3` is among the most composite numbers in range, `τ = 14`.  A prime round count gives `τ = 2`.  Measured at `n = 16`:

| `r` | `τ(r)` | median fixed points | fraction > 1 |
|---|---|---|---|
| 64 | 7 | 1.0 | 46% |
| **192** (deployed) | 14 | **6.5** | **76%** |
| 191 / 193 (prime) | 2 | 1.0 | 8–9% |

(Medians and fractions over 300 keys at `n = 16`, replacing the small-sample means an earlier version of this table reported.  An ideal cipher gives median 1 and 37%.)

Two things follow.  First, this was never chosen: `R_VALUE = 3n/4` is a shape inherited from the classical FSCX parameters, where it had nothing to do with cycle structure — nobody picked a highly composite round count on purpose and nobody checked.  TODO #242 moved `fpe`/`twk` from 64 to 192 on trail-bound grounds and thereby made *this* statistic worse (`τ(64) = 7 → τ(192) = 14`) while making the trail picture better.  That is not an argument against #242 — the trail gap was real and this is not an attack — but it illustrates tuning one parameter against one metric with no model of the others.  Second, a prime round count is a one-line change per language that makes the symptom essentially vanish; round constants would remove the underlying self-similarity outright.  Both are wire-format breaks across A2, `twk`, `fpe` and HSKE-Duplex together, so both belong in a deliberate MAJOR rather than a rating review.  Filed as TODO #245.

**§11.26.4 The two documented constraints, re-derived.**  TODO #237 and #238 exist because propagated rows go stale, so these are re-derived rather than carried over.  Both survive.  *Determinism* — identical `(P, K)` always gives identical `E`, so A2 is not IND-CPA across messages without a nonce embedded in the plaintext — is still exactly right, and still the constraint most likely to be missed, since A2 has no nonce input at all.  *The affine weak-key class* is still correctly described and still checked.  Worth noting the direction §11.25.3 observed: A2 *needs* `nl_v2_key_is_valid` because its key is caller-supplied, where `twk` and `fpe` cannot reach the class at all because their subkey is a hash output.  A2 is the weaker position on that axis, not the stronger.  A third constraint is added: **self-similarity**, covering both §11.25.2's slide structure and §11.26.2's fixed-point excess.

**§11.26.5 Verdict.**  **HSKE-NL-A2 moves to demo-only.**

The reasoning is consistency and it is short.  §11.25 refused `twk` a promotion because no SPRP result exists, the only quantitative evidence is key-averaged trail bounds TODO #214 itself calls an order-of-magnitude indication, and the construction is self-similar in a way the round count cannot fix.  All of that applies to A2 unchanged, and A2 is worse on two further axes: its key is caller-supplied, so it needs a weak-key check `twk` does not, and key recovery is total rather than confined to one block.  Keeping A2 at production-track while `twk` sits at demo-only would mean the same evidence supports two verdicts depending on which item looked at it.  §11.26.2 adds what §11.25 did not have — a property that is a theorem rather than a conjecture, and one that had never been computed.

**What the downgrade is not.**  Not a claim that A2 is broken: no attack is known, bijectivity is proven, the weak-key class is excluded.  Not a wire-format change: a rating is not a format, `MIGRATING.md` is untouched, and every existing key and ciphertext works exactly as before.  And not a statement about NL-FSCX v1, HFSCX-256 or HSKE-NL-A1, which use the primitive in modes §11.26.2's argument does not reach — A1 is a keystream generator whose second argument varies per block, and HFSCX-256 is a Davies-Meyer compression with feed-forward.  Both keep their ratings; neither was examined here.

**What would earn it back.**  A PRP or SPRP reduction for `nl_fscx_revolve_v2`, which does not exist at any round count; or, more realistically first, removing the structural objections so the trail bounds become binding again — TODO #245.

**Reach.**  A2 is the only production-track rating in the suite depending on NL-FSCX v2 as a cipher; the other three v2 entries are already research, broken or demo-only.  `README.md` describes A2's construction but makes no production-readiness claim about it, so nothing there needs revising — the maturity claim lived only in `SECURITY.md` and `spec/`.

### 11.27 Round constants for NL-FSCX v2 (TODO #245)

§11.25 and §11.26 found that `v2`-revolve — the permutation behind HSKE-NL-A2, HPKE-NL, HSKE-Duplex, `fpe` and `twk` — was the iterate of one unvaried round — `E_B = F_B^r`, no round constant, no key schedule — and left two candidate fixes unapplied because both are wire-format breaks and a rating review is the wrong place for one.  This section is the fix.  Backed by `SecurityProofsCode/nl_fscx_v2_round_constants.py`, which also carries the corrections those two sections needed (§0 there; the corrected tables are inline above).

**§11.27.1 The gating question, answered analytically.**  TODO #245 named this the blocker: round constants change the round function, and TODO #214's trail bounds are bounds *on* the round function.

They carry over exactly, and the argument is short enough to check by hand.  With an XOR round constant the round is `F_i(x) = M(x ⊕ B ⊕ C_i) + δ(B)`.  For a pair with input XOR difference `α`, the two inputs to `M` are `x ⊕ B ⊕ C_i` and `x ⊕ α ⊕ B ⊕ C_i` — the constant cancels, so the difference entering `M` is still `α`.  `M` is linear, so the difference leaving it is still `M(α)`.  And `M` is a bijection, so as `x` ranges uniformly the value entering the modular addition ranges uniformly either way, leaving the carry behaviour — and hence the entire output-difference distribution — unchanged.

Not approximately: **identically**.  Confirmed exhaustively, comparing full one-round output-difference distributions with and without a constant, 25/25 random `(B, α, C)` at `n = 10`.  So `xdp+` is exactly invariant and #214's bounds need no re-run.

Note what this also means: a round constant is *not* a strengthening against differential cryptanalysis.  It buys nothing there and costs nothing there.  What it buys is §11.27.2.

**§11.27.2 What it buys.**  Measured at `n = 16`, `r = 192`, 25 keys — the fixed-point statistic that exposes `E_B = F_B^r`:

| variant | median | mean | max | fraction > 1 |
|---|---|---|---|---|
| without (pre-5.0.0) | 4.0 | 9.04 | 77 | 76.0% |
| **with round constants** | **1.0** | **0.84** | **3** | **16.0%** |
| ideal cipher | 1.0 | 1.00 | — | 37.0% |

Every statistic moves to where an ideal cipher sits.  And the identity-collapse class of §11.25 stops being askable at all: `E_B` is no longer a power of any single map, so no order of `F_B` can collapse it, at any width.  That matters more than the deployed numbers suggest — the collapse was reachable at `n = 8` (38/300 keys) and `n = 16` (1/300), even though `256 ∤ 192` kept it away from the deployed parameters.

**§11.27.3 What shipped.**  The 1-based round index is XORed into the state before each step, in C, Go, Python and Java identically.  One XOR per round.  `nl_fscx_v2` — the single-step function — is unchanged; only the revolve loops and their inverses carry the constant, which is where the self-similarity lived.

TODO #245's other candidate, a **prime round count**, is not shipped and is no longer needed.  It addressed only the fixed-point symptom, and only by making `τ(r)` small; once the cipher is not a power of one map, the round count's divisor structure is irrelevant.  `R_VALUE` stays at 192.

The Arduino and assembly ports were left unchanged, as in TODO #242: their `v2` is a separate 32-bit construction with no wire compatibility to anything, and they were measured clear of the collapse class (0/200 probed at `n = 32`).

**§11.27.4 What this does not do.**  It does not re-rate anything.  HSKE-NL-A2 and `twk` remain demo-only, and TODO #245 was written to forbid granting itself a promotion for work it also performed — the failure mode #237, #238, #243 and #244 have all been about.

The structural objections are answered, which means the trail bounds become the binding constraint again.  Those bounds are still #214's key-averaged, explicitly order-of-magnitude ones, and there is still no PRP or SPRP reduction for `nl_fscx_revolve_v2` at any round count.  **Removing an objection is not supplying a proof.**  Whether the ratings should now move is a separate question, for a separate item, on evidence gathered after this one has landed.

---

### 11.28 The fixed-key trail gap, and a weak-key class the deployed check misses (TODO #253)

TODO #247 measured, at two widths, that the optimal trail weight of a **fixed** key sits at roughly half the key-averaged figure every bound in this repository quotes.  TODO #253 was filed because that is a larger uncertainty than the width extrapolation §11.20.5 caveats, and because TODO #248's rating decision cannot be made without resolving it.  Reproduce with `SecurityProofsCode/nl_fscx_v2_fixed_key.py`.

**§11.28.1 The reduction.**  The deployed round is $\pi_B(A) = M(A \oplus i \oplus B) + \delta(B) \bmod 2^n$.  On differences both XOR terms cancel and $M$ is linear, so every key-dependent part of the differential behaviour enters through the additive constant alone:

$$\mathrm{DDT}(\pi_B) = \mathrm{DDT}(+\delta(B)) \text{ reindexed by } \alpha \mapsto M(\alpha)$$

Two keys with the same $\delta$ therefore have *identical* trail weights at every round count.  "Which keys are weak" is a question about the image of $\delta$, not about a $2^n$-element key space — which is what makes §11.28.3 exactly computable at the deployed width instead of extrapolated to it.

**§11.28.2 The gap persists, and it is generic.**  Exact optimal 5-round trail weight per key against the key-averaged optimum over the same key set, at every width where $M$ is invertible and the DDT is enumerable ($n = 9$ and $n = 12$ are excluded — $M$ is singular there, the trap TODO #245 recorded):

| $n$ | keys | min | median | mean | max | key-averaged | mean/avg |
|---|---|---|---|---|---|---|---|
| 7 | 40 | 1.00 | 5.07 | 3.81 | 6.09 | 7.68 | **0.50** |
| 8 | 40 | 1.00 | 4.79 | 4.39 | 7.14 | 7.44 | **0.59** |
| 10 | 40 | 1.00 | 5.25 | 5.04 | 8.22 | 9.47 | **0.53** |
| 11 | 30 | 0.70 | 6.09 | 5.43 | 8.72 | 9.57 | **0.57** |

The ratio does not shrink with width, so #253's first question — "is this a small-width artefact that dissolves the item?" — is answered **no**.  Restricting to keys with $\mathrm{tz}(\delta) \le 1$, about three quarters of the key space and by §11.28.3 the part with no structural weakness at all, gives 0.51–0.61: the gap is **generic, not tail-driven**.  No screen addresses it, because there is nothing to screen out.

*Recorded as a non-finding:* those ratios drift mildly upward with $n$, which if real would mean the gap narrows at the deployed width.  Four points with this much per-key spread do not establish a trend, and §11.26 already records one near-miss of exactly this shape.  Nothing below leans on it.

**§11.28.3 A weak-key class, exactly characterised.**  Addition of a constant $d$ with $k$ trailing zeros leaves the low $k$ bits untouched and cannot carry out of position $k-1$; the top bit is free for any constant because the final carry is discarded mod $2^n$.  So the probability-1 differences of $+d$ are exactly the subspace

$$V_k = \mathrm{span}\lbrace e_0, \ldots, e_{k-1}, e_{n-1} \rbrace$$

and a zero-weight $r$-round trail exists iff some nonzero $\gamma$ has $M^j \gamma \in V_k$ for all $j < r$.  That is a nullspace, computed exactly by GF(2) linear algebra and cross-checked against brute-force enumeration at $n = 8$ (counts 0/0/0/1/3/31/255 at $k = 1..7$, agreeing exactly) before being trusted at $n = 256$.

The smallest $\mathrm{tz}(\delta)$ admitting a zero-weight 3-round trail is **4 at every width tested** — $n = 7, 8, 10, 11, 16, 32, 64, 128, 256$.  This class is invisible to `nl_v2_key_is_valid`, which rejects only $\delta \in \lbrace 0, 2^{n-1} \rbrace$: in this language the two *endpoints* of the family.

**§11.28.4 What it costs at $n = 256$, and why not to screen.**

| $\mathrm{tz}(\delta)$ | 0 | 2 | 4 | 6 | 8 | 12 | 16 | 24 | 40 |
|---|---|---|---|---|---|---|---|---|---|
| free (zero-weight) rounds | 1 | 2 | 3 | 4 | 5 | 7 | 9 | 13 | 21 |
| of 192 remaining | 191 | 190 | 189 | 188 | 187 | 185 | 183 | 179 | 171 |
| $\Pr[\mathrm{tz} \geq k]$ | 1.0 | 0.25 | 0.062 | 0.016 | 0.0038 | 0.0002 | \<1e-4 | \<1e-4 | \<1e-4 |

Free rounds grow like $k/2$ while the probability falls like $2^{-k}$, so buying $g$ free rounds costs about $2^{-2g}$ of the key space; losing all 192 requires $\mathrm{tz} = 254$, one key in $2^{254}$.  A random key loses at most 3 of 192 rounds with probability $1/16$ and at most 5 with probability $1/256$.

**The recommendation is to document the class, not screen for it.**  A screen is one line (`tz(δ(B)) < 8`), but it changes the key distribution and would need matching changes in four language ports, a KAT refresh and a `MIGRATING.md` entry, to remove a 2-round effect on 0.4% of keys.

> **Correction (TODO #352, v12.0.2, SecurityProofs-10.md §11.77).**  The last row of the table above, and "one key in 2^254", treat the tail as 2^-k throughout.  It is 2^-k only to k = n/4 = 64; past that the low bits of the key's product come in pairs and the tail halves its slope, so tz >= 128 has density about 2^-97 and tz = 253 (127 free rounds) about 2^-160.  For one random key nothing here changes.  For an attacker who can try many B, as over `twk`'s tweaks, the single-key "3 rounds at 1/16" is not the floor; §11.77.3 does that accounting and finds it stays above the generic multi-target cost.

**§11.28.5 A correction to §11.20.5.**  That section reads: "the carry-degenerate key class of §11.19.2 appears in the trail model exactly as predicted … `nl_v2_key_is_valid` already rejects them, so this is a cross-check that passes rather than a new finding."  The first half is true and **the conclusion does not follow**.  The affine keys are a proper subset of the zero-weight-trail keys, and the complement — everything with $4 \leq \mathrm{tz}(\delta) < n-1$ — is accepted by the deployed check.  §11.19.2 itself is correct as written: it characterises the *affine* class exactly and claims nothing more.  The two properties were conflated one section later, and `nl_v2_key_is_valid`'s docstring inherited the conflation by calling its class "the" degenerate one.  Both are corrected in v5.0.2.

**§11.28.6 What this means for the deployed 192 rounds.**  #247's proven key-averaged increment of 3.0 bits/round becomes about 1.5 bits/round per key, which over 192 rounds would be roughly 290 bits.  That multiplication **inherits TODO #252's open extrapolation in full**: the 3.0 is proven only to $n = 64$ and only to $r = 4$, and per-round increments in ARX-like constructions typically fall as rounds accumulate, so 290 is an optimistic reading of an unproven projection and not a bound.  What is solid is the *ratio*: whatever the key-averaged figure turns out to be, the per-key one is about half of it.

The honest reporting figure is therefore neither of the two TODO #253 proposed.  It is the **per-key median** with the spread stated alongside — not the mean, and not the weak-tail value, which would report a $2^{-254}$ event as the typical case.

**§11.28.7 What this does not do.**  It does not re-rate anything; that remains TODO #248.  It does say that #248's binding constraint is not the trail margin at any plausible reading of the projection, and never was — it remains §11.25's structural finding, that `nl_fscx_revolve_v2` is one unvaried round iterated with no key schedule.  TODO #244's downgrade of HSKE-NL-A2 rested on the STPRP argument, not on trail weight, and nothing here disturbs it.

---

### 11.29 Re-review of the NL-FSCX v2 family ratings (TODO #248)

TODO #245 shipped round constants and re-rated nothing; TODO #253 supplied the evidence #248 was gated on.  This is the review.  Both rows under review — HSKE-NL-A2, downgraded by §11.26, and `twk`, kept demo-only by §11.25 — reduce by §11.25.1 to the same question, so they move together or not at all.  Reproduce with `SecurityProofsCode/v2_family_rating_review.py`, pinned 200/200 against the shipped `nl_fscx_v2` before any measurement.

**§11.29.1 An inherited sentence, falsified.**  #248's own text warns against inheriting rather than re-deriving, and the first thing this review had to correct was its own premise.  The amendment #248 carried described the cipher as "one unvaried round iterated with no key schedule" — §11.25.2's *pre-#245* wording.  Since v5.0.0 the round is `F_i(x) = M(x ^ B ^ C_i) + delta(B)` with `C_i = i`, and the cipher is not a power of any single map.  Measured against the shipped implementation, the slide property `E(F(P)) = F(E(P))` holds in **0/200** trials at `n = 16`, where before #245 it held identically; the identity-collapse class cannot be posed at all, and §11.27.2 measured the fixed-point statistic at ideal-cipher values.

That sentence is nevertheless still asserted as a **live constraint in both rows** — as constraint (3) of the HSKE-NL-A2 row and as a stated reason in the `twk` row — with each row then saying #245 removed it.  Both rows contradict themselves as shipped in v5.0.0.  Corrected in v5.0.3.

What remains true is narrower: there is no key schedule.  The same `B` masks every round and only a counter varies.  That is the LED / PRINCE-core shape — a published, analysed design pattern rather than a defect — but it is the shape whose security depends on the round constants, which is §11.29.3.

**§11.29.2 The standard, and why both rationales are wrong regardless of the verdict.**  Both rows rest their rating on one sentence: no PRP/SPRP reduction exists for `nl_fscx_revolve_v2`.  That is true.  It is also not the standard the rest of `SECURITY.md` is rated against:

| row | classification | rests on |
|---|---|---|
| HSKE-NL-A1 | Production-track (conjectured) | the *conjecture* that NL-FSCX v1 is a PRF |
| HFSCX-256 / -DS | Production-track (conjectured) | the same v1 PRF conjecture, "conditional on it" |
| HKEX-RNL | Production-track (conjectured PQ-resistant) | Ring-LWR hardness at `n = 1024` |
| HPKS-WOTS | Production-track (conjectured) | the HFSCX-256 row, hence the v1 conjecture |
| HPKS-XMSS | Production-track (conjectured), stateful | the WOTS row, hence the v1 conjecture |
| ZKP-RNL | Production-track (conjectured) | the HKEX-RNL Ring-LWR assumption |

None is backed by a reduction to a standard definition; every one is "named conjecture + quantitative cryptanalytic evidence + no known attack", and five say so in their own text.  That is a normal standard — no deployed block cipher or hash has a PRP reduction, AES included.  Applied literally, "no reduction, therefore demo-only" demotes all six.  **So it cannot be why A2 and `twk` are demo-only, and both rationales must be replaced whatever the verdict.**  The real question is whether `nl_fscx_revolve_v2`'s cryptanalytic coverage is comparable to those six rows'.

**§11.29.3 A positive result: no invariant subspace, proven at `n = 256`.**  §11.29.1 leaves the construction in the LED/PRINCE-core shape, whose known failure mode is the invariant-subspace and nonlinear-invariant class.  #245 chose its constants to kill the slide structure and did not consider this.

Beierle–Canteaut–Leander–Rotella (CRYPTO 2017) give the criterion: any subspace `V` mapped to cosets of itself by every round must be invariant under the linear layer *and* contain every constant difference `C_i ^ C_j`.  If the smallest `M`-invariant subspace containing those differences is the whole space, no such `V` exists — for any nonlinear part and at every round count.  Adapted here for the constant being XORed before the linear layer rather than after a substitution layer, which is the same computation up to that conjugation:

| `n` | 16 | 32 | 64 | 128 | 256 |
|---|---|---|---|---|---|
| dim span{`C_i ^ C_j`} | 8 | 8 | 8 | 8 | 8 |
| dim of its `M`-invariant closure | 16 | 32 | 64 | 128 | **256** |

The counter never exceeds 192, so the raw differences span only 8 dimensions of a 256-bit state — but `M` spreads those 8 into all 256.  **The criterion passes at the deployed width.**  This is the v2 family's first proven resistance result: exact rather than extrapolated, unconditional on any conjecture, and stated at `n = 256` rather than carried there by a projection.  It also retroactively justifies #245's constants against a class #245 did not consider — which was luck rather than design, and belongs in the record either way.

**§11.29.4 The linear axis — the binding one, and it is shared.**  TODO #214 deferred linear cryptanalysis; #247 §(c) did it exactly at small width and it was never written up.  Because §11.29.2's argument is about *consistency*, the same measurement must be taken for v1, which backs three production-track rows.  Exact optimal linear-trail weight (`-log2|corr|`) by fast Walsh–Hadamard transform and a dynamic program over mask states, on typical keys (`tz(delta) <= 1`, excluding §11.28.3's weak class):

| primitive | n=7 | n=8 | n=10 | slope, r=4 to 6 |
|---|---|---|---|---|
| NL-FSCX v2 (A2, `twk`) | 0.49 | 0.75 | 0.87 | 0.49–0.87 |
| NL-FSCX v1 (A1, HFSCX-256) | 0.47 | 0.49 | 0.69 | 0.47–0.69 |

Three consequences, of which only the third bears on the rating.

1. The linear slope is far below the differential one (#247's 1.40–1.70 key-averaged, about half that per key by §11.28.2).  **Linear is the binding axis for this family**, and until #247 nobody had looked at it.
2. It **rises with width**, where #247 found the differential slope width-stable — so the small-width projection is unresolved in a way §11.28's and #252's differential work does not cover.  Projected over 192 rounds the measured range spans roughly 100 to 190 bits of correlation weight, and the bottom of that range is under the 128 a 256-bit block needs.  That is not an attack; it is an unmeasured quantity.  The rise is the reassuring direction, but three widths under `n = 11` do not fix a trend, and §11.28.2 recorded a near-miss of exactly this shape.
3. **The axis does not distinguish A2 from the production-track rows.**  v1 is no better than v2 at any width measured — v2 is slightly ahead — and A2/`twk` run 192 rounds where HSKE-NL-A1 and HFSCX-256 run 64.  On this axis A2 is the *better*-covered of the two.  The gap is shared by four rows, three of them production-track, and is filed as TODO #254 rather than acted on: a slope read at `n <= 10` is not a basis for demoting three more rows, and #244's error run in reverse is still #244's error.

**§11.29.5 The three constraints, re-derived.**  *Determinism* survives unchanged and is still the constraint most likely to be missed, since A2 has no nonce input.  *The affine weak-key class* survives, and §11.28.3 widened what the check does **not** cover — the keys admitting a zero-weight trail are every `B` with `tz(delta(B)) >= 4`, strictly larger than the affine class — so the constraint should read "affine class", not "the degenerate class".  *Self-similarity* is **removed** and must come off both rows (§11.29.1).  A replacement rather than a deletion is warranted, because the one-key/no-schedule structure is still there even though its symptoms are not; §11.29.3 is the evidence that the structure is safe against the class that exploits it.

**§11.29.6 Verdict.**  **HSKE-NL-A2 and `twk` both stay demo-only, and both rationales are replaced.**  The rating does not move, and the reason it does not move is not the reason either row currently gives.

*Why not promote.*  The standard (§11.29.2) is cryptanalytic coverage at the deployed width with a named conjecture where a proof is absent.  Differential coverage is now good — exact optima to `n = 64`, per-key figures, an exactly-characterised weak-key class.  Invariant-subspace resistance is *proven* at `n = 256`.  But the binding axis is linear, it has one small-width measurement three items old, and its width trend is unresolved.  Promoting on that would be the "no known problems" reasoning §11.24's predecessors, §11.25 and §11.26 were each filed to undo — three versions after #244 is not the moment to repeat it.

*What the rows should say.*  #248 asked for a row that says precisely what is missing rather than one that reads as an unexplained caution.  What is missing is now one specific, closeable thing: **a linear-trail bound at realistic width**.  Not a reduction, not a structural fix, not a parameter change.  If TODO #254 lands where the trend points, A2 and `twk` meet the same standard the six rows in §11.29.2 meet and should move together — a measurement, not a research programme, and unusually for this suite a promotion criterion that is a number rather than a judgement.

*What does not change.*  No attack on A2 or `twk` at `n = 256` is known, from this review or anywhere in the repository; bijectivity is proven.  Demo-only is a statement about what has been established, not a claim that either is broken.

---

### 11.30 Scale invariance, and the linear axis (TODO #254, first pass)

TODO #248 filed #254 for a linear-trail bound at realistic width.  **That bound is not delivered and #254 stays open.**  What this pass delivers is four things that change what the bound has to establish, one of which answers the headline question without it.  Reproduce with `SecurityProofsCode/fscx_scaling_and_linear.py`. *Superseded: TODO #254 closed in v5.2.4 by merger into TODO #257, which closed in v20.0.25.*

> **Superseded in part by §11.36 in Part 8 (TODO #254, second pass).**  §11.30.1's scale-invariance theorem and §11.30.4's closure of the MILP route stand, and so does the conclusion that every width above `n = 7` clears the `2/3` criterion.  Two things do not.  **§11.30.6's flattening is withdrawn**: computed exactly rather than read off a finite-round series, the slope does not decelerate — it accelerates, and the reported `+0.03` between the two widest widths was an artefact of the kind §11.35.5 documents.  And **§11.30's scope note is corrected**: it guesses that transferring the block-cipher criterion to HSKE-NL-A1 or HFSCX-256 would give "a sharper bar" at `n/4` rounds, but in both modes the attacked input is the round *constant*, so there is no trail to bound and the transfer gives nothing rather than something sharper.  §11.36 also supersedes the transfer-matrix route this section nominated.  Read the two together; where they disagree, §11.36 is later and is the one with the exact computation.

**§11.30.1 A scale-invariance theorem.**  FSCX has no free round count: `R_VALUE = 3n/4` and `I_VALUE = n/4` are tied to the block size and scale automatically with `KEYBITS`.  Let `s` be the per-round trail weight, so an `r`-round trail weighs about `s·r`.

*Linear.*  An attack on an `n`-bit block needs about `corr^-2` known plaintexts against a codebook of `2^n`, so it is meaningless once the weight `W` satisfies `2W >= n`.  With `r = 3n/4`:

`s_lin · (3n/4) >= n/2  <=>  s_lin >= 2/3`

*Differential.*  A distinguisher needs probability above the `2^-n` a random permutation gives, so safety needs `W >= n`:

`s_diff · (3n/4) >= n  <=>  s_diff >= 4/3`

**The width cancels in both.**  Resistance to trail attacks is a property of the round function alone, expressed as a pure number, identical at every block size — doubling `n` doubles the rounds and the threshold in exactly equal measure.  This also re-poses the open question: not "what is the security level at `n = 256`" but "is `s_lin` above 0.667", a single scalar establishable at *any* width where saturation is not binding.  That is a far better-posed target than the one #252 and #254 were filed with.

**§11.30.2 What longer keys buy on this axis: nothing.**  Since FSCX raises its round count with its key size, a natural proposal is to close the gap with a 512- or 1024-bit key.  By §11.30.1 that does not work, and not by a little — the criterion `s >= 2/3` is identical at every width, so a construction below it is equally broken at `n = 1024` and one above it is already safe at `n = 256`.

| `n` | rounds `3n/4` | threshold `n/2` | criterion | cost per block |
|---|---|---|---|---|
| 256 | 192 | 128 | `s >= 0.667` | 1× |
| 512 | 384 | 256 | `s >= 0.667` | 4× |
| 1024 | 768 | 512 | `s >= 0.667` | 16× |

**Scope of the theorem.**  §11.30.1 is derived for a *block cipher* — codebook `2^n`, `r = 3n/4` — so it applies to HSKE-NL-A2, `twk` and `fpe` directly.  It does **not** transfer unexamined to HSKE-NL-A1 (a counter-mode PRF) or HFSCX-256 (a Davies–Meyer compression function): each has its own attack model, and both run `n/4` rounds rather than `3n/4`, which would give a sharper bar on a naive transfer.  Deriving the right criterion for those two modes is part of #254 and is not attempted here.

The cost matters as much as the invariance.  A round is `O(n)` bit operations and there are `3n/4` of them, so a block costs `O(n^2)` and carries only `n` bits — the cost *per bit* still doubles with `n`.

Stated fairly, longer keys do buy three things, none of which is this: brute-force key search rises to `2^n`, which was never the binding constraint at 256; generic birthday/slide data bounds rise as `2^(n/2)`, which helps against the `~2^128` figure §11.25.2 quoted before #245 removed the slide structure, so that objection is already gone; and the measured slope does rise with `n`, but that is the slope doing the work, not the width, and a slope that reaches 2/3 does so at `n = 256` too.  **The only way to buy margin on either trail axis is a round function with a higher per-round slope** — which is TODO #251, and this is the strongest argument that item has had.

**§11.30.3 Saturation invalidates most published slopes here, including #248's.**  A trail's weight cannot grow past the distinguishing budget — about `n/2` for linear, `n` for differential — and a slope read past that ceiling measures the ceiling.  TODO #248 §11.29.4 quoted linear slopes of 0.49–0.87 read at `r = 4` to `6`; #247's differential optima 2.0/4.0/7.0 at `n = 8` put `r = 4` at `0.875n`.  Both were saturated.  Corrected, reading `r = 3` to `5` (under 60% of the ceiling at every width):

| `n` | 7 | 8 | 10 | 11 |
|---|---|---|---|---|
| slope, `r=3→5` | 0.42 | 0.77 | 0.88 | **1.03** |
| vs the 2/3 criterion | below | meets | meets | meets |

The slope rises with width, crosses 2/3 between `n = 7` and `n = 8`, and clears it by 32% and 55% at the two widest.  **That is the most encouraging measurement this construction has produced** — and it is still not a bound: four widths, none above 11, with the slope still moving, which is exactly the shape §11.28.2 and #247 §(a) each recorded a near-miss on.

**§11.30.4 The MILP route is closed, and the reason is the missing key schedule.**  #254 named a linear MILP as its first route, by analogy with #247's differential model.  Every bit-level MILP model for ARX linear cryptanalysis rests on Wallén's characterisation: the correlation of modular addition with two *variable* inputs is exactly `±2^-k`, so the weight is an integer, additive over bit positions, and encodable as a sum of binaries.

Here the addend is a **constant** — `delta(B)`, the same every round, because there is no key schedule.  Its correlations are sums over carry paths that re-merge and are **not** powers of two; measured at `n = 10`, the weights include 1.830, 2.476, 2.508, 3.093, 3.415, …  With no additive per-bit weight the standard encoding cannot be written down at all.  A model built on the two-state carry automaton instead is easy to write and computes the wrong thing — it scores single carry paths where the true correlation sums them, so it *overstates* the weight.  That model was built and discarded here before it could be quoted; a bound that overstates resistance is worse than no bound.

The honest next route is the transfer-matrix formulation (#252's route 3), which suits masks better than differences: mask propagation through `M` is deterministic, so a trail is fixed by its starting mask and the search is over `2^n` starting masks rather than over trails.

**§11.30.5 The correlation-1 subspace at `n = 256`.**  Addition of `d` with `k = tz(d)` trailing zeros leaves bits `0..k-1` untouched and sets bit `k` to `x_k ⊕ 1`, so every mask supported on bits `0..k` passes with correlation `±1`.  `M` is symmetric, so masks propagate backwards through the same map and a correlation-1 `r`-round trail exists iff a nonzero mask stays in that subspace for `r` applications — the exact linear analogue of §11.28.3, computed at the deployed width:

| `tz(delta)` | 0 | 1 | 2 | 4 | 8 | 16 | 32 | 64 |
|---|---|---|---|---|---|---|---|---|
| correlation-1 rounds | 1 | 1 | 2 | 3 | 5 | 9 | 17 | 33 |

Same verdict as §11.28.4: about `tz/2` free rounds at probability `2^-tz`, so a typical key gets exactly **one** free round and losing all 192 needs a key of density `2^-254`.  This is also the mechanism behind §11.30.3 — the first round is free for every key, so a linear trail's weight is entirely a question of how fast `M` drags the mask out of this subspace and keeps it out, which is `M`'s orbit structure and therefore linear algebra rather than search.

**§11.30.6 A correction to §11.29.4.**  That section called linear "the binding axis" because its slope is far below the differential one.  **The comparison was not normalised.**  The two thresholds differ by exactly the same factor of two (0.667 against 1.333), so the raw slopes were never comparable; normalised, and with both corrected for saturation, the axes are close, and at the widths where both are measured *differential* is the tighter of the two.  The claim that linear is uniquely binding is withdrawn.  What survives is that linear was the **less measured** axis, which is why #254 exists — and that it now looks the more comfortable of the two.

This does not move any rating.  §11.29.6's verdict stands: HSKE-NL-A2 and `twk` remain demo-only, gated on a bound this pass did not produce.

---

### 11.31 Why the differential bound has not closed (TODO #252, first pass)

TODO #252 asks for a two-sided differential trail bound at `n = 256` and lists three routes.  **The bound is not delivered and #252 stays open.**  What this pass establishes is why the previous attempts were unstable, and it is not solver time.  Reproduce with `SecurityProofsCode/diff_bound_window.py`. *Superseded: TODO #252 closed in v5.2.4 by merger into TODO #257, which closed in v20.0.25.*

> **Superseded in part by §11.35 (TODO #252, second pass).**  §11.31.2's diagnosis of the transient and the ceiling stands, and so does everything this section concludes about routes 2 and 3.  Its central *conclusion* — that the asymptotic increment "is not measurable by exhaustive search at any reachable width, not slowly, but at all" — is **withdrawn**.  That is a true statement about reading a slope off a finite increment series, which is what this pass and every earlier one did, and a false one about the asymptote itself: the asymptote is the minimum mean cycle of the difference graph, in which the transient cancels and the ceiling does not apply, and it is exactly computable at every width reached here.  §11.35 measures it.  Read the two together; where they disagree, §11.35 is later and is the one with the measurement.

**§11.31.1 The target, restated.**  By §11.30.1 the criterion is width-independent — `s_diff >= 4/3` — so #252 does not need a number at `n = 256`.  It needs the asymptotic per-round increment, a single scalar, obtainable at whatever width it reads most cleanly.  That is strictly easier than the problem #252 was filed with.

**§11.31.2 The measurement window, and why reachable widths have none.**  Two effects bracket the usable part of an increment series.  The **transient**: every key has a probability-1 one-round differential (§11.28.3), so the first several rounds of an optimal trail cost almost nothing and the increment climbs from zero rather than starting at its asymptote.  The **ceiling**: weight cannot usefully exceed about `n`, and past `0.6n` the series flattens against the codebook.  Per-round increments at `n = 11`:

| `delta` | NAF | r=1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|---|
| 514 | 2 | 0.00 | 0.01 | 0.03 | 0.05 | 0.68 | 1.00 | 0.02 | 1.00 |
| 530 | 3 | 0.00 | 0.05 | 0.32 | 0.48 | 2.00 | 1.96 | 1.19 | — |
| 1354 | 5 | 0.00 | 0.63 | 2.37 | 2.00 | — | — | — | — |

For `delta = 514` the first four rounds cost 0.00 / 0.01 / 0.03 / 0.05 — a trail of probability 0.94 across four rounds — and the increment only reaches its ~0.73 level at round 5.  **A slope read at `r = 2` to `4`, which is what #247 and §11.30.3 both did, reports 0.03 for this key.**

The window is about `0.6n/s - transient` rounds wide.  With `s ≈ 1.5` and a four-round transient:

| `n` | 8 | 11 | 13 | 16 | 32 | 64 | 256 |
|---|---|---|---|---|---|---|---|
| usable rounds | none | 0.4 | 1.2 | 2.4 | 8.8 | 21.6 | 98.4 |

Exhaustive DDT construction costs `2^2n` per key and stops around `n = 11`–`13`.  **Every width it reaches has a window of zero or one round**, so the asymptotic increment is not measurable by exhaustive search at any reachable width — not slowly, but at all.  This also retroactively explains #247's stable-looking optima 2.0 / 4.0 / 7.0 across `n = 8/16/32/64`: that is the *transient*, which is width-independent for a structural reason, and it is not the quantity the criterion needs.  Every per-round differential figure this repository has published is affected.

**§11.31.3 What this does to the three routes.**  **Route 1 is re-motivated with a target it did not have.**  The problem was never the width — #247 already reached `n = 32` and `64` with CBC — it was the *round count*: #247 solved to `r = 4`, inside the transient.  What is needed is `n = 32`–`64` at `r = 10`–`14`, where the window is wide.  A CBC run here gives the concrete distance to that target:

| | r=4 | r=5 | r=6 | r=7 |
|---|---|---|---|---|
| `n = 16` | 7.0 (8 s) | 10.0 (35 s) | 14.0 (365 s) | unproven at 600 s |
| `n = 32` | 7.0 (68 s) | 10.0 (635 s) | unproven at 900 s | — |

Two things to read off it.  **The transient is confirmed width-independent directly**: `n = 16` and `n = 32` agree exactly at `r = 4` and `r = 5` (7.0 and 10.0), which is precisely the agreement #247 saw across `n = 16/32/64` and read as evidence about the asymptote.  And **`n = 32` is the right width but CBC is far from the right round count** — at `n = 32`, `r = 5` sits at `0.31n`, comfortably inside the window, but the solve already costs 635 s and `r = 6` does not close in 900 s.  The target is `r ≈ 10`–`14`.  The gap is several orders of magnitude, not a matter of patience, which is why a stronger backend rather than a longer time limit is route 1's actual content.

**Route 2 is demoted.**  #252 proposed proving "each active round costs at least one bit unless the difference is MSB-only".  Even fully proven that yields `s_diff >= 1` against a `4/3` criterion, so it cannot close the gap in the best case; and the two-round strengthening it would need is contradicted by §11.31.2's four consecutive near-free rounds.  The germ does not survive contact with the measurement.  **Route 3** is unchanged here, and was promoted to first choice for the *linear* axis by §11.30.4, where mask propagation is deterministic; it has no such advantage on the differential side.

The recommended order becomes **1, then 3**, with route 2 — previously "the one that would actually settle it" — set aside.

**§11.31.4 A lead, explicitly not a conclusion.**  §11.31.2's cheapest key, `delta = 514 = 2^9 + 2^1`, is sparse; so is the other key with an identical series, `delta = 1534 = 2^11 - 514`.  The two are the same constant up to sign, and `x + d` and `x - d` are the same object to differential cryptanalysis — so the predictor is not the Hamming weight of `delta` but its **signed-digit (NAF) weight**.  The direction is consistent across the measured keys (sparser `delta`, lower increment) and the mechanism is plausible: few signed digits means few carry chains, so the round stays close to linear.  It is also the third weak-key structure of the same shape, after §11.28.3's `tz` class and §11.30.5's correlation-1 masks.

**It is not concluded.**  Most NAF classes measured rest on fewer than five keys, and §11.31.2 has just shown the averaged quantity is barely measurable at these widths.  This repository has already recorded three small-sample near-misses (§11.26's `tau(192)`, #247 §(a)'s two-key slope, §11.28.2's drift); a fourth is not needed.  What makes it worth filing: **if the weakness threshold is a constant NAF weight the class has density about `2^-240` at `n = 256` and is irrelevant; if it scales with `n` it is not.**  Nothing measured distinguishes those, and they are very far apart.

**§11.31.5 The linear axis re-checked — it survives.**  §11.30's figures were read the same contaminated way, so they were re-measured by this standard.  Settled increments (rounds 4 and up, below the ceiling), against what §11.30.3 reported:

| `n` | 7 | 8 | 10 | 11 |
|---|---|---|---|---|
| settled | 0.59 | 0.75 | 0.93 | **0.95** |
| §11.30.3 said | 0.42 | 0.77 | 0.88 | 1.03 |

The linear transient is about two rounds where the differential one runs to four or more, so §11.30's reads sat mostly past it: the corrections are small and every width above `n = 7` still clears `2/3`.  One claim is weakened — "the slope rises with width" does hold, but settled it is **flattening** (a gain of 0.03 between the two widest against 0.16 between the two narrowest), so part of the apparent rise was the transient shrinking relative to the read window.  §11.30's conclusion is unaffected, since a flat 0.95 clears `2/3` as comfortably as a rising one; what is withdrawn is any expectation that wider widths keep improving without limit.

No rating moves.  §11.29.6's verdict stands.

---

### 11.32 TODO #246's candidate comparison, re-run correctly

§11.31.2 established that trail slopes read at `r = 2`–`5` sit inside the transient, which invalidated the methodology TODO #246 used to choose candidate B — and left TODO #251 holding evidence whose basis had been removed underneath it.  This is the re-run.  **#246's ordering survives, and comes out better founded than it was.**  Reproduce with `SecurityProofsCode/and_layer_recheck.py`.

> **Correction (§11.33.4).**  The `n = 8` figures for candidate B below were measured on a **degenerate partition**.  `odd_partition(8)` returns `(3,5)`, and a 3-bit row holding the LSB gives roughly half of all keys a correlation-1 one-round linear approximation — so that column describes a broken variant rather than the proposed design, which requires a minimum row length of 5.  The `n = 10` `(5,5)` and `n = 11` `(11,)` columns are sound and carry the conclusions below; **the `n = 8` figures for B should be read as void.**

**§11.32.1 A reporting bug, recorded because it pointed the wrong way.**  The first attempt applied §11.31's window filter verbatim — increments from round 4 onward, below the ceiling — and printed "BELOW criterion" whenever the filter came back empty.  For candidates A and B it came back empty at every width, and both were duly reported as failing.  They were not: they were saturating *before* round 4 **because they are stronger**.  A construction gaining three bits a round crosses `0.6n` while one gaining half a bit is still warming up.  An empty window is a statement about the measurement, and conflating it with a failing cipher penalises exactly the candidates the comparison exists to favour.

**§11.32.2 The corrected comparison.**  Cumulative differential trail weight, averaged over keys, with each construction's ceiling crossing:

| construction | r=1 | r=2 | r=3 | r=4 | r=5 | ceiling (0.6n) |
|---|---|---|---|---|---|---|
| deployed v2 (n=10) | 0.00 | 0.45 | 1.27 | 2.44 | 4.13 | not reached by r=6 |
| A: Feistel M+AND (n=10) | 0.00 | 2.00 | 3.00 | 5.00 | 6.00 | r=5 |
| **B: v2 then χ (n=10)** | **1.85** | **4.47** | **7.57** | **10.74** | **13.62** | r=3 |

B carries 2–3× the deployed round's weight at every round, on both axes and at every width measured.

**§11.32.3 The structural finding: candidate B has no free first round.**  Any round of the form linear-then-add-constant hands the attacker a probability-1 one-round differential — the MSB difference passes any constant addition because the final carry is discarded (§11.28.3).  That is the *source* of the transient §11.31 showed poisons every slope measurement here.  χ removes it: a single-bit difference entering χ propagates to three output bits, two data-dependent, so the free differential stops being free.

Round-1 weight — "how expensive is the cheapest single round" — differential / linear:

| construction | n=8 | n=10 | n=11 |
|---|---|---|---|
| deployed v2 | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 |
| A: Feistel M+AND | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 |
| **B: v2 then χ** | **2.00 / 0.74** | **1.81 / 0.66** | **2.00 / 0.98** |

**This is why the re-run leaves B on better footing than #246 gave it.**  #246 compared saturated slopes, and §11.31 invalidated that.  This is a comparison of *transients* — and §11.31.2 established the transient is the width-independent part, confirmed independently by MILP (n=16 and n=32 give identical proven optima at r=4 and r=5).  So the part of a small-width comparison that actually carries to `n = 256` is precisely the part where B wins outright, and B's own round-1 figure is stable across widths as a transient quantity should be.

What it is still **not**: an asymptotic bound.  B saturates by round 3 at these widths, so B has no measurement window at all and its asymptotic slope is as unmeasured as the deployed round's.  The claim is that B is better, not that B is sufficient.

**§11.32.4 Candidate A is disqualified on the linear axis.**  #246 preferred B on differential evidence and #247 §(c) checked B was not *worse* linearly; neither looked hard at A.  Exact optimal linear-trail weight, cumulative, at `n = 8`:

| construction | r=1 | r=2 | r=3 | r=4 | r=5 | r=6 | r=7 | r=8 |
|---|---|---|---|---|---|---|---|---|
| A: Feistel M+AND | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| B: v2 then χ | 0.74 | 1.82 | 3.00 | 4.00 | 5.00 | 6.00 | 7.00 | 8.00 |

**Candidate A has a correlation-1 linear trail through eight rounds at `n = 8`** — a total linear break at that width.  At `n = 10` and `11` it settles to exactly 1.00 bit per round, an integer clean enough to indicate a structural correlation-`1/2` approximation per round rather than a measured average.

Two caveats before this reads as harsher than intended: A is a Feistel whose halves are `n/2 = 4` bits at `n = 8`, which is degenerate, so the total break is plausibly a small-width artefact; and 1.00 bit/round still clears §11.30.1's `2/3` criterion.  It is nonetheless enough to settle the comparison — A is the only candidate exhibiting a probability-1 trail of any length on either axis at any width measured, and B beats it on both axes everywhere.

**§11.32.5 What this does for TODO #251.**  #251's own text allows unblocking "by a decision to accept small-width comparative evidence as sufficient — which is a legitimate call, but must be made explicitly and recorded, not arrived at by default."  Three things bear on that call:

- **The evidence is stronger than #246 had**, in the way that matters: it rests on the transient rather than on saturated slopes, and the transient is the width-independent part.
- **It is still not a bound.**  B has no measurement window at reachable widths; #252 and #254 are not closed by this and their targets are unchanged.
- **The case for urgency is weaker than when #251 was filed.**  §11.30 found the deployed round meets the linear criterion at every width measured (settled 0.93–0.95 against 2/3), and §11.28 found the per-key gap does not sink the differential margin.  The thing candidate B was meant to fix looks less broken than it did when #246 proposed it.

So the decision remains a judgement call — a five-construction MAJOR, on comparative evidence that is now well founded but still not a bound, against a deployed construction not known to be failing.  What this section removes is the reason to *defer* it: the evidence base is no longer methodologically broken.

---

### 11.33 TODO #255: deriving NL-FSCX v3's round count

TODO #251 declined to migrate the v2 family to candidate B; TODO #255 instead ships it as a new primitive, **NL-FSCX v3**, alongside v2.  #255 gates every step of that work behind one question — how many rounds? — because `R_VALUE = 3n/4` is v2's number and carries no justification for a different round function.  This section derives it.  Reproduce with `SecurityProofsCode/nl_fscx_v3_round_count.py`; the cost figures come from `benchmarks/v3_round_cost.c`.

The derivation rests on something v2 does not have, and yields the family's first per-round trail bound on either axis.

**§11.33.1 The criterion, with the round count free.**  §11.30.1 fixed the trail criterion for an `n`-bit block cipher run for `r` rounds: writing `s` for the per-round trail weight, a differential distinguisher dies once `s_diff · r >= n` and a linear one once `s_lin · r >= n/2`.  For v2 the round count is *not* free — `3n/4` is tied to the block size — so the width cancels and the criterion collapses to two pure numbers, `s_diff >= 4/3` and `s_lin >= 2/3`, neither of which has been established (§11.30, §11.31; #252 and #254 both open).

For v3 the round count *is* free.  The criterion therefore does not collapse, and at `n = 256` reads `r >= 256/s_diff` and `r >= 128/s_lin`.  **Note the direction.**  #252 and #254 are stuck trying to show v2's slopes are large *enough*; here any provable *lower bound* on the slope immediately yields a sufficient round count.  That is a strictly easier problem.

> **Superseded in part by §11.34 (SecurityProofs-8.md, TODO #255).**  The floor below is a *layer-wise* bound charged to χ alone, and it carries — correctly — the caveat that within-round clustering can beat it.  §11.34.3 closes that caveat exactly: the **round-level** differential floor is `4 - log2(5) = 1.6781` bits, not `2`, the gap being clustering across the addition's carry, and it is reached by a lemma this section did not have (the two members of a pair always share the carry into their *lowest active row*).  The consequence for §11.33.6 is that the criterion needs `r >= 153`, not `r >= 128`: **`R3_VALUE = 160` still clears it, but at 1.05× rather than the 1.25× recorded below.**  The linear axis and the round count itself are unchanged.

**§11.33.2 The floor theorem.**  *Let the v3 round be* `chi_rows ∘ (+delta) ∘ M ∘ (xor B, xor C_i)` *on `n` bits, with `M` invertible and the rows an arbitrary partition of `n` into **odd** parts.  Then in the layer-wise trail model every `r`-round differential trail has weight at least `2r`, and every `r`-round linear trail at least `r`.*  Unconditional — no assumption on the key, the constants, the row lengths, or `n`.

*Proof.*  (a) The difference entering χ is never zero: XOR by a constant preserves a difference, `M` is invertible, and `x -> x + delta` is injective, so a nonzero difference cannot be absorbed by the addition.  Dually for masks, since a linear trail has every mask nonzero by definition and `M^T` is invertible.  (b) Hence at least one row is active every round.  (c) One active row costs at least 2 bits differentially and 1 bit linearly, and this is *uniform in the row length* — measured exhaustively, χ over a row of length 3, 5, 7, 9 or 11 gives exactly `2.0000` and `1.0000` in every case.  Inactive rows contribute a factor 1 and cost nothing.  Summing over `r` rounds gives `2r` and `r`. ∎

**§11.33.3 Why v2 has no floor, as a theorem in the opposite direction.**  The result needs a non-linear layer in which *every* nonzero difference costs something.  v2's round is linear-then-add-constant, and such a round has a probability-1 one-round differential for every key: the MSB difference passes the addition untouched because the carry it generates falls off the top and is discarded (§11.28.3).  v2's per-round differential floor is therefore exactly 0, and no round count repairs it.  Measured at the three widths where `M` is invertible and an exhaustive DDT is reachable, the deployed round's worst-case one-round weight is `0.00` on both axes at `n = 8`, `10` and `11` — exactly as the argument predicts.

**§11.33.4 The 3-row disqualification.**  §11.33.2 bounds a *trail* — a fixed intermediate difference before χ each round.  What actually composes across rounds is the round's own DDT entry, which **sums over** those intermediates, so within-round clustering can beat the trail bound.  It is not a small effect: at `n = 8` with rows `(3,5)` and key 218, the differential `0xb7 -> 0x003` holds with probability `1/2` — weight `1.00` against a floor of `2.00` — clustering over two intermediates each individually capped at χ's `1/4`.

Checking the floor against the composite round turns up a design constraint that had not been recorded.  It is a **weak-key** property, not a universal one, which is why a small key sample misses it: exhaustively over all 256 keys at `n = 8`, counting keys for which the round has a *correlation-1* linear approximation — weight `0.00`, a complete break at any round count:

| rows (low row first) | correlation-1 keys | of those, `delta(B)` odd |
|---|---|---|
| (3, 5) | **112 / 256** | 112 / 112 |
| (5, 3) | 12 / 256 | 0 / 12 |

With the 3-row **at the bottom** the weak set is *exactly* the keys whose `delta(B)` is odd — all 112 of them, and no others — and the approximation always lies on the same bit, the top bit of the 3-row.  The mechanism is visible in that: bit 0 of a sum has no carry-in, so the low bit entering χ is affine in the input, and a row of three has too little room to destroy the resulting correlation.  With the 3-row **at the top** the `delta`-odd class vanishes entirely, leaving a residue of 12/256.  So there are two effects and they separate cleanly: **a 3-row anywhere is bad, and a 3-row holding the LSB is catastrophic.**

At `n = 10`, where a partition with no 3-row exists, the same comparison over a 12-key sample:

| `n` | rows | 3-row? | diff min | diff `<= 1` | lin min | correlation-1 |
|---|---|---|---|---|---|---|
| 10 | (3, 7) | **yes** | 1.000 | 7/12 | 0.000 | 7/12 |
| 10 | (5, 5) | no | 1.678 | 0/12 | 0.193 | 0/12 |

The 3-row partition puts about half its keys at half the differential floor and gives about half of them a correlation-1 linear approximation; the all-rows-5 partition does neither for any key sampled, and a separate 150-key run at `(5,5)` finds no correlation-1 key and a stable minimum of `0.193` with median `0.678`.

*Isolated*, χ over a 3-row measures the same `2/1` as any other odd length (§11.33.2).  It fails only in composition — which is exactly why an S-box-level check misses it.

Two consequences follow.

- **A constraint on v3.**  The partition must have **minimum row length 5**, and the implementation must assert it.  The specified `256 = 47×5 + 3×7` satisfies it, and also puts a 5-row at the LSB — but the stated reason for that partition had been only that every row be *odd* (bijectivity) and *short* (degree).  Oddness is not sufficient, and 3 is odd.  This is now the binding constraint.
- **A correction to §11.32.**  The small-width scripts build their partition with `odd_partition(n)`, which returns `(3,5)` at `n = 8` — a 3-row holding the LSB, the catastrophic placement.  **The `n = 8` column of §11.32.3, and the `n = 8` table of §11.32.4's candidate-B row, therefore measured the degenerate variant rather than the proposed design**, as did #246's originals, with roughly half their keys drawn from a broken class.  The `n = 10` partition `(5,5)` and `n = 11` partition `(11,)` are sound and carry those sections' conclusions, so #246's ordering is undisturbed; but the `n = 8` figures for B should be read as void.

**§11.33.5 The multi-round window.**  §11.33.4's one-round worst case is a valid lower bound on a trail's per-round weight but a loose one — it assumes the cheapest round can be taken every round, which the trail structure forbids.  The exact multi-round optimum, by dynamic programming over round DDTs and LATs, settles how loose.  Subject to §11.31's ceiling, only the first two rounds are meaningful at reachable widths — #252's problem restated, and not solved here.  Within that window the differential increments sit **at** the floor of 2 (`1.96`, `2.45` at `n = 10`; `2.00`, `2.00` at `n = 11`) and the linear increments straddle **1** (`0.80`, `1.05`; `0.78`, `1.58`), well above §11.33.4's worst-case single round.  The cheapest single round is several times cheaper than any round the trail can actually chain, so the worst-case figure is loose by about that factor and §11.33.2's floor is the better estimate on both axes.

**§11.33.6 The derived count.**  Putting §11.33.1's criterion together with §11.33.2's floor at `n = 256`:

| axis | requirement | floor | minimum `r` |
|---|---|---|---|
| differential | `r >= n / s_diff` | `s_diff >= 2` | 128 |
| linear | `r >= (n/2) / s_lin` | `s_lin >= 1` | 128 |

Both axes land on the same number: **`r_min = n/2 = 128`, against a proven floor rather than a measured slope.**  This is the first round count in the family with that property; v2's `3n/4 = 192` rests on slopes that #252 and #254 have not been able to establish at all.

`r_min` is where the criterion is met exactly, so shipping there would leave no margin.  Two facts argue for margin and one against.  *For:* the floor bounds a trail, and §11.33.4 showed clustering can beat a trail bound comprehensively; with minimum row 5 the differential gap measures at essentially zero, but the **linear gap is real** — the worst single round measured is `0.193` against a floor of `1.00`, a tail well below the median but a stable one, and its behaviour at `n = 256` is not established.  That is #254's open question, which v3 does not close.  *Against:* §11.33.5 shows the cheap linear round is not chainable — treating `0.193` as the slope would demand `r >= 664`, which the multi-round window contradicts directly.

A 1.25× margin covers the measured gap without pricing in a slope the evidence contradicts:

| | rounds | basis |
|---|---|---|
| v2 (deployed) | 192 | `3n/4`, inherited, no floor known |
| v3 floor minimum | 128 | `n/2`, proven trail floor |
| **v3 shipped** | **160** | **`5n/8`, 1.25× margin** |

Stated plainly, as #255 requires: the margin chosen is **1.25× over a proven floor**, the residual risk it covers is linear clustering at full width, and #254 is the item that would let it be tightened or would force it wider.  `5n/8` is integral for every `n` divisible by 8, covering 256 and the 32-bit assembly width; v2's `3n/4` needed only a multiple of 4, so this is a slightly stronger constraint on any future width.  **#255's expectation is met on rounds: v3 needs materially fewer than v2 — 160 against 192 — because it earns more per round.**

**§11.33.7 Cost, and a correction to #255's own figure.**  #255 states the change costs "+57% per round" and reasons that fewer rounds may offset it outright.  That figure is a misreading of #246 §5, where +57% is the cost of **masking** the χ layer relative to masking the modular addition the family already needs.  There is no masked v2 anywhere in the suite, so it is not the cost of the shipped path, and the unmasked cost had never been measured.

Measured now, both rounds in the same `4×64`-bit limb representation with `delta(B)` precomputed for each:

| | per round | per 256-bit block | vs v2 |
|---|---|---|---|
| v2 @ 192 rounds | 37.3 ns | 7.16 µs | 1.00× |
| v3 @ 160 rounds | 79.2 ns | 12.67 µs | **1.77×** |

χ is implemented there as a real one would be — not bit by bit, but as two shift-and-mask row rotations, since the 47 five-bit rows and the 3 seven-bit rows are each contiguous and uniform — and is validated bit-exactly against a per-row reference before timing, so the ratio is that of a correct fast implementation rather than a placeholder.  The per-round ratio is `2.12`–`2.17×` across runs.

**So the fewer rounds do not offset the per-round cost, and #255's hope of a cost-neutral v3 does not survive measurement.**  The trade on offer is unambiguous and should be recorded as such: **v3 buys the family's first proven per-round trail bound, on both axes, for roughly 1.8× the work.**  Whether that is worth shipping is a decision rather than a measurement — but it is now a decision with numbers under it.  Two caveats: this is one x86-class host at one optimisation level, so the ratio will differ on AVR (which #255 puts out of scope) and under masking, where #246 §5's +57% is the relevant figure and applies on top.

---

---

> **Continued in Part 8 — §11.34–§11.36** (SecurityProofs-8.md): NL-FSCX v3 — Exact Row Analysis · Asymptotic Trail Slopes
