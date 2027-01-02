# Formal Cryptographic Analysis of the Herradura Cryptographic Suite — Part 5

**Status:** See Part 1 (SecurityProofs-1.md) for full status header.

> **This is Part 5 of a split document.**
>
> - **Part 1 — §1** (SecurityProofs-1.md): Algebraic Foundations
> - **Part 2 — §2–§8** (SecurityProofs-2.md): Protocol Analysis · Security Analysis · Summary Tables · Quantum Attack Analysis · Experimental Code Index
> - **Part 3 — §9–§10** (SecurityProofs-3.md): Non-Linear Proposals · v1.4.0 Migration
> - **Part 4 — §11–§11.8.2** (SecurityProofs-4.md): Non-linearity and Post-quantum Extensions · NL-FSCX v1/v2 · HKEX-RNL
> - **Part 5 — §11.8.3–§11.8.14** (this file): PQ Signature Options · HPKE-Stern-KEM
> - **Part 6 — §11.9** (SecurityProofs-6.md): HFSCX-256-DM
> - **Part 7 — §11.10–§11.13, §11.15–§11.33** (SecurityProofs-7.md): Zero-Knowledge Proof Extensions · Research-Review Sections
> - **Part 8 — §11.34–§11.36** (SecurityProofs-8.md): NL-FSCX v3 — Exact Row Analysis · Asymptotic Trail Slopes
> - **Part 9 — §11.37–§11.42** (SecurityProofs-9.md): The Width Residue · The Annealed Threshold at n = 256 · The Pair Correlation · The Quenched Check · The Certified Ladder · The Exact Slope
> - **Part 10 — §11.43–§11.100** (SecurityProofs-10.md): The Local Certificate · The Local Certificate at n = 256 · The Linear Hull, Measured · Where the Cycles Pay · Two Routes Without a Potential · The Coupled Ladder · The Period Exponent · The Period Series to n = 19 · The Period Series to n = 20 · The v3 Trail Criterion · The v3 Linear Slope · The v2 Measurement Audit · The Period Series Over Keys · The Implicit Solver · The Transient Over Keys · The Quantiles Over Keys · The Short-Window Class · The Discount as a Share · The Long-Window Keys · The Series at n = 22 · The Tail and the Arc · The Arc Curve · The Gap Curve · The Gap at n = 23 · The Series at n = 23 · The v2 and v3 Rating Review · NL-FSCX v1 in Its n/4-Round Modes · The Floor Under v1's Cores · Breaking the Cores · v1's Modes at 3n/4 Rounds · v1's Remaining Sites · 32-bit Targets at 3n/4 · HFSCX-256 Moves to MMO · Schnorr and Stern Leave v1 · Who Sets v2's Key · The n = 22 Fail Share · The Fail-Share Fall · The Fall Within a Class · Would an Arc Screen Help? · The v3 Worst Class at n = 17 · The Literature, June–November 2026 · Stern-L Against Sieving ISD · The v3 Row Windows · The v3 Wide Windows · The v3 Slope at n = 20 · CIAT Randomness Tests · The v3 Slope at n = 22 and 25 · A v3 Floor for Every Key · A Sharper v3 Floor per Key · A Coupled v3 Floor for Every Key · Pair Rows for the v3 Floor · The Row Below the Top · The v2 Sweep Bound · The v2 Linear Certificate · The Period Series to n = 22 · Exact Trail Search at n = 256 · A KEM on HKEX-RNL’s Ring · HQC, Evaluated

---

### 11.8.3 Option A — HPKS-WOTS-F: Winternitz OTS with NL-FSCX v1

> **TODO #347 (v10.0.0), superseding the note below:** HFSCX-256 runs its compression at 3n/4 = 192 rounds and is production-track (conjectured) again, so HPKS-WOTS and HPKS-XMSS are no longer demo-only on its account; their current ratings are in SECURITY.md. Since TODO #351 (v11.0.0) the compression is Matyas–Meyer–Oseas (SecurityProofs-10.md §11.75). The note below is the record that preceded it (TODO #452).
>
> **TODO #346 (v9.5.67):** HPKS-WOTS and HPKS-XMSS are demo-only since, with HFSCX-256, whose compression function has zero proven margin against semi-free-start collisions (SecurityProofs-10.md §11.69).

**Construction.**  Fix Winternitz width $w$ and set $\ell = \lceil|H_\mathrm{msg}|/\log_2 w\rceil$ where $|H_\mathrm{msg}|$ is the message-hash output length in bits.  Define the hash chain:

$$h(x) = F_1^{n/4}\bigl(\mathrm{ROL}(x, n/8), x\bigr)$$

(the same function used as the HKEX-RNL KDF in §11.4.2, with seed-rotation active from step 1).

- **Key generation.**  Draw $\mathrm{sk}_i \xleftarrow{R} \{0,1\}^n$ for $i = 0, \ldots, \ell-1$.  Publish $\mathrm{pk}_i = h^{w-1}(\mathrm{sk}_i)$.
- **Sign($\mathrm{msg}$).**  Compute $(d_0, \ldots, d_{\ell-1})$ from $H_\mathrm{msg}(\mathrm{msg})$ in base $w$.  Release $\sigma_i = h^{w-1-d_i}(\mathrm{sk}_i)$.
- **Verify.**  Accept iff $h^{d_i}(\sigma_i) = \mathrm{pk}_i$ for all $i$.

For multi-message use, combine OTS leaves in a Merkle tree (using $h$ as the tree hash) for XMSS-style stateful signatures, or embed in a hypertree for SPHINCS+-style stateless operation.

**Theorem 16 — EUF-CMA Security of HPKS-WOTS-F.**

If $h$ is a one-way function, then HPKS-WOTS-F is EUF-CMA secure for a single signing query with:

$$\Pr[\mathrm{forge}] \leq \ell \cdot \Pr[\text{invert}(h)].$$

*Proof.*  Any forger $\mathcal{A}$ producing $(d', \sigma')$ for $m' \neq m$ must, for some index $i$, produce $\sigma'_i$ with $h^{d'_i}(\sigma'_i) = \mathrm{pk}_i$ and $d'_i \neq d_i^{\ast}$.  Only $d'_i > d_i^{\ast}$ is useful (smaller $d'_i$ would reuse a revealed chain value).  Then $\mathcal{A}$ has computed $\sigma'_i$ with $h^{d'_i - d_i^{\ast}}(\sigma'_i) = \mathrm{pk}_i$, i.e.\ a preimage inversion starting from the released $\sigma_i^{\ast} = h^{w-1-d_i^{\ast}}(\mathrm{sk}_i)$.  This contradicts the OWF assumption.  A union bound over $\ell$ indices gives the stated bound. $\blacksquare$

**Quantum analysis.**  Grover's algorithm finds a preimage of $h^k$ in $O(2^{n/2})$ quantum queries.  By Corollary 2, NL-FSCX v1 preimage inversion (after $\geq 2$ rounds, which $n/4$ rounds certainly satisfies for $n \geq 8$) is a degree-$n$ system for which no sub-exponential quantum solver is known.  For $n = 256$: $2^{128}$ quantum query lower bound.

**Honest limitation.**  Theorem 16 reduces security to the NL-FSCX v1 one-wayness assumption, which is a **new assumption** not yet reduced to a studied hard problem.  Corollary 2 rules out Gröbner-basis algebraic attacks, but non-algebraic exploits are not excluded.  Independent cryptanalysis of NL-FSCX v1 as an OWF is required before deployment.

**Cryptanalytic evidence (TODO #74, v1.9.2).**  `SecurityProofsCode/nl_fscx_owf_analysis.py` applies five classical techniques to $F_{1}^{n/4}(\cdot, B)$ with fixed $B$; results are summarised below.

*Differential analysis.* At $n = 8$, the maximum differential probability (MDP) is strongly $B$-dependent: for generic $B$ (e.g. $B = \text{0xa5}$) MDP falls to $\approx 0.10$ at $r = 8$, while sparse-bit $B$ values (e.g. $B = \text{0x3c}$) retain MDP $\approx 0.77$ at $r = 8$, indicating degenerate differential trails along those $B$ values.  At $n = 32$, $r = 8$: zero repeated $(dA, dY)$ pairs in $10^5$ trials, consistent with uniform differential distribution.

*Linear bias.* At $n = 8$ the max Walsh bias falls to $0.24$–$0.40$ at $r = 8$; at $n = 32$, $r = 8$ the sampled max bias ($0.070$) is within the Bernstein random-function bound ($0.087$), consistent with no exploitable linear structure.

*Rotational cryptanalysis.* For all rotation amounts $k \in \{1,2,4,7,8,16\}$ at $n = 32$, $r = 8$, the fraction of random pairs $(A, B)$ satisfying $F_{1}^r(\mathrm{ROL}(A,k), \mathrm{ROL}(B,k)) = \mathrm{ROL}(F_{1}^r(A,B), k)$ is approximately $1$–$6$%, far above the $2^{-32}$ expectation for a random function.  This structural correlation is inherited from the FSCX linear base (exactly rotation-equivariant by construction); the integer-carry non-linear term only partially breaks it.  See the **Rotational structure** follow-up below (TODO #75) for a full characterisation of which protocol uses are affected.

*B=0 degeneracy.* $F_{1}^r(A, 0) = L_{r}(A)$ is confirmed GF(2)-linear and **singular** (rank 2/8 for $L_{2}$ at $n = 8$), meaning $F_{1}^r(\cdot, 0)$ collapses most inputs.  All protocol instantiations have $\Pr[B = 0] = 2^{-n}$, negligible.

*MITM preimage.* Exhaustive enumeration at $n = 20$, $r = 5$ shows $28.1$% image coverage (average preimage count $3.52$).  Non-injectivity means backward enumeration requires $O(2^n)$ forward work, confirming MITM provides no asymptotic speedup.

*Open concerns from this analysis.* (1) Sparse-bit $B$ values exhibit elevated MDP at $n = 8$; large-$n$ behavior is characterised in the sparse-$B$ follow-up below (TODO #125) — the elevation persists at $n = 32$ and the safe-use bound is $\text{wt}(B) \geq n/2$.  (2) No formal hardness reduction to any studied problem.  Independent expert cryptanalysis is required before deployment.  (The rotational concern is characterised in the follow-up analysis below.)

**Rotational structure (TODO #75, v1.9.3).**  `SecurityProofsCode/nl_fscx_rot_analysis.py` resolves the rotational open concern by separating *one-sided* rotation ($A$ rotated, $B$ fixed) from *two-sided* rotation (both rotated simultaneously).

*One-sided rotation (B fixed).* For all $r$ and $k$ tested, $\Pr_{A}\bigl[F_{1}^r(\mathrm{ROL}(A,k), B) = \mathrm{ROL}(F_{1}^r(A,B), k)\bigr] < 10^{-5}$ (zero hits in $10^5$ trials per configuration).  The structural reason: one-sided equivariance requires $\mathrm{ROL}(\mathrm{ROL}(A,k)+B, n/4) \oplus \mathrm{ROL}(A+B, n/4+k)$ to equal the $A$-independent constant $M(B) \oplus M(\mathrm{ROL}(B,k))$, a condition that does not hold for generic $B$.

*Two-sided rotation (both inputs rotated).* The two-sided probability $p_{\text{rot}}(r,k)$ follows a power law rather than geometric decay:

$$p_{\text{rot}}(r,k) \approx C(k) \cdot r^{-\alpha(k)}$$

where empirically $\alpha(1) \approx 0.96$, $C(1) \approx 0.42$ and $\alpha(8) \approx 1.88$, $C(8) \approx 0.65$.  At the protocol round count $r = n/4 = 64$ for $n = 256$: $p_{\text{rot}}(64,1) \approx 0.78$%, requiring approximately $90$ query pairs for a $50$%-advantage random-oracle distinguisher ($q \approx \ln 2 / p$).

*Protocol impact.* All PRF uses of $F_{1}$ have a fixed key $B$: the Stern-F row generator $F_{K}(i) = F_{1}^{n/4}(\mathrm{ROL}(K \oplus i, n/8), K)$, the HSKE-NL-A1 keystream, and the HFSCX-256-DM compression function.  These are one-sided; $p \approx 0$ — **rotation-safe**.  The HPKS-WOTS-F hash chain $h(x) = F_{1}^{n/4}(\mathrm{ROL}(x, n/8), x)$ is two-sided (rotating $x$ rotates both $A$ and $B$), so a $\approx 90$-pair random-oracle distinguisher exists.  However, Theorem 16 reduces HPKS-WOTS-F to the OWF assumption on $h$, not to a random-oracle assumption — the distinguisher does **not** break Theorem 16.

*Conclusion.* The rotational NOTE from TODO #74 is now fully characterised: it is a polynomial-query random-oracle distinguisher against the WOTS hash chain that does **not** affect the current security proofs.  It is a design concern only for future constructions requiring $h$ to behave as a random oracle.

**Sparse-B rotational characterisation (TODO #125, v1.9.88).**  `nl_fscx_rot_analysis.py` §6–§8 resolve the sparse-$B$ open concern at $n = 32$ by stratifying the two-sided rotational rate by the Hamming weight of $B$ (50 000 trials per stratum, $r = 8$).

*Stratified rates (Q1).*  Sparse $B$ massively elevates the two-sided rate: at $\text{wt}(B) = 1$ the rate is $0.86$ at $k = 1$ — a $64\times$ elevation over the uniform-$B$ baseline ($0.058$).  The elevation decays monotonically with weight: $50\times$ at $\text{wt}(B) = 2$, $30\times$ at $4$, $10\times$ at $8$, and baseline parity at $16$.  The structural reason mirrors §1: with few set bits in $B$, the integer carry chain in $\mathrm{ROL}(A + B, n/4)$ is short, so the carry-mismatch events that break FSCX's exact rotation-equivariance are rare.  The $n = 8$ MDP elevation flagged by TODO #74 is therefore **not** a small-$n$ artifact — it persists at $n = 32$ and is expected at all $n$.

*Threshold weight (Q2).*  A fine-grained sweep places the safe-use threshold at $\text{wt}(B) \geq 16 = n/2$: the maximum elevation over baseline is $2.7\times$ at $\text{wt}(B) = 12$ and $0.8\times$ at $16$.  Safe-use lower bound for PRF applications: **$B$ density $\geq 1/2$**, i.e. $\text{wt}(B) \geq n/2$.  Uniformly random keys satisfy this with overwhelming probability (a binomial tail of $2^{-0.03n}$ order); the bound only constrains adversarially chosen or structured $B$.

**2025 automated RX-differential search re-check (TODO #158).**  "An Automatic Search
Framework for Rotational-XOR Differential Characteristics of ARX Ciphers" (2025,
doi:10.1007/s10623-025-01571-6) proposes a CNF/SAT-based automated search over the full
RX-difference space (rotation $k$ *and* an XOR-difference component, not just pure
rotation) for ARX ciphers, finding longer characteristics for SPECK/CHAM/SPARX/Ballet
than prior hand/semi-automated analysis. FSCX's linear map $M = I \oplus \mathrm{ROL}
\oplus \mathrm{ROR}$ is pure XOR-rotation and commutes exactly with both operations, so
it contributes probability $1$ to every RX-differential trail regardless of the
XOR-difference component — all probability mass in an NL-FSCX v1 round comes from the
$\mathrm{ROL}((A+B) \bmod 2^n, n/4)$ modular-addition term, which is exactly the kind of
object the paper's addition-specific propagation rules describe. The paper's full text
is paywalled beyond its abstract, so its exact CNF encoding could not be reproduced.

**Reproducing it proved unnecessary.**  For NL-FSCX v1 the RX-difference search space
collapses far enough to be solved *exactly*, which is strictly stronger than any
heuristic SAT/SMT trail search the paper could run.
`SecurityProofsCode/nl_fscx_rx_exact_search.py` carries this out and supersedes the
earlier Monte-Carlo hill-climbing stand-in (`nl_fscx_rx_differential_2025.py`), whose
estimates were within sampling noise and covered only single-round transitions.

*Reduction.*  Write the RX-relation with rotation offset $\gamma$ as $\bar{A} =
\mathrm{ROTL}(A,\gamma) \oplus da$ and $\bar{B} = \mathrm{ROTL}(B,\gamma) \oplus db$, and
put $dS = (\bar{A} + \bar{B}) \oplus \mathrm{ROTL}(A+B, \gamma)$.  Then the round's output
RX-difference is exactly

$$dY = M(da) \oplus M(db) \oplus \mathrm{ROL}(dS, n/4)$$

verified over 4000 random $(n, \gamma, da, db, A, B)$ against the deployed round function.
So $M$ contributes probability $1$, $dY$ is a *bijection* of $dS$, and the whole search
space is the RX-differential of modular addition — no trail branching survives the linear
layer at all.

*Exact solver.*  Matching bit $i$ of the barred sum against bit $j = (i-\gamma) \bmod n$
of the rotated unbarred sum gives, at every position, $\bar{c}_i \oplus c_j = da_i \oplus
db_i \oplus dS_i$ for the two addition carry chains.  Hence $dS$ is fully determined by
the carry pair, and an $O(n)$ dynamic program over states $(c_j, \bar{c}_i)$ computes the
exact distribution (the unbarred chain wraps, so its entering carry is guessed and checked
for consistency).  Validated against brute force over all $2^{2n}$ pairs at $n=8$: **0
mismatches**.

*Certified single-round optimum.*  Exhaustively enumerating **every** $(da, db, dS)$ and
every $\gamma$ at $n=8$ — a certified optimum, not a sampled one — the best characteristic
is $(da, db, dS) = (0,0,0)$ for all $\gamma$, i.e. exactly the pure-rotational slice
TODO #75/#125 already measured:

| $\gamma$ | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|
| optimal $p$ | $0.3779$ | $0.3174$ | $0.2900$ | $0.2822$ | $0.2900$ | $0.3174$ | $0.3779$ |

The probability is symmetric under $\gamma \mapsto n-\gamma$, is maximised at $\gamma=1$,
and decreases toward $1/4$ at $\gamma = n/2$.  At $\gamma=1$ it converges to $3/8 =
2^{-1.415}$ as $n$ grows ($0.37793$ at $n=8$, $0.37501$ at $n=16$) — reproducing the
classical rotational probability of modular addition, an independent check on the solver.
**The open question this item posed is therefore answered in the negative: no nonzero-XOR
RX-difference beats the pure-rotational one.**

*Multi-round.*  Building the full $2^n$-state transition graph and running a max-product
DP over rounds (with $B$ held constant, as in `nl_fscx_revolve_v1`) gives the optimal
$r$-round trail — the chained analysis the earlier stand-in could not perform.  For
$db=0$ the optimum is again exactly the pure-rotational trail, decaying geometrically at
$2^{-1.40}$ per round; nonzero $db$ is strictly worse.

*The trail methodology is not tight here.*  Comparing that trail estimate against $p$
measured **exactly** over all $2^{2n}$ pairs at $n=8$, $\gamma=1$:

| $r$ | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|
| exact $p$ | $0.3779$ | $0.2134$ | $0.1463$ | $0.1156$ | $0.0999$ | $0.0915$ |
| trail estimate | $0.3779$ | $0.1428$ | $0.0540$ | $0.0204$ | $0.0077$ | $0.0029$ |
| understated by | $1.0\times$ | $1.5\times$ | $2.7\times$ | $5.7\times$ | $13\times$ | $31\times$ |

The Markov/round-independence assumption underpinning *all* trail search — the paper's
methodology included — understates the true probability by a factor that grows without
bound, because $B$ is reused every round and successive rounds are strongly dependent.
This is the structural reason TODO #75/#125 found power-law rather than geometric decay.
Trail search therefore cannot be the binding analysis for NL-FSCX v1: it produces a bound
that is not merely loose but increasingly so, and the **direct measurement** of
TODO #75/#125 remains the operative characterisation.

*Corroboration at $n=16$.*  An exact sweep over all $(da, db)$ of Hamming weight
$\leq 2$ at $\gamma=1$ again finds the pure-rotational baseline optimal ($0.375011$,
matched but never beaten), and the same Markov gap appears — sampled $p$ against the
trail estimate runs $1.0\times$, $1.5\times$, $2.7\times$, $5.4\times$, $11.7\times$,
$26.4\times$ over rounds 1–6.  Neither conclusion is an artefact of the small $n=8$
instance where exhaustive certification is affordable.

*HFSCX-256-DM impact (Q3).*  For the compression function $C_{\text{DM}}(s,m) = F_{1}^{2n}(s, m) \oplus s$ with adversarially sparse message blocks $\text{wt}(m) \in \{1,2,4\}$: the **one-sided** rate in the chaining value $s$ remains $\approx 0$ ($\leq 4 \times 10^{-5}$ at $r = 64$), so a sparse message alone gives no rotational distinguisher — the per-call PRF safety of §5 is weight-independent.  The **two-sided** related-message rate (attacker submits both $m$ and $\mathrm{ROL}(m,k)$ with rotated chaining values) is *not* suppressed by iteration: $0.77$ at $\text{wt}(m) = 1$, $r = 64$, $k = 1$ (versus $0.86$ at $r = 8$), consistent with the §3 power law.  This is unrealisable against the Merkle-Damgård chain itself because the attacker does not control $s$ — the fixed IV breaks the required $s \to \mathrm{ROL}(s,k)$ alignment at the first block — but it is a documented related-message property: any future mode that lets an attacker align rotated chaining values with rotated sparse messages inherits a high-probability rotational distinguisher.

**HPKS-XMSS-F implementation (v1.9.39, TODO #97).** The HPKS-WOTS-F and HPKS-XMSS-F constructions are now implemented in the suite (Python) and CLI.

*Parameters.* $w = 16$ (Winternitz), $\ell_1 = 64$ message digits, $\ell_2 = 3$ checksum digits (max checksum $64 \times 15 = 960 < 16^3$), $\ell = 67$ chains total. Tree height $h = 10$ by default ($2^{10} = 1024$ leaves per key pair).

*Hash chain.* $h(x) = F_1^{n/4}(\mathrm{ROL}(x, n/8), x)$ at $n = 256$, identical to Theorem 16.

*Keygen.* Leaf seed $\text{sk}(i,j) = \text{HFSCX-256}(\text{master-seed} \mathbin\| \text{idx-32} \mathbin\| j_{16})$ for leaf index $\text{idx}$ and chain index $j \in \{0,\ldots,\ell-1\}$. Public key $\text{pk}(i,j) = h^{w-1}(\text{sk}(i,j))$. Leaf node $= \text{HFSCX-256}(0\text{x00} \mathbin\| \text{pk}(i,0) \mathbin\| \cdots \mathbin\| \text{pk}(i,\ell-1))$ (RFC 6962 domain separation). XMSS public key $= $ Merkle root of $2^h$ leaf nodes (§78.J accumulator).

*Sign.* Encode $\text{HFSCX-256}(\text{msg})$ as 64 base-16 digits; append 3-digit checksum. Release $\sigma_j = h^{w-1-d_j}(\text{sk}_j)$ per chain. Include Merkle authentication path for the leaf.

*Verify.* Recover $\text{pk}_j = h^{d_j}(\sigma_j)$ for all $j$; compute leaf hash from recovered pk; verify Merkle path against root. No stored public key needed in the signature: the pk is fully determined by $(\text{msg}, \sigma)$.

*State management.* Each signing operation consumes one leaf. The CLI tracks the next leaf index in a sidecar file `<key>.idx`. Exhaustion of all $2^h$ leaves is detected and rejected with an error. Re-use of the same leaf with a different message would allow an attacker to compute the SK from two partial chain openings (standard WOTS forgery); the state file prevents this in normal operation.

*Security.* Inherits Theorem 16 (EUF-CMA under NL-FSCX v1 OWF) and the standard Merkle-tree argument: forging an XMSS signature requires either (a) forging a WOTS signature on some leaf, or (b) finding a collision in HFSCX-256 (used as the Merkle hash). Bound: $\Pr[\text{forge}] \leq 2^h \cdot \ell \cdot \Pr[\text{invert}(h)] + \Pr[\text{collision in HFSCX-256}]$.

---

### 11.8.4 Option B — HPKS-Stern-F and HPKE-Stern-F (Code-Based via FSCX PRF)

Option B reduces security to **syndrome decoding**, which is NP-complete [Berlekamp-McEliece-Van Tilborg 1978] and has no known polynomial quantum algorithm.  NL-FSCX v1 acts as a pseudorandom generator for the public parity check matrix; all hardness derives from the code, not from assumptions about FSCX invertibility.

**Public matrix generation.**  For an $(N, k, t)$-code, generate the $(N-k) \times N$ binary parity matrix $H$ row by row:

$$H_i = \text{HFSCX-256-DM}\bigl(F_1^{n/4}(\mathrm{ROL}(\mathrm{seed} \oplus i, n/8), \mathrm{seed})\bigr) \bmod 2^n, \qquad i = 0, \ldots, N-k-1.$$

The outer HFSCX-256-DM finalization (deployed in v1.9.35, TODO #88) removes the NL-FSCX range compression documented below, so each row is drawn from the full digest range.  Under the PRF assumption for NL-FSCX v1 (implied by the OWF assumption via the GGM PRG-to-PRF construction [Goldreich-Goldwasser-Micali 1986]), $H$ is computationally indistinguishable from a uniformly random binary matrix.

**PRF Verification — Algebraic and Experimental Evidence.**

The security of Option B depends critically on NL-FSCX v1 behaving as a PRF.  The following analysis establishes, algebraically and empirically, that NL-FSCX v1 passes every canonical distinguishing test that linear FSCX fails.  All experiments use $n = 32$, $r = n/4 = 8$ steps, and 10 000-trial sample sizes; the script is `SecurityProofsCode/nl_fscx_prf_analysis.py`.

Two instantiations are tested:

$$F_K(i) = F_1^{n/4}\bigl(\mathrm{ROL}(K \oplus i, n/8), K\bigr) \qquad \text{(Stern-F row generator)}$$

$$G_K(i) = F_1^{n/4}\bigl(\mathrm{ROL}(K, n/8), K \oplus i\bigr) \qquad \text{(HSKE-NL-A1 keystream)}$$

The linear FSCX baseline $H_K(i) = M^r \cdot \mathrm{ROL}(K \oplus i, n/8) \oplus S_r \cdot K$ serves as the known-broken control.

*Key algebraic separations.*

**2-query differential.**  For the linear baseline:

$$H_K(i_1) \oplus H_K(i_2) = M^r \cdot \bigl(\mathrm{ROL}(i_1, n/8) \oplus \mathrm{ROL}(i_2, n/8)\bigr)$$

because the $S_r \cdot K$ key terms cancel.  This XOR is **K-independent** — any adversary holding two output queries can recover the relationship between inputs without knowing $K$, yielding a trivial 2-query distinguisher.

For NL-FSCX v1, each step mixes the carry of $(A + B) \bmod 2^n$ through channel $B = K$.  At the first step with $A_j = \mathrm{ROL}(K \oplus i_j, n/8)$:

$$\bigl[(A_1 + K) \bmod 2^n\bigr] \oplus \bigl[(A_2 + K) \bmod 2^n\bigr]$$

involves carries at each bit position that depend on the bits of $K$.  The resulting XOR **cannot** be written as $f(i_1 \oplus i_2)$ for any K-independent $f$, so the 2-query attack fails.  Experiment confirms: the K-independent prediction matches linear FSCX 10 000/10 000 (100 %) and NL-FSCX v1 0/10 000 (0 %).

**Cross-key linear structure.**  For the linear baseline:

$$H_{K_1}(i) \oplus H_{K_2}(i) = S_r(K_1) \oplus S_r(K_2) = S_r(K_1 \oplus K_2),$$

which is $i$-independent.  An adversary with two keys and any shared input $i$ learns $S_r(K_1 \oplus K_2)$ without evaluating the function at a second input.  For NL-FSCX v1 the carry terms depend jointly on $K$ and $A$, so no such cancellation occurs.  Experiment: cross-key delta is input-dependent for 0/10 000 linear FSCX trials vs.\ 10 000/10 000 for NL-FSCX v1.

*Experimental results (algebraic degree indicators).*

The BLR linearity test (Blum-Luby-Rubinfeld) measures whether $F(x \oplus y) \oplus F(x) \oplus F(y) \oplus F(0) = 0$ for random $(x, y)$.  This holds with probability 1 for any GF(2)-linear function and with probability $2^{-n}$ for a random function.  Linear FSCX: 100 % zero (confirmed affine).  NL-FSCX v1: 0 % zero (consistent with random function, $n = 32$).

The higher-order differential test measures the algebraic degree.  The second-order difference $\Delta_2(x, \delta_1, \delta_2) = F(x) \oplus F(x \oplus \delta_1) \oplus F(x \oplus \delta_2) \oplus F(x \oplus \delta_1 \oplus \delta_2)$ is identically zero for any degree-$\leq 1$ (affine) function and generically non-zero for degree $\geq 2$.  Third-order entropy $H(\Delta_3)$ is zero for degree $\leq 2$ and approaches $n$ bits for degree $\geq 3$.  Linear FSCX: 100 % zero at second order, 0 bits entropy at third order (degree 1, confirmed).  NL-FSCX v1: 0 % zero at second order, 11.97 bits entropy at third order — confirming degree $\geq 3$ (consistent with Theorem 13: degree saturates at $n$ after $\geq 2$ rounds).

*Full evidence matrix.*

| Test | Linear FSCX (baseline) | NL-FSCX v1 (both variants) |
|---|---|---|
| 2-query K-independent differential (§1) | **Fails** — 100 % match | **Passes** — 0 % match |
| BLR linearity test (§2) | **Fails** — 100 % linear | **Passes** — 0 % linear |
| SAC mean output-bit flips (§3) | 3.0 / 16.0 (affine column weight) | 15.99 ± 0.06 (≈ ideal $n/2$) |
| 2nd-order differential zero-fraction (§4) | **Fails** — 100 % zero | **Passes** — 0 % zero |
| 3rd-order differential entropy (§4) | 0.0 bits (degree 1) | 11.97 bits (degree $\geq 3$) |
| Max linear bias vs. random bound (§5) | 0.030 (known bias $= 1/2$ at correct mask) | 0.031 ≈ random bound |
| Key-bit sensitivity mean flips (§6) | 13.0 / 16.0 | 16.06 ± 2.9 (≈ ideal $n/2$) |
| Output collision rate vs. birthday bound (§7) | 0 excess (near-bijective) | 0 excess (injective) |
| Cross-key delta input-dependent (§8) | **Fails** — 0 % dependent | **Passes** — 100 % dependent |
| Range compression vs random fn (§9.3, §10) | n/a (bijective) | **Fails** — 21–28% at n=32; see TODO #43 |

Tests §1, §2, §4, §8 detect GF(2)-linearity and low algebraic degree; linear FSCX fails all four, NL-FSCX v1 passes all four.  Tests §3 and §6 measure diffusion; both functions achieve good avalanche.  Test §5 detects linear correlations; NL-FSCX v1's maximum sampled bias is consistent with the random-function Bernstein bound $O(\sqrt{n} / 2^{n/2})$.  Test §7 confirms near-uniform output distribution for random inputs.

*Scope and caveat.*  These tests rule out every polynomial-time distinguisher based on linearity, low algebraic degree, or cross-key structure.  They do **not** constitute a formal PRF proof.  A formal proof would require reducing PRF-security to a studied hardness assumption; the GGM construction (§11.8.4 above) provides that path once the NL-FSCX v1 OWF assumption is accepted.  The experimental evidence supports the assumption but does not replace it.

**Exhaustive Walsh analysis at small $n$ (v1.5.42 — TODO #35).**  To complement the §5 sampling at $n=32$, `nl_fscx_prf_analysis.py` §9 adds an exhaustive Walsh-Hadamard scan at $n=12$: all $4095 \times 4096 = 16.7$M mask pairs $(a, b)$ are evaluated for two random keys.  Key findings:

- **§9.1 (n=8):** max_bias = 1.0 — degenerate at r = 2 steps; a perfect linear correlation exists for some (a,b) pair.
- **§9.2 ($n=12$):** max\_bias $\approx 0.43$, ratio $\approx 4.7\times$ the random-function bound $\sqrt{4 \cdot 12 \cdot \ln 2 / 2^{12}} \approx 0.090$.  The affine baseline $H\_\mathrm{linear}$ gives max\_bias $= 1.0$ (correctly detected).
- **§9.3 (Range compression):** $F_K(\cdot)$ maps only $\approx 40$–$55$% of inputs to distinct outputs at $n = 8$/$12$/$16$, versus $\approx 63$% expected for a truly random function.  The compressed range inflates Walsh coefficients beyond the random bound.
- **§9.4 (Extrapolation):** $\mathbb{E}[\mathrm{max\_bias}(n)] \approx \sqrt{4n \ln 2 / 2^n}$; at $n=32$ this is $\approx 1.44 \times 10^{-4}$.

The elevated bias at n=12 is attributed to range compression, not to linear algebraic structure.  At the deployed n=32, §5 sampling is consistent with the random bound, but exhaustive verification requires scanning 2^64 pairs — infeasible in pure Python.

**Range compression at n=32 — exhaustively measured (v1.5.43, TODO #42).**  Test [20] in `tests/suite/herradura_tests.c` uses HyperLogLog (m=16384 registers, ~0.81% std-error) over all 2^32 inputs to F_stern(K, ·) for three representative keys:

| K | Hamming weight | Distinct fraction | vs random 63.2% |
|---|---|---|---|
| `0x00000003` | 2 (min-t) | **20.9%** | 0.33× |
| `0xA3C5E7B9` | 17 | **21.7%** | 0.34× |
| `0xFFFFFFFD` | 30 (max-t) | **28.3%** | 0.45× |

The range compression does **not** shrink as n grows.  `nl_fscx_prf_analysis.py` §10 measures the step-by-step range fraction for n ∈ {8, 12, 16, 20} (exhaustive) and derives a per-step compression ratio of ~0.74–0.82× (increasing with n), versus 0.632× for a random function.  Because the step count r = n/4 grows linearly, cumulative compression worsens with n: at n=256 with r=64 steps, the predicted range fraction falls below 10^{-4}.

**Security implication.**  A distinguisher that counts output collisions can separate F_stern from a random function at n=32 using O(2^16) queries (birthday bound against a ~24% range).  This constitutes a concrete polynomial-time distinguisher that falsifies the PRF assumption underlying Theorem 17, removing the ε_PRF term from the EUF-CMA bound.  Until TODO #43 is applied, Theorem 17 holds only against adversaries that do not exploit this collision-counting attack.

**Fix (TODO #43).**  Composing F_stern with HFSCX-256-DM eliminates the range compression and restores ~63.2% distinct outputs (verified in `hfscx_256_analysis.py`):

$$F_{\text{stern-v2}}(K, i) = \text{HFSCX-256-DM}\bigl(F_1^{n/4}(\mathrm{ROL}(K \oplus i, n/8), K)\bigr) \bmod 2^n$$

One HFSCX-256-DM call is added per row of H and per hash step in the commitment scheme.  After the fix, no known collision-counting distinguisher applies to F_stern-v2.  This is a wire-format breaking change; old and new HPKS-Stern-F signatures are incompatible.

**Deployment status.**  The hash-step composition (`_stern_hash`) was deployed in v1.6.0 (TODO #43).  The per-row matrix finalization (`_stern_matrix_row`) was deployed in v1.9.35 (TODO #88) across all six language targets — Python/C/Go at n = 256, and the C/ARM/i386/Arduino n = 32 demos via HFSCX-32-DM — completing the F_stern-v2 fix as specified above.  Public keys, syndromes, signatures, and KEM ciphertexts generated before v1.9.35 are incompatible with the finalized matrix.

**Key generation.**
- Private key: $\mathbf{e} \xleftarrow{R} \{\mathbf{v} \in \{0,1\}^N : \mathrm{wt}(\mathbf{v}) = t\}$.
- Public key: $\mathbf{s} = H\mathbf{e}^\top \in \mathbb{GF}(2)^{N-k}$.

**HPKS-Stern-F: Stern's Three-Move Protocol [Stern 1993] + Fiat-Shamir.**

Each identification round:

1. **Commit.**  Draw $\mathbf{y} \xleftarrow{R} \{0,1\}^N$ and permutation $\pi \xleftarrow{R} S_N$.  Compute and send:

$$c_0 = \mathcal{H}\left(\pi, H\mathbf{y}^\top\right), \qquad c_1 = \mathcal{H}\left(\pi \circ \sigma_{\mathbf{e}}, H(\mathbf{y} \oplus \mathbf{e})^\top\right),$$

where $\sigma_{\mathbf{e}} \in S_N$ is a fixed permutation encoding the support of $\mathbf{e}$ and $\mathcal{H}$ is a collision-resistant hash.

2. **Challenge.**  Verifier sends $b \xleftarrow{R} \{0, 1, 2\}$.

3. **Response.**

   $b = 0$: reveal $(\pi, \mathbf{y})$; verifier checks $c_0$ and that $\pi$ is consistent with the support encoding.

   $b = 1$: reveal $(\pi \circ \sigma_{\mathbf{e}}, \mathbf{y} \oplus \mathbf{e})$; verifier checks $c_1$ and $H(\mathbf{y} \oplus \mathbf{e})^\top = H\mathbf{y}^\top \oplus \mathbf{s}$.

   $b = 2$: reveal $(\pi, \mathbf{y} \oplus \mathbf{e})$; verifier checks $\mathrm{wt}(\pi(\mathbf{y} \oplus \mathbf{e})) = t$ and the syndrome relation.

**What shipped was not this, until v8.0.0 (TODO #298).**  The description above is
textbook Stern and it is correct; the implementation had departed from it, and Theorem 17
below is stated over the protocol described here rather than over the one that ran.  Two
deviations, one root cause.  The prover drew its blinding value with **weight t** instead
of uniformly, and the verifier's weight check moved with it: the `b = 0` branch checked
the weight of the permuted blinding value and `b = 1` checked the weight of the blinding
value itself, while `b = 2` checked no weight at all.  Every check therefore fell on the
prover's OWN blinding value and **no branch constrained the weight of the witness**.  The
statement actually proved was "I know some preimage of the syndrome under H", and H is an
n/2 by n matrix over GF(2), so Gaussian elimination produces one from the PUBLIC key in
milliseconds: signatures made with a weight-67 witness at n = 256 verified.  The reduction
above is to SD(N, t), the problem of finding a preimage **of weight t**; without the
weight check the reduction is to preimage-finding with no weight constraint, which is
linear algebra.  The second deviation follows from the first: with a weight-t blinding
value the honest revealed value in the `b = 0` and `b = 2` branches has weight about 2t
where a ring simulator's dummy is uniform, which is the HPKS-Stern-Ring anonymity break of
the same item.  v8.0.0 restores exactly the protocol described above — blinding value
uniform, `b = 0` checking that the XOR of the two revealed values has weight t — and that
single change closes both.  This is a MAJOR break of what `verify --algo hpks-stern`
accepts; see `MIGRATING.md` section 18 and
`SecurityProofsCode/stern_f_weight_binding.py`.

Soundness error per round: $2/3$.  After $\lceil\lambda / \log_2(3/2)\rceil \approx 1.7\lambda$ rounds, soundness error $\leq 2^{-\lambda}$.  Fiat-Shamir in the quantum random oracle model [Unruh 2015] produces a non-interactive signature.  The commitment hash `_stern_hash` (SecurityProofs-6.md §11.9.9) now finalizes through HFSCX-256-DM with a per-slot domain-separation tag (ds=1 for $c_0$, ds=2 for $c_1$, ds=3 for $c_2$, ds=4 for the KEM key).  Under the ROM on HFSCX-256-DM (SecurityProofs-6.md §11.9), this provides the independent quantum random oracles required by Unruh's transform.

**Theorem 17 — EUF-CMA of HPKS-Stern-F.**

Let $\mathrm{SD}(N,t)$ denote the syndrome decoding problem: given $(H, \mathbf{s})$ find $\mathbf{e}$ with $H\mathbf{e}^\top = \mathbf{s}$ and $\mathrm{wt}(\mathbf{e}) = t$.  If $\mathrm{SD}(N,t)$ requires $T_\mathrm{SD}$ quantum operations, NL-FSCX v1 is a secure PRF with advantage $\epsilon_\mathrm{PRF}$, and HFSCX-256-DM is modeled as a random oracle, then HPKS-Stern-F achieves EUF-CMA with:

$$\Pr[\mathrm{forge}] \leq \frac{q_H}{T_\mathrm{SD}} + \epsilon_\mathrm{PRF}$$

for $q_H$ quantum hash queries.

**Production round-count benchmark (TODO #184, v2.0.6).**  The soundness-error
bound above is per round; the shipped default of `SDF_ROUNDS = 32` (soundness
`(2/3)^32`, about 19 bits) is a demo parameter, while `SDF_PRODUCTION_ROUNDS =
219` reaches the 128-bit soundness floor. All three suites already supported a
runtime/compile-time round count, but the CLI didn't expose it end-to-end for
the base `sign --algo hpks-stern` / `hpks-ring` paths, and the DER length
encoder in `codec.py` / `herradura_codec.h` / `src/go/herradura/codec.go` was capped
at a 2-byte length field (65535 bytes) — too small for a 219-round signature.
Both were fixed (`--rounds` flag wired through in Python/Go; C reads
`-DSDF_ROUNDS=219` at compile time via `#ifndef`; DER codecs extended to the
standard 3- and 4-byte long-form length fields).  Since v3.1.0 the C CLI also
takes `sign --rounds` directly, and its reader takes the round count from the
signature rather than from its own `SDF_ROUNDS` (TODO #236); the compile-time
route still works and still sets the signing default. Measured at N = 256 on the
same machine, single-threaded, no batching:

| Rounds | Sig. size | Python sign | Python verify | C sign | C verify | Go sign | Go verify |
|---|---|---|---|---|---|---|---|
| 32 (demo)  |  7 029 B | 0.85 s | — | 0.05 s | — | 0.49 s | — |
| 219 (prod) | 47 511 B | 2.24 s | 1.55 s | 0.13 s | 0.06 s | 2.01 s | 1.56 s |

Signature size and time both scale linearly in rounds, as expected from the
protocol structure (independent per-round commit/response). C is 15-40x faster
than Python/Go at this N because Stern-F's inner loop is dominated by
fixed-size bit operations that the C implementation performs without
interpreter or garbage-collector overhead; Python and Go track each other
closely. The 47 KB / ~2 s cost at production rounds is the honest price of
demo-scale N = 256 with real soundness — see the deployed-parameter caveat
below for why N itself, independent of round count, still falls short of
128-bit classical security.

**Comparison against a NIST-standardized lattice signature (TODO #186,
v2.0.8).** `benchmarks/compare_stern_f_dilithium.py` benchmarks HPKS-Stern-F
(demo params, `rounds = 32`, driven through the C CLI) against liboqs's
ML-DSA-65 (FIPS 204, NIST category 3, ~128-bit) — the current standardized
name for what was submitted to the NIST PQC competition as Dilithium3, which
the script also recognizes for older liboqs builds. Run end-to-end here
against a from-source build of liboqs 0.16.0 (it was previously an
unexercised stub, since liboqs was not installed in the environment the
script was written in): HPKS-Stern-F sign/verify averaged ~39 ms / ~29 ms
against ML-DSA-65's ~0.8 ms / ~0.2 ms over 5 runs at N = 30 — roughly 50x
slower to sign and 130x slower to verify, at demo-scale N = 256 versus
ML-DSA-65's production-grade 128-bit target. See `docs/BENCHMARKS.md` for
the full table and caveats (CLI process-spawn overhead on the Stern-F side,
apples-to-oranges security-level mismatch). This says nothing new about
`SD(N,t)` hardness itself (Theorem 17, above) — it quantifies the
implementation-maturity and parameter-scale gap between a reference-quality
proof-of-concept and a production-hardened, NIST-standardized library, which
is the honest comparison to make at this stage per TODO #127.

*Proof.*  (i) **Completeness** — honest prover satisfies all three challenge cases by construction.  (ii) **Statistical zero-knowledge** — for each $b$, the revealed values $(\pi, \mathbf{y})$, $(\pi \circ \sigma_{\mathbf{e}}, \mathbf{y} \oplus \mathbf{e})$, $(\pi, \mathbf{y} \oplus \mathbf{e})$ are uniformly distributed over their respective domains independently of $\mathbf{e}$, since $\mathbf{y}$ and $\pi$ are fresh random.  (iii) **Soundness** — a prover that passes all three challenges can be rewound with challenges $b = 1$ and $b = 2$ on the same commitment, yielding two accepting transcripts from which $\mathbf{e}$ satisfying $H\mathbf{e}^\top = \mathbf{s}$ is extracted, solving $\mathrm{SD}(N,t)$.  (iv) **Fiat-Shamir in the QROM** — `_stern_hash` outputs `HFSCX-256-DM(ds || chain(...))` where `ds` is a per-slot domain tag; under the ROM on HFSCX-256-DM, the per-slot outputs are independent random oracles, satisfying Unruh's QROM requirement.  EUF-CMA security against quantum adversaries making $q_H$ quantum hash queries follows from [Unruh 2015, Theorem 5], with forgery probability bounded by $q_H/T_\mathrm{SD}$.  (v) **PRF reduction** — under the NL-FSCX v1 PRF assumption, $H$ is computationally indistinguishable from a random matrix; any distinguishing advantage contributes $\epsilon_\mathrm{PRF}$. $\blacksquare$

**HPKE-Stern-F: Niederreiter-Style KEM.**  Use the same $(H, \mathbf{s} = H\mathbf{e}^\top)$ for key encapsulation:

- **Encapsulate.**  Draw $\mathbf{e}' \xleftarrow{R} \{\mathrm{wt}(\cdot) = t\}$.  Session key $K = \mathcal{H}(\mathbf{e}')$; ciphertext $\mathbf{c} = H(\mathbf{e}')^\top$.
- **Decapsulate.**  Recover $\mathbf{e}'$ from $\mathbf{c} = H(\mathbf{e}')^\top$ using the private key $\mathbf{e}$ as a syndrome-decoding trapdoor.  Recompute $K = \mathcal{H}(\mathbf{e}')$.

For efficient decapsulation, $\mathbf{e}$ must embed a structured decoding trapdoor.  A direct application: derive the seed for a quasi-cyclic moderate-density parity-check (QC-MDPC) code (the BIKE design [Aragon et al. 2022]) via the NL-FSCX v1 PRF instead of a standard hash.  The security argument is unchanged; hardness remains quasi-cyclic syndrome decoding.

**QC-MDPC trapdoor prototype (TODO #126, v1.9.84).**  `SecurityProofsCode/qc_mdpc_bgf_prototype.py` implements this path end-to-end at toy scale: private sparse polynomials of odd weight $d$ over $\mathbb{GF}(2)\lbrack x\rbrack/(x^r - 1)$ with supports $h_0, h_1$; public key $h = h_1 \cdot h_0^{-1}$; syndrome $s = e_0 + e_1 \cdot h$; and a Black-Gray-Flip (BGF) decoder [Drucker-Gueron-Kostic 2019, adopted in BIKE v5].  The seed-expansion XOF is the HFSCX-256-DM counter-mode PRF — block $i$ is $F_1^{n/4}(\mathrm{ROL}(\text{seed} \oplus i, n/8), \text{seed} \oplus i)$ at $n = 256$ — with 16-bit rejection sampling to uniform indices.  Empirical results at $r = 523$, $d = 15$ ($w = 30$), $t = 18$: support-distribution chi-square consistent with uniform over 400 keygens; decoding failure rate 0/300 (0/500 across 5 keys during threshold tuning) with a two-phase threshold schedule; decapsulation ≈ 9 ms in Python versus a brute-force search of $\binom{1046}{18} \approx 2^{124}$ candidates.  The PRF substitution leaves the QCSD instance unchanged, so BIKE's production parameters carry over directly ($r = 12323$, $w = 142$, $t = 134$ for 128-bit security with extrapolated DFR $\leq 2^{-128}$).  Remaining for production: a constant-time C port of the rotation/popcount kernels, BIKE's weak-key rejection tests, and CLI integration.

**Quantum analysis for Option B.**

| Attacker | Algorithm | Complexity |
|---|---|---|
| Classical | ISD (Prange / BJMM) | $O(2^{0.054N})$ |
| Quantum | Quantum ISD (Kirshanova 2018) | $O(2^{0.042N})$ |
| Quantum | Grover brute-force | $O(2^{N/2})$ — dominated by ISD |

Syndrome decoding for random binary linear codes has no known polynomial quantum algorithm.  NIST alternates BIKE and HQC base their security on the quasi-cyclic special case of this same assumption.

**Deployed parameter caveat (2026 landscape review, TODO #71).**  The asymptotic exponents in the
table above apply in the regime where $N$ is large and the rate $k/N$ and relative distance $t/N$
are fixed.  At the deployed parameters $(N=256, k=128, t=16)$, the SDE estimator (Becker-Joux-May-Meurer,
2012) gives a concrete classical ISD estimate of approximately $2^{56}$–$2^{60}$ operations and a
quantum ISD estimate of approximately $2^{30}$–$2^{40}$ operations (Kirshanova 2018).  These are
**demonstration parameters only**; they do not achieve 128-bit security.  For reference, BIKE-128
(NIST alternate finalist) uses $N \approx 24646$, $t = 134$ to reach 128-bit classical and ~118-bit
quantum security.  The 128-bit classical floor requires approximately $N \geq 17000$ at $t/N \approx
0.0625$.  Until higher-$N$ parameters are adopted, HPKS-Stern-F and HPKE-Stern-F should be treated
as proof-of-concept implementations.

**Correction (TODO #382, v16.0.0): both figures in the paragraph above are wrong.**
`SecurityProofsCode/stern_f_parameter_selection.py` costs the instance $(N, N/2, N/16)$ with
Prange, Dumer and depth-2 BJMM (memory unconstrained), after checking BJMM against BIKE's three
published levels, which it meets to within 2 bits; Dumer lands 8 bits high.  There is no
quasi-cyclic structure to exploit, since the rows of $H$ are expanded from the seed
independently, and the planted error is the instance's only solution.  Costs in log2 bit
operations:

| N | t | Prange | Dumer | BJMM | Grover over Prange |
|---|---|---|---|---|---|
| 256 | 16 | 38.3 | 27.4 | 24.3 | 29.9 |
| 1024 | 64 | 94.6 | 70.8 | 63.8 | 61.1 |
| 2048 | 128 | 164.7 | 134.7 | 122.3 | 97.6 |
| 2144 | 134 | 171.2 | 140.7 | 128.0 | 101.0 |
| 2304 | 144 | 182.0 | 150.8 | 137.4 | 106.5 |

So $N = 256$ is worth about $2^{24}$, under even the low end of SECURITY.md's former ~30–40
bits and far under $2^{56}$–$2^{60}$, which no estimator here approaches (even Prange is at
$2^{38}$).  BJMM first reaches $2^{128}$ at $N = 2144$, and the recommended 128-bit set is
$N = 2304$ ($9 \times 256$, $k = 1152$, $t = 144$), about 9 bits above that crossing.  The
$N \geq 17000$ bar carried BIKE's length over to a different regime: BIKE's error weight grows
like $\sqrt{N}$ ($t/N \approx 0.0054$), Stern-F's is linear ($t/N = 0.0625$), and ISD cost tracks
the relative distance, so each bit of $N$ is worth far more here.  $N = 17000$ is worth over
$2^{1000}$.  Depth-3 BJMM and the May-Ozerov line are not modelled; the second is galactic
at these lengths (item 1 below).  Nor was sieving-style ISD, whose concrete 2026 gains are of the size of N = 2304's
9.4-bit margin.  **TODO #429 (SecurityProofs-10.md §11.84) models both:** sieving-ISD
stays above BJMM at this weight even after 2026's reported gains, and depth-3 BJMM binds
at 2^133.5, so N = 2304 keeps its 128-bit claim with 5.5 bits over the bar.  Under
depth 3 the 128-bit crossing moves from N = 2144 to N = 2240.

**Implemented (TODO #382 stage 2, v16.0.0).**  N = 2304 ships as `genpkey --level 128` for
hpks-stern and hpke-stern in all four CLIs, and the same keys sign hpks-ring rings and HCRED
credentials.  The vectors are wider than the 256-bit BitArray, so the long form (SPEC.md §11.1)
changes the four places the short form leaned on N <= 256, and each is costed against the
instance's 137 bits here:

- *Commitments* are full 256-bit HFSCX-256 digests rather than N-bit ones.  A forger who could
  open one commitment two ways answers all three challenges, so binding is the property that
  matters, and it costs a collision: about 2^128 generically, which is under the instance's
  2^137 but at the 128-bit target, and the same 256-bit hash already bounds every other
  128-bit claim in the suite.  Hiding rests on the uniform N-bit r and pi-seed inside each
  hashed item, as before.
- *The matrix* is expanded from the 256-bit sk = H_6(seed) by HFSCX-256 in counter mode.  The
  code is then one of at most 2^256 rather than uniform over all [2304, 1152] codes; an attack
  needs structure in HFSCX-256's outputs, not in the code, which is the short form's assumption
  (its rows were HFSCX-256 digests too).
- *The permutation* is drawn from the 256-bit k = H_5(pi-seed), so sigma ranges over at most
  2^256 of the 2304! permutations.  Zero-knowledge needs sigma(e) to look like a uniform
  weight-144 vector to a verifier who never sees k; it does if the NL-FSCX v1 PRNG is
  pseudorandom, the short form's assumption at N = 256 with a 256-bit pi-seed.
- *The message and Fiat-Shamir state* stay 256 bits, unchanged from N = 256; 219 rounds give
  (2/3)^219, about 2^-128.1.

The quantum figure is 2^106 (Grover over Prange), so this is a 128-bit CLASSICAL set.  A
219-round signature is 147,249 octets in DER (about 199 KB as PEM; the commitments are 21 KB of
it), against about 35 KB at N = 256; keys are two 288-octet fields.  HCRED's own key (a
Ring-LWR and syndrome-decoding pair proved in ZKBoo) has no 128-bit set: only its issuer's
signature is at N = 2304.

**2025–2026 ISD literature re-check (TODO #156).**  Three post-2024 ISD/syndrome-decoding
papers were reviewed against the $N \geq 17000$ production target above, plus a
cross-check against TODO #126's QC-MDPC parameters:

1. *"An Improved Both-May Information Set Decoding Algorithm: Towards More Efficient
   Time-Memory Trade-Offs"* [Furue-Aikawa, PQCrypto 2025, LNCS 15577 pp. 104-128,
   DOI 10.1007/978-3-031-86599-2_4]. The full text remains behind a Springer paywall,
   but the question it raised is now **resolved** on three independent grounds that do
   not require reading it:

   **(a) Wrong decoding regime.** The Both-May family targets *full distance decoding*
   (FDD) at high error rate — the setting of the original Both-May paper, *"Decoding
   Linear Codes with High Error Rate and its Impact for LPN Security"* (Eurocrypt 2018).
   In the FDD regime the best prior bound was BJMM's $2^{0.0953N}$, which Both-May
   lowered to $2^{0.0951N}$. HPKS-Stern-F/HPKE-Stern-F's demo parameters sit at
   $t/N = 16/256 = 0.0625$, and the QC-MDPC/BIKE production parameters at
   $t/N = 134/24646 \approx 0.0054$ — both far below full distance, in the low-weight
   regime governed instead by the half-distance exponent (May-Ozerov's $2^{0.0473N}$)
   and the $O(2^{0.054N})$ figure already cited above. FDD improvements are not the
   binding constraint for either construction.

   **(b) A trade-off curve, not a lower time exponent.** The paper's contribution, per
   its own title and abstract, is a more efficient asymptotic *time-memory trade-off*
   for the Both-May family — less memory at a given running time — not a reduction of
   the minimum-time exponent at unbounded memory. Even the family's headline FDD gain
   is a $0.0002$ change in the exponent constant.

   **(c) The underlying subroutine is galactic.** Both-May builds on the May-Ozerov
   nearest-neighbour subroutine, and that subroutine was proven *galactic* in 2025
   [Bouillaguet-Delaplace-Hamdad, *"The May-Ozerov Algorithm for Syndrome Decoding is
   Galactic"*, IACR Communications in Cryptology 2:1 (2025)]: it improves on plain
   Stern ISD only once the code length exceeds 1,874,400, at which point the attack
   itself costs more than $2^{63489}$ operations. No member of this family constrains
   concrete parameter selection anywhere in the $N \approx 17000$ to $24646$ range.

   **Resolution:** work items 1-2 of TODO #156 are closed as a negative result — the
   Furue-Aikawa improvement does not move the $N \geq 17000$ target, and no revision to
   the SDE-style worksheet is warranted. Should full text access become available, the
   figure to check is whether the improved trade-off lowers the *minimum-time* exponent
   in the low-weight regime; by the paper's own framing it does not.
2. *"Can we Speed up Information Set Decoding by Using Extension Field Structure?"*
   [Elbro-Weger, Cryptography and Communications 2025/2026, eprint 2025/1402]. This one
   **was** fully reviewed (open eprint). Its conclusion is negative for attackers:
   decoding over extension fields $\mathrm{GF}(2^m)$ is **not** easier than over prime
   fields of comparable size — expansion-map, subfield-subcode, and trace-map
   translation techniques were all checked and none produced a practical speedup, and
   Meurer's convergence result (advanced ISD variants collapsing back to Prange's
   exponent as parameters scale) was extended to this setting. HPKS-Stern-F/HPKE-Stern-F
   use plain binary $\mathrm{GF}(2)$ parity-check matrices (not an extension-field
   construction), so this paper's scope does not directly apply to the deployed
   construction either way, and its negative result gives no reason to revise the
   $N \geq 17000$ target.
3. **TODO #126 cross-check:** the QC-MDPC/Niederreiter trapdoor prototype (above) is a
   quasi-cyclic special case of ordinary binary syndrome decoding, not an extension-field
   or memory-bound-specific construction, so neither paper's findings change its
   $r = 12323$, $w = 142$, $t = 134$ BIKE-derived production parameters.
4. *"Refined Analysis of the Concrete Hardness of the Quasi-Cyclic Syndrome Decoding"*
   [Narisada-Okada-Aikawa-Fukushima, IWSEC 2025]. Added to this review as the most
   directly on-point QC-SD result: it re-estimates the concrete hardness of the syndrome
   decoding instances underlying BIKE, HQC, and Classic McEliece using Narisada et al.'s
   improved BJMM variant, with new record computations for the QC-3366, QC-3602, and
   QC-3846 challenge instances. Its bit-security estimates **closely match NIST's
   security requirements in most cases** — i.e. it *confirms* rather than erodes the
   BIKE-derived parameter set TODO #126 adopts, using an attack from the BJMM family
   that is genuinely practical (unlike the May-Ozerov/Both-May line in item 1).

**Net conclusion:** no revision to the $N \geq 17000$ / BIKE-128 parameter figures is
made.  (The $N \geq 17000$ figure was later found wrong on other grounds, by TODO #382; see
the correction above.  The literature conclusion here is unaffected.) All four work items of TODO #156 are now resolved: the two ISD advances that
prompted the review are a negative result (item 2) and a non-binding, galactic-family
trade-off improvement in the wrong decoding regime (item 1), while the best available
concrete QC-SD re-analysis (item 4) independently corroborates the parameters in use.

---

### 11.8.5 Option C — Non-Abelian Research Direction

Theorem 15 establishes that $\{\pi_K : K \in \{0,1\}^n\}$ is a non-abelian family of permutations on $\{0,1\}^n$.  The **Conjugacy Search Problem** (CSP) for a non-abelian group $G$ is: given $u, v \in G$ with $v = g \cdot u \cdot g^{-1}$, find $g$.  No polynomial quantum algorithm is known for generic non-abelian CSP [Ettinger-Høyer-Knill 2004].

A candidate HPKS construction: choose random ephemeral $K_2$; let the public key be:

$$C = \pi_{K_1}\bigl(\pi_{K_2}\bigl(\pi_{K_1}^{-1}(G)\bigr)\bigr)$$

for a fixed public base point $G$.  Given $(C, \pi_{K_2})$, recovering $K_1$ is an instance of CSP in the group generated by the NL-FSCX v2 permutation family.

**Three obstacles prevent a complete security proof at this time:**

1. **Representation model.**  Standard CSP hardness is proven in the black-box model; NL-FSCX v2 is an explicit polynomial circuit.  An algebraic attacker can exploit the carry structure of $F_2$ directly rather than treating $\pi_K$ as a black box.  No transfer theorem from the black-box model to the circuit model is known for this problem.

2. **Group order lower bound.**  The period of NL-FSCX v2 orbits has no verified lower bound (analogous to the chaotic orbit lengths observed for v1 in §11.5 Q1).  Without a known lower bound on $|\langle \pi_K \rangle|$, small-subgroup confinement attacks cannot be excluded.

3. **No formal reduction to studied CSP.**  Braid group CSP hardness relies on specific group-theoretic properties not shared by permutation groups.  The transfer of hardness to the NL-FSCX v2 permutation family requires a dedicated reduction that does not currently exist.

This option is documented as a future research direction.

**Phase 0 decision gate — commuting-subgroup structure (TODO #78.E, v1.9.111).**  A Ko-Lee/Anshel-Anshel-Goldfeld (AAG) style key exchange over $\{\pi_K\}$ requires two independent commuting subgroups: Alice draws generators from one, Bob from the other, and correctness depends on the cross-commutators vanishing.  Before investing in the circuit-model CSP reduction (Obstacles 1 and 3 above), `SecurityProofsCode/nl_fscx_v2_csp.py` settles whether $\{\pi_K\}$ has any exploitable commuting structure at all, via three independent probes:

*Centralizer search ($\S$1).*  Exhaustive full-permutation commutativity test $\pi_{K_2} \circ \pi_{K_1} = \pi_{K_1} \circ \pi_{K_2}$ at $n \in \{4, 6, 8\}$: the centralizer of every $K_1$ tested has size $1$-$2$ (only $K_1$ itself and, at $n = 4$, one other key), with $0$ of $256$ keys at $n = 8$ having a centralizer larger than $2$.

*Theorem-15 necessary condition ($\S$2).*  The commutativity equation evaluated at $A = 0$, $\delta(K_1) - \delta(K_2) \equiv M(K_1 \oplus K_2) \pmod{2^n}$, is necessary but not sufficient for full commutativity, so its solution count upper-bounds $\S$1 and is cheap to compute exhaustively at larger $n$.  At $n \in \{8, 12\}$ (exhaustive) and $n = 16$ (sampled), the average solution count per $K_1$ stays flat near $1.9$-$2.0$ regardless of $n$ — meaning almost every $K_1$ has at most one non-trivial partner $K_2 \neq K_1$, not a growing coset.

*Subgroup-order growth ($\S$3).*  At $n \in \{4, 6\}$, two or three random generators $\{\pi_{K_1}, \ldots, \pi_{K_m}\}$ already generate a subgroup order that hits the search cap ($> 500000$) or a large fraction of $|\mathrm{Sym}(2^n)|$ — there is no proper subgroup with room for a structured, samplable KEX instance.

*Verdict.*  All three probes agree: centralizers are generically trivial, the necessary condition admits essentially no partner keys beyond $K_1$ itself, and a handful of generators already reach the full or near-full symmetric group.  This is decision-gate **VERDICT (a)**: Ko-Lee/AAG is **not instantiable** on $\{\pi_K\}$ — there are no two independent commuting subgroups to draw from.  Per the phased research plan's stated exit criteria, this is a **documented negative result** for the Ko-Lee/AAG instantiation of Option C; Phases 1-3 (orbit lower bound, circuit-model CSP transfer, formal reduction) are moot for that specific construction and are not pursued further.  A Stickel-type two-sided construction, $E = \pi_{K_1} \cdot A \cdot \pi_{K_2}$, does not require commutativity and remains a distinct, unexplored research direction if Option C is revisited.

**v2 cipher-stream-problem cryptanalysis status (TODO #124, v1.9.89).**  Independent of the conjugacy question above, the *cipher-stream problem* for NL-FSCX v2 — recovering $K$ from known-plaintext samples $C_i = F_2^r(P_i, K)$ — previously rested on Theorem 14's MQ argument alone, with none of the empirical cryptanalysis that v1 received (TODO #74/#75/#35).  `SecurityProofsCode/nl_fscx_v2_csp_analysis.py` closes that gap with the v1-equivalent battery:

*Offset structure.*  $\delta(K) = \mathrm{ROL}(K(K+1)/2 \bmod 2^n, n/4)$ is roughly 2-to-1: the image covers $\approx 0.55 \cdot 2^n$ values at $n \in \{8, 12, 16\}$ (140/256, 2220/4096, 35500/65536).  $\delta$-collision related-key pairs therefore exist, but no exploitable bias was found (next item).

*Related-key differential.*  At $n = 32$ with 50 000 trials per configuration, the output-difference distribution $F_2^r(A, K) \oplus F_2^r(A, K \oplus dK)$ is **flat at every round count tested, including $r = 1$** (top difference frequency within the uniform max-of-samples range, $\log_2 p \leq -13.3$), for $dK$ spanning low-bit, adjacent-bit, mid-bit, and end-around patterns.  Although the XOR layer propagates $dK$ linearly, the two independent constant-add carry words fully disperse the difference in a single step.  No related-key distinguisher exists at $n = 32$ even at one round.

*Algebraic degree (Theorem 14 verification).*  Exhaustive ANF over all keys at $n \in \{8, 12\}$: the key-to-output map has degree $\geq n - 2$ from $r = 1$ onward (mean degree $7.25$ of max $8$ at $n = 8$; $11.25$ of $12$ at $n = 12$).  Theorem 14's MQ claim is conservative — the actual system is dense and near-maximal-degree immediately, not merely quadratic.

*Key-recovery information.*  At $r = 3n/4$ (HSKE-A2 round count), a single known-plaintext pair leaves on average fewer than $2.1$ consistent keys ($40$% uniquely determined); two pairs determine $K$ uniquely in $\geq 99.5$% of trials.  The MQ system is heavily over-determined, as Theorem 14's $n$-equations-in-$n$-unknowns view predicts.

*Carry guess-and-determine.*  The only structural shortcut found: at $r = 1$, guessing the combined offset-plus-carry word collapses the step to a GF(2)-linear system in $K$.  Measured at $n = 12$, the guess space is the $\delta$-image ($\approx 2^{n-1}$), yielding only a $\approx 2\times$ speedup over brute force — and the linearization fails entirely at $r \geq 2$ because carries compose non-linearly across steps.  All deployed uses have $r \geq n/4 \geq 64$.

*Walsh spectrum of the key map.*  Exhaustive max linear bias of $K \mapsto F_2^r(P, K)$ at $n \in \{8, 12\}$: above the Bernstein random-function bound at $r \leq 2$, within range from $r = 4$ onward ($0.0952$ vs bound $0.0901$ at $n = 12$, $r = 4$; $0.0693$ at $r = 9$).  No exploitable linear structure at protocol round counts.

*Rotational rate.*  At $n = 32$, $r = 8$, 100 000 trials: both one-sided and two-sided rotational-equivariance rates are $0$ (no hits) for all $k \in \{1,2,4,8,16\}$ — versus v1's $1$–$6$% two-sided rate.  The integer multiplication inside $\delta(K)$ is not rotation-equivariant and destroys the FSCX base's rotational structure entirely; **v2 is strictly stronger than v1 rotationally**.

*Status.*  Cipher-stream-problem hardness for v2 remains a conjecture, but v2 now has the same empirical coverage as v1's OWF assumption, with no attack found beyond the $\approx 2\times$ single-round guess-and-determine.  Independent expert cryptanalysis is still required before treating it as a standard assumption.

---

### 11.8.6 Comparison and Recommendation

| | **Option A — HPKS-WOTS-F** | **Option B — HPKS / HPKE-Stern-F** | **Option C — NASG** |
|---|---|---|---|
| Protocols addressed | HPKS | HPKS + HPKE | HPKS |
| FSCX primitive | $F_1$ (v1) as OWF / hash | $F_1$ (v1) as PRF for matrix generation | $F_2$ (v2) permutation family |
| Hardness basis | NL-FSCX v1 OWF (**new assumption**) | $\mathrm{SD}(N,t)$ (NP-complete) + NL-FSCX v1 PRF | Non-abelian CSP; Ko-Lee/AAG instantiation ruled out (**negative result**) |
| Classical bound | $O(2^n)$ — Corollary 2 | $O(2^{0.054N})$ — ISD | Unknown |
| Quantum bound | $O(2^{n/2})$ — Grover | $O(2^{0.042N})$ — quantum ISD | Unknown |
| Reduction strength | Theorem 16: EUF-CMA $\leq$ OWF preimage | Theorem 17: EUF-CMA $\leq$ SD $\wedge$ PRF | No complete proof |
| Stateful? | Yes (Merkle tree for multi-use) | No (Fiat-Shamir in QROM) | — |

**What is algebraically established by this analysis:**

1. Shor's algorithm breaks HPKS-NL and HPKE-NL in $O(n^2 \log n)$ quantum time — §10.8.4 (established).
2. Inverting $F_1^r$ for $r \geq 2$ is a degree-$n$ Boolean system; Gröbner attacks offer no sub-exponential advantage — Theorem 13, Corollary 2.
3. Recovering $K$ from one evaluation pair of $F_2$ is MQ-hard, NP-complete for overdetermined instances — Theorem 14.
4. $F_2$ permutations are non-commutative for generic key pairs — Theorem 15.
5. HPKS-Stern-F EUF-CMA reduces to $\mathrm{SD}(N,t)$ (NP-complete [BMvT 1978]) and NL-FSCX v1 PRF — Theorem 17.
6. Best quantum attack on $\mathrm{SD}(N,t)$ is $O(2^{0.042N})$ quantum ISD [Kirshanova 2018]; no polynomial quantum algorithm is known.

**What remains a conjecture:** NL-FSCX v1 is a one-way function (required for both A and B via the GGM PRF chain); NL-FSCX v2 CSP hardness (C).

**Recommendation.**  Option B provides the only complete algebraic chain to an established NP-hard problem.  The NL-FSCX v1 PRF assumption it requires is identical to the assumption already implicit in HSKE-NL-A1's security argument (§11.3.1) — both protocols stand or fall on the same primitive.  Option A is simpler to implement as a near-term replacement for HPKS-NL using the existing NL-FSCX v1 primitive; it should be treated as a stopgap until NL-FSCX v1 OWF has received dedicated cryptanalysis.  Option C is algebraically native to $F_2$ but is not ready for deployment.

### 11.8.7 HPKE-Stern-KEM — DFR, weak keys, and reaction attacks (TODO #218)

TODO #195 and #221 treat the QC-MDPC BGF decoder's decoding failures as a CI flakiness problem and solve them with a retry policy.  This section is the security half of the same fact.  For a KEM, a decoding failure is not a nuisance: IND-CCA2 requires the failure rate to be below `2^-lambda`, and any *observable* failure is the oracle the GJS reaction attack [Guo-Johansson-Stankovski 2016] consumes to recover the private key.  Backed by `SecurityProofsCode/qcmdpc_dfr_weak_keys.py`.

**Every measurement in this subsection was taken at the parameters this protocol carried when TODO #218 ran — `r = 523`, `d = 15`, `t = 18`, `NB_ITER = 20`, which the source called toy parameters and which they were.  TODO #276 replaced them with BIKE-128's `r = 12323`, `d = 71`, `t = 134`, `NB_ITER = 5`, so the numbers below are the RECORD OF WHY THAT CHANGE HAPPENED and not a description of what ships.**  What re-measures at the deployed set, what provably cannot, and what the re-pointing corrected are in *Re-pointed at the deployed parameters* at the end of this subsection (TODO #285); read the two together.  (This section is written with code spans rather than math spans throughout: Part 4 is close to GitHub's ~750-expression KaTeX ceiling, cf. TODO #220.)

**Measured DFR.**  120 000 encapsulate/decapsulate round trips with a fresh key each time give a DFR of **0.264%**, 95% Clopper-Pearson interval `[0.236%, 0.295%]` — that is `2^-8.6`, interval `[2^-8.7, 2^-8.4]`.  This is an independent confirmation of the 0.225% recorded in TODO #195 from CI history.  Read as a security parameter, a DFR of `2^-8.6` supports `lambda = 8.6` bits where IND-CCA2 wants 128.

**Extrapolation (Sendrier-Vasseur).**  Holding `d` and `t` fixed and moving `r` upward from the deployed value (downward is useless — by `r = 421` the DFR is already 50% and by `r = 373` it saturates, so those points carry no slope):

| `r` | trials | failures | DFR | `log2` DFR |
|---|---|---|---|---|
| 523 (deployed) | 20 000 | 60 | 0.300% | -8.38 |
| 541 | 50 000 | 46 | 0.092% | -10.09 |
| 557 | 120 000 | 26 | 0.0217% | -12.17 |
| 571 | 250 000 | 31 | 0.0124% | -12.98 |

A least-squares fit gives `log2(DFR) = -0.0996·r + 43.69` (R² = 0.985), i.e. about **10 extra bits of `r` per bit of DFR**, putting `r ≈ 1723` at `DFR = 2^-128` — 3.3x the deployed value.  Two caveats, both pointing the same way, so the figure is a **lower bound** rather than an estimate: a QC-MDPC DFR curve is concave (a steep waterfall followed by a flatter error floor) and every point above lies in the waterfall, so a straight line understates the `r` needed once the floor dominates; and the fit says nothing about whether `r` is the right knob at all, since BIKE-128 reaches its DFR through `r`, `d`, and `t` together.  What does not depend on the extrapolation: the deployed `r` is short by a large multiple and the measured DFR is nowhere near the target.

**Weak keys.**  The BIKE weak-key classes (Drucker-Gueron-Kostic) are structural properties of the private polynomials; the one a bit-flipping decoder feels is multiplicity in the distance spectrum, where a recurring distance makes the parity checks covering it dependent and degrades the decoder's per-position estimates together.  Dialling multiplicity up by construction (part of `h0`'s support placed in an arithmetic progression, the rest random) produces a sharp cliff:

| max spectrum multiplicity | DFR (4 000 trials each) |
|---|---|
| 3 | 0.20% – 0.25% |
| 6 | 2.3% – 3.2% |
| 7 | 45.8% |
| 9 | 94.0% |
| 14 | 100% |

Above multiplicity 6 the key is not merely weak, it is non-functional.  Against that, the multiplicity that keygen actually emits, over 200 000 sampled polynomials at `d = 15`, `r = 523`: multiplicity 2 in 25.79%, 3 in 65.26%, 4 in 8.53%, 5 in 0.41%, 6 in 0.0145%, and 7 or above never observed.  Since a key carries two polynomials, roughly **1 key in 3 400 has a polynomial of multiplicity 6** and therefore a DFR around ten times the published average, while the total-failure classes are far out of reach of uniform sampling.

As originally analysed, the deployed key generation screened none of this: `qcmdpc_keygen` retried only when `h0` was non-invertible — in C, Go, and Python alike — with no spectrum test, no multiplicity bound, and no weak-key rejection of any kind.  A small fraction of users drew a materially worse key with no signal that anything was unusual, and a *supplied* key could be arbitrarily bad.  **TODO #235 Part 1 closed the first half of that**; see *What TODO #235 changed* below.  The second half stands: the PEM decode path still does not check an imported private key.

**The GJS reaction attack is reachable.**  GJS observes that the failure probability depends on whether distances in the error support appear in the private key's distance spectrum; the spectrum then determines `h0` up to a cyclic shift, which is full private-key recovery.  Measured over 8 keys, with the error weight placed as pairs at chosen distances:

| error distances | trials | failures | DFR | 95% CI |
|---|---|---|---|---|
| in the key's spectrum | 24 000 | 38 | 0.158% | `[0.112%, 0.217%]` |
| not in the spectrum | 24 000 | 104 | 0.433% | `[0.354%, 0.525%]` |

The intervals are **disjoint** — a 2.74x ratio, with failure *less* likely when the distance is in the spectrum.  At that effect size roughly 3 000 queries resolve one distance at 95% confidence and there are `r/2 = 261` distances to classify, so on the order of **10^6 chosen-ciphertext queries recover the private key**.  Nothing about this is exotic: the attacker picks the error, computes the syndrome from the *public* key, and submits it.

**Why the oracle was free.**  The standard defence is implicit rejection — on decoding failure return a pseudorandom key derived from a secret and the ciphertext, so success and failure are indistinguishable.  BIKE does exactly this, which is why its DFR argument is about IND-CCA2 rather than about user experience.  The KEM as originally analysed did the opposite at every layer: `qcmdpc_decap_bgf` returned `None` / `0` / `false`, and every CLI exited non-zero with a distinct message on `dec --algo hpke-stern-kem` and on `kex --algo hybrid-rnl-stern`.  There was no Fujisaki-Okamoto transform: decapsulation never re-encrypted to check that the ciphertext had been honestly generated, so an attacker's chosen syndrome was processed exactly like a real one.  The oracle was not a side channel to be closed — it was the documented interface.  **TODO #235 Part 2 removed it**; see the next subsection.

**What TODO #235 changed.**  The four findings above split cleanly in two.  Findings 1 and 2 — the DFR and the parameters behind it — are parameter choices that cannot be fixed without a redesign.  Findings 3 and 4 are *missing constructions* that can be added at the deployed parameters, and TODO #235 added them.  Both are verified by re-running `SecurityProofsCode/qcmdpc_dfr_weak_keys.py`, whose §4, §6 and §7 now measure the remediated behaviour rather than the original.

*Part 1 — the weak-key screen.*  `qcmdpc_keygen` now computes the distance spectrum of each candidate private polynomial and rejects any whose maximum multiplicity exceeds `QCMDPC_MAX_MULT = 5`, redrawing from the same PRF stream.  The bound is read straight off the cliff in the table above: multiplicity 6 is where the DFR first departs materially from the ordinary rate, and it is the highest value honest keygen ever reached.  The whole tail measured at 200 000 samples — the multiplicity-6 keys and every total-failure class above them — is therefore unreachable from keygen.  The cost is about 0.02% of extra draws, paid *before* the polynomial inversion, which is the expensive half of a candidate.  The screen is identical in C (`qcmdpc_key_is_strong`), Go (`QcMdpcKeyIsStrong`), Python (`qcmdpc_key_is_strong`) and Java (`qcmdpcKeyIsStrong`), and because it rejects within the PRF stream rather than reseeding, deterministic keygen from a fixed seed still agrees byte-for-byte across all four.  What it does not do is screen an *imported* key: the predicate is exported in all four languages but no PEM reader calls it, so a supplied arithmetic-progression key is still accepted and still fails every decapsulation.  That is a self-inflicted denial of service rather than a confidentiality break, which is why it is recorded here rather than filed as a blocker.

*Part 2 — the FO transform with implicit rejection.*  Decapsulation no longer has a failure path.  It decodes, checks rigidity, and returns `HFSCX-256-DS(0x10, e0 || e1 || C)` on success or `HFSCX-256-DS(0x11, z || C)` on any failure, where `z = HFSCX-256-DS(0x12, h0 || h1)` is a secret derived from the private key.  An attacker sees a 32-byte key either way.

Three details of that construction are worth stating, because each could have been done wrong.

*The rigidity check reduces to a weight check, exactly.*  The textbook FO step is "re-encrypt the recovered error and compare to the ciphertext".  Here that is redundant with what the decoder already establishes: `qcmdpc_bgf_decode` reports success only when its running syndrome reaches zero, which is the statement `e0·h0 + e1·h1 == C·h0`, and `h0` is invertible mod `x^r - 1` by construction, so that holds if and only if `e0 + e1·h_pub == C` — the re-encryption identity itself.  What decoder success does *not* establish is that the recovered error has the weight an honest encapsulation samples, so `wt(e0) + wt(e1) == t` is the one thing checked explicitly.  A useful consequence: decapsulation needs no access to `h_pub`, so the private key format is untouched.

*Every FO hash is domain-separated.*  HFSCX-256 is Merkle-Damgard, so length extension applies, and FO re-encryption hashes attacker-influenced data.  All three hashes use the domain-separated variant of TODO #93 with tags `0x10` / `0x11` / `0x12` allocated in the same namespace as the existing `0x01` / `0x02` / `0x03`, and the ideal-random-function argument the FO proof needs is the one supplied by TODO #215 (§11.9).  The ciphertext is bound into the session key on both paths, so a derived key is only ever valid for the syndrome it came from.

*`z` is derived, not stored.*  FO requires `z` to be secret and unpredictable to the attacker, not statistically independent of the key, so deriving it from the private polynomials is sound and avoids adding a PEM field — the `HERRADURA QC-MDPC` private-key wire format is unchanged and old private keys keep working.  It is taken from `h0 || h1` rather than from the support arrays because the polynomials are canonical: support order is an artefact of the sampling loop and does not survive a PEM round-trip, so an imported key would otherwise derive a different `z` from the one that generated it.

*What did not change, and what it costs.*  The decoder's DFR is exactly as measured, and so is the GJS statistic in the table above: that statistic is a property of the decoder, and it was the *signalling* that made it observable.  Removing the signal removes the attack without touching the failure rate.  Two prices are paid for that.  First, a DFR event is now silent — it surfaces as a session key the two parties disagree on rather than an error, which is why `tests/cli/lib_dfr.sh` was rewritten to retry on an output mismatch instead of on an error message, and why a test that only checks the exit status of `dec` no longer tests the KEM at all.  Second, this is protocol-level indistinguishability only: neither the decoder nor the branch selecting the rejection key is constant time, so a local attacker with a timing channel can still separate the two cases.  At these parameters that is not the binding constraint, and it is not claimed to be closed.

*Qualified by TODO #445 (§11.8.11):* "removing the signal removes the attack" holds against an observer who does not know the key the sender meant to share.  The sender chooses the error, so it knows that key, and a session that fails afterwards is the same signal.  §11.8.11 shows that no IND-CCA2 proof covers this deterministic construction.  BIKE's `e = H(m)` transform is the fix.

*Wire-format impact.*  The ciphertext encoding and both key encodings are unchanged, but the session key derived on the success path is not: it was `HFSCX-256(e0 || e1)` and is now `HFSCX-256-DS(0x10, e0 || e1 || C)`.  A build from before TODO #235 and a build after it therefore derive different shared secrets from the same ciphertext.  See `MIGRATING.md`.

**Assessment.**  These findings compound rather than trade off.  A DFR of `2^-128` would not make this KEM IND-CCA2 while decapsulation reports failure, and implicit rejection would not rescue a `2^-8.6` DFR.  Underneath both, the QC syndrome-decoding instance at `r = 523`, `d = 15`, `t = 18` is itself far below any usable security level, so DFR is not even the binding constraint — the parameters have to move first.  §11.8.9 costs that instance at about `2^21` classical operations and finds the `r ≈ 1723` lower bound above to be the wrong knob: with `d` and `t` unchanged it buys four bits, and it is separately inadmissible on ring-structure grounds.  `HPKE-Stern-KEM` is therefore reclassified **demo-only** in `SECURITY.md` and in `spec/herradura-protocol-spec.json` (which had carried `status: production`), with the reaction-attack exposure stated explicitly rather than left implicit in a DFR number.  TODO #235 does not change that classification and was explicitly scoped not to: what it changes is that the KEM is no longer weaker than its own parameters require.  Finding 1 alone keeps IND-CCA2 out of reach.

**Re-pointed at the deployed parameters (TODO #285).**  Everything above is a measurement at `r = 523`, `d = 15`, `t = 18`.  TODO #276 replaced that set, and `SecurityProofsCode/qcmdpc_dfr_weak_keys.py` — the script backing this subsection, and the recorded acceptance oracle for TODO #235 as well — then **exited 1 in its own §1** for two releases, because its private bit-sliced decoder held the unsatisfied-parity counters in four fixed bitplanes and `d = 71` saturates them.  Re-pointing it splits these findings cleanly in two, and the line of the split is the result: **§1 and §2's subject is the SIZE of the failure rate, §4 and §5's is its SHAPE, and only the second survives a move to parameters whose DFR is unmeasurable.**

*The twin decoder is deleted rather than widened.*  It existed because the shipped decoder was per-position and roughly 40x too slow for these sample sizes; #276 made `qcmdpc_bgf_decode` itself bit-sliced, at which point the copy bought nothing and had diverged twice over — four bitplanes, and the pre-#276 threshold schedule, a constant in `d` where the deployed rule is affine in the *syndrome weight*.  Every section now calls the function that ships, and §1 pins that against a **per-position reference** instead: `20/20` and `6/6` identical outputs at `r = 9600` and at the deployed `r`, costing `7.3 ms` against `7157 ms` and `5.4 ms` against `6083 ms` respectively.  Note that the retired parameters are not a usable cross-check instance for this decoder at all — BIKE's threshold floor of `36` unsatisfied checks is unreachable by a row of weight `15`, the failure mode §11.8.9 measures at 150 out of 150 — so both instances carry the deployed `d`.

*The DFR is no longer a measurable quantity, and that is what the change bought.*  3000 round trips with a fresh key each time give **zero failures**, i.e. a 95% upper bound of `0.123%` = `2^-9.7` and nothing sharper at any sample size a simulation can reach: `2^-128` needs about `2^128` decapsulations at `74 ms` each.  The deployed DFR claim is therefore **inherited** from BIKE's published analysis of exactly these `(r, d, t)`, not established here — the position `SECURITY.md`'s row already takes, and half of why the protocol stays demo-only.  The `2^-8.6` above is not superseded as a *measurement*; it is the measurement that justified moving off the parameters it describes.

*What is still measurable about the curve, and which way it errs.*  §3 inverts: hold the deployed `d` and `t`, and come **down** from `r = 12323` until the waterfall appears.  It does appear, at 78-80% of the deployed `r`, which is what makes the section possible.

| `r` | trials | failures | DFR | `log2` DFR |
|---|---|---|---|---|
| 9600 | 400 | 302 | 75.5% | -0.41 |
| 9700 | 600 | 190 | 31.67% | -1.66 |
| 9800 | 1200 | 74 | 6.17% | -4.02 |
| 9900 | 2600 | 11 | 0.423% | -7.88 |

The fit is `log2(DFR) = -0.02480·r + 238.3` (R² = 0.947), about `40` extra bits of `r` per bit of DFR, extrapolating to **`2^-67` at the deployed `r`**.  The **direction** of that extrapolation's error is measured rather than assumed, which the original section could not do from a single point: the successive secant slopes are `-0.0125`, `-0.0236`, `-0.0387`, so `log2(DFR)` bends downward *faster* than linear across the measured range and the straight line lies **above** the true curve to the right of it.  `2^-67` is therefore a conservative upper bound on the waterfall's continuation — the direction Sendrier-Vasseur's methodology claims — and this **corrects the reading above**, which argued the opposite sign on the strength of an error floor flattening the curve at large `r`.  Both effects are real; which dominates above `r = 9900` is not settled by anything measurable here, so `2^-67` bounds the waterfall's continuation and is not a proof about the deployed instance.  It is `61` bits from the target, and BIKE's own `2^-128` is an extrapolation too.

*How precise that figure is, and the test that replaces it (TODO #451).*  The extrapolation above is a point estimate reported without an interval, and it does not survive one.  Propagating each point's binomial uncertainty through the fit puts a 95% band of roughly `2^-94` to `2^-49` around it — about `±22` bits — and the choice of fit moves it further than the data do: weighting the four points by their binomial variance, which is the standard thing to do when the trial counts differ by a factor of six, moves the estimate to `2^-43`, a `29`-bit swing.  The cause is that the first two points are not on the waterfall at all but in saturation, at `75.5%` and `31.67%`, where a rate bounded above by `1` cannot be log-linear; including them flattens the slope, and the `R²` of `0.947` does not see it because a saturating curve is still close to straight over a short span.  Fitting only the points below `10%` leaves two, which is not a fit.  Extending the grid upward is not the answer either: at the measured slope `r = 10200` needs about `2.6` million trials and `r = 10500` about `7.4` billion, so the lever arm — currently `8x` the fitted span — can be shortened by a few hundred bits of block length at best.  **The conclusion is that this section's number should not be read as a bound on the deployed DFR at all**, and TODO #451 does not try to repair it by sampling.  What it adds instead is `qcmdpc_bike_differential.py` §6, which compares the two decoders' **failure sets** rather than two rates, at three odd block lengths spanning the waterfall — `73.6%`, `35.5%` and `4.33%` over 3100 inputs, 938 failures among them — and finds them identical on every input: the decoders do not merely fail at the same rate, they fail on the same inputs, so their DFR curves coincide as functions wherever failure is observable.  That is a statement about code identity, which is what the inherited figure actually rests on, and §6 states plainly the bound it cannot give — zero divergences in `n` inputs bounds the probability that the two decoders differ by about `3/n`, which is `2^-10` for `n` in the thousands and improves only with `log n`, so no sample will ever carry `2^-128` across.  One trap is worth recording because it looks exactly like a finding: BIKE's reference assumes the last byte of an `r`-bit polynomial is partial, which is true of every block length it ships because those are prime.  At a multiple of `8` it zeroes that byte and fails **more** often than the shipped decoder — `46` failures against `37` in `60` inputs at `r = 9608` — so §6's grid is odd throughout and asserts it.

*The weak-key axis survives intact, and re-derives a constant #276 could not.*  A weak key does not fail *rarely* — it fails near 100% of the time — so nothing in §4 needs to resolve a probability below `1/n`, and it measures at the deployed parameters directly.  §11.8.9 records that `QCMDPC_MAX_MULT` "cannot be re-derived the way it was derived", and that is true of the *method* — resolving DFR differences among ordinary keys — but not of the constant.  Dialling multiplicity up by construction (part of `h0`'s support in an arithmetic progression, the rest random) puts the cliff at **multiplicity 31 to 32** where the retired set had it at **6 to 7** — 200 trials per point, at the deployed `r`:

| max spectrum multiplicity | AP positions | DFR |
|---|---|---|
| 4 | 2 | 0/200 |
| 7 | 8 | 0/200 |
| 15 | 16 | 0/200 |
| 31 | 31 | 0/200 |
| 31 | 32 | 3.0% |
| 32 | 33 | 10.5% |
| 33 | 34 | 38.0% |
| 34 | 35 | 85.5% |
| 36 | 37 | 99.5% |
| 47 | 48 | 100% |
| 70 | 71 | 100% |

One detail the table makes visible and the retired-parameter version could not: the two `31` rows differ, so **multiplicity is not the whole statistic** at this width — the length of the progression carrying it matters too.  That does not weaken the conclusion, which only needs the cliff to be far above the bound, but it does mean the cliff is a band rather than a threshold.  So the deployed bound of `6` is conservative by about `5x` rather than tuned to an edge, and **the tail it cuts was never near the cliff** — a change from the retired set, where multiplicity 6 was both the highest value honest keygen reached and worth about ten times the average DFR.  What keygen emits at `d = 71`, `r = 12323` moved too: over 100 000 sampled polynomials the mode is multiplicity `4` (72.2%), then `5` (24.2%), `3` (1.9%), `6` (1.67%), `7` (0.088%) and `8` (0.003%), so the screen rejects `0.091%` of polynomials and about one key draw in 550 — still paid before the inversion, still close to free.  (Read against §11.8.9's figure for the *old* bound of 5, which rejects everything above 5: `1.76%` of polynomials here, the `1.6%` that section records.)

*The GJS mechanism survives; its observability does not.*  The distinguisher is a **difference** between two failure rates, so it needs both to be observable, and §2 shows neither is at the deployed `r`.  §5 therefore measures it at §3's reachable instance — the same substitute-instance move §11.8.10 makes for the decoder comparison — where, over 1200 chosen ciphertexts per class at the deployed `d` and `t`, the rates are `4.83%` in-spectrum against `9.92%` out, 95% intervals `[3.69%, 6.20%]` and `[8.28%, 11.75%]`: **disjoint**, a `2.05x` ratio, and in the *same direction* as the table above — failure is *less* likely when the error distance is in the key's spectrum.  On that effect size about 200 queries resolve one distance and there are `r/2` of them, so the whole spectrum is on the order of `10^6` queries, as at the retired parameters.  The mechanism is a property of bit-flipping decoding rather than of `r`, and it did not go away with the parameter change.  What did go away is any way to read it: at the deployed `r` there is no observable failure to sample, and since TODO #235 there is no signal even if there were.  Either alone blocks the attack, and they are independent — the first is a consequence of #276, the second predates it.

*Net effect on this subsection's verdict.*  Blockers 1 and 2 were measurements taken here — a `2^-8.6` DFR and an instance worth about `2^21` operations.  #276 removed the second outright and converted the first into an inherited claim, so the reason `HPKE-Stern-KEM` remains demo-only is now about **provenance** rather than parameters: what ships is a reimplementation of BIKE's decoder over a suite-specific FSCX-based PRF, whose equivalence to the analysed object rests on testing (§1 here, `tests/cli/test_stern_kem.sh`, and `KAT/pem/` since TODO #284) rather than on proof.  That is a weaker claim than BIKE's and a much stronger one than the toy set supported.  Blockers 3 and 4 stay closed, and §4 upgrades 3 from inherited to measured.

**Tested against the analysed object (TODO #449, v21.0.0).**  The testing this paragraph names compared the shipped decoder with copies of itself and with a per-position reference written here; none of it ran BIKE's code.  `SecurityProofsCode/qcmdpc_bike_differential.py` now does: it builds BIKE's reference decoder (awslabs/bike-kem at a pinned commit, portable path) beside the shipped C decoder, feeds both the same `(h0, h1, c0)`, and compares e' bit for bit, failures included.  The threshold rules agree at every syndrome weight 0..12323 (BIKE's fixed-point quotient never comes within `2.06e-5` of an integer, so no floating-point evaluation can disagree).  At the deployed `(r, d, t)` 200 of 200 decodes succeed identically; with `t = 160` at the deployed `r`, 161 of 400 fail, and with `r = 9700` at the deployed `(d, t)`, 206 of 600 fail; every one of the 1,200 outputs is identical, and the Python decoder matches every verdict and every success.  Four mutations of the shipped side fire — one extra iteration, which changes no success and every failure, is the case a success-only test could not see.  What this does NOT reach: the DFR itself, which is still inherited, and the Go and Java decoders, held to C and Python only on successful decapsulations by `KAT/operation_replay.json`.

**The timing-out-of-scope sentence is WITHDRAWN, not re-pointed (TODO #330).**  Two paragraphs up, under *What did not change, and what it costs*, this subsection says that neither the decoder nor the rejection-key branch is constant time and that "at these parameters that is not the binding constraint, and it is not claimed to be closed."  That was written at v3.3.0 / TODO #235 and it is correct **about the instance it was written about**: at `r = 523`, `d = 15`, `t = 18` the KEM costs about `2^21` classical operations by §11.8.9's own estimate, so a timing channel is not the cheapest way in and the sentence is a true statement about a broken parameter set.  TODO #276 adopted BIKE-128 at `r = 12323`, `d = 71`, `t = 134`, and **that inverts the argument rather than weakening it**: at roughly `2^128` a channel separating decode success from decode failure becomes a candidate cheapest attack, and for QC-MDPC specifically the channel is the GJS reaction signal against the private key — the attack whose statistic the table in this very subsection measures.  The sentence survived four majors because it names the parameters in the lenient direction: it reads as a scope decision and is a fact about numbers that have since moved.  This is the shape TODO #286 found in `hkex_rnl_failure_rate.py` §6 and TODO #310 called *a reason exact about the wrong object* — and the remedy is the one #286 chose there, withdrawing the claim rather than re-anchoring it, because re-pointing it would mean asserting out-of-scope at a security level where the opposite holds.

**And what replaced it, which is a measurement rather than a second argument (TODO #330).**  Three things are now recorded where there was previously only this sentence.  (1) The decoder is **bit-sliced in all four ports**, so the unsatisfied-parity pass no longer indexes memory on secret data at all: it is `QCMDPC_D` rotations and carry-save adds over whole `r`-bit registers, the same instruction sequence for every syndrome.  (2) What remains is the **iteration count**, which is still secret-dependent — `qcmdpc_bgf_decode` breaks out early once the running syndrome reaches zero, and the BIKE threshold rule is a function of the syndrome weight — so the decoder's wall time varies with the error pattern and, decisively, between success and failure.  (3) That is measured instead of described: `SecurityProofsCode/dudect_timing_audit.c` **Batch 10** registers the decoder, which appeared in none of its fourteen previous cases, and runs two axes — a fixed decodable syndrome against freshly drawn decodable ones, and a decodable syndrome against an undecodable one.  The second is the reaction channel itself and is **not a statistical finding**: the two classes differ by the whole iteration count, so the means separate and a single trace distinguishes them.  §11.11 Batch 10 carries the numbers and `SECURITY.md`'s C row now names the decoder rather than leaving its status to be inferred from silence.

**What is deliberately NOT done, and why it is a decision rather than an omission (TODO #330).**  A **fixed** iteration count with no early exit is the standard route to an oblivious BIKE decoder, and it would close axis (2) above.  It is not taken here, because it is not free: running every decode to `QCMDPC_NB_ITER` iterations regardless changes the decoder's trajectory on the instances that currently exit early, and the failure rate is the quantity TODO #285 §2–§3 and TODO #250 both measure and that §11.8.9's `QCMDPC_MAX_MULT` is recorded against.  Adopting it inside a performance port would settle a posture question that the port happens to expose, which is TODO #312's rule.  The position recorded here is therefore: the channel exists, it is now measured, its magnitude is published, and closing it is a separate item with a DFR re-measurement attached.

*Superseded by TODO #448 (v20.1.3):* the channel is closed in C, and no DFR re-measurement was needed.  The extra iterations flip nothing once `s = 0`, so no output changes.  Two further sources of the same signal turned up and were closed too: the carry-save adder's early stop and the threshold-dependent branch in `qcp_mask_ge`.  Decapsulation's success/failure hash branch is now a masked select.  All three Batch 10 axes read clean at 133 and 266 samples per class (SecurityProofs-7.md §11.11 Batch 10).

**Not evaluated here — answered in §11.8.10 (TODO #250).**  TODO #218 also asked whether the near-codeword-aware and failure-recycling BGF variants of the recent literature close the gap without a wire-format change.  This section left it open, on the ground that it turns on decoder-design results not reproduced here and that at parameters this far from the target the answer would not change the classification — worth revisiting only alongside a parameter change, since a decoder improvement that leaves `r = 523` in place cannot deliver `2^-128` on its own.  §11.8.9 supplied the parameter change and §11.8.10 ran the comparison: the answer is **no**, by `4.2` bits of a `119.1`-bit shortfall, and the precondition stated here is confirmed rather than assumed.  The failure mode at these parameters turns out to be neither of the two the question names — a stall, not a near-miss and not a near-codeword trap — so the two mechanism-specific mitigations repair nothing at all, and what does help (a restart, a perturbed threshold) helps by leaving the stalled trajectory.

---

### 11.8.8 HPKS-Stern-F round count under multi-round Fiat-Shamir (TODO #217)

The production figure `_STERN_F_PRODUCTION_ROUNDS = 219` was carried over from the
textbook parallel-repetition bound in §11.8.4 — soundness error `(2/3)^r`, so
`r = ceil(128 / log2(3/2)) = 219`.  Recent work on multi-round Fiat-Shamir shows
that this bound overstates security for several deployed schemes: the CROSS
security revision presented at the 6th NIST PQC standardization conference, and
the fixed-weight-repetition forgery improving on Kales-Zaverucha (KZ), report up
to roughly 24% in the worst case.  This section derives the bound for the
deployed construction rather than assuming it.  It is backed by
`SecurityProofsCode/stern_f_multiround_fs.py`, which pins a fast reimplementation
of the challenge expansion bit-exact against the deployed one before measuring
anything.

**Result: 219 is confirmed, and the multi-round discount does not apply here.**

**Why the KZ lever is absent.**  KZ-style forgeries split the attacker's effort
across challenge phases: keep the rounds that already came out favourably, regrind
only the rest, and pay well below the naive `(3/2)^r`.  That needs the challenge
for a given round to depend on less than the whole commitment set — either a
per-round derivation, or the second challenge phase of a 5-pass scheme.
HPKS-Stern-F has neither.  Every challenge comes from one hash of
`msg || all commitments`, expanded by chaining `nl_fscx_v1` over the round index,
so touching any single commitment re-randomises the entire challenge vector.
Measured over 120 independent trials, flipping one bit of one commitment changes
0.66716 of the 219 challenges against the 0.66667 that independent
re-randomisation predicts — statistically indistinguishable, and matched by a
control that feeds two independent seeds through the chain.  A forger therefore
faces the one-shot game the `(3/2)^r` bound describes: commit to a full set, take
the one challenge vector it yields, and start over if it falls outside the
answerable set.  This is the favourable case, and it is also the reason the
uniform (rather than fixed-weight) repetition matters: there is no weight
constraint for a fixed-weight forgery to exploit.

**The two candidate leaks in the expansion.**  Both were checked, since the bound
is only as good as the challenge distribution feeding it.

The mod-3 reduction is exact arithmetic, not sampling: `2^32 mod 3 = 1`, so residue
0 carries one extra preimage out of `2^32`.  A forger who always answers the two
most likely residues gains a factor `1 + 1.16e-10` per round, `1 + 2.5e-08` across
all 219 rounds — under `2^-24` bits of soundness.  No rejection sampling is
warranted on this path.

The chain is the more interesting question, because `nl_fscx_v1` is not a
bijection and the expansion iterates it 219 times.  Three findings.  Cycles are
structurally impossible: each step uses a different second argument (the round
index, which strictly increases), so the chain is a composition of 219 distinct
maps rather than the iteration of one, and a cycle would require the same index
twice.  State collapse does not occur either — 8 000 distinct seeds produce 8 000
distinct states at every depth sampled from 1 to 219, and 8 000 distinct
219-round challenge vectors.  Nor is there drift: the challenge distribution over
rounds 110-219 matches rounds 1-109 to within 0.002.  The image contraction that
makes the map non-bijective — measured at roughly `2/r` of the space for an
`r`-step revolve in §11.9.12 — does not reach the low 32 bits the reduction
consumes.

**Challenge uniformity, and what the experiment can actually see.**  Uniformity
was tested with the per-position chi-square summed over all 219 positions
(`chi2` with 438 degrees of freedom), reported as six independent replications of
8 000 seeds rather than one number — a single replication of this statistic lands
anywhere in roughly plus or minus 2 by chance, and a real per-round bias would
show as consistent positive z across replications instead.  The six came out
+1.31, +1.40, -1.19, -0.86, -0.31, -0.35, mean -0.001; pooled over all 48 000
seeds, z = -0.94.  No bias is resolvable.

Turning that into a bound rather than a reassurance: a 99% upper limit on the
excess chi-square caps the summed per-round skew at 0.204, so a forger who always
answers the two most likely challenges gains at most **0.44 bits** across all 219
rounds, leaving a floor of **127.67 bits**.  That floor is set by sample size, not
by observed structure.

Finally the model was validated end to end at round counts where forgery is
actually observable — a forger's answerable pattern fixed in advance, commitment
sets drawn at random, success counted.  At r = 5, 10, 15 and 20 the measured
forgery probability tracks `(2/3)^r` with every 95% interval covering 1.0.

**Margin, stated plainly.**  219 rounds gives 128.107 bits under the derived
bound — a margin of 0.107 bits, which is *smaller* than the 0.44-bit resolution
floor above.  The experiment above therefore cannot by itself certify 128.000
bits at r = 219; it can only establish that no bias large enough to matter is
detectable, and closing that gap empirically would take roughly 30x the samples.
No change is made here, because reacting to a finite experiment's resolution
limit is not the same as fixing a defect, and none was found.

**Gap closed (TODO #222, v2.7.20).**  The 0.44-bit floor above is a sample-size
limit, not observed structure: the bound scales as
`sum_d <= sqrt(rounds * excess / (4.5 * n))`, so it falls as one over the square
root of the seed count.  The paragraph above put the cost of closing it at
roughly 30x the samples, which is about eleven minutes of compute — so the gap
was closed rather than accepted.
`SecurityProofsCode/stern_f_round_count_resolution.py` reruns exactly this
statistic at **3,000,000 seeds** (657 million challenge samples), importing the
challenge expansion from `stern_f_multiround_fs.py` so the two cannot drift:

| | TODO #217 | TODO #222 |
|---|---|---|
| seeds | 48,000 | 3,000,000 |
| resolution floor | 0.4418 bits | **0.0588 bits** |
| soundness floor supported | — | **128.048 bits** |

The six replications scatter around zero (z = −0.96, +0.42, +0.84, −1.48, +1.44,
−0.65; mean −0.066, or −0.14 standard errors from zero), and the pooled statistic
lands *below* expectation at 414.6 against 438 degrees of freedom.  The floor is
now well under the 0.107-bit margin and no bias is found, so **r = 219 stands**
and r = 220 is not adopted: the case for it rested entirely on the earlier
experiment being unable to resolve the margin, and moving a deployed parameter to
compensate for a sample size would have been the wrong response.

What this still does not establish is that no bias exists — only that none above
0.0588 bits does.  A bias engineered below that remains invisible to sampling at
any feasible scale, and excluding it needs an algebraic argument about
`nl_fscx_v1`'s low 32 bits rather than more seeds.  That is the same caveat
TODO #217 recorded against its own floor; the floor is simply 7.5x lower.

**Scope.**  The `2/3` per-round cheating probability is the standard Stern
special-soundness claim of Theorem 17; it is assumed, not re-proved — this section
audits the repetition and challenge-expansion layer built on top of it.  The
result is also independent of the parameter problem: 219 rounds over a 30-40-bit
syndrome-decoding instance is still a demo-only signature, since round count and
instance hardness are separate axes, and HPKS-Stern-F's `SECURITY.md`
classification is unaffected.  All four language targets (C, Go, Python, Java)
derive challenges identically, so the analysis applies to each; cross-language
agreement is already enforced by `tests/cli/test_cross_lang_matrix.sh`.

**Grinding the challenge (TODO #496).**  ePrint 2026/1625 proposes a proof of work
on the Fiat-Shamir challenge: the signer searches a counter until w bits of a hash
are zero, and the challenges are derived from that hash.  A forger then pays 2^w
hash evaluations for every challenge vector it tries, so
R = ceil((128 − w) / log2(3/2)) rounds would keep the 128-bit target.  That is the
paper's argument; `SecurityProofsCode/stern_grinding_model.py` tests it before
anything relies on it:

- **The forger is real.**  A cheating prover with no private key, answering two of
  three challenges per round, forges an R = 6 signature at n = 64 that the
  SHIPPED `hpks_stern_f_verify` accepts.  The same signature on another message is
  refused.
- **Grinding in the shipped code path.**  With a prototype grinding hash spliced in
  at the shipped signer's and verifier's challenge seed (n = 64, R = 4, w = 4), an
  honest signature verifies, a counter without the w zero bits is refused, and the
  forger's mean cost matches (3/2)^R · 2^w within its 99.9% interval.  Since
  v26.0.0 the gate runs these checks on the SHIPPED grinding instead (below),
  and adds one: a different counter that also passes the work is refused,
  because the challenges follow the counter.  Grinding
  taxes the forger; it does not change soundness, and the forger still forges.
- **The claim, measured** in the random-oracle model, 6,000 forgeries per cell:

| design | R = 4 and 6, w = 0, 2, 4, 6 |
|---|---|
| counter feeds the challenges | cost is (3/2)^R · (2^w + 1) in all 8 cells: **w bits added** |
| counter only proves work (control) | cost is (3/2)^R + 2^w in all 8 cells: the forger wins first, then grinds once, so **nothing is added** |

  So the paper's claim holds, but only if the counter goes into the hash the
  challenges come from.  A design that checks the work beside an unchanged
  challenge adds 2^w to the forger's cost, not a factor of 2^w.

**What it would buy.**  Measured on the reference host (aarch64; C CLI, short form):
one HFSCX-256-DS call is 14.8 µs and a 219-round signature takes 0.13 s.

| w | R | signature size vs R = 219 | honest signer's extra work (C) |
|---|---|---|---|
| 0 | 219 | — | none |
| 8 | 206 | −5.9% | 3.8 ms |
| 16 | 192 | −12.3% (47,515 → 41,671 B PEM) | 0.97 s, 7.5x the signature |
| 24 | 178 | −18.7% | 248 s |

HFSCX-256 is slow enough that w = 16 makes signing about eight times slower for a
12% smaller signature; w = 8 is cheap but saves only 6%.  Adopting either changes
the signature format (a counter in the signature, a work check in every verifier,
`--min-rounds` accounting for w), so it is a MAJOR version.  HPKS-Ring, the long
form and ZKBoo/ZKB++ derive their challenges the same way, in one shot from one
hash of every commitment, so the measurement applies to them as well.

**Adopted at w = 8 (TODO #500, v26.0.0).**  The short form, the long form,
HPKS-Ring and the HCRED credential signature grind 8 bits and sign at 206 rounds,
and every CLI verifier's default floor for them is 206 (SPEC.md §11 states the
construction: work and seed hashes under HFSCX-256-DS tag 0x35, the smallest
counter, the work checked first).  206 rounds supply
206 · log2(3/2) = 120.50 bits, 0.50 over the 120 the rounds now owe, and
`stern_f_multiround_fs.py` / `stern_f_round_count_resolution.py` measure the
chain at 206.  Measured, C CLI, same host: a short-form PEM goes from 47,519 to
44,702 B (−5.9%), a long-form (N = 2304) signature from 147,249 to 138,514 DER
octets.  Left as they were: nl-zkboo / nl-zkbpp, whose relation #493 showed
invertible, so a faster forgery is not the gap worth closing; the HCRED
presentation proof (KKW), which keeps its 219 floor; and the 32-bit assembly and
Arduino demos, which run 4 rounds with no security at those parameters.

---

### 11.8.9 HPKE-Stern-KEM parameter selection — the instance, costed (TODO #276)

§11.8.7 measured the deployed QC-MDPC set at a DFR of $2^{-8.6}$ and fitted
$\log_2(\text{DFR}) = -0.0996 r + 43.69$, giving $r \approx 1723$ at the
IND-CCA2 target — explicitly as a **lower bound**, not a proposal.  That fit was
the only replacement figure this document carried.  TODO #276
(`SecurityProofsCode/qcmdpc_parameter_selection.py`) finds that it answers the
wrong question, and that the question it should answer had never been asked.

**The missing number.**  §11.8.7 and `SECURITY.md` both describe the underlying
syndrome-decoding instance as "far below any usable security level" without one.
The only concrete ISD figure in this document is §11.8.3's $2^{56}$–$2^{60}$,
and it is for a **different instance** — the Stern-F *signature* at
$(N, k, t) = (256, 128, 16)$, not the KEM's $(1046, 523, 18)$.  Costing the KEM
directly, with Prange and with Dumer minimised over its internal parameters, and
crediting the attacker the quasi-cyclic speedups ($\sqrt{r}$ for decoding, by
DOOM; the full $r$ for key recovery):

| attack | Prange | Dumer | with QC | quantum |
|---|---|---|---|---|
| message recovery, weight 18 | $2^{45.9}$ | $2^{33.8}$ | $2^{29.3}$ | $2^{32.3}$ |
| key recovery, weight 30 | $2^{58.3}$ | $2^{40.7}$ | $2^{31.7}$ | $2^{34.0}$ |

Calibrating Dumer against BIKE's three published levels gives a stable
$+8.0$-bit offset (spread $0.9$ bits across a $3.3\times$ range of $r$), so the
deployed instance is worth about **$2^{21}$ classical operations** — *below*
§11.8.3's signature figure despite four times the length, because ISD cost is
driven by the relative distance $t/N$, and $18/1046$ against $16/256$ is a
factor of $3.6$ in the direction that makes decoding cheap.  This is exactly the
regime effect §11.8.3's own caveat warns against extrapolating through.

**Which knob is which.**  Computing, for each $r$, the smallest error weight
whose message attack reaches 128 bits and the smallest row weight whose key
attack does:

| $r$ | 2003 | 4801 | 8191 | 12323 | 16001 | 24659 |
|---|---|---|---|---|---|---|
| min $t$ | 137 | 137 | 136 | 134 | 133 | 131 |
| min $d$ | 72 | 72 | 72 | 71 | 71 | 70 |

Over a $12.3\times$ range of $r$ the required $t$ moves by 6 and $d$ by 2: $r$
enters the ISD cost only through the QC speedups, which are logarithmic in the
exponent.  So **$t$ and $d$ are fixed by ISD essentially on their own, and $r$
is then fixed by DFR alone** — the two constraints do not trade against each
other.  Two consequences.  At $r = 12323$ the frontier lands on
$(t, d) = (134, 71)$, reproducing BIKE-128's own choice to the unit from an
independent direction.  And §11.8.7's $r = 1723$ leaves $t = 18$ and $d = 15$ in
place: it is worth $2^{25}$, so raising $r$ from 523 buys **four bits**.

**A second, independent reason $r = 1723$ is inadmissible.**  $x^r - 1$ over
$\mathrm{GF}(2)$ must have exactly two irreducible factors, or the ring has
proper quotients an attacker may project through — the hazard that made TODO
#223 reject $n = 768$ for HKEX-RNL.  This requires $r$ prime with 2 a primitive
root mod $r$.  1723 is prime, but $\text{ord}(2) = 574$, a proper divisor of
1722, so $x^{1723} - 1$ has four factors.  ($8191 = 2^{13} - 1$ fails the same
way.)  Neither reason was visible from the DFR fit that produced the value.

**Correctness, measured.**  A DFR of $2^{-128}$ is not measurable and is not
claimed here; the *waterfall onset* is.  At $(r, d) = (12323, 71)$, over 150
trials per cell, the deployed threshold rule first fails at $t = 150$ and BIKE's
at $t = 154$, so the chosen $t = 134$ sits about 12% below onset — the operating
point is on the flat part of the curve, which is the precondition for BIKE's
published extrapolation to be the applicable claim.  Two findings come out of
the same table.  BIKE's syndrome-adaptive threshold is better across the whole
transition (30 failures against 114) at **four times fewer iterations**, because
the deployed rule's threshold is constant once $d$ is fixed and keeps demanding
47 of 71 unsatisfied checks as the syndrome thins.  And the constants are
parameter-set-specific in both directions: BIKE's rule has a hard floor of 36,
so at the deployed $d = 15$ it demands more unsatisfied checks than a row
contains and fails 150 times out of 150.  A parameter change must carry the
threshold rule with it.

**The weak-key screen cannot be re-derived the way it was derived.**
`QCMDPC_MAX_MULT = 5` was read off a measured DFR cliff at $d = 15$, $r = 523$.
At $d = 71$, $r = 12323$ the distance-spectrum distribution moves — 2485 pairwise
distances over 6161 buckets rather than 105 over 261 — and the same constant goes
from rejecting 0.03% of keys to rejecting 1.6%, with multiplicity 4 as the mode.
Re-measuring the cliff would require resolving DFR differences at parameters
whose DFR is below anything measurable: **the measurement that justified the
constant is the one the parameter change exists to eliminate.**  A surrogate is
used instead, stated in advance rather than fitted — keep the screen a tail cut
costing under one keygen retry in 200 — giving $\text{MAX-MULT} = 6$, recorded
as a retry-budget choice and not as a cliff.  The cliff question passes to TODO
#250, which owns decoder behaviour.

**Does the FSCX layer carry it?**  §11.8.5 records that substituting the
FSCX-derived PRF for BIKE's leaves the QCSD instance unchanged, "so BIKE's
production parameters carry over directly" — an argument about the *instance*,
which says nothing about whether the sampler reaches the new sizes.  Three
checks.  (i) `qcprf_uniform_idx` draws **16-bit** words and rejects above
$\text{lim} = \lfloor 65536/m \rfloor \cdot m$, where keygen samples modulo $r$
but encapsulation samples modulo $2r$.  At BIKE-128 that is 24646, accepted 75%
of the time; at BIKE-192 it is 49318, the last multiple that works at all; at
BIKE-256 it is 81946, where $\text{lim} = 0$ and the rejection loop **never
terminates** — in C, `w >= 0` is vacuously true for a `uint16_t`.  So there is a
hard ceiling one level above the recommendation, invisible from the parameters
alone, and $r$ prime keeps $\text{lim}$ non-zero for every admissible $r$ below
it.  (ii) Output volume rises about $6\times$, from 2 blocks per operation to
10–12, so the counter-mode stream is asked for twelve inputs differing only in
their low bits where the deployed set needs two.  (iii) The supports the
*shipped* sampler produces are not distinguishable from the ideal ones §11.8.9's
weak-key analysis used, on a two-sample $\chi^2$ held to six times its degrees of
freedom, and the twelve counter-mode blocks are pairwise distinct at a mean
Hamming distance within 18 of the ideal 128.  (The script resamples these from
`os.urandom` on every run, so it asserts the criterion rather than a value.)  This matters because
$\text{MAX-MULT} = 6$ was read off a Mersenne-Twister sample and is applied to
an FSCX-PRF sampler; it transfers.  These are checks bounding what a sample can
see, not proofs — the PRF's own trail behaviour belongs to TODO #254.

**Recommendation: adopt BIKE-128 verbatim** — $r = 12323$, $d = 71$, $t = 134$,
with BIKE's threshold rule and 5 iterations.  Inventing a set is rejected
because the frontier already lands on BIKE's $(t, d)$ and $r$'s only remaining
job is the DFR, the one quantity this repository cannot measure and BIKE has
published.  The change is wire-format breaking ($r$ sizes every key and
ciphertext), and it carries a prerequisite: the shipped Python decoder computes
its unsatisfied-parity counts in an interpreter loop over $r \cdot d$ positions
and takes 5.4 s per decapsulation at these parameters against 16 ms today — the
bit-sliced representation used throughout this analysis does the same instance
in 8 ms, so the Python decoder must be rewritten before the constants move.

**A trap recorded for anyone extending the analysis code.**
`qcmdpc_dfr_weak_keys.py`'s fast decoder holds its unsatisfied-parity counters
in exactly four bitplanes, saturating at 15.  Above the deployed $d = 15$ it
does not error — it silently fails to decode, reporting a plausible DFR of 1.0
at parameters that decode perfectly.  TODO #276 hit this and read 20 failures
out of 20 at BIKE-128 before finding it; the function now refuses $d > 15$.

---

### 11.8.10 HPKE-Stern-KEM decoder variants — the question §11.8.7 left open (TODO #250)

§11.8.7 closes with a *Not evaluated* paragraph: TODO #218 asked whether the near-codeword-aware and failure-recycling BGF variants of the recent literature close the DFR gap "without a wire-format change", and that section declined to answer, on the stated ground that "at parameters this far from the target the answer would not change the classification" and that the question is "worth revisiting only alongside a parameter change".  §11.8.9 supplied the parameter change (TODO #276).  This section answers the question, backed by `SecurityProofsCode/qcmdpc_bgf_variants.py`.  (Code spans throughout, as in §11.8.7 and for the same reason.)

**Answer: no, and the number is `4.2` bits against `119.1`.**  The best decoder-side variant measured here lowers the DFR at the deployed parameters from `0.2133%` to `0.0117%` — a factor of 18 — which is `4.2` bits of a `119.1`-bit shortfall, or **3.5%** of the distance to IND-CCA2.  Read as `r` rather than as DFR it is smaller still: the fitted `r` at `2^-128` falls from `1752` to `1643`, about **6%**.  Nothing here changes `HPKE-Stern-KEM`'s demo-only classification, and §11.8.7's precondition is confirmed rather than merely assumed.

**Scope.**  Every variant is receiver-local: same public key, same ciphertext, same session-key derivation, so a receiver may switch unilaterally and two parties running different variants still agree on the session key whenever both decode.  That is exactly the class #218 asked about.  A variant needing a decoding hint, a second syndrome or an FO-visible retry counter is out of scope by construction and none is implemented.

**The variants are answers to a failure census, not a menu.**  Before comparing anything the script asks what a failure *is*, over 200 failures in 85 298 trials at the deployed parameters:

| observed | value |
|---|---|
| residual error weight `wt(e ^ e_hat)` | min 4, **median 16**, max 538 |
| residual syndrome weight | min 28, **median 92**, max 262 |
| converged to a wrong codeword (`s = 0`, `e_hat != e`) | **0** of 200 |
| near-misses (residual error weight `<= 2`) | **0** of 200 |
| near-codeword-shaped (residual syndrome `<= 2d`) | **2** of 200 |

A failure at these parameters is a **stall**: both the residual error and the residual syndrome are heavy, with the residual error typically *heavier than the `t = 18` the decoder started with*.  It is not a near-miss and not the `N(h0)`/`N(h1)` trap.  Two of the four candidate mitigations are therefore predicted dead on arrival, and both predictions hold: a genuine low-weight completion fires **0** times in 128 failures, and the near-codeword test fires 83 times but solves **0**.

**What the four variants do, and what they measure.**  All are built on one decoder with a policy object, so a comparison changes exactly one thing at a time.

| variant | mechanism | failures / 60 000 | repaired | broke |
|---|---|---|---|---|
| `base` (shipped) | — | 128 (`0.2133%`) | — | — |
| `sw-th` | threshold affine in the syndrome weight, tuned | 26 (`0.0433%`) | 128 | **26** |
| `ncw` | near-codeword detect-and-correct on failure | 127 (`0.2117%`) | 1 | 0 |
| `recycle` | restart with a perturbed threshold, 4 extra attempts | **7** (`0.0117%`) | 121 | 0 |
| `complete` | flip a top-counter candidate, resume | 25 (`0.0417%`) | 103 | 0 |
| `ncw+recycle` | both | 7 (`0.0117%`) | 121 | 0 |

Instances are **paired** — every variant decodes the identical `(key, error)` stream — so the report is the discordant pairs rather than six rates compared through overlapping intervals.  The baseline's `0.2133%`, 95% CI `[0.1780%, 0.2536%]`, is an independent reproduction of §11.8.7's `0.264%`.

Three things in that table are worth more than the ranking.

*Everything that works, works for the same reason.*  A tuned threshold, a restart with a perturbed threshold, and "flip a candidate and resume" are three ways of writing the same intervention — leave the stalled trajectory — and they land within a bit of each other while the two mechanism-specific mitigations do nothing.  The `complete` row is the clearest case: it repairs 103 of 128 failures and **0** of them are completions.  The repairs come from the resume, and the script counts the two separately for that reason.

*Only post-failure variants are monotone.*  `recycle`, `ncw` and `complete` run after the decoder has failed, so they can only repair; `sw-th` changes the trajectory from the start and **breaks 26 instances the shipped decoder handles** while repairing all 128 it does not.  A net 5x win, with a risk profile a monotone variant does not have.

*The DFR ranking is not the `r` ranking.*  Each variant is fitted in its own waterfall — #250 asks for this explicitly, and it is the reason why:

| variant | DFR at `r = 523` | fitted slope | `r` at `2^-128` |
|---|---|---|---|
| `recycle` | `0.0117%` | `-0.1037` | **1643** |
| `ncw` | `0.2117%` | `-0.0972` | 1751 |
| `base` | `0.2133%` | `-0.0971` | 1752 |
| `sw-th` | `0.0433%` | `-0.0926` | **1774** |

`sw-th` is second by DFR and **last** by `r`: it buys an intercept, not a slope, and at the extrapolated target it is slightly *worse* than the decoder it improves on by 5x at `r = 523`.  A variant that borrowed §11.8.7's fitted slope would have reported a benefit it does not have.  The `base` row's `1752` against §11.8.7's `1723` is a re-derivation of that figure by an independent implementation; both remain **lower bounds**, for the concavity reason §11.8.7 gives.

**The threshold rule is not portable, and the tuning says so.**  The rule is not imported: it is searched, ranked by DFR itself on a calibration set drawn in the waterfall, and evaluated out-of-sample at the target `r`.  Two properties keep that honest.  The grid **contains the shipped rule** as its `(slope 0, offset 0)` point — asserted by an identity check, because a first draft dropped the deployed decoder's post-iteration-7 relaxation and scored the baseline at `28.7%` where it measures `10.7%`, i.e. tuned against a third decoder that ships nowhere.  And BIKE's own Level-1 constants, applied at `d = 45`, decode **0 of 12** instances where the shipped rule decodes 12 of 12: an affine threshold rule carries its parameter set with it, so a variant that beat the baseline merely by carrying better-tuned constants would prove nothing about decoder design.

**Re-pointed at #276's parameters, as #250 requires.**  A comparison at `r = 523` measures the wrong instance, and #276 selects BIKE-128 (`r = 12323`, `d = 71`, `t = 134`).  That set cannot be measured directly — §11.8.9's bit-sliced decoder does one decapsulation there in `9 ms` (reproducing its `8 ms`), so a DFR of `1e-5` costs about 2 hours and `2^-128` is out of reach by more than thirty orders of magnitude at any speed.  A decoder comparison at #276's parameters is therefore always a comparison of *fitted curves*; BIKE's own `2^-128` is an extrapolation too.  What is measurable is whether the ranking transfers, so the comparison is repeated at the largest `(d, t)` whose waterfall is reachable — `d = 45`, `t = 70`, waterfall at `r ~ 3700`.  It does: over 1126 paired instances the baseline fails 30 times, `ncw` and `complete` repair **none** of them, and the perturbing variants repair 29 or 30.  The mechanism finding, not just the ordering, survives the move toward #276's set.

**Recommendation, and what not to do with this.**  Do **not** ship the tuned threshold.  It is a hand-tuned rule whose constants come from a grid search at `r = 467` and transfer to `r = 523` by assumption; it breaks instances the shipped decoder handles; and #276 replaces the parameter set wholesale, with BIKE's threshold rule and 5 iterations, at which point a rule tuned for `d = 15` is worth nothing (§3 of the script measures exactly that failure mode).  The decoder question is settled the other way round from how #218 posed it: the decoder is not where the `119` bits are, and adopting BIKE's decoder *with* BIKE's parameters under #276 is the only change worth making.  What #250 removes is the possibility that a decoder improvement was quietly available all along.

---

### 11.8.11 HPKE-Stern-KEM promotion review (TODO #445)

TODO #276 left the row demo-only on a **provenance** ground: the `2^-128` DFR is inherited from BIKE's published analysis of `(r, d, t) = (12323, 71, 134)`, while what ships is a reimplementation of BIKE's decoder, drawing from an FSCX-based PRF, whose equivalence rests on tests.  #276's entry says "Promotion is a separate question and is not filed here."  This section answers that question.  It is a **recommendation only**; the rating moves only if the maintainer decides.  Backed by `SecurityProofsCode/qcmdpc_chosen_error.py`.

**Verdict: not promotable, and the reason is not the one on record.**  The provenance gap is real, but closing it would not be enough.  The inherited DFR is the wrong quantity for the construction that ships.

**1. The sender chooses the error, so BIKE's average-case DFR does not apply.**  BIKE derives the error from a hash: the sender draws a random `m`, sets `(e0, e1) = H(m)`, and sends `(e0 + e1·h, m XOR L(e0, e1))`.  Decapsulation decodes, recovers `m'`, and accepts only if `H(m') = e'`.  So an adversary obtains a ciphertext for a given `e` only by finding an `m` that hashes to it.  BIKE's Fujisaki-Okamoto argument therefore needs the failure rate **averaged over random `e`**, and that average is the `2^-128` its analysis supplies.  HPKE-Stern-KEM is a **deterministic** Niederreiter KEM:

- the ciphertext is just the syndrome `syn = e0 + e1·h_pub`;
- the key is `HFSCX-256-DS(0x10, e0 ‖ e1 ‖ syn)`;
- decapsulation checks only that the decoder succeeded and that `wt(e') = t`.

The sender picks any weight-`t` vector and holds the key it should produce.  This is Classic McEliece's transform, whose decoder never fails, applied to a decoder that does.  For a deterministic scheme, the FO theorem's correctness term is the **worst case over `e`** for a given key (Hofheinz-Hövelmanns-Kiltz's δ, with the maximum over messages inside the expectation over keys).

That worst case is **1, for every key**:

- The private key gives a codeword `c = (h1, h0)` of weight `2d = 142`, since `h1·h0 + h0·h1 = 0`, and so does each cyclic shift `x^j·c`.
- Take `e` to be `t = 134` of those 142 positions.
- `e` and its weight-8 complement `c XOR e` have the same syndrome, and BGF converges to the light one.
- The weight check rejects it, so the receiver derives the implicit-rejection key while the sender holds the success-path key.

Measured through the shipped Python suite at the deployed parameters:

| section | result |
|---|---|
| §1 accept-control: honest encapsulations agree | 20 / 20 |
| §2 chosen error in `x^j·(h1, h0)`: keys differ | **20 / 20**; the decoder returns weight `2d - t = 8` every time |
| §3 the chosen error is well formed (weight `t`, syndrome from the public key) | 20 / 20 |

At `t = 133` (a second parameter, run by lowering the suite constant) the same holds, with decoded weight `9 = 2d - t`.  Each section was shown to fire on a planted fault:

- a decapsulator that disagrees with everything fails §1;
- a receiver handed the sender's `e` fails §2;
- a syndrome off by one bit fails §3.

**What this is and is not.**  It is not an attack: the sender needs the private key to place `e` inside `c`.  It is the reason **no IND-CCA2 proof is available** for the shipped construction, whether or not BIKE's average-case figure carries over.  The proof would need a worst-case bound, and the worst case is 1.  What is left is a heuristic: a key-blind sender must search for failing errors.  The GJS reaction attack is that search, and §11.8.7 §5 measures its statistic at a reachable substitute instance.  Implicit rejection (TODO #235) removes the *reported* failure, but it does not remove the failure from a sender who knows which key it should share and can see whether the session that follows works.  §11.8.7's "Removing the signal removes the attack" holds against a passive observer only.

**The fix is BIKE's transform, and it is a MAJOR change.**  Derive `e = H(m)` from a fresh `m`, and carry `m XOR L(e)` in the ciphertext.  Decapsulation re-derives `e` from the recovered `m'` and compares it with the decoded `e'`.  Then the average-case DFR is the applicable term, and the provenance question below becomes the right one to ask.  The ciphertext grows by 32 bytes and every `hpke-stern-kem` / `hybrid-rnl-stern` artifact changes, so this needs a `MIGRATING.md` entry.  `qcmdpc_chosen_error.py` §2 stops reproducing once it lands, which is intended: its failure is the signal to rewrite this section and `SECURITY.md`'s row.

*Resolved by TODO #447 (v21.0.0):* the KEM now uses BIKE's transform, with §11.8.12's hashes; see the end of §11.8.12.  A sender-chosen `e` — #445's codeword error, and a random decodable one the old weight check accepted — is now rejected onto `K(z, c)`.  `qcmdpc_chosen_error.py` was rewritten to assert that, as planned above.

**2. What would carry the inherited DFR over, once item 1 is fixed.**  Two pieces of evidence, both about the decoder.  Neither is about the PRF, which plays a different role under BIKE's transform (item 3).

- *Decoder equivalence by structure.*  This is checked here, line by line against `herradura.h`'s `qcmdpc_bgf_decode` and the Python port.  The shipped decoder is BIKE's BGF:
  - the threshold is `max(floor(0.0069722·|s| + 13.530), 36)`;
  - the gray band is `τ = 3` and the iteration count is `NbIter = 5`;
  - the black and gray sets are read off one counter pass before any flip is applied;
  - in iteration 1, two masked passes run over black and then gray at threshold `(d+1)/2 + 1 = 37`.

  The only departure was the early exit when the syndrome reaches 0, which TODO #448 has since removed.  It cannot change the output, because no counter reaches a threshold of at least 36 against a zero syndrome.  So the decoders agree as algorithms.
- *Decoder equivalence bit for bit.*  This is the missing piece.  Run BIKE's reference BGF and the shipped decoder on the same `(h0, h1, s)` inputs and compare outputs.  Include inputs in the waterfall, at reduced `r` as §11.8.7 §3 does, so the comparison covers **failure** trajectories and not only successes.  A decoder that matches on every success and diverges on some failures would invalidate the inheritance, and success-only testing cannot see that.  This needs the BIKE reference code as an analysis-only dependency, under the same rule as `SecurityProofsCode/CLAUDE.md`'s optional packages.  It is cheap, and it is the one item that turns "established by testing" into "established against the analysed object".

Even with both, the claim is inherited, not proved.  BIKE's `2^-128` is itself an extrapolation (Sendrier-Vasseur), and NIST's fourth round selected HQC rather than BIKE (March 2025).  So the row could reach "Production-track (conjectured)" at best, with the DFR named as an inherited conjecture.

**3. The hash under the transform is a second conjecture, and its primitive is demo-only.**  Under BIKE's transform, `H` (and `L`, and the key derivation) is modelled as a random oracle that the adversary queries on inputs it chooses.  So the evidence the TODO asks about, a *PRF-indistinguishability* conjecture about the FSCX sampler, is not the right shape: the sampler would be used unkeyed.  The shipped sampler is

```
block_i = nl_fscx_revolve_v1(ROL(seed XOR i, n/8), seed XOR i, n/4)
```

That is NL-FSCX v1 at `n/4 = 64` rounds.  It is the round count TODO #347 found insufficient for HSKE-NL-A1's keystream, which it raised to `3n/4 = 192`: 64 rounds sit at 128 trail-weight bits, below the 256-bit full-codebook bar.  The key derivation and implicit rejection use HFSCX-256-DS, which has been demo-only since TODO #346.  HKEX-RNL's row keeps production-track over HFSCX-256 because its use gives the attacker no chaining difference to set.  An FO hash over attacker-chosen `m` would need the same argument made afresh.  So promotion needs a named conjecture about the sampler hash used as a random oracle, and the primitive under it would first need to reach production-track.

*Corrected and decided by TODO #450 (§11.8.12):* HFSCX-256-DS has not been demo-only since TODO #347 (v10.0.0); the HFSCX-256 row is production-track (conjectured), MMO since TODO #351.  The sentence above repeated a superseded rating.  §11.8.12 picks `H`, `L` and `K` from HFSCX-256-DS under new tags `0x13`–`0x15`, rejects the v1 sampler at either round count because it hands the attacker v1's `B`, and states the conjecture.

**4. The decoder's timing still separates success from failure** (TODO #330).  Under BIKE's transform this matters more, not less: a failing ciphertext the sender generates honestly is still timed.  Production-track needs the fixed-iteration decoder TODO #330 deferred, together with a re-measurement of the failure behaviour it changes.  An imported private key is still unscreened by the weak-key test.

*Superseded by TODO #448 (v20.1.3):* in C the decoder and decapsulation now take the same time on both paths, and all three Batch 10 axes read clean.  Go, Python and Java remain variable-time by construction.  The imported-key screen remains open.

**Recommendation for HPKE-Stern-KEM.**  Keep demo-only.  Ordered as the work would go:

1. adopt BIKE's `e = H(m)` transform (MAJOR; done in TODO #447, v21.0.0);
2. make the decoder fixed-iteration (done in TODO #448, which also closed decapsulation's hash branch);
3. run the bit-for-bit differential against BIKE's reference decoder, including failures;
4. decide the hash question in item 3 (done in TODO #450, §11.8.12: HFSCX-256-DS under tags `0x13`–`0x15`).

Only after all four is "Production-track (conjectured)" arguable.  Even then, the honest wording names two conjectures: BIKE's extrapolated DFR, and the sampler hash as a random oracle.

**Does HYBRID-RNL-STERN follow?  No, and it does not need to.**  Its session key is `HFSCX-256-DS(0x05, K1 ‖ K2 ‖ transcript ‖ tag)`, the SP 800-227 §4.6-style combiner of TODO #162 / §11.16.  With a combiner that is a PRF in either key, the hybrid is at least as strong as its stronger half.  Every finding above, item 1 included, reaches at most `K2`:

- a GJS-style recovery of Alice's QC-MDPC key makes `K2` known for later sessions;
- the timing channel does the same;
- a forced mismatch costs availability.

None of these touches `K1`.  The hybrid's rating can therefore be decided on the HKEX-RNL half and the combiner alone.  The combiner's argument is the one HKEX-RNL's own KDF already rests on: the secret `K1 ‖ K2` blocks come first, so the attacker sets no chaining difference.  `SECURITY.md`'s "demo-only for the KEM half's reasons" is the conservative reading.  The combiner reading supports matching HKEX-RNL's rating, with the KEM half stated as contributing **no** claim, which defeats the purpose of a hybrid until the KEM is fixed.  Two caveats come with the RNL half unchanged:

- the reconciliation hint is unauthenticated;
- the reuse of a long-lived RNL key across hybrid sessions is not analysed in this document.

The re-rating is the maintainer's call and is not made here.  This review recommends taking it together with the KEM work rather than alone.

### 11.8.12 The hashes under HPKE-Stern-KEM's FO transform (TODO #450)

§11.8.11 item 3 asked what `H`, `L` and `K` should be once TODO #447 moves the KEM onto BIKE's transform.  Under that transform the adversary queries all three unkeyed, on inputs it chooses, and the FO proof models them as random oracles.  This section picks them from the suite's own hash.  The gate is `SecurityProofsCode/qcmdpc_fo_hash.py`, which is deterministic.

**A correction first.**  §11.8.11 item 3 and TODO #450 both said HFSCX-256-DS "has been demo-only since TODO #346".  That was true only from v9.5.67 to v9.5.68.  TODO #347 (v10.0.0) raised the compression function to `3n/4 = 192` rounds and restored HFSCX-256 to "Production-track (conjectured)".  TODO #351 (v11.0.0) then moved it to Matyas–Meyer–Oseas, which put the chaining value in NL-FSCX v1's `B` input (SecurityProofs-10.md §11.75).  SECURITY.md's HFSCX-256 row has carried that rating ever since.  So the suite already has a production-track hash.  The question is whether its analysis covers an FO hash over attacker-chosen input, not whether the primitive must first be promoted.

**The decision.**

```
H(m)    = the shipped weight-t sampler over 2r positions, fed by
          block_i = HFSCX-256-DS(0x13, m || i_be32),  i = 0, 1, ...
L(e)    = HFSCX-256-DS(0x14, e0 || e1)
K(x, c) = HFSCX-256-DS(0x15, x || c0 || c1)
          x = m' on success, x = z on rejection
```

- `e0`, `e1` and `c0` are r-bit polynomials serialised little-endian, as the shipped `_qcmdpc_kem_key` does.
- `m`, `z` and `c1` are 32 bytes.
- `z = HFSCX-256-DS(0x12, h0 || h1)` is unchanged.
- `H` keeps the shipped draw rule (16-bit words, rejection above `floor(65536/2r)·2r`, reduction mod `2r`, duplicates dropped).  Only the source of the stream changes.  So TODO #277's sizing and ceiling carry over unchanged.

Decapsulation accepts if and only if **both** the decoder succeeds **and** `H(m') = e'`, where `m' = c1 XOR L(e')`.  Decoder success is the re-encryption identity on `c0`, by the shipped decapsulation's rigidity argument.  So the pair is exactly FO's re-encryption check `c = Enc(pk, m')`.  BIKE's specification states only the second condition.  Keeping the first costs nothing, because the fixed-iteration decoder of TODO #448 computes it on both paths.  Both keys are computed and one is selected by mask, as `qcmdpc_decap_bgf` already does.

Tags `0x13`, `0x14` and `0x15` are new.  `0x10` and `0x11` retire with today's key derivation, and per this repository's rule they are not reused.  The rejection key takes BIKE's form, `K(σ, c)` with `σ = z`: one function with the secret in `m`'s slot, not a separate tag.

**Why not the other two candidates.**

- *(a) NL-FSCX v1 at `3n/4` rounds, the shipped sampler raised as HSKE-NL-A1 was.*  Used as `H`, today's sampler `block_i = v1(ROL(m XOR i, n/8), m XOR i, rounds)` hands the attacker v1's `B` directly.  For `B ∈ {0, 2^255}` the round is affine with a nilpotent linear part (§11.75.1).  The gate reproduces both degeneracies exactly:
  - `m = 0` gives an all-zero `block_0` at 64 rounds and at 192;
  - at 192 rounds, `B = 2^255` makes v1 ignore `A`: four random `A` give one output, the one `m = 2^255` yields.

  Its control on the control shows the same `B` does not collapse at 64 rounds, below `n/2`.  This is the shape TODO #348 removed from the Schnorr challenge and the Stern hash (§11.76.1), for the same reason.  More rounds make it worse, not better.

  The keyed uses of this sampler are unaffected, because their `B` is a fresh secret seed: keygen's support draw, and today's encapsulation.
- *(b) An NL-FSCX v3 construction.*  v3 is a keyed permutation.  Its proven conjecture (TODO #257) is about the permutation as used by HSKE-NL-A3 and `twk --v3`, not about a hash mode.  The suite's only v3 sponge is HSKE-Duplex-V3, which is rated Research.  A v3 hash would be a new primitive with no analysis behind it.

**The argument, made afresh for attacker-chosen input.**  HKEX-RNL's row argued from "no attacker-set chaining difference".  That argument dates from the Davies–Meyer hash of v9.5.67, whose semi-free-start characteristic needed such a difference.  It does not transfer, because an FO hash over chosen input **does** let the attacker set chaining differences:
- `K`'s 1 605-byte input is entirely chosen;
- the decoder output fed to `L` is steered by the chosen `c0`;
- every block after the first carries a chaining value the attacker influenced.

The argument that does hold is MMO's (§11.75.4).  The attacker's bytes reach v1 only as `A`.  Reaching one of the four affine `B` values from a chaining value is a preimage of about `2^254` work.  The gate checks exactly that the bare IV is not one of them.  In the trail-weight model:
- a one-block collision shape (`ΔB = 0`) costs at least 336 bits over 192 rounds;
- a differing chaining value (`ΔB ≠ 0`) costs at least 384 bits, outside §11.70's residual;
- both are at least 2.6× the 128-bit birthday bar.

Every input has a fixed length per tag, so Merkle–Damgård length extension does not arise.  The tags separate `H`, `L` and `K` from each other and from every other site.

**What the gate checks.**

1. **The retired candidate.**  The degeneracies above, as controls.  The chosen `H`'s `block_0` at `m = 0` and `m = 2^255` is neither zero nor shared.
2. **The tags.**  All 53 HFSCX-256-DS call sites across 42 files, in all four ports and the harnesses, are parsed with each tag resolved to a value.  The set in use is held to a table in both directions: `0x01, 0x05, 0x06, 0x10–0x12, 0x20–0x23, 0x30–0x33`.  No site outside the QC-MDPC KEM may use `0x13–0x15`.  **Controls:** a stray `0x14` call and a stray `0x13` constant, each injected into a copy of `herradura.h`, are both caught.
3. **`H`'s supports.**
   - Every `H(m)` has weight exactly `t`, and 150 distinct `m` give 150 distinct `e`.
   - Positions folded into 64 buckets are compared with an ideal sampler on a two-sample χ² held to six times its degrees of freedom (378), §11.8.9 check (iii)'s criterion.
   - At the deployed `2r` the statistic is 63.8; at two other moduli it is 54.5 (the retired `r = 523`) and 76.8 (BIKE-192, `r = 24659`).
   - **Control:** a sampler confined to `[0, r)` reads 13 631, 1 829 and 19 900.

   This repeats check (iii)'s transfer for the new stream, as TODO #450 required.  The weak-key screen itself is untouched: keygen's sampler does not change.
4. **The transform, on the shipped keygen and BGF decoder.**  Over 5 keys:
   - **Accept-control:** honest encapsulations decapsulate to the sender's key, 5/5.
   - A sender who picks a decodable weight-`t` error itself, rather than deriving it from `m`, is rejected onto `K(z, c)`, 5/5.
   - So is TODO #445's chosen error inside `x^j·(h1, h0)`, 5/5.
   - **Control:** with the `H(m') = e'` check removed, the self-chosen error is accepted, 5/5.  The check is what rejects it.

   This is the property `qcmdpc_chosen_error.py` §2 was rewritten to assert when TODO #447 shipped.  Since #447, §4 runs against the shipped `qcmdpc_encap` / `qcmdpc_decap_bgf`, and the tag table reads `0x01, 0x05, 0x06, 0x12–0x15, 0x20–0x23, 0x30–0x33`: `0x10` and `0x11` retired.

**Cost** (exact compression counts from the padding rule, not timings):

| call | input bytes | compressions |
|---|---|---|
| `H`, per 32-byte block | 37 | 3 |
| `H(m)`, whole (11.7 blocks mean at BIKE-128) | — | about 35 |
| `L(e)` | 3 083 | 98 |
| `K(x, c)` | 1 606 | 52 |
| today's `K` (`e0 ‖ e1 ‖ syn`) | 4 624 | 146 |
| today's rejection key (`z ‖ syn`) | 1 574 | 51 |

- **Encapsulation** goes from 146 compressions plus about 12 v1 blocks at 64 rounds, to about 185 compressions (`H` + `L` + `K`).
- **Decapsulation** computes `z` (98 compressions, unchanged), `L`, `H` and both keys: about 335 compressions against today's 295.

Both stay small beside the decoder.

**Conjecture (TODO #450).**  HFSCX-256-DS under tags `0x13`, `0x14` and `0x15`, each on fixed-length input and starting from the bare IV, is indistinguishable from three independent random oracles to an adversary who chooses every input.  This includes quantum access, as the QROM FO theorems with implicit rejection require.  Evidence:
- the trail-weight floors of §11.75.4 at 192 rounds (≥ 336 bits one-block, ≥ 384 bits for differing chaining values);
- the fact that no attacker-chosen byte reaches v1's `B` without a `2^254` preimage;
- no known attack.

It is the HFSCX-256 row's conjecture, applied to a use that row already admits: the Schnorr challenge (`0x30`) and the Stern hash (`0x31`) hash attacker-chosen input under it since TODO #348.  It is not a bound on the real hash: the trail model is not exact for v1, and the linear hull is not measured.

**Shipped by TODO #447 (v21.0.0).**  All four ports implement exactly the construction above:

- encapsulation sets `m` to the encapsulation PRF's first 32 bytes, `(e0, e1) = H(m)`, `c0 = e0 + e1·h_pub`, `c1 = m XOR L(e0, e1)` and `K = K(m, c0, c1)`;
- decapsulation computes `L`, `H(m')` and one `K` over a masked select of `m'` and `z` (C, branch-free; the other ports branch, as they are variable-time anyway);
- the ciphertext is `SEQUENCE(syn, E, c1, r)`, 32 bytes longer, and the hybrid response gains `c1` before its `r`;
- the hybrid combiner binds `c1` and its tag moves to `HERRADURA-HYBRID-RNL-STERN-v2`.

The four ports agree on a pinned encapsulation (`KAT/operation_replay.json`'s `qcmdpc_encap` row now pins `c1` too), and C matches Python byte for byte on fresh seeds.  `H(m')`'s draw count depends on `m'`; that is a function of hash output alone, distributed alike on both paths, and #448's timing audit does not cover it.

**What this changes.**  **No rating moves.**  HPKE-Stern-KEM was to stay demo-only until TODO #447 shipped the transform and TODO #449 ran the differential; both have shipped (v21.0.0), and promotion is now a maintainer decision with the inherited DFR as the one remaining conjecture about the decoder.  Of §11.8.11's four steps, step 4 is now decided and step 2 is done.  When #447 lands, SECURITY.md's row would name two conjectures: BIKE's extrapolated DFR, and this one.  TODO #447 implements exactly the construction above, and it should re-point this gate's §4 at the shipped functions.

### 11.8.13 HYBRID-RNL-STERN's rating, and what key reuse does to it (TODO #451)

§11.8.11 found that the hybrid need not follow the KEM: its session key is `HFSCX-256-DS(0x05, K1 || K2 || transcript || tag)`, and with a combiner that is a PRF in either key, every HPKE-Stern-KEM finding reaches only `K2`.  So the hybrid could in principle be rated on its HKEX-RNL half, which `SECURITY.md` rates production-track.  TODO #451 made that a maintainer decision and named two things to settle first: write the combiner argument down, and analyse the reuse of a long-lived RNL key across hybrid sessions.  Both are below.  **The second settles the rating on its own, and not in the direction the TODO expected.**

**1.  The combiner argument.**  The hashed string is the one-byte domain tag `0x05`, then `K1 || K2`, then the transcript (`C_A`, `m_A`, `C_B`, `hint`, `h_pub`, `syn`, `c1`) and the tag `HERRADURA-HYBRID-RNL-STERN-v2`.  HFSCX-256 is Merkle-Damgard over 32-byte blocks with Matyas-Meyer-Oseas compression, `state_{i+1} = v1(block_i, state_i, 192) XOR block_i`, so the chaining value is `v1`'s `B` input and a message block cannot choose it (§11.9; SecurityProofs-10.md §11.75).  `K1` and `K2` are 32 bytes each, so they fill blocks `0` and `1` apart from that leading tag byte, and **the first attacker-controlled byte lands in block `2`**, by which point the chaining value is a function of both keys.  An adversary who knows one key and not the other therefore cannot set the chaining value, and in particular cannot set a *difference* in it, which is what the semi-free-start characteristic of SecurityProofs-10.md §11.75.4 requires: a chaining difference costs at least `384` trail-model bits.  At a fixed `(n, r)` every field is a fixed-length serialisation, so all valid inputs have the **same length** and are trivially prefix-free — the property that separates a secret-prefix construction from a length-extendable MAC, and the reason length extension over Merkle-Damgard does not apply here.  Across parameter sets this document does not prove prefix-freeness and does not need to, since a session fixes both.  What results is not a reduction: it places the combiner on the HFSCX-256 row's conjecture applied to a secret-prefix input, the same footing as HKEX-RNL's own session key, and §11.8.11's claim that each KEM finding reaches only `K2` holds on that footing.

**2.  Key reuse is a key *recovery*, not a leak.**  HKEX-RNL's responder holds `s_B`, reads the peer's `C_A` out of a public-key PEM, and publishes `hint[i] = floor((8*K_poly[i] + q/4) / q) mod 4` for `n/2` coefficients of `K_poly = s_B * lift(C_A)`, of which only `key_bits/2 = 128` are ever reconciled into a key.  `C_A` is peer-supplied, so **the attacker chooses the polynomial the long-lived secret is multiplied by**, and the hint is a two-bit readout of each product coefficient.  Choosing `C_A` with one coefficient at `3p/8` — lifting to an *odd* eighth of `q`, so that the buckets of `+1` and `-1` differ mod `4` — and ones elsewhere makes `hint[i]` a direct readout of one coefficient of `s_B`: the `n/4` filler coefficients lift to `16` each and perturb the product by `16T`, where `T` is a sum of `n/4` CBD(1) coefficients, against a margin of `q/32 = 2048` to the nearest bucket boundary.  The mapping is `0 -> 0`, `3 -> +1`, `1 -> -1`, derived rather than pinned.  A read is wrong only if `|T|` reaches `128`; since `T` is exactly `CBD(n/4)`, the per-read error is **0 at `n = 256`** (its `|T|` never exceeds `64`), `2^{-258}` at `n = 512`, and `2^{-101.7}` at the deployed `n = 1024` — `SecurityProofsCode/rnl_key_reuse.py`'s `misread_probability` computes it exactly, correcting TODO #451's Hoeffding bound, which was loose by 17 orders of magnitude.  One handshake reads the `n/2` coefficients the hint covers; a second, with the large coefficient moved to `x^(n/2)`, reads the rest through the negacyclic wrap.

Both of the responder's guards pass.  `rnl_validate_pub` and `rnl_validate_m_blind` test non-sparseness (at least `n/4` non-zero) and coefficient range (at least `p/4`), and this `C_A` clears both — they are substitution guards, as their own docstrings say, not structure guards.  `SecurityProofsCode/rnl_key_reuse.py` measures it: one handshake recovers exactly `n/2` coefficients and two recover **every coefficient** of the private key, at `n = 256` and at the deployed `n = 1024`, through the C, Go and Python CLIs on the real PEM wire for `--algo hkex-rnl` and through the C CLI for `--algo hybrid-rnl-stern`.  Its control runs the same readout against a genuine peer `C_A` and drops to chance level, so the recovery comes from the crafted structure and not from the mapping.  No lattice work, no statistics, and no failed handshakes are involved.  TODO #451 predicted the shape of this from the signal-leakage literature on key reuse in reconciliation-based RLWE; the measured answer is stronger than leakage.

**3.  What that does to the rating.**  The hybrid's RNL half cannot carry a production-track rating while the responder's key is a reusable file: two handshakes with it recover `s_B`, after which that half contributes nothing to any session the key is used in.  **The KEM half is what survives.**  Recovering `s_B` does not yield the QC-MDPC private key, so an attacker who has run the two handshakes still faces the code-based half in every other session — which is the hybrid working as designed, with its two halves in the opposite roles from the ones §11.8.11 assumed.  So **HYBRID-RNL-STERN stays demo-only, and its stated reason is replaced**: it is no longer "for the KEM half's reasons", since TODO #447 closed the proof gap §11.8.11 found and TODO #449 settled the decoder question; the binding reason is now key reuse on the RNL half.  The same exposure reaches the plain HKEX-RNL row, whose rating this section does **not** change — TODO #456 holds that question, because it is a decision about the shipped protocol rather than about this rating.

**What this does not establish.**  That Ring-LWR is weakened: it is not.  This is a protocol fact about publishing a reconciliation signal computed with a long-lived secret on attacker-chosen input, and an **ephemeral** responder key is untouched by it.  That an honest-looking uniform `C_A` leaks recoverably over many sessions is not shown — each session does hand the attacker `1024` bits about `s_B` at the deployed `n`, against a secret of about `1536` bits of entropy, but turning that into a recovery needs lattice work this section does not do.  Nor is it shown that tightening `rnl_validate_pub` would fix the problem: this `C_A` is easy to spot, but nothing here bounds a stealthier one, and the published hint covers four times as many coefficients as the key consumes, which is margin an attacker does not need to be given.  **§11.8.14 settles both of those questions**, the second one against the guard.

### 11.8.14 A uniform `C_A` reads the key too, so the fix is to hold no responder key (TODO #456)

§11.8.13 left the remediation open and named two things that would decide it: whether an honest-looking **uniform** `C_A` leaks recoverably, and whether screening `C_A` for structure could be the fix.  `SecurityProofsCode/rnl_uniform_differential.py` answers the first with something stronger than a leak over many sessions, and that answer closes the second.

**1.  The structure can live in the difference of two queries.**  The crafted `C_A` of §11.8.13 needs one large coefficient and tiny fillers, and that is visible in a single ring element.  But the readout only needs the *difference* of two queries to be structured.  Take `C0` uniform over `Z_p^n` — which is what an honest rounded public key looks like — and `C1 = C0 + (3p/8)*x^k mod p`, a shift of a uniform coefficient and therefore uniform as well.  Then `K_1[i] - K_0[i] = ±L * s_B[(i-k) mod n]`, with `L` the lift gap of about `3q/8` and the sign from the negacyclic wrap.  Because `3q/8` is an **odd** eighth of `q`, the published bucket index `floor((8*K[i] + q/4)/q) mod 4` shifts by exactly `3` for `s = +1`, by `1` for `s = -1`, and not at all for `s = 0` — *independently of the unknown base value* `K_0[i]`.  So the difference of two published hints is a direct ternary readout while each `C_A` the responder ever sees is a uniform ring element.  Three handshakes — one base and two shifted copies, at `x^0` and `x^(n/2)` — read every coefficient, at `n = 256` and at the deployed `n = 1024`.

Because `q` is odd, `3q/8` is not an integer and no delta makes the shift exact: `8*lift(3p/8)` misses `3q` by a band of `3`, and a reading is wrong exactly when `(8*K_0[i] + q/4) mod q` lands in that band and the coefficient is non-zero — about `2.3e-5` per reading.  That event is a property of the **base** product alone, so a second odd-eighth delta off the same base repeats it rather than catching it; only an independent base gives an independent reading.  Three handshakes therefore read the whole key and are right about all of it some 97% of the time per key, and the gate votes three independent bases so that its own verdict is exact rather than flaking at that rate.  The attack's cost is three handshakes; the ninth is the gate's determinism, not the attacker's.

**2.  Screening `C_A` is therefore not available, not merely unproven.**  A guard sees one ring element at a time.  Every query here passes `rnl_validate_pub`, and an octant chi-square against uniform puts them at 3–12 on 7 degrees of freedom, beside 1–12 for a genuine `round_p(m*s)` key and **1776 at `n = 256` and 7152 at `n = 1024` for the crafted `C_A` of §11.8.13**, against a 1% point of 18.48.  A statistic that separates the crafted query by three orders of magnitude does not separate these at all, and it cannot: there is nothing in one of them to see.  Narrowing the hint to the `key_bits/2 = 128` coefficients reconciliation consumes does not fix it either — it only multiplies the query count by four.  Two controls hold the readout to the mechanism rather than to the mapping: a delta at `p/2`, an **even** eighth, collapses the bucket table to a single entry and the readout to chance, and differencing hints from two *independent* uniform `C_A`'s — no structured difference — also drops to chance.

**3.  The remediation, and what it rests on.**  Since no guard on the peer's value can work, the responder must hold no long-lived secret for a guard to protect.  It never needed one: `C_B = round_p(m_A * s_B)` is derived from the **initiator's** `m_blind`, so the responder's keypair can be sampled for the handshake and dropped.  TODO #456 (v22.0.0) does exactly that in all four CLIs: `kex` no longer accepts `--our` on the responder step — it **refuses** one rather than ignoring it, so a script written against the old surface fails loudly instead of quietly passing a key that is no longer read — and samples `(s_B, C_B)` per handshake.  The initiator's key is untouched, because she publishes no hint; `--our` is still required for her completing step and for `hkex-gf`.  `tests/cli/test_rnl_responder_ephemeral.sh` holds all four CLIs to it, accept-control first, with freshness asserted on the wire: two responses to the same public key must differ.

This is enforcement, not a hardness claim.  The **passive** question is still open and is now moot for the CLIs: an attacker who only observes honest sessions, choosing nothing, would need lattice or belief-propagation work nobody has done here, and there is no longer a responder key that outlives its handshake for such work to target.  A **library** caller that drives `rnl_agree` with a secret of its own choosing is still responsible for using it once, which is why `SECURITY.md`'s HKEX-RNL row says so.  Ring-LWR itself is untouched throughout: the whole finding is about publishing a reconciliation signal computed with a long-lived secret on attacker-chosen input.

---

> **Continued in Part 6 — §11.9** (SecurityProofs-6.md): HFSCX-256-DM
