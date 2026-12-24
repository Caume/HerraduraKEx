# Formal Cryptographic Analysis of the Herradura Cryptographic Suite — Part 10

**Status:** See Part 1 (SecurityProofs-1.md) for full status header.

> **This is Part 10 of a split document.**
>
> - **Part 1 — §1** (SecurityProofs-1.md): Algebraic Foundations
> - **Part 2 — §2–§8** (SecurityProofs-2.md): Protocol Analysis · Security Analysis · Summary Tables · Quantum Attack Analysis · Experimental Code Index
> - **Part 3 — §9–§10** (SecurityProofs-3.md): Non-Linear Proposals · v1.4.0 Migration
> - **Part 4 — §11–§11.8.2** (SecurityProofs-4.md): Non-linearity and Post-quantum Extensions · NL-FSCX v1/v2 · HKEX-RNL
> - **Part 5 — §11.8.3–§11.8.14** (SecurityProofs-5.md): PQ Signature Options · HPKE-Stern-KEM
> - **Part 6 — §11.9** (SecurityProofs-6.md): HFSCX-256-DM
> - **Part 7 — §11.10–§11.13, §11.15–§11.33** (SecurityProofs-7.md): Zero-Knowledge Proof Extensions · Research-Review Sections
> - **Part 8 — §11.34–§11.36** (SecurityProofs-8.md): NL-FSCX v3 — Exact Row Analysis · Asymptotic Trail Slopes
> - **Part 9 — §11.37–§11.42** (SecurityProofs-9.md): The Width Residue · The Annealed Threshold at n = 256 · The Pair Correlation · The Quenched Check · The Certified Ladder · The Exact Slope
> - **Part 10 — §11.43–§11.100** (this file): The Local Certificate · The Local Certificate at n = 256 · The Linear Hull, Measured · Where the Cycles Pay · Two Routes Without a Potential · The Coupled Ladder · The Period Exponent · The Period Series to n = 19 · The Period Series to n = 20 · The v3 Trail Criterion · The v3 Linear Slope · The v2 Measurement Audit · The Period Series Over Keys · The Implicit Solver · The Transient Over Keys · The Quantiles Over Keys · The Short-Window Class · The Discount as a Share · The Long-Window Keys · The Series at n = 22 · The Tail and the Arc · The Arc Curve · The Gap Curve · The Gap at n = 23 · The Series at n = 23 · The v2 and v3 Rating Review · NL-FSCX v1 in Its n/4-Round Modes · The Floor Under v1's Cores · Breaking the Cores · v1's Modes at 3n/4 Rounds · v1's Remaining Sites · 32-bit Targets at 3n/4 · HFSCX-256 Moves to MMO · Schnorr and Stern Leave v1 · Who Sets v2's Key · The n = 22 Fail Share · The Fail-Share Fall · The Fall Within a Class · Would an Arc Screen Help? · The v3 Worst Class at n = 17 · The Literature, June–November 2026 · Stern-L Against Sieving ISD · The v3 Row Windows · The v3 Wide Windows · The v3 Slope at n = 20 · CIAT Randomness Tests · The v3 Slope at n = 22 and 25 · A v3 Floor for Every Key · A Sharper v3 Floor per Key · A Coupled v3 Floor for Every Key · Pair Rows for the v3 Floor · The Row Below the Top · The v2 Sweep Bound · The v2 Linear Certificate · The Period Series to n = 22 · Exact Trail Search at n = 256 · A KEM on HKEX-RNL’s Ring · HQC, Evaluated

---

## 11.43 The local certificate — TODO #257, sixth pass

`SecurityProofsCode/local_potential_certificate.py` reproduces everything in this section.

§11.42 left TODO #257 owing one thing on the differential axis: that exact $\mu$, the minimum mean cycle of the fixed-key NL-FSCX v2 difference graph, does not decrease between n = 23 and n = 256. §11.37 had already closed two kinds of route. Comparing two graphs fails because there is no embedding between widths. Guessing a potential fails because Howard's bias correlates with no natural node statistic.

This pass tries the route those two leave open. It does not guess the potential; it optimises it. But it restricts the optimisation to potentials that a bit-position DP can evaluate at any width. If that worked it would be a proof at n = 256, the first in this line of work. It does not work, and the measured reason is specific.

### 11.43.1 The certificate

For any function $\varphi$ on differences, every cycle has mean at least

$$\min_{a \to b} \bigl( w(a,b) + \varphi(a) - \varphi(b) \bigr),$$

because $\varphi$ telescopes around a cycle. With $\varphi$ unrestricted the best such bound IS $\mu$: this is LP duality for the minimum mean cycle.

Now restrict $\varphi$ to be LOCAL: a sum over bit positions s of a table $G_s$ indexed by the w-bit window of the difference starting at s. The minimum above then becomes a shortest path along the bit positions. Its state is the carry-pair automaton of §11.38.1 plus the window bits of a and b, and its cost is linear in n. So the bound is evaluable at n = 256 for any window w that fits the state, and the best $G$ for a given w is a linear program.

### 11.43.2 The relaxation, and why the carry slot stays in

The edge weight is $-\log_2$ of a path COUNT, a sum over carry sequences, so it is not additive along the bit positions.

**Dropping the carry slot does not work.** The obvious additive relaxation charges each bit by the better of its two carry slots. It is sound, but the relaxed graph has $\mu = 0$ on every key tried, at n = 7, 8 and 10, whose true $\mu$ ranges from about 0.4 to 1.8. Every edge can find a free slot somewhere. This is the gate's negative control.

**Keeping the slot works.** The DP carries the 2-vector over the carry slot and merges states by the componentwise maximum. That can only over-count the path count, so the bound can only be too low. Measured against an exhaustive scan of every edge at n = 7, 8 and 10, it never exceeds the true minimum reduced cost, for the LP-optimal $G$ and for random ones. At the optimal $G$ it recovers most of the LP's value.

### 11.43.3 The window must grow with n

Write $w^*$ for the smallest window at which the optimised local bound equals $\mu$.

| n | 7 | 8 | 10 |
|---|---|---|---|
| median $w^*$ | 6 | 6 | 7 |
| $w^*$ range | 4–6 | 4–6 | 6–8 |

The median $w^*$ is n−1, n−2 and n−3: about 0.7n, and growing. A certificate that reaches $\mu$ has to see most of the word.

### 11.43.4 At a fixed window the bound does not grow

With the window fixed at 5 bits:

| n | 8 | 10 | 11 | 13 | 14 |
|---|---|---|---|---|---|
| keys | 12 | 12 | 12 | 6 | 6 |
| median bound / exact mu | 0.94 | 0.87 | 0.81 | 0.71 | 0.70 |
| median bound | 1.21 | 1.43 | 1.50 | 1.27 | 1.32 |
| median exact mu | 1.30 | 1.63 | 1.83 | 1.79 | 1.87 |

The certified share of $\mu$ falls at every width step. The bound itself is lower at n = 13–14 than at n = 10–11, while exact $\mu$ is not. A recorded, ungated run at n = 16 with w = 4 gives about 1.0–1.4 on three keys.

### 11.43.5 Why: the dual is not a cycle

The LP dual of the local bound is a probability distribution over edges whose source and target have the same window statistics at every position. A cycle is one such distribution, but most are not cycles.

The optimal dual sits on LIGHT differences. Its dual-weighted popcount is about 0.42n at n = 8, 0.37n at n = 10 and 0.34n at n = 11, falling with n. The optimal cycles are dense, 0.6n to 0.86n (§11.37). The dual can stitch together cheap, sparse edges because it never sees the support of a difference beyond w bits, while $M$ grows that support every round. A wider word only offers more cheap places to stitch, so the bound is set by the cheapest LOCAL neighbourhoods of $\delta$. Exact $\mu$ is a global quantity.

### 11.43.6 What this changes

**Closed by measurement, and recorded so it is not re-derived: a local potential certificate.** It is sound at every width and exact when the window covers the word. Its value at n = 256 is computable by a DP whose relaxation is measured to be close. It fails on the one quantity that matters: the window it needs grows with n, and the DP costs about $4^w$ per bit.

**The quenched effect, again.** §11.40 found the annealed model blind to where the RUNS of $\delta$ sit. This certificate is blind to how $M$ GROWS THE SUPPORT of a difference. Both are global properties of one fixed constant and one linear map, and a bound assembled from local pieces cannot carry either. The next route has to carry non-local information, and support growth under $M$ is the obvious candidate.

**Unchanged.** Exact $\mu$, measured to n = 23 in §11.42, grows at every width step, and the criterion holds at n = 256 if it keeps not decreasing. That monotonicity residue and the linear hull are still owed.

**No rating moves, and none could**, for the reasons §11.38.7 gives.

---

## 11.44 The local certificate at n = 256 — TODO #257, seventh pass

`SecurityProofsCode/local_certificate_n256.py` reproduces everything in this section. It drives `local_certificate_dp.c` and re-verifies the pinned tables in `local_certificate_n256.json`.

§11.43 measured, at n ≤ 14, that a certificate built from w-bit windows needs a window that grows with n. It concluded that what is left has to carry non-local information. This pass tries that first. Then it stops extrapolating and solves the certificate at the deployed width.

### 11.44.1 Non-local information, added at small n

There are three ways to give the certificate something a window cannot see. Each is measured as a median share of exact $\mu$:

| n | 8 | 10 | 11 |
|---|---|---|---|
| a global statistic alone (popcount, run count) | 0.32 | 0.29 | 0.37 |
| w = 5 windows | 0.94 | 0.88 | 0.83 |
| w = 5 windows + the global statistic | 0.97 | 0.91 | 0.88 |
| w = 5 windows on the two-round graph | 0.99 | 0.93 | 0.90 |

A global statistic alone admits a self-loop at its lightest same-class edge. Added to the windows it buys 0.03–0.04, and two-round paths buy 0.05–0.07. In every row the share still falls with n. A k-round certificate sees k rounds of support growth, a fixed amount, while what it has to capture grows with n.

### 11.44.2 Solving the LP without enumerating the graph

The LP of §11.43 has one row per edge, and the graph at n = 256 cannot be listed. Constraint generation avoids listing it. Each round, the sound DP's back-pointer traces and an exact single-carry-path Viterbi propose edges. Every proposed edge gets its exact weight, and a row is added only if the current potential violates it. Three things make this work.

**Both separators are needed.** The Viterbi alone overstates the LP at n = 10: it gives 1.48, 1.03 and 1.44 where the optimum is 1.22, 0.84 and 1.38. Checked against every edge, its potential certifies only 0.28, 0.00 and 0.50. A single carry path under-counts exactly the edges that carry the most paths.

**The box on the potential grows in stages.** An unconstrained potential runs to the edge of its box in the first rounds. A DP over such a potential merges so many unrelated prefixes that its traces stop naming violated edges.

**One shared table.** Let $\varphi$ be a sum over positions of one 16 × 16 table $F$, indexed by the 4-bit window of the difference and the 4-bit window of $\delta$ at that position, and used at every position. It costs 2–7% of the LP against a table per position, at n = 16 and 20. It also keeps the LP the same size at every width.

The DP is the sixth pass's, renormalised per bit position. At n = 256 the old one overflows a double for a large potential. The new one never exceeds the exhaustive minimum reduced cost on 36 (key, potential) pairs.

### 11.44.3 Solved at each width, the bound does not grow

Through n = 48 the potential comes from the LP; from n = 64 on, from a supergradient ascent. By constraint generation, n = 64 takes about 30 minutes per key and the rows grow faster than n. Where both ran (16 keys, n = 16 to 64), the ascent's bound is 0.78–1.11 of the LP route's, median 0.96. Every figure below is the sound DP's bound at the potential found, so it is a theorem about that key's graph: every cycle has mean at least this much.

| n | 16 | 20 | 24 | 32 | 48 | 64 | 96 | 128 | 192 | 256 |
|---|---|---|---|---|---|---|---|---|---|---|
| keys | 3 | 3 | 3 | 3 | 3 | 3 | 3 | 3 | 3 | 4 |
| median certified bound | 0.81 | 1.50 | 1.36 | 0.98 | 1.03 | 0.72 | 0.76 | 0.67 | 0.77 | 0.66 |
| median exact mu | 1.82 | 2.93 | | | | | | | | |

The figures through n = 48 are by LP and the rest by ascent. The LP's own value, which bounds any shared-table certificate on that key's exact minimum, is 0.97 at n = 16, 1.81 at n = 20 and 1.35–1.46 at n = 64. Exact $\mu$ grows about 0.14 per bit (§11.42).

So the certified bound peaks near n = 20 and then sits at about 0.6–0.8 per round, while $\mu$ keeps rising. The certified share falls roughly as 1/n. The sixth pass read that trend off n ≤ 14; here it is measured to n = 256.

### 11.44.4 What it certifies at n = 256

The four pinned keys at n = 256 get $\mu$ at least 0.54, 0.58, 0.74 and 0.90 per round. These are the first nonzero lower bounds on $\mu$ at the deployed width. The trivial one is 0, because every key has a probability-1 one-round differential. Each table is 256 numbers, and the gate re-verifies all sixteen pinned certificates from scratch. Every one is below the 4/3 criterion, so this class proves the criterion at no key measured. A 10,000-step ascent on the first of them returns the same 0.58 as 3,000 steps: the ascent has stopped improving, not run out of steps.

The finite-round corollary is weak. An r-round trail weighs at least $r t - (\max\varphi - \min\varphi)$, and $\varphi$ spans 77–98 bits at n = 256. So 192 rounds are certified at only 13–95 bits, against the 256 the criterion asks. The per-round statement is the useful one.

**Transfer control.** Solve one table jointly over six keys at n = 24 and carry it to n = 256. It certifies 0.50–0.70 on its own keys and is negative on all six n = 256 keys. Local configurations it never saw are unconstrained, and the potential exploits them. The certificate has to be solved per key, at the width.

### 11.44.5 What this changes

**Closed by measurement: local certificates, at every width.** §11.43 closed them by extrapolation from n ≤ 14. Solving them to n = 256 confirms it, and adds that the bound is positive at the deployed width. It is the first rigorous lower bound on the asymptotic per-round weight at n = 256, but it is roughly half the criterion and a small fraction of $\mu$.

**What a window misses** is not density, which buys 0.03–0.04, and not a few rounds of support growth, which buy 0.05–0.07. It is that a LIGHT difference cannot stay light around a whole cycle. The LP dual stitches cheap, sparse, locally balanced edges together, while every real cheap cycle is dense. The next route has to bound, globally, how much weight a sparse difference sheds under $M$ per round. That is a statement about the support, not about windows of it.

**Unchanged.** Exact $\mu$, measured to n = 23, grows at every width step. Still owed: monotonicity from n = 23 to 256, and the linear hull. No rating moves (§11.38.7).

---

## 11.45 The linear hull, measured — TODO #257, eighth pass

`SecurityProofsCode/hull_exact.py` reproduces everything in this section. It drives `hull_exact.c`.

#257 has carried two obligations since it merged #252 and #254. The second has been carried forward unchanged by all seven passes, since §11.36.9. Every number in this line of work is a TRAIL weight. What an attacker gets is the HULL: the signed sum over every trail that shares the endpoints. A trail weight bounds it in one direction only. This pass measures the hull exactly, at the widths where that is possible.

### 11.45.1 The object, and why it is not a model

Fix a key B. Build the r-round map of the shipped round as a table, r = 1 up to three rounds past 3n/4. That round is x ↦ M(x ⊕ i ⊕ B) + δ(B) mod 2^n, including the round constants i of TODO #245. Then scan the map's whole correlation table and whole difference table for the largest nontrivial entry. Write H_lin(r) and H_diff(r) for those, in bits. Nothing here assumes independence, key averaging or a Markov chain. The figures are what the cipher has at that width.

The round constants matter here and nowhere earlier. An XOR constant leaves every trail weight unchanged, which is why TODO #245 could add them without touching a single trail bound. It does change the sign of each trail's contribution, and the hull is a signed sum. Every earlier measurement was blind to them; this one is not.

Beside the hull, three more measurements:

- the best r-round trail on each axis, T_lin(r) and T_diff(r): the least weight of any r-step walk on the mask or difference graph;
- the same table scan over uniformly random permutations, which gives the ideal-cipher floor;
- the point at which a hull counts as at the floor: when it is no worse than the worst of 32 random permutations (12 at n = 14).

A fixed tolerance around the median floor does not work. At small n the tables are coarsely quantised, and a first draft with a 0.25-bit band flagged nine keys that were merely inside the random spread.

The cost is n · 4^n per round, so the method reaches n = 14 by default and n = 16 under `--full`. It does not reach n = 23, the widest exact trail measurement (§11.42), let alone 256.

**Soundness.** The helper reproduces the shipped `nl_fscx_revolve_v2` on all 65,536 inputs at n = 16, for two keys and r = 1 and 3. Its hulls and trails agree with a pure-Python brute force at n = 7 for r = 1–4: the brute force takes every (u, v) and every input difference, and the trails come from Bellman iteration on the graph builders of §11.35–§11.36. One round has a correlation-1 and a probability-1 approximation on every key, the MSB freebie. **Negative control:** with + replaced by ⊕, the round is affine, and the scan reads 0 bits at every round on both axes, so it can report a failure.

### 11.45.2 Hull against trail

The table gives three quantities, as min / median / max over keys:

- **H/T:** the hull's weight divided by the best trail's, at the last round before saturation;
- **gain:** the trail weight minus the hull weight, in bits, at the same round;
- **lag:** how many rounds after the best trail the hull reaches the floor, as median (maximum).

A round counts as before saturation while the trail weight is at least 1 bit and at least 0.5 bits below the median floor. The n = 16 row is `--full` only.

| n | keys | linear H/T | linear gain (bits) | linear lag | differential H/T | differential gain (bits) | differential lag |
|---|---|---|---|---|---|---|---|
| 8 | 16 | 0.72 / 0.75 / 0.93 | 0.09 / 0.25 / 0.39 | 0 (2) | 0.76 / 0.97 / 1.12 | −0.26 / 0.07 / 0.86 | 0 (2) |
| 10 | 16 | 0.71 / 0.91 / 1.23 | −0.42 / 0.16 / 0.57 | 1 (2) | 0.90 / 0.97 / 1.06 | −0.29 / 0.15 / 0.52 | 1 (2) |
| 11 | 16 | 0.75 / 0.86 / 1.03 | −0.08 / 0.27 / 0.60 | 1 (2) | 0.74 / 0.95 / 1.02 | −0.13 / 0.30 / 1.11 | 1 (1) |
| 13 | 8 | 0.71 / 0.89 / 0.99 | 0.01 / 0.30 / 0.75 | 1 (2) | 0.85 / 0.95 / 0.97 | 0.20 / 0.45 / 1.04 | 0 (1) |
| 14 | 6 | 0.77 / 0.87 / 0.89 | 0.40 / 0.49 / 0.89 | 1 (1) | 0.79 / 0.90 / 1.00 | −0.03 / 0.85 / 1.96 | 1 (1) |
| 16 | 8 | 0.73 / 0.82 / 0.92 | 0.38 / 0.76 / 1.06 | 1 (1) | 0.80 / 0.90 / 1.02 | −0.14 / 1.08 / 2.18 | 1 (1) |

At n = 7 the linear floor (1.5 bits) leaves no round between the 1-bit minimum and saturation, so that row is omitted. One n = 16 key, with tz(δ) = 5, is in #253's weak class and is slow on the trail already. Its linear lag is 3, and it is left out of the lag column.

**Clustering is real.** Before saturation the hull usually runs below the best trail. The median gain is positive at every width, and the maximum reaches 1.1 bits linear and 2.2 bits differential at n = 16. Sometimes the hull is above the trail instead (negative gain), where trails with opposite signs cancel.

**It is a share, and the share falls.** The gain in bits grows with n partly because the trail weight at the last pre-saturation round does. As a share of that weight, the median is:

| n | 10 | 11 | 13 | 14 | 16 |
|---|---|---|---|---|---|
| linear | 0.91 | 0.86 | 0.89 | 0.87 | 0.82 |
| differential | 0.97 | 0.95 | 0.95 | 0.90 | 0.90 |

A least-squares line falls about 0.011 per bit on both axes. The linear medians are noisy; the differential ones fall almost monotonically. No key at any width keeps less than 0.71. A draft of this section read n = 10–14 alone, saw "no downward trend", and called the hull a fixed factor. The n = 16 row withdrew that before it was published.

**In rounds it costs about one, at every width.** The hull reaches the ideal floor at most two rounds after the best trail, and typically one, outside #253's class. At n ≥ 13 every key's hull is at the floor by r = 3n/4 + 1.

### 11.45.3 Late, not stuck

Seven (key, axis) cells have a trail that clears the floor by r = 3n/4 and a hull that does not. Six are at n ≤ 11 and one is at n = 16. The clearest is n = 8, B = 21 on the linear axis: the trail weighs 2.31 bits at r = 6, while the hull weighs 1.36 against a worst random permutation of 1.61.

The count is not the finding. An ideal cipher lands below the worst of 32 random permutations about once in 33 tries, which is about 3.4 of the 113 such cells at n ≤ 13. What matters is that every one reaches the floor within two more rounds: the one-round lag of §11.45.2, crossing 3n/4 at widths where 3n/4 leaves no slack. The n = 16 cell is a quantised maximum one count above what every random permutation showed, and it is at the floor one round later.

### 11.45.4 What this changes

**Item (2) of #257 is no longer unreached.** The linear hull has been measured exactly, for the shipped round with its round constants, to n = 14 (n = 16 under `--full`). It is a proportional correction to the trail. At n = 16 it is worth a median 18% of the trail weight on the linear axis and 10% on the differential, at most 29% on any key. The share grows slowly with width.

**It cannot be carried to n = 256 as a fixed factor.** Exact $\mu$ at n = 23 is 2.4× the linear criterion and 2.2× the differential one (§11.42). The hull eats that margin only if its share falls below 0.42 on the linear axis or 0.45 on the differential. At n ≤ 16 no key comes close; the worst is 0.71. A straight line through the medians would reach 0.42 near n = 50. That is an extrapolation of exactly the kind #257 has withdrawn four times. It is recorded here as the question it raises, not as an answer.

**Still owed.** Monotonicity of exact $\mu$ in n, from n = 23 to 256, unchanged from §11.44.5. And now the hull share above n = 16, which no exact method reaches: the cost is n · 4^n per round. No rating moves (§11.38.7).

---

## 11.46 Where the cycles pay — TODO #257, ninth pass

`SecurityProofsCode/live_region_certificate.py` reproduces everything in this section.

§11.44.5 said what the window certificate misses: a light difference cannot stay light around a whole cycle, so the next route had to carry non-local information about how a difference moves. This pass finds such a fact, and it is exact. It then measures where the optimal cycles actually pay, and gives the certificate that information. The certificate does not improve, and a control says why.

### 11.46.1 The live region

Three facts, each checked exhaustively:

- **Addition with a constant keeps the lowest active bit of a difference.** Below that bit the two inputs agree, so their carries agree, so the output difference is zero there and one at that bit. There were 0 violations over every difference and every input, at n = 10, for six keys.
- **M moves the lowest active bit down by exactly one.** The exception is a difference whose most significant bit is set: ROL wraps that bit to position 0, and the lowest active bit resets to 0. There were 0 violations over every difference at n = 10 and n = 16.
- **XOR round constants do not touch a difference.**

So in every round the lowest active bit either descends one position for free or resets at the wrap, and every cycle must reset. The bits below it are dead: no carry difference exists there. Everything above it is the **live region**. The linear axis is the mirror image. Addition with a constant has a nonzero correlation only when the input and output masks share their highest bit (0 violations over every mask pair at n = 8), so a mask's live region is everything below its highest bit.

Every step of every optimal cycle measured in §11.46.2 obeys this.

### 11.46.2 Where the optimal cycles pay

For each key, the exact solver of §11.42 returns an optimal cycle. Each edge's weight is split bit by bit by the chain rule along the carry automaton, from the least significant bit up. The split is exact: it sums to the solver's edge weight on every edge, to within 5e-13. On the linear axis the split uses the sign-free norm of the carry vector, and the last position absorbs the final cancellation.

| axis | n | keys | weight on or one above a run boundary of δ | share of positions that are | cost per position one above a boundary ÷ elsewhere | $\mu$ per boundary |
|---|---|---|---|---|---|---|
| differential | 13 | 16 | 0.93 | 0.65 | 4.2 | 0.31 |
| differential | 14 | 16 | 0.90 | 0.61 | 4.1 | 0.34 |
| differential | 16 | 12 | 0.89 | 0.62 | 4.1 | 0.31 |
| differential | 17 | 12 | 0.88 | 0.62 | 3.1 | 0.32 |
| linear | 13 | 16 | 0.90 | 0.65 | 2.2 | 0.15 |
| linear | 14 | 16 | 0.79 | 0.61 | 1.8 | 0.16 |
| linear | 16 | 12 | 0.79 | 0.62 | 1.8 | 0.15 |
| linear | 17 | 12 | 0.83 | 0.62 | 1.3 | 0.16 |

A run boundary is a position where δ's bit differs from the one below it. The weight columns are medians over keys.

**The cost is at δ's run boundaries.** Inside a run of δ the carry is nearly determined, because it tends to the run's value. Just above a boundary it is a fresh random bit. Uncertainty costs weight; determinism does not. That is why a position one bit above a boundary costs three to four times an ordinary one on the differential axis. It is the mechanism under §11.42's finding that exact $\mu$ rises with the run count of δ, which until now was only a regression.

**δ's trailing zeros are free.** With no carry in and a 0 addend, no carry can form, so a difference there passes at no cost. In all 28 keys whose lowest run is zeros, no optimal cycle pays anything inside that run. A lowest run of ones is paid for in 8 of 28. This is #253's weak class, keys with at least four trailing zeros in δ, seen from the cycle side.

**It is not a figure for n = 256.** $\mu$ per boundary is steady at about 0.31 (differential) and 0.15 (linear) over these widths, but it is not a constant. Across keys it falls as boundaries crowd: the correlation with boundary density is −0.56 differential and −0.60 linear. Boundaries share cost. A typical 256-bit δ has about 128 of them, and how much each would then cost is exactly the open question.

**No per-round bound of this shape exists.** In 61 rounds of optimal cycles, three or more boundaries are live and the round costs under 0.05 bits. Any argument has to amortise cost across rounds, which is what a potential does.

**Cycles are not pinned at the wrap.** The share of rounds whose lowest active bit has left the bottom three positions grows from 0.25 to 0.64 over n = 13–17 on the differential axis. So the cycles are not a finite problem at the wrap boundary either.

### 11.46.3 The certificate, told where the live region is

The window LP of §11.43 and §11.44 gets one extra table, a value per class of some feature of the live region. Five features are tried: the position of the lowest active bit; the number of δ boundaries in the live region (§11.46.2's quantity); the lowest and highest active bits together; and a 3-bit or 5-bit window anchored at the lowest active bit. Each runs against the exhaustive graph, as a share of exact $\mu$, at windows of 3 and 5 bits.

Beside each feature is a **control**: a random labelling of the nodes into the same number of classes.

| feature | classes | w = 3, n = 8 → 10 | random, same classes | w = 5, n = 8 → 10 | random, same classes |
|---|---|---|---|---|---|
| windows only | – | 0.737 → 0.598 | – | 0.940 → 0.878 | – |
| lowest active bit | n | 0.750 → 0.644 | 0.769 → 0.639 | 0.946 → 0.884 | 0.954 → 0.888 |
| boundaries in the live region | n | 0.741 → 0.635 | 0.770 → 0.638 | 0.940 → 0.881 | 0.948 → 0.886 |
| lowest and highest bits | n² | 0.791 → 0.712 | 0.878 → 0.791 | 0.957 → 0.904 | 1.000 → 0.946 |
| anchored 3-bit window | 8n | 0.789 → 0.685 | 0.896 → 0.779 | 0.962 → 0.897 | 1.000 → 0.940 |
| anchored 5-bit window | 32n | 0.836 → 0.715 | 0.998 → 0.905 | 0.989 → 0.916 | 1.000 → 0.988 |

**Every feature leaves the share falling.** That was the stop rule set before the run.

**None clears the control.** The random labelling ties the two n-class features, within 0.005, and beats every richer one, by 0.011 to 0.19. So what a feature buys is its class count, not its content. At these sizes extra classes let the LP approach a separate value per node, and per-node values give exactly $\mu$. Without the control, an anchored feature paired with the highest bit reaches 1.000 at n = 8, which reads as progress; it has 4096 classes for 256 nodes. At n = 256 a random labelling has no structure for the bit-position DP to evaluate, so it is not a candidate. It is the bar a usable feature had to clear.

### 11.46.4 What this changes

**A structural fact, exact at every width.** The live region of a difference, or of a mask, moves one bit per round or resets at the wrap. It is the non-local information §11.44.5 asked for, and it is true.

**Where $\mu$ is paid.** At δ's run boundaries, about one bit above each, with δ's trailing zeros free. This explains the run-count dependence of §11.42. It is a description, not a figure for n = 256, because the cost per boundary falls as boundaries crowd.

**The local-potential route is closed.** Three passes have now given the window certificate non-local information: windows alone (§11.43), global statistics and two-round paths (§11.44), and the live region (here). Each leaves the certified share falling. This pass adds the control the others lacked: a random labelling of equal size does as well. A potential whose class count stays small against the graph carries nothing a DP at n = 256 could use. A bound at the deployed width needs an argument about cycles, not about edge-local potentials, and §11.46.2 is what such an argument would have to account for.

**Still owed.** Monotonicity of exact $\mu$ in n, and the hull share above n = 16, both unchanged from §11.45.4. No rating moves (§11.38.7).

---

## 11.47 Two routes without a potential — TODO #257, tenth pass

`SecurityProofsCode/width_lift_closure.py` reproduces everything in this section. It drives the C solver of §11.42.

§11.46.4 closed the local-potential route and said that a bound at n = 256 needs an argument about cycles. Two cycle-level routes need no certificate at all. This pass walks both, and neither reaches n = 256. Each fails in a way that says something about the question.

### 11.47.1 An upper bound by construction

Every bound in #257 so far has been a lower bound. §11.42 left two readings of n = 256 standing, about 13 from a power law and about 33 from a levelled per-bit median, and no lower bound can separate them. An upper bound can. One explicit cycle at n = 256 with mean below 33 would refute the levelled reading for that key.

The search is the simplest one available. Map each difference to its cheapest out-edge. Best-first search over the carry-pair automaton finds that edge exactly, because the partial weight never decreases along a branch. The map is a function on $2^n$ differences, so iterating it must close a cycle, and every edge on that cycle is a real edge. Its mean is a sound upper bound on $\mu$. On 441 nodes at n = 10 the enumerator returns the same least edge weight as the certified solver's row.

**Where it closes, the cycle is loose.** Against exact $\mu$ at n = 13 and 14 the greedy cycle's mean is 1.27 to 2.03 times as large, with a median of 1.47. At n = 20–26 it is 0.21–0.30 per bit, against exact $\mu$'s 0.13–0.15.

**It closes after exponentially many steps.** The rho length (tail plus cycle), median over 16 walks per width:

| n | 14 | 16 | 20 | 22 | 24 | 26 |
|---|---|---|---|---|---|---|
| log2 median rho | 7.21 | 8.98 | 9.86 | 10.21 | 11.13 | 14.45 |
| greedy cycle mean per bit | 0.174 | 0.216 | 0.302 | 0.285 | 0.267 | 0.207 |

A least-squares line gives 0.48 bits of rho per bit of width. A random mapping gives 0.5. Over n = 14–22 alone the slope is 0.34, so the exact rate is not pinned. Either rate puts closure at n = 256 beyond $2^{80}$ steps. Breadth-first exploration does no better: 20,000 nodes at n = 32 or 64, expanding four cheapest edges each, contained no cycle at all.

**So there is no constructive upper bound on $\mu$ at n = 256.** Even a walk that did close would be about 1.5 times loose. It could confirm a low value near the power law's 13, never establish a high one. The two readings of §11.42 stay unseparated.

### 11.47.2 The lift between widths

§11.37 recorded that there is no embedding between widths, because M and δ both depend on n. That is true of the graphs. It is not true of the keys. Insert one bit inside a run of δ, equal to the run: that is a natural map from width n to n + 1 that keeps δ's boundary sequence. The strongest form of what #257 owes would be that exact $\mu$ never decreases along it. With a second local operation, adding boundaries, that would carry $\mu \geq 4/3$ from a width where it is exact to n = 256 one step at a time.

It does not hold. Every run of every key is stretched in turn and exact $\mu$ compared before and after (n + 1 = 15 is skipped by stretching two bits, since M is singular there). "Flip" is the second operation at fixed width: one interior bit of a run of length at least 3 is flipped, adding two boundaries.

| axis | n → n + 1 | lifts | lifts that lower $\mu$ | largest drop | run length 1 | run length ≥ 3 | lowest run of zeros | flip: median, keys lowered |
|---|---|---|---|---|---|---|---|---|
| differential | 13 → 14 | 165 | 41 (25%) | −0.245 | +0.169 | +0.030 | +0.004 | +0.267, 1 of 23 |
| differential | 16 → 17 | 121 | 30 (25%) | −0.203 | +0.190 | +0.016 | +0.029 | +0.329, 0 of 16 |
| linear | 13 → 14 | 165 | 49 (30%) | −0.229 | +0.058 | −0.012 | −0.020 | +0.134, 3 of 23 |
| linear | 16 → 17 | 121 | 28 (23%) | −0.098 | +0.083 | +0.005 | −0.014 | +0.164, 1 of 16 |

The three middle columns are the mean change in $\mu$ when a run of that kind is stretched.

**The lift is not monotone.** It lowers exact $\mu$ on a quarter of all lifts, on both axes and at both widths, by up to a quarter of a bit.

**What decides the sign is the run length.** Stretching a run of length 1 turns a one-bit run into a two-bit one and moves the boundary above it one position further from the one below. That adds 0.17–0.19 on the differential axis and 0.06–0.08 on the linear. Stretching a run of length 3 or more moves $\mu$ by between −0.012 and +0.030 on average. Width that adds no boundary adds no cost. That is §11.46.2's finding, that the cost sits at δ's run boundaries, stated as a fact about n.

**The lowest run of zeros moves $\mu$ by about nothing.** Those bits are never paid for (§11.46.2), so one more is neither a cost nor a saving. A first draft said stretching it lowers $\mu$ "most often". That was true at n = 13 (8 of 12 keys) and false at n = 16 (3 of 7), and it was withdrawn before publication.

**Adding boundaries raises $\mu$ on almost every key, but not every one.** Every key at n = 16 rose on the differential axis; 1 to 3 keys fell in each of the other three cells.

### 11.47.3 What this changes

**Closed: an upper bound by search.** The cheapest-edge map closes after exponentially many steps, and its cycles are about 1.5 times loose where they do close. No cycle can be exhibited at the deployed width, so the two readings of §11.42 stay unseparated.

**Closed: monotonicity along a lift.** There is a natural map between widths, on keys rather than graphs, and exact $\mu$ is not monotone along it. The fixed-width boundary insertion is not monotone either. So the monotonicity #257 owes cannot be proved pointwise along any chain of these operations. If it holds, it is a statement about typical keys, in distribution.

**Measured: width without boundaries adds nothing.** Exact $\mu$ grows with n through the number of boundaries in δ, about n/2 for a typical key, and not through n itself. That moves the question without answering it. What #257 owes is how $\mu$ behaves as boundaries are added at density 1/2, and §11.46.2 found that the cost per boundary falls as boundaries crowd.

**Still owed.** Monotonicity of exact $\mu$ in n, now as a distributional statement about the boundary count at density 1/2; and the hull share above n = 16, unchanged from §11.45.4. No rating moves (§11.38.7).

## 11.48 The coupled ladder — TODO #257, eleventh pass

§11.47 left #257 owing a distributional statement: that $\mu$ rises with n for typical keys, since no pointwise chain of local operations on δ is monotone. Every earlier ladder compared that expectation across widths with independent samples of keys, and §11.42 could not tell "levelling" from "still falling" that way. This pass couples the widths instead. Reproduced by `SecurityProofsCode/coupled_width_increment.py`, which drives §11.42's certified C solver.

### 11.48.1 The coupling is exact

Insert one uniform bit at a uniform position (0 to n) of a uniform n-bit δ. For a fixed output and a fixed position, exactly one pair (δ, bit) produces it, so the output is uniform at width n + 1. Hence

E[$\mu$ at n + 1] − E[$\mu$ at n] = E[$\mu$(inserted δ) − $\mu$(δ)]

exactly, and the right side is a mean of paired differences. Two insertions step over a singular width (3 divides n, where M is not invertible). Both statements are checked exhaustively at small n rather than argued.

The deployed key map, δ(B) over odd B, is injective onto a pseudo-random half of δ-space. Its run-count law is within 1% (total variation) of uniform δ's at n = 13, 14 and 16, checked exhaustively. Since §11.46.2 found that $\mu$ is paid at run boundaries, uniform δ is the right ensemble for a statement about deployed keys.

### 11.48.2 Every step rises in expectation

Exact $\mu$ on both sides of every pair, at every valid step from n = 4 to 17. "Increment" is per step (one or two bits), "se" is its paired standard error clustered by key (corrected in §11.49.1; the first release divided by the number of pairs and understated every error by 1.4–1.6 times), and "falls" is the share of single pairs where $\mu$ went down.

| step | differential increment | se | falls | linear increment | se | falls |
|---|---|---|---|---|---|---|
| 4 → 5 | 0.287 | 0.013 | 1% | 0.162 | 0.013 | 15% |
| 5 → 7 | 0.443 | 0.025 | 12% | 0.182 | 0.011 | 8% |
| 7 → 8 | 0.094 | 0.018 | 49% | 0.063 | 0.011 | 36% |
| 8 → 10 | 0.365 | 0.021 | 16% | 0.139 | 0.010 | 19% |
| 10 → 11 | 0.174 | 0.018 | 21% | 0.095 | 0.012 | 20% |
| 11 → 13 | 0.190 | 0.025 | 25% | 0.111 | 0.013 | 25% |
| 13 → 14 | 0.185 | 0.018 | 21% | 0.087 | 0.013 | 21% |
| 14 → 16 | 0.185 | 0.024 | 23% | 0.122 | 0.008 | 11% |
| 16 → 17 | 0.089 | 0.027 | 32% | 0.060 | 0.011 | 22% |

**Expected $\mu$ rises at every step, on both axes.** The smallest lower 3σ bound on any step is +0.009 on the differential axis (16 → 17, the one marginal step) and +0.027 on the linear, while single pairs fall on up to 49% (differential) and 36% (linear) of draws. This is the distributional monotonicity #257 owes, measured over a range of widths. It is not a proof for every n: nothing here keeps the increment away from zero as n grows.

**Pairing is what makes it measurable.** The paired standard error is a median 3.6–4.0 times smaller than independent samples with as many keys would carry. That is why §11.42's independent samples could not resolve the per-bit trend.

**The mechanism survives the coupling.** An insertion that adds two boundaries raises $\mu$ more than one that adds none, at every step on both axes.

### 11.48.3 Single steps are not stationary; periods of three widths are (partly withdrawn, §11.49)

A density-1/2 argument predicts that the increment settles, because boundary density does not change with n. Single steps do not settle. Neighbouring steps disagree per bit by about 4 standard errors on the differential axis (7 → 8 at 0.094 against 8 → 10 at 0.183). The first release also claimed 4.6 on the linear axis (10 → 11 at 0.095 against 11 → 13 at 0.056). With errors clustered by key that is about 3, and §11.49's independent 3000-pair runs resolve no such term on the linear axis, so that half is withdrawn. So the expected $\mu$ carries a width-specific term that no run statistic sees.

Summed over a period of three widths, the term cancels. A period is a one-bit step plus the two-bit step over the next singular width, which is the period of M's singularity.

| period | differential | linear |
|---|---|---|
| 4 → 7 | 0.730 ± 0.018 | 0.344 ± 0.009 |
| 7 → 10 | 0.459 ± 0.020 | 0.202 ± 0.009 |
| 10 → 13 | 0.364 ± 0.022 | 0.206 ± 0.012 |
| 13 → 16 | 0.370 ± 0.022 | 0.209 ± 0.011 |

**Withdrawn (§11.49).** This paragraph read both series as flat from n = 10 on, at 0.122 and 0.069 per bit, within 5% of §11.42's levelled per-bit medians. Two periods inside understated errors could not see a 9% decline. Resolved with thousands of keys per period, both series fall, 3.5–4 standard errors from a levelled rate.

### 11.48.4 What this changes

**Measured: monotonicity in expectation.** The obligation §11.47 re-stated holds at every step from n = 4 to 17, on both axes, by an exact coupling. It holds in expectation and not pointwise.

**Withdrawn (§11.49): a flat per-period rate.** The first release read the per-period increment as flat from n = 10 to 16. §11.49 resolves it and finds it falling on both axes.

**Not decided here; §11.49 removes one: §11.42's two readings.** The first release compared two periods and found them 1.2 and 0.6 standard errors from the power law, with understated errors. It carried the "flat" series to n = 256 as about 32 and 18. Those readings are withdrawn with the flatness they rested on.

**Fixed on the way: a hang in the certified solver.** SPFA in `certified_cycle_mean.c`, and in its Python twin, ran on w − $\mu'$, where Howard's $\mu'$ is a cycle's sum divided by its length. At n = 17, δ = 0x1f6ef the two roundings disagree by less than 1e-11. The optimal cycle is then a negative cycle to SPFA, which never terminates. Every fixed seed before this pass missed such a key; uniform sampling met one. Both solvers now run SPFA at $\mu'$ − 1e-9 and certify $\mu$ to within 2e-9. A relaxation budget turns a genuine negative cycle into an error instead of a hang. All five earlier gates that use the solver reproduce unchanged.

**Still owed.** A reason the per-period increment stays bounded away from zero, or enough further periods to separate §11.42's readings; and the hull share above n = 16, unchanged from §11.45.4. No rating moves (§11.38.7).

## 11.49 The period exponent — TODO #257, twelfth pass

§11.48 read the per-period increment as flat from n = 10 and found it agreeing with §11.42's levelled reading. Two things were wrong with that, and this pass is both corrections. Reproduced by `SecurityProofsCode/period_exponent.py`, which drives §11.42's certified C solver.

### 11.49.1 The errors were understated, and a better estimator exists

**Clustered errors.** §11.48 drew several insertions per base δ and divided by the square root of the number of pairs. Insertions into one δ share $\mu$(δ), so they are not independent. Clustered by key, every error is 1.4–1.6 times larger. `coupled_width_increment.py` now prints both, and §11.48 is corrected in place. With the corrected errors, every step still rises at 3σ. The weakest is differential 16 → 17, at 0.089 ± 0.027.

**One pair per period.** The coupling is exact for any number of inserted bits. Three uniform bits inserted into a uniform δ at n give a uniform δ at n + 3, checked exhaustively. So a whole period is one paired draw: one solver call at n + 3, and no error from adding two separately estimated steps. No valid δ can produce a degenerate output, also checked exhaustively, so the sampler's rejection loop never changes the coupling.

**A control variate with an exact mean.** The change in δ's run count has a known mean: k/2 for k inserted bits over all strings, corrected exactly for the two degenerate δ the sampler excludes (checked against brute force). It correlates with the increment because $\mu$ is paid at run boundaries (§11.46.2), and cuts the error by 10–20%.

### 11.49.2 The period series, resolved (partly withdrawn, §11.50)

P(n) is the expected increase in $\mu$ from n to n + 3. These figures come from an independent replication with about 8000 pairs per period; the gate reproduces them on its own seeds.

| period | differential P | linear P |
|---|---|---|
| 7 → 10 | 0.451 ± 0.004 | 0.227 ± 0.002 |
| 10 → 13 | 0.382 ± 0.004 | 0.207 ± 0.002 |
| 13 → 16 | 0.362 ± 0.003 | 0.199 ± 0.002 |

The local exponent compares two adjacent periods (d log P / d log n). A levelled per-bit rate predicts 0. §11.42's power law (exponent 0.63 differential, 0.84 linear) predicts −0.37 and −0.16.

| interval | differential exponent | linear exponent |
|---|---|---|
| 7 → 10 vs 10 → 13 | −0.55 ± 0.05 | −0.31 ± 0.04 |
| 10 → 13 vs 13 → 16 | −0.23 ± 0.06 | −0.18 ± 0.05 |

**P falls on both axes.** Between the periods at 10 and 13, the exponent is 4.0 standard errors below a levelled rate on the differential axis and 3.5 on the linear. The gate's own smaller sample gives −0.40 ± 0.08 (5.3σ) and −0.14 ± 0.07 (1.9σ), so it scores the differential rejection only. Combined, the linear one is about 4σ. §11.48's 0.364 and 0.370 sat inside understated errors and could not see a decline of 5–9% per period.

**Neither of §11.42's readings describes it.** A power law has one exponent. The differential exponent moves from −0.55 to −0.23 across two adjacent intervals, about 3.6 standard errors once the period at 10, shared by both, is accounted for. So the decline is itself slowing. The gate's own seeds do not resolve this drift (−0.53 to −0.40); it rests on the replication. The linear value at 10 → 13 sits on the power law's −0.16, but its value at 7 → 10 does not.

**Withdrawn (§11.50): the decline is slowing.** One period further, to n = 19, the differential exponent is −2.02 ± 0.23 and the linear −1.26 ± 0.19. The fall steepens rather than slows.

### 11.49.3 What this changes

**Withdrawn: a flat per-period rate**, on both axes, and with it §11.48's agreement with the levelled reading.

**Removed: the premise of §11.42's higher reading.** The levelled per-bit median (about 33 differential and 17 linear at n = 256) assumed a constant increment. That is rejected on the differential axis in both samples, and on the linear axis in the larger one. The power law (about 13 and 11) is not confirmed either, since no fixed exponent fits the differential decline. So the n = 256 value lies between the two readings, and nothing here pins it.

**Unaffected: monotonicity and the criteria.** Every step still rises in expectation (§11.48.2, corrected errors). The lower reading is still about 10 times the 4/3 and 2/3 criteria, so nothing here threatens them.

**Still owed.** A reason the per-period increment stays bounded away from zero as it declines; and the hull share above n = 16, unchanged from §11.45.4. No rating moves (§11.38.7).

## 11.50 The period series to n = 19 — TODO #257, thirteenth pass

§11.49 read the decline of the per-period increment as slowing. This pass measures the next period, which reaches n = 19, and the second residue class beside it. Reproduced by `SecurityProofsCode/period_series_n19.py`, from the pinned sample `period_series_n19.json`.

### 11.50.1 The sample

A period cannot start at a singular width. Where 3 divides n, M is not invertible and $\mu$ is identically 0, so P(15) = 0 − 0. The periods therefore form two series: starts 7, 10, 13 and 16, which is the series §11.49 measured, and starts 8, 11 and 14.

Each pair is one three-bit insertion into one key, the exact coupling of §11.49.1, with the run-count control variate at its exact mean. There are 11 700 pairs per axis. The 500 pairs at n = 19 each take about 30 s to solve exactly, so the whole sample is pinned and the gate re-solves a prefix of every cell.

Two consistency checks pass. P(13) on this seed reproduces §11.49.2's independent replication, at 0.9σ differential and 0.1σ linear. E[$\mu_{16}$] from the end of P(13) and from the start of P(16), two independent samples, agree within 0.8σ.

### 11.50.2 The series

| period | differential P | linear P |
|---|---|---|
| 7 → 10 | 0.447 ± 0.007 | 0.225 ± 0.003 |
| 10 → 13 | 0.384 ± 0.006 | 0.210 ± 0.003 |
| 13 → 16 | 0.357 ± 0.006 | 0.199 ± 0.003 |
| 16 → 19 | 0.244 ± 0.010 | 0.157 ± 0.005 |
| 8 → 11 | 0.505 ± 0.007 | 0.211 ± 0.003 |
| 11 → 14 | 0.365 ± 0.006 | 0.206 ± 0.003 |
| 14 → 17 | 0.308 ± 0.007 | 0.176 ± 0.003 |

**E[$\mu$] still rises over every period.** The smallest increment, P(16), is 24 standard errors above zero on the differential axis and 31 on the linear. E[$\mu_{19}$] is 2.61 differential and 1.31 linear, which is 1.95 and 1.96 times the 4/3 and 2/3 criteria.

**The fall steepens.** In the series §11.49 measured, the local exponent moves from −0.32 over 10 → 13 to −2.02 over 13 → 16 on the differential axis, 6.2 standard errors with the shared period counted once. On the linear axis it moves from −0.23 to −1.26, 4.5 standard errors. P falls over the last step of both series on both axes, by 6.7 to 9.8 standard errors. In the second series the exponent steepens on the linear axis (−0.09 to −0.72) and not on the differential one (−1.18 to −0.80). The gate prints that series and does not score it.

### 11.50.3 A Howard non-termination, fixed

The sample hit one key, n = 14 with δ = 0x1500 on the linear axis, on which Howard's policy iteration never terminated. That happened in `certified_cycle_mean.c` and in the Python solvers it transcribes. Every node already held the optimal mean. What kept moving was the bias h, which each evaluation rooted at whichever cycle node the scan reached first. With several cycles of equal mean, the h values of two cycles are then not comparable, so one "strict improvement" can be undone by the next.

The fix roots h at each cycle's smallest node, in all four Howard implementations. $\mu$ does not depend on the root, and the certificate (SPFA on the full graph at $\mu'$ − 1e-9) is what makes the answer exact. On 744 random keys at n = 7 to 16, both axes, the fixed and old solvers give identical $\mu$, edges kept and certificate rounds. The gate's negative control runs the old root inside the certified solver and shows it failing to terminate in certificate round 2 of this key.

### 11.50.4 What this changes

**Withdrawn: the decline is slowing** (§11.49.2). One period further, it steepens on both axes.

**Removed: the premise of both n = 256 readings.** §11.42's power law (about 13 differential and 11 linear) assumed a fixed exponent. The levelled reading (about 33 and 17) was already rejected in §11.49. A decline that accelerates fits neither.

**Unaffected: monotonicity to n = 19.** Every period measured still rises in expectation.

**Re-aimed: what #257 owes.** The question is no longer which growth curve holds at n = 256. It is whether E[$\mu$] stays above the criteria at all. At the last period the increment is 0.081 per bit differential and 0.052 linear. If it reaches zero within a few more periods, E[$\mu$] levels at about twice the criteria. If it turns negative, nothing measured so far says where it stops. The margin at the widest measured width is about 2x, not 10x.

**Still owed.** Further periods, starting with P(17) to n = 20 at about 60–100 s per solve (measured in §11.51), or an argument that bounds the increment below. The hull share above n = 16 is unchanged from §11.45.4. No rating moves (§11.38.7).

## 11.51 The period series to n = 20 — TODO #257, fourteenth pass

§11.50 left the n = 2 (mod 3) series one period short of the n = 1 series. This pass measures the period that starts at n = 17, so that both classes reach the same depth. Reproduced by `SecurityProofsCode/period_series_n20.py`, from the pinned sample `period_series_n20.json`.

### 11.51.1 The sample

There are 500 pairs per axis, drawn by §11.50's own sampler with the same seed and the same three-bit coupling. Each pair needs one exact solve at n = 20. That takes 1 to 2 minutes, and up to 4.1 GB on the differential axis against 0.83 GB at n = 19. The whole cell is about 26 CPU hours, so it is pinned and the gate re-solves a prefix.

E[$\mu_{17}$] from the end of P(14) and from the start of P(17), two independent samples, agree within 0.3σ differential and 1.1σ linear.

### 11.51.2 The series

| period | differential P | linear P |
|---|---|---|
| 13 → 16 | 0.357 ± 0.006 | 0.199 ± 0.003 |
| 16 → 19 | 0.244 ± 0.010 | 0.157 ± 0.005 |
| 14 → 17 | 0.308 ± 0.007 | 0.176 ± 0.003 |
| 17 → 20 | 0.210 ± 0.008 | 0.147 ± 0.004 |

**E[$\mu$] still rises.** P(17) is 27 standard errors above zero differential and 33 linear. E[$\mu_{20}$] is 2.67 differential and 1.35 linear, 2.00 and 2.03 times the 4/3 and 2/3 criteria: the same margin as at n = 19.

**P falls again.** From P(14) to P(17) it drops by 9.6 standard errors differential and 5.2 linear.

**The two classes fall by the same factor.** Over their latest period, P(16)/P(13) and P(17)/P(14) are 0.684 ± 0.030 and 0.682 ± 0.029 on the differential axis, and 0.789 ± 0.028 and 0.835 ± 0.030 on the linear axis, 0.1σ and 1.1σ apart. So §11.50's steeper fall was not one cell's fluctuation.

**The second series now steepens too.** Its differential exponent moves from −0.80 over 11 → 14 to −2.17 over 14 → 17, 4.4 standard errors. §11.50 had printed that series' earlier step as not steepening. On the linear axis the change, −0.72 to −1.02, is 1.1 standard errors and is printed, not scored.

### 11.51.3 What a constant ratio would mean

If every later period kept the pooled ratio (0.683 differential, 0.810 linear), the remaining increments would form a geometric series and E[$\mu$] would level near 3.12 and 1.98, which is 2.3 and 3.0 times the criteria. The gate prints this and does not score it. A constant ratio is the optimistic end, not a floor: in the n = 1 series the ratio already fell once, from 0.93 (P(13)/P(10)) to 0.68.

### 11.51.4 What this changes

**Confirmed: the steeper fall.** Both residue classes now show it, by the same factor.

**Unaffected: monotonicity to n = 20,** and a margin of about 2x over both criteria at the widest measured width.

**Narrowed: what #257 owes.** If the ratio holds, E[$\mu$] levels comfortably above the criteria. If it keeps falling, E[$\mu$] levels near the present 2x or lower, and a negative increment is not excluded. The next period, P(19), needs n = 22 solves. Peak memory grew about 5x from n = 19 to n = 20, so it is out of reach of this solver on this host. A lower-memory solver, or an argument that bounds the ratio, is the way forward. The hull share above n = 16 is unchanged from §11.45.4. No rating moves (§11.38.7).

## 11.52 What v3's trail floors prove against v3's own criterion — TODO #342

SECURITY.md's five v3 rows, and spec/'s notes for them, said two things that cannot both hold. They said χ gives the v3 round "an unconditional per-round trail floor of 1.6781 bits differential and 1 bit linear", and that v3 has "no trail bound at realistic width on either axis". This section settles which is true, axis by axis. Reproduced by `SecurityProofsCode/nl_fscx_v3_trail_criterion.py`.

### 11.52.1 v3's own bars

§11.30.1's criterion is that a differential trail dies once s_diff · r ≥ n, and a linear one once s_lin · r ≥ n/2. For v2 the round count is tied to n, so the bars collapse to 4/3 and 2/3. For v3 the round count is free. At R3 = 160 against a 256-bit block, and at the duplex's I3 = 80 against its 128-bit capacity, the bars are the same two numbers: **s_diff ≥ 1.6 and s_lin ≥ 0.8**.

### 11.52.2 Differential: a proven trail bound at every width

§11.34.3's lowest-active-row lemma bounds the round's own DDT entry, which sums over every intermediate difference and so includes clustering across the carry. That bound is 5/16 for every key at every width. Every r-round characteristic therefore has weight at least 1.6781 · r. Since 1.6781 ≥ 1.6, **v3 has a proven differential trail bound at n = 256**: 268.5 bits over 160 rounds against 256 needed, which is 1.049× with no room to trim R3. The gate checks the bound against the exhaustive full-round DDT at n = 10: no entry exceeds 5/16, and 5/16 is attained.

Differential hulls, which sum over characteristics, are not covered.

### 11.52.3 Linear: the 1-bit floor is layer-wise

§11.33.2's linear floor of 1 bit charges χ alone, with the mask between the addition and χ held fixed. The round's own LAT entry sums over that mask. The proven round-level floor is §11.34.2's single-row bound, 0.1926 bits, which gives 30.8 bits over 160 rounds against 128 needed. The negative control: the full round at n = 10 attains |corr| = 0.875 in a single round, below both the layer-wise 1 bit and the 0.8 bar. So the 1-bit figure is not a bound on the round, and **v3 has no proven linear trail bound at n = 256**.

The rows had placed a round-level floor and a layer-wise one side by side as if they were the same kind.

### 11.52.4 The exact asymptotic slopes at n = 10

The asymptotic slope is the minimum mean cycle of the round-level DDT or LAT graph: 1023 nodes and every edge. It is computed by Howard's iteration and certified by a potential: every edge u → v satisfies h(u) ≤ w − μ + h(v), so no cycle is cheaper than μ, and the policy cycle attains it. Over **all 1024 keys** (the gate's `--full`):

| axis | least | median | most | bar | least / bar |
|---|---|---|---|---|---|
| differential | 2.500 | 3.000 | 3.667 | 1.6 | 1.56× |
| linear | 1.178 | 1.524 | 1.766 | 0.8 | 1.47× |

No key's differential slope falls below the proven floor, so the measurement agrees with the proof. Every key's linear slope clears 0.8. The least is at key 0x095, and the gate pins that key and a least-differential key into every run.

This is one width. §11.42 to §11.51 show for v2 how far small-width figures can sit from n = 256, so it is evidence, not a bound.

### 11.52.5 What this changes

**Corrected:** all five v3 rows of SECURITY.md and spec/'s notes. The differential axis has a proven trail bound at every width. The linear axis does not, and the 1-bit figure is now labelled layer-wise. HSKE-NL-A3's status line reads "narrower gap than HSKE-NL-A2 (linear axis only)". The duplex's r ≥ 64 linear requirement is labelled layer-wise too.

**Corrected in §11.34:** §11.34.6 compared v3's multi-round linear slope with v2's 2/3 rather than v3's 0.8. The slope clears either bar, and `nl_fscx_v3_weak_keys.py` now checks 0.8. §11.34.8 had cited the 1-bit linear floor to §11.34.2, which gives 0.1926; its source is §11.33.2.

**Filed:** v3's linear slope at realistic width, against 0.8, as TODO #257's item (3) beside v2's two axes.

**Unchanged:** every v3 rating. None of the five rows is demo-only for want of a trail bound alone. The missing PRP/SPRP reduction stands, and so, for the duplex, does the uncharacterised sponge profile (TODO #99).

## 11.53 v3's linear slope at n = 14 and 17, and the LSB-row ceiling — TODO #257, item (3)

§11.52 left v3's linear axis open: the round-level floor is 0.1926 bits, and the exact asymptotic slope had been measured at n = 10 only. This section takes it to n = 14 (rows 7, 7) and n = 17 (rows 5, 5, 7), the next two widths with an all-5-or-7 partition and an invertible M. It also proves a width-independent **ceiling** on the worst key's slope. The gate is `SecurityProofsCode/nl_fscx_v3_linear_width.py`, with the C helper `v3_round_mmc.c`.

### 11.53.1 The solver

At n = 17 the round-level LAT has 2^34 entries, too many to store. `v3_round_mmc.c` keeps the graph implicit: a full pass recomputes the LAT one column at a time, with one Walsh–Hadamard transform per output mask, and the DDT one row at a time. Howard's iteration runs on a subgraph G′ of the cheap edges, plus each node's cheapest edge. The answer is then **certified** against the whole graph. Shortest paths of w − (μ − 10⁻⁹) on G′ give a potential p, and one full pass checks p(u) ≤ w − μ + p(v) on every edge. If any edge violates it, that edge joins G′ and the solve repeats. So every figure below is the exact minimum mean cycle of the full graph, to 10⁻⁹. It is not the minimum over a subgraph.

The gate holds the solver to the Python one of §11.52 on four keys and both axes. Before relying on it here, it was also checked against the exhaustive n = 10 run, all 1024 keys on both axes, with no disagreement. A negative control shows the certificate firing: with the cap at 1 bit, the first subgraph's optimum is wrong (1.6270 against 1.5982 for key 0x009). The certificate finds 72 violating edges, and the loop ends at the true value.

### 11.53.2 The measurements

The samples are uniform keys: 2048 of the 16384 at n = 14, and 24 at n = 17. Every answer is certified.

| n | rows | keys | differential least / median | linear least / 1st pct / median / most | least / 0.8 |
|---|---|---|---|---|---|
| 10 | 5, 5 | all 1024 (§11.52) | 2.500 / 3.000 | 1.178 / 1.238 / 1.524 / 1.766 | 1.47× |
| 14 | 7, 7 | 2048 | 3.000 / 3.000 | 1.607 / 1.678 / 1.869 / 2.000 | 2.01× |
| 17 | 5, 5, 7 | 24 | 3.000 / 3.000 | 1.415 / 1.415 / 1.667 / 2.000 | 1.77× |

Every sampled key clears 0.8 at both widths. No differential slope falls below §11.34.3's proven 1.6781, so the measurement and the proof agree again.

The partitions differ, and the figures follow them. n = 14 has no 5-row, and 7-rows are the stronger row (§11.34.2: worst one-round grade 0.719 against 0.875). n = 10 and n = 17 have a 5-row at the LSB, as the deployed 47 × 5 + 3 × 7 does. These are the comparable pair: from n = 10 (exhaustive) to n = 17 (sampled), the least linear slope rose from 1.178 to 1.415 and the median from 1.524 to 1.667.

### 11.53.3 The LSB-row ceiling

Of the 24 optimal cycles at n = 17, 15 lie on masks inside the lowest 5-bit row. The least-linear key's is one of them, a single self-loop on mask 0x1c. The other nine sit in the second 5-row or in the 7-row, rows that receive a carry. The LSB row is special because the addition's carry starts at bit 0.

**Lemma.** Let the partition have a row of length L at the LSB, and let n ≥ L + 2. For masks u and v confined to that row, the LAT entry |corr(u·x, v·T(x))| depends on δ(B) mod 2^L and on nothing else. In particular it does not depend on n.

*Proof.* v·T(x) reads only the row's L output bits. Those are χ_L applied to the low L bits of M(x ⊕ B) + δ(B). No carry enters bit 0, so the low L bits of the sum are a function of the low L bits of M(x ⊕ B) and of δ(B) mod 2^L. Bit i of M(y) is y_{i−1} ⊕ y_i ⊕ y_{i+1}, so those L bits read y at positions n − 1 and 0..L, and these are L + 2 distinct positions when n ≥ L + 2. u·x reads positions 0..L−1. So the correlation is an average over L + 2 uniform bits of a fixed function of δ(B) mod 2^L. The XOR with B only flips signs. ∎

So every cycle through LSB-row masks is a cycle of the full round-level graph, with the same mean at every width. The minimum mean cycle of the LSB-row graph is an **upper** bound on the key's linear slope at every width, n = 256 included. Computed exactly over all classes and certified:

- **L = 5:** the least is **1.4150** = −log2(3/8), at δ(B) ≡ 5 (mod 8), which is 4 of the 32 classes. The most is 2.000.
- **L = 7:** the least is 1.6781.

The deployed partition has a 5-row at the LSB, and δ(B) mod 32 takes every value over the keys; about one key in eight is ≡ 5 (mod 8), and the gate checks both on 4096 random 256-bit keys. So **at n = 256, every key with δ(B) ≡ 5 (mod 8) has linear slope at most 1.4150. v3's worst-key linear margin over the 0.8 bar is therefore at most 1.77×, at every width.** This is a ceiling, not a floor: it says how good the linear axis can be, not that it is good.

The gate checks the lemma directly. The full-width LAT entries between LSB-row masks equal the local ones exactly at n = 10 (three keys) and at n = 14. Against the table of the wrong δ class, the same comparison fails. The gate also checks that no solved key exceeds its LSB-row value. Over every key measured, 1024 + 2048 + 24 of them, none does. The share whose slope *equals* the LSB-row value is 22% at n = 10, 77% at n = 14 and 67% at n = 17. The n = 17 least sits exactly on the 5-row ceiling.

### 11.53.4 What it changes

**Established:** a proven, width-independent ceiling of 1.4150 on the worst key's linear slope, from the LSB row alone. The linear margin at n = 256 cannot exceed 1.77×. There are also exact certified slopes at two more widths, all clearing 0.8 in sample.

**Still open, and now sharper:** a lower bound. The question is whether some cycle cheaper than the LSB row's appears as n grows. Such a cycle must use rows that do receive a carry. On the comparable widths, the share of keys sitting at their LSB-row value grew and the least slope rose, which is the direction a ceiling-tight answer would take. But that rests on one exhaustive width and one sampled one, and §11.42–§11.51 show for v2 how far small-width figures can sit from n = 256. TODO #257's item (3) stays open, narrowed to the cycles below the LSB-row value. (§11.82 samples the worst class at n = 17: 96 of 96 keys sit on the ceiling. §11.85 extends the lemma to every row and window: cycles confined to one row, two adjacent rows or the wrap window cost at least 1 bit per round at every width, and at n = 17 every sampled key's slope is a single-row cycle.) *Superseded: TODO #257 closed in v20.0.25; a floor of 0.8099 bits per round for every key at n = 256, above the 0.8 bar though below the 1.4150 ceiling, was proven in v20.0.10 (§11.94).*

**Unchanged:** every v3 rating. HSKE-NL-A3's status already reads "linear axis only". The ceiling does not move that.

---

## 11.54 An audit of the v2 measurement methodology — TODO #343

§11.42–§11.51 estimate E[μ], the per-round slope of NL-FSCX v2's best trail, by sampling the additive constant δ uniformly over n-bit strings, and hold it to μ · 3n/4 ≥ n (n/2 on the linear axis). This section checks both choices against what they stand for. Two of them are errors, and both make the n = 256 margin look larger than it is. A third finding is a gap in the weak-key screen that turns out to be harmless at the deployed width. The gate is `SecurityProofsCode/v2_measurement_audit.py`, with the C helper `v2_round_transient.c`.

### 11.54.1 The key-induced distribution of δ

A key B gives δ(B) = ROL(p, n/4) with p = B · ⌊(B+1)/2⌋ mod 2^n. Write tz for the number of trailing zeros.

- **Even B = 2^j · u, u odd:** p = 2^(2j−1) · u², so tz(p) = 2j − 1 is odd.
- **Odd B:** p = B · (B+1)/2, so tz(p) = tz(B+1) − 1.

This gives an exact preimage count for every δ. Let k = tz(p), w = p / 2^k and m = n − k. The even branch needs k odd and u² ≡ w (mod 2^m); each square root lifts to 2^(j−1) odd u. The odd branch writes B + 1 = 2^(k+1) · v, and v ↦ v · (2^(k+1) · v − 1) is a bijection on odd residues mod 2^m, so exactly one v₀ solves it; it counts when v₀ ≤ 2^(n−k−1). The gate checks this count against brute force for every nonzero δ at every n ≤ 16, 131 043 values in all.

Three consequences:

- **About half the δ values are reachable** by any key: 54% at n = 16.
- **Some are reached by many keys:** up to 2^(n/2), 256 at n = 16.
- **The zero run is heavy-tailed:** P(tz(p) = t) = 2^−(t+2) + [t odd] · 2^−((t+3)/2), exactly, at every t well below n. That is about 2^(−t/2), against 2^−(t+1) for a uniform string. The rotation puts that run at δ's bits n/4 and up.

### 11.54.2 The wrong population

μ depends on δ alone, so the slope over real keys is the slope over δ weighted by preimage count. Exhaustively, over every δ and every key:

| n | differential, uniform δ | differential, keys | linear, uniform δ | linear, keys |
|---|---|---|---|---|
| 7 | 1.164 | 1.119 (−3.8%) | 0.529 | 0.516 (−2.5%) |
| 8 | 1.270 | 1.198 (−5.7%) | 0.609 | 0.576 (−5.5%) |
| 10 | 1.602 | 1.503 (−6.1%) | 0.749 | 0.706 (−5.7%) |
| 11 | 1.777 | 1.654 (−7.0%) | 0.823 | 0.770 (−6.4%) |
| 13 | 1.988 | 1.892 (−4.8%) | 0.955 | 0.908 (−4.9%) |

The 5th percentile falls further: at n = 11 (differential) it is 1.065 over uniform δ and 0.648 over keys. The cause is the zero run of §11.54.1. At n = 13 the differential mean is about 2.0 for keys with t ≤ 2, 1.44 at t = 5, 1.15 at t = 7 and about 0.55 at t = 9 and 11.

**Correction to the published series.** Reweighting the pinned samples of §11.50 and §11.51 by preimage count lowers E[μ] at all 20 (axis, width) points, by 0.8% to 7.3%. The reweighted figures are noisy, because the ~46% of pinned draws that no key reaches get weight zero. §11.55 replaces them with a series drawn over keys.

### 11.54.3 The affine class has four members

δ ∈ {0, 2^(n−1), 2^(n−2), 3 · 2^(n−2)} makes the round GF(2)-affine. Adding 2^(n−2) flips bit n − 2 and carries that bit into the top bit, which is linear. Exhaustively at n = 7, 8 and 10, these four are the only affine values. The CLIs reject the first two. Keys reach 2^(n−2) at n = 11, 14, 17, 19, 20 and 22; this review first met one as a μ = 0 key at n = 17, B = 0x40.

**At the deployed width the screen is complete.** At n ≡ 0 (mod 8) the target p is 2^k or 3 · 2^k with k = 3n/4 − 2 even. An even B gives p an odd valuation, so it cannot reach either. An odd B needs v ≡ −1 or −3 (mod 2^(n/4+2)) with v ≤ 2^(n/4+1), which is impossible. The gate evaluates §11.54.1's count at n = 8, 16, 24, 32, 64, 128 and 256 and gets zero for both values at each.

### 11.54.4 The criterion is on W(r), not on μ · r

μ is the slope a trail pays in the limit. A trail of r rounds pays W(r) = μ · r + c, and the deployed criterion is W(3n/4) ≥ n (n/2 linear). `v2_round_transient.c` computes W(r) exactly from the full DDT or LAT by a min-plus recursion. Its slope over rounds 4n to 8n reproduces the certified μ within 4% for every key, which checks the two tools against each other. Over keys B drawn uniformly, eight per width:

| n | r | differential mean c/n (worst) | linear mean c/n (worst) |
|---|---|---|---|
| 10 | 7 | −0.30 (−0.40) | −0.14 (−0.18) |
| 11 | 8 | −0.25 (−0.32) | −0.15 (−0.17) |
| 13 | 9 | −0.30 (−0.38) | −0.17 (−0.22) |
| 14 | 10 | −0.37 (−0.42) | −0.20 (−0.24) |

The n = 14 row has six keys and runs under `--full` only. c is negative for every key measured, and c/n does not shrink with n; at n = 14 it is the largest yet. This fits M's local diffusion: a sparse difference spreads by one bit each way per round, so a trail can spend a fixed fraction of its rounds in a cheap ramp. If c/n holds at 192 rounds, the criterion on μ becomes (1 − c/n) / (3/4) instead of 1 / (3/4): about **1.71** instead of 4/3 differential, and **0.87** instead of 2/3 linear. §11.57 re-measures c/n over keys to n = 19: it does not hold, it deepens with width, and the bars at n = 19 are 1.89 and 0.94.

### 11.54.5 What it changes

At n = 20, the widest exact width, the published averages are 2.00× and 2.03× the old bars. Weighted to keys and held to the corrected bars, they are about **1.5×** on both axes. That figure applies c/n measured at n ≤ 13 to n = 20, so it is an extrapolation. The levelling scenario of §11.51.3 (E[μ] near 3.1 and 2.0) becomes about 1.8× and 2.3× rather than 2.3× and 3×.

**Established:** the population error and its size; the transient at the deployed round count, at three widths; the affine class, and its unreachability at n = 256.

**Still open (TODO #343):** whether c/n holds, grows or shrinks at larger r, which the corrected bars depend on; the period series drawn over keys rather than δ; and an implicit-edge v2 solver to take both past n = 20. *Superseded: TODO #343 closed in v9.5.65 after §11.55–§11.57 and the n = 22–23 runs; its leftovers moved to TODO #257, which closed in v20.0.25 without a v2 bound at n = 256.*

**Unchanged:** every rating. HSKE-NL-A2 and `twk` were demo-only already; their outlook is weaker again. The CLIs' affine screen needs no change for the deployed width.

---

## 11.55 The period series over keys — TODO #343, second pass

§11.54.2 showed that the series of §11.42–§11.51 sampled the wrong population, uniform δ instead of real keys, and could only correct it by reweighting, which gave ~46% of the pinned draws weight zero. This section measures the series over keys directly. The gate is `SecurityProofsCode/key_series.py`, and the sample is pinned in `key_series.json`.

### 11.55.1 The sampler

Keys are split into strata by the length t of p's trailing zero run (§11.54.1): t = 0 to 7 each on its own, and t ≥ 8 together. Each stratum's weight is its exact share of the key space, by enumeration. Every stratum gets at least eight keys, so the long-run tail is resolved rather than merely present. The estimate is the stratum-weighted mean, with the stratified standard error.

Keys whose δ makes the round affine (§11.54.3) are left out. The CLIs refuse two of those values, and no key reaches the other two at n = 256, so keeping them would weigh in a class the deployed width does not have. At n = 11 this alone moves the exhaustive key average from 1.654 to 1.680.

**Check:** at n = 10 and 11 (and 13 by default) a stratified sample of about 300 keys, drawn by the same code, agrees with the exhaustive key average on both axes, with z between 0.2 and 1.7.

### 11.55.2 The series

Exhaustive over every key to n = 13. Sampled above that: 1207, 809, 610, 313 and 113 keys at n = 14, 16, 17, 19 and 20, both axes solved on every key with the certified solver.

| n | differential, keys | differential, uniform δ | linear, keys | linear, uniform δ | keys below the corrected bars (diff / lin) |
|---|---|---|---|---|---|
| 7 | 1.119 | 1.149 | 0.516 | 0.531 | 97% / 100% |
| 8 | 1.198 | 1.274 | 0.576 | 0.613 | 82% / 94% |
| 10 | 1.503 | 1.604 | 0.706 | 0.754 | 58% / 72% |
| 11 | 1.680 | 1.784 | 0.783 | 0.823 | 43% / 61% |
| 13 | 1.892 | 1.989 | 0.908 | 0.958 | 30% / 39% |
| 14 | 2.067 ± 0.012 | 2.149 | 0.996 ± 0.006 | 1.031 | 21% / 27% |
| 16 | 2.233 ± 0.015 | 2.342 | 1.096 ± 0.007 | 1.155 | 15% / 17% |
| 17 | 2.368 ± 0.015 | 2.461 | 1.169 ± 0.008 | 1.205 | 10% / 11% |
| 19 | 2.507 ± 0.019 | 2.605 | 1.250 ± 0.011 | 1.308 | 6.5% / 7.4% |
| 20 | 2.564 ± 0.032 | 2.666 | 1.313 ± 0.019 | 1.353 | 4.6% / 5.0% |

The corrected bars are §11.54.4's 1.71 and 0.87.

- **The rise continues over keys:** at every step of both residue classes, on both axes, by 5.6 standard errors or more.
- **Over keys E[μ] is lower** than the uniform-δ record at every pinned width, by 3–5%.
- **The weak share thins.** The share of keys below the corrected bar falls at every step of both classes from n = 10, to about 5% at n = 20.
- **The increments keep shrinking.** Over keys, in the n ≡ 1 (mod 3) class that n = 256 belongs to, P = 0.384, 0.388, 0.342 and 0.273 (differential), with ratios 1.01, 0.88 and 0.80. Linear: 0.190, 0.203, 0.188 and 0.154, ratios 1.07, 0.93 and 0.82. In the n ≡ 2 class the differential ratios are 0.80, 0.78 and 0.65.

### 11.55.3 What it changes

At n = 19, the widest width of n = 256's residue class, E[μ] over keys is 2.507 differential and 1.250 linear. That is 1.88× and 1.87× the old bars, but **1.47× and 1.44×** the corrected ones. The corrected bars themselves rest on §11.54.4's c/n, measured to n = 14 only; §11.57 re-measures them to n = 19, where they are 1.89 and 0.94, and the margins become 1.32× on both axes.

**Established:** the series over the population that ships, to n = 20, with exhaustive values to n = 13. It replaces §11.54.2's reweighted figures, and the uniform-δ levels of §11.50–§11.51 should no longer be quoted.

**Still open (TODO #343):** c/n at more rounds; an implicit-edge solver for n = 22–23 (§11.56); and, inherited from TODO #257, whether the rise continues to n = 256 at all. The increments are shrinking faster each period, so the levelling question is unchanged in kind. Over keys, it starts from a lower level. *Superseded: TODO #343 closed in v9.5.65; its leftovers, the rise to n = 256 included, moved to TODO #257, which closed in v20.0.25 without the bound (v2 measured exactly to n = 23).*

**Unchanged:** every rating.

## 11.56 The certified solver with its graph held implicitly — TODO #343, third pass

The series of §11.50–§11.55 stops at n = 20 because of memory, not time. `certified_cycle_mean.c` keeps every edge of weight at most $W_u$ out of each node u, and raises $W_u$ until $W_u \ge \mu' - p(u)$. Because every potential is at most zero, a heavier edge cannot violate p, so the kept graph is certified without looking at the rest. But that bound charges every edge's target the least potential there is, so the solver keeps far more edges than the certificate uses: 76 million on the heaviest pinned n = 20 key and 225 million on an n = 22 key. The gate is `SecurityProofsCode/v2_implicit_solver.py`.

### 11.56.1 The implicit mode

The same program has a second mode, selected by a sixth header field, and it reuses the same row walks. It holds a subgraph G′ and checks the rest of the graph by regenerating it:

- G′ starts as the stored solver's first graph, the edges of weight at most $W_0$.
- Howard's policy iteration and the potential run on G′ exactly as before.
- A certify pass then walks every row again, to the same bound $\mu' - p(u)$, so no edge the stored solver would keep is skipped. It tests each edge against the potential at its own target: $p(v) \le p(u) + w - \mu' + \text{TOL}$.
- The edges that fail join G′, and the solve repeats. When a pass finds at most $2^n$ violators it adds all of them; otherwise it adds the four worst of each row, which keeps the first, poorly informed passes from filling G′.

A pass that finds no violator certifies $\mu(G) \ge \mu' - \text{TOL}$ on the whole graph. That is the stored solver's certificate, with the same tolerances, and nothing outside G′ is ever stored.

### 11.56.2 The checks

- **The same μ:** on 64 fixed-seed solves at n = 7–17, both axes, the two modes agree exactly. **Control:** at every width from n = 10, some key's G′ before the first certify pass overstates μ, so the certify passes do change the answer. (At n = 7 and 8 the starting graph is already exact.)
- **The pinned slopes:** 50 pinned keys of `key_series.json`, including the heaviest n = 20 key on each axis, re-solve to the recorded μ.
- **The graph held:** on the ten heaviest pinned keys, G′ holds 0.30 of the stored edges in all, and between 0.10 and 0.57 on any one key.

| key | stored: edges / peak / time | implicit: edges / peak / time |
|---|---|---|
| n = 20, differential (heaviest pinned) | 76 M / 964 MB / 208 s | 19 M / 316 MB / 363 s |
| n = 20, linear (heaviest pinned) | 35 M / 486 MB / 129 s | 16 M / 272 MB / 95 s |
| n = 22, differential | 225 M / 2.9 GB / 880 s | 26 M / 716 MB / 649 s |
| n = 22, linear | 54 M / 940 MB / 221 s | 38 M / 778 MB / 215 s |
| n = 23, differential | — (about 8 GB, not run) | 37 M / 1.2 GB / 23 min |
| n = 23, linear | — | 60 M / 1.4 GB / 8 min |

The n = 22 and 23 rows use the first fixed-seed key of `exact_slope_ladder.py` and are reproduced under `--full`.

### 11.56.3 What it changes

**Established:** a certified v2 solver whose memory is G′ plus about 100 bytes per node, at the stored solver's tolerances and with its answers. On the differential axis it holds a quarter to an eighth of the stored graph at n = 20–22, with no loss of speed. That removes the memory cap on the series: an n = 23 key now takes 1.2–1.4 GB, so several solve side by side on a 16 GB host.

**A limit, measured:** the linear gain shrinks with width. G′ holds 0.25–0.57 of the stored linear graph at n = 17, 0.45 at n = 20 and 0.70 at n = 22. On that axis most of the stored graph is edges the certificate does need, and the per-node arrays are a growing share of the peak.

**Still open (TODO #343):** the key-sampled series of §11.55 carried to n = 22–23 with this solver, and c/n at more rounds (§11.57). *Superseded: TODO #343 closed in v9.5.65, with the series carried to n = 23 and c/n measured at more rounds (§11.57).*

**Unchanged:** every rating, and every pinned figure.

## 11.57 The r-round transient over keys, to n = 20 — TODO #343, fourth and fifth passes

§11.54.4 found that the deployed criterion is on the exact best trail over the deployed rounds, W(3n/4) ≥ n (n/2 linear). That trail is cheaper than μ · 3n/4 by a start-up discount c = W(r) − μ · r. It measured c/n on eight keys per width at n = 10–14, because `v2_round_transient.c` holds the round's whole $2^{2n}$ table. The corrected bars on μ, 1.71 and 0.87, and the margins of §11.55 rest on that measurement. The gate is `SecurityProofsCode/v2_transient_series.py`, and the sample is pinned in `v2_transient_series.json`.

### 11.57.1 W(r) without the table

`certified_cycle_mean.c` gains a third mode, which computes W(r) for r = 1 to R. It first runs §11.56's implicit solve, for two things:

- **A lower bound.** The certified potential satisfies $p(v) \le p(u) + w - \mu_{lb}$ on every edge of the graph, so any k-round path out of u weighs at least $k \mu_{lb} + p_{min} - p(u)$.
- **An upper bound.** The same min-plus recursion over G′ alone gives U(r) ≥ W(r), since G′'s paths are paths of the graph.

With S(k) the largest U(r) − r · $\mu_{lb}$ over r = k to R, a node reached after k rounds at cost x can lie on an optimal trail only if $x \le k \mu_{lb} + S(k) - p_{min} + p(u)$. An edge out of it is needed only if its weight is at most $(k+1) \mu_{lb} + S(k+1) - p_{min} - x$. The exact recursion walks only those rows, to that bound. Every prefix of an optimal trail passes both tests, so W(r) is exact.

**Check:** W(r) for r = 1 to 2n equals the dense recursion's at every round, on 36 solves at n = 7–14, both axes, within 1e-12. **Control:** from n = 10, U(r) from G′ alone overstates some W(r) on some key of every width, so the walk over the whole graph is needed. An n = 19 key takes about a minute per axis.

### 11.57.2 The transient over keys

The keys are drawn by §11.55's stratified sampler, with R = 2n rounds and both axes per key: 216, 223, 183, 145, 128, 128, 113 and 107 keys at n = 10, 11, 13, 14, 16, 17, 19 and 20. Here r = ⌊3n/4⌋, and the bar on μ is (1 − c/n) / (3/4), or (1/2 − c/n) / (3/4) on the linear axis.

| n | diff. E[c/n] | diff. bar on μ | diff. keys failing W(r) ≥ n | lin. E[c/n] | lin. bar on μ | lin. keys failing W(r) ≥ n/2 |
|---|---|---|---|---|---|---|
| 10 | −0.283 | 1.71 | 71% | −0.160 | 0.88 | 84% |
| 11 | −0.300 | 1.73 | 53% | −0.162 | 0.88 | 70% |
| 13 | −0.314 | 1.75 | 47% | −0.168 | 0.89 | 59% |
| 14 | −0.330 | 1.77 | 33% | −0.184 | 0.91 | 35% |
| 16 | −0.374 | 1.83 | 16% | −0.201 | 0.94 | 19% |
| 17 | −0.397 | 1.86 | 13% | −0.198 | 0.93 | 17% |
| 19 | −0.419 | 1.89 | 8.3% | −0.208 | 0.94 | 12% |
| 20 | −0.434 | 1.91 | 3.8% | −0.225 | 0.97 | 5.2% |

Standard errors on E[c/n] are 0.003–0.007.

- **A discount on every key:** c < 0 on every key of every width, on both axes.
- **Settled in rounds:** E[c(2n)]/n is within 0.018 (differential) and 0.011 (linear) of E[c(⌊3n/4⌋)]/n at every width. The average discount is taken within a few rounds of the start, so the deployed round count is already past it.
- **Not settled in width:** E[c/n] goes from −0.283 to −0.434 differential and from −0.160 to −0.225 linear between n = 10 and 20. That is 19.6 and 17.6 standard errors. The differential discount deepens at every step.
- **The true criterion:** it fails on more keys than μ · ⌊3n/4⌋ ≥ n does at every width. The share it fails on falls with n: from 71% to 3.8% differential and from 84% to 5.2% linear.

### 11.57.3 What it changes

At n = 19, the widest width of n = 256's residue class, the bars on μ are **1.89 and 0.94**, not §11.54.4's 1.71 and 0.87; those lie 19–22 standard errors below. §11.55's E[μ] over keys at n = 19, 2.507 and 1.250, is **1.32×** both bars, not 1.47× and 1.44×. Read directly, E[W(⌊3n/4⌋)] is 1.42 n differential and 1.40 · (n/2) linear.

At n = 20 the bars are **1.91 and 0.97**, and §11.55's E[μ] there, 2.564 and 1.313, is 1.34× and 1.36× them. E[W(⌊3n/4⌋)] is 1.51 n and 1.54 · (n/2).

### 11.57.4 The pace at n = 20 — fifth pass

n = 20 is the costliest width of the sample: about 15 minutes per key with eight solves sharing memory bandwidth, 107 keys in about 4 hours. The default gate re-solves none of them, and `--full` re-solves them all. They answer the question §11.57.3 left open, which was whether the discount's growth slows. A weighted least-squares slope of E[c/n] against n, fitted over two ranges that share n = 14:

| | d E[c/n] / dn, n = 10–14 | d E[c/n] / dn, n = 14–20 | d E[W(⌊3n/4⌋)/n] / dn, n = 14–20 |
|---|---|---|---|
| differential | −0.0104 ± 0.0016 | −0.0167 ± 0.0013 | +0.056 ± 0.005 |
| linear | −0.0052 ± 0.0008 | −0.0060 ± 0.0006 | +0.037 ± 0.003 |

- **The discount does not slow.** Over n = 14–20 it deepens at least as fast as over n = 10–14: about 3 standard errors faster differential, and level within error linear. Over this range c grows like n², not like n, so the sample fixes no constant c/n that could be carried to n = 256.
- **The criterion still gains.** E[W(⌊3n/4⌋)]/n rises 11 and 13 standard errors over n = 14–20, so μ's growth outpaces the discount. The keys failing the true criterion fall from 8.3% to 3.8% differential and from 12% to 5.2% linear between n = 19 and 20. *(§11.80: with 450 keys at each width these shares are 8.4% → 6.4% and 10.3% → 7.7%, a fall of 1.3 and 1.5 standard errors, not established; n = 20's 3.8% and 5.2% were low.)*

**Established:** the transient over keys to n = 20 at the deployed round count. It is a discount on every key and is spent early. It deepens with width and has not slowed by n = 20, while W(⌊3n/4⌋)/n keeps rising.

**Open (TODO #343):** both trends past n = 20. Neither the discount nor the gain on W(⌊3n/4⌋)/n is bounded at n = 256 by anything here, so the bars on μ quoted at n = 19–20 are read at those widths only. §11.58 reads the same keys by quantile, and §11.60 reads the discount as a share of μ.

**Unchanged:** every rating. The margins quoted against the deployed criterion fall from about 1.45× to about 1.3×.

## 11.58 The criterion over keys by quantile — TODO #343, sixth pass

§11.55 and §11.57 report means over keys. A mean can rise while its weak tail stays put, and the weak tail is what a fixed key meets. This section reads the per-key margin y = W(⌊3n/4⌋) / (bar · n), with bar = 1 differential and 1/2 linear, so y ≥ 1 means that key's exact best trail over the deployed rounds meets the deployed criterion. It uses the 1243 keys pinned for §11.57 and solves nothing. The gate is `SecurityProofsCode/v2_key_quantiles.py`.

### 11.58.1 The tail weight, exactly

δ is p rotated by n/4, with p = B · ((B + 1) >> 1) mod 2^n, so δ's nonzero bits lie in a cyclic window of w = n − tz(p) bits. An even key with tz(B) = s gives tz(p) = 2s − 1; an odd key gives tz(p) = tz(B + 1) − 1. So away from the edges P(tz(p) ≥ 2k − 1) = 2^−k + 4^−k, and the exact share, edge keys included, is a short sum.

**Check:** the sum equals enumeration over every key at n = 8–16, for every t.

### 11.58.2 The quantiles

These are stratified quantiles of y. The standard errors come from a seeded bootstrap within strata.

| n | diff. q5 | diff. q10 | diff. q25 | diff. q50 | lin. q5 | lin. q10 | lin. q25 | lin. q50 |
|---|---|---|---|---|---|---|---|---|
| 10 | 0.22 | 0.36 | 0.57 | 0.88 | 0.13 | 0.23 | 0.49 | 0.76 |
| 11 | 0.25 | 0.49 | 0.66 | 0.99 | 0.18 | 0.40 | 0.61 | 0.88 |
| 13 | 0.39 | 0.57 | 0.79 | 1.01 | 0.34 | 0.53 | 0.72 | 0.93 |
| 14 | 0.49 | 0.65 | 0.93 | 1.22 | 0.43 | 0.54 | 0.84 | 1.13 |
| 16 | 0.88 | 0.93 | 1.22 | 1.36 | 0.77 | 0.85 | 1.12 | 1.30 |
| 17 | 0.82 | 0.90 | 1.17 | 1.42 | 0.75 | 0.85 | 1.17 | 1.39 |
| 19 | 0.73 | 1.05 | 1.31 | 1.51 | 0.77 | 0.94 | 1.23 | 1.49 |
| 20 | 1.03 | 1.11 | 1.45 | 1.59 | 1.00 | 1.09 | 1.37 | 1.61 |

Standard errors are 0.02–0.04 on the median and 0.03–0.13 on q5 and q10.

- **Every quantile rises.** q5, q10, q25 and q50 all rise from n = 10 to 20, by 6.7 standard errors or more on both axes.
- **The median key meets the criterion** at every width from n = 14.
- **The tail keeps pace.** Over n = 14–20, q5, q10 and q25 rise at least as fast per bit as the median, within two standard errors. q5 gains +0.061 per bit against the median's +0.059 (differential), and +0.076 against +0.076 (linear). The distribution moves up as a whole, and at n = 20 even q5 is at the bar: 1.03 and 1.00.

### 11.58.3 The bottom does not move

The weakest keys are short-window keys.

- **Where the minimum sits:** at every width, the weakest sampled key has w ≤ 9.
- **No improvement:** keys with w ≤ 9 reach y < 0.25 at every width from n = 10 to 20.
- **Everyone else rises:** from n = 16, every sampled key with w ≥ 10 has y > 0.25; the lowest is 0.42 differential and 0.29 linear.

These findings only bite from n = 16. Below that, w ≤ 9 covers most keys: 75% of them at n = 10. At n = 16–20 the class holds 16, 8, 6 and 4 sampled keys, all from the oversampled t ≥ 8 stratum, so the minima rest on few keys.

The bottom of the distribution is therefore a class set by the window, not by n. §11.58.1 gives its weight: P(w ≤ 9) is 1.6% at n = 20 and $2^{-124}$ at n = 256, comparable to the $2^{-129}$ affine class the CLIs already screen.

**Established:** the deployed criterion over keys by quantile to n = 20. Every quantile from q5 up rises, the 5–25% tail at the median's pace, and q5 reaches the bar at n = 20. The keys that stay weak are a short-window class whose exact weight falls as $2^{-(n-w)/2}$.

**Open (TODO #343):** reading the short-window class at n = 256 assumes the window, not the width, is what makes a key weak. That holds on the sample to n = 20 but is not proved; §11.59 measures it on constructed keys. The quantile trends, like the means, are not bounded at n = 256 by anything here.

**Unchanged:** every rating.

## 11.59 The short-window class — TODO #343, seventh pass

§11.58 found the bottom of the key distribution among short-window keys, whose δ has its nonzero bits in a cyclic window of w = n − tz(p) bits. It put their weight at n = 256 near $2^{-124}$, provided the window rather than the width is what keeps a key weak. The random sample could not test that, because it held only 16, 8, 6 and 4 such keys at n = 16–20. This pass constructs them. The gate is `SecurityProofsCode/v2_short_window.py`, and the keys are pinned in `v2_short_window.json`.

### 11.59.1 The construction

The two branches of tz(p) give keys directly. An even key B = odd · 2^s has tz(p) = 2s − 1, and an odd key B = odd · 2^(t+1) − 1 has tz(p) = t. For each width n = 10, 11, 13, 14, 16, 17, 19 and 20, and each window w = 1 to min(12, n − 2), the gate builds up to six keys with distinct δ. Affine δ are left out, which gives 405 keys. Four cells, w = 1 at n = 11, 13, 17 and 19, are empty: their one key was B = 2^n − 1, whose δ is 0 once B + 1 is taken mod 2^n as SPEC.md §8.2 says (TODO #357). Both axes are solved exactly with §11.57.1's trail mode.

**Check:** every row is the seeded construction and has the window it claims. A prefix re-solves to the recorded values.

### 11.59.2 The window, not the width

With the window held fixed, μ does not grow with n. The slope comes from a fixed-effects fit of μ on n over n = 10–20, with one intercept per window:

| | fixed window, w ≤ 12 | random keys (§11.57) |
|---|---|---|
| differential, per bit | −0.006 ± 0.006 | +0.107 ± 0.003 |
| linear, per bit | +0.001 ± 0.003 | +0.061 ± 0.002 |

The random keys' slope is computed from their own pinned file, as a control: if both slopes were flat, the comparison would fail. Here they differ by 16 and 19 standard errors.

So a key's per-round cost is capped by its window, whatever the width. At n = 20, windows of 1–6 bits give μ of 0.3–1.4 differential, against a key average of 2.59.

### 11.59.3 The class stays weak

For every window w ≤ 6 and every width, the mean margin y = W(⌊3n/4⌋) / (bar · n) is below 0.75: at most 0.70 differential and 0.65 linear. At every width, some key with w ≤ 6 has y < 0.25. Windows of 9–12 bits sit near the bar: their mean y is mostly between 0.8 and 1.25, and lowest (0.50) at n = 11, w = 9.

**Established:** over n = 10–20 and windows up to 12 bits, the window and not the width sets a key's per-round cost. §11.58's reading of the bottom of the distribution is therefore measured, not assumed, within that range. At n = 256, keys with w ≤ 6 weigh P(tz(p) ≥ 250) = $2^{-126}$, and keys with w ≤ 12 weigh $2^{-123}$. That is next to the $2^{-129}$ affine class the CLIs already screen. A screen on tz(p) ≥ n − 12 would remove them at that cost, but no CLI does this today.

**Open (TODO #343):** windows of 13 bits or more are not measured here. Whether a 40-bit window is weak at n = 256 is the width question in another form, since generic keys at n = 20 are windows of about 20 bits. §11.61 measures windows of 13–20 bits from the pinned random sample.

**Unchanged:** every rating.

## 11.60 The discount as a share of the trail — TODO #343, eighth pass

§11.57.4 found that E[c/n] keeps deepening through n = 20, so that c grows like n² and no constant c/n can be carried to n = 256. The bar on μ that §11.57 derives from it climbs with width too. This pass asks what the deepening is made of, and what is left of an extrapolation in n = 256's residue class. It reads the 1243 keys pinned for §11.57 and solves nothing. The gate is `SecurityProofsCode/v2_discount_share.py`.

### 11.60.1 c ≤ 0 is a theorem

The round graph does not change from round to round, because δ(B) is fixed for a key, and a trail's state stays nonzero. So the best trail weight is superadditive: W(a + b) ≥ W(a) + W(b). By Fekete's lemma, μ = lim W(r)/r = sup W(r)/r, so W(r) ≤ μ · r at every r. §11.57.3's finding that c is negative on every key is that lemma, not an empirical result.

**Check:** superadditivity holds on all 505,033 pairs a + b ≤ 2n of every pinned key, on both axes, and c(r) ≤ 0 at every r = 1 to 2n. **Controls:** the first check fires on 162 of 216 n = 10 keys once W is shifted up by one bit, and the second fires on all 216 against a μ understated by 20%.

### 11.60.2 The share holds while c/n deepens

The discount's share is λ(n) = −E[c(⌊3n/4⌋)/n] / E[μ], a ratio of stratified means.

| n | 10 | 11 | 13 | 14 | 16 | 17 | 19 | 20 |
|---|---|---|---|---|---|---|---|---|
| λ, differential | 0.180 | 0.178 | 0.168 | 0.161 | 0.165 | 0.163 | 0.168 | 0.167 |
| λ, linear | 0.217 | 0.207 | 0.189 | 0.184 | 0.181 | 0.165 | 0.169 | 0.169 |

Standard errors are 0.002–0.004. Over n = 14–20, E[c/n] deepens by 0.0167 per bit differential and 0.0060 linear. If that deepening were independent of μ, λ would rise by about 0.0071 and 0.0051 per bit. It does not:

- **Differential:** λ moves +0.0011 ± 0.0006 per bit.
- **Linear:** λ falls, −0.0024 ± 0.0007 per bit.

So most of the deepening is μ's own growth. The trail saves about the same share, roughly one sixth, of a dearer round. In §11.57's terms the discount does not slow, but it is not a separate trend competing with μ.

### 11.60.3 Not a law for each key

Within a width, c/n is not proportional to μ. A least-squares line c/n = a + b · μ over a width's keys has b near −0.085 differential and −0.06 linear, well short of −λ. Its intercept is below zero by 6 standard errors or more differential, and 9 or more linear, at every width from n = 14. So λ describes the key average, and a single key's margin still has to be read from its own W.

### 11.60.4 The class n ≡ 1 (mod 3)

n = 256 is in this class, and its measured widths are 10, 13, 16 and 19. n = 7 is left out because its five rounds are all transient. With the share held, the margin at 3n/4 rounds, which is exact at n = 256, is y\* = E[μ] · (3/4 − λ) / bar. This also removes the wobble of ⌊3n/4⌋/n, which is 0.700, 0.692, 0.750 and 0.737 across the class.

| n | 10 | 13 | 16 | 19 |
|---|---|---|---|---|
| y\*, differential | 0.917 | 1.091 | 1.329 | 1.457 |
| y\*, linear | 0.850 | 1.030 | 1.288 | 1.428 |

- **y\* rises at every step** of the class, by 4.4 standard errors or more.
- **The bar on μ becomes fixed in n.** With λ pooled over n = 14–20, it is bar / (3/4 − λ) = **1.71 and 0.865**, against §11.57's 1.89 and 0.94 at n = 19, which climb with E[c/n]. E[μ] at n = 19 is **1.46× and 1.43×** it, 22 and 18 standard errors above.

The gate prints three readings at n = 256 and scores none of them:

- If E[μ] froze at its n = 19 value, y\*(256) would be 1.46 and 1.43.
- The criterion fails at n = 256 only if E[μ] falls 31% (30% linear) below its n = 19 value, or if λ rises to about 0.35, double any value measured from n = 14.
- If the class's increments of y\* kept their last ratio, 0.54, y\* would level at 1.61 and 1.59.

Each of these spans 79 periods, and assumes the share holds over 237 bits more than were measured.

**Established:** c ≤ 0 is a theorem. Over n = 14–20, the discount is a roughly constant share of μ on average over keys, so the deepening of c/n does not compete with μ's growth. With the share held, the n = 256 question narrows to whether E[μ] stays within 30% of its n = 19 value.

**Open (TODO #343):** whether λ stays near 0.17 past n = 20. Nothing here bounds it, and §11.60.3 shows it is not a per-key law. Whether E[μ] keeps rising remains #257's question.

**Unchanged:** every rating. The margin against the deployed criterion reads about 1.45× with the share held, against about 1.3× with c/n held at its n = 19–20 value. The share-held figure is a reading, not a bound.

## 11.61 The long-window keys — TODO #343, ninth pass

§11.59 constructed keys with windows w = n − tz(p) of at most 12 bits, and left longer windows unmeasured. Those need no construction. §11.55's sampler stratifies on t = tz(p) exactly, so each stratum t < 8 of the pinned random sample is a uniform sample of the keys with window w = n − t. The 1243 keys pinned for §11.57 hold at least 8 keys in every (w, n) cell with w = 13–20 that the plan reaches. This pass reads them together with §11.59's 405 constructed keys and solves nothing. The gate is `SecurityProofsCode/v2_long_window.py`.

### 11.61.1 Mostly the window, not quite only

A fixed-effects slope of μ on n, with one intercept per window, over the 498 random keys with w = 13–20:

| | fixed window, w = 13–20 | random keys (§11.57) |
|---|---|---|
| differential, per bit | +0.023 ± 0.010 | +0.107 ± 0.003 |
| linear, per bit | +0.016 ± 0.005 | +0.061 ± 0.002 |

- **Most of the width trend is the window.** The fixed-window slope is 8 standard errors below the random keys' on both axes. A random key's window is within six bits of n for 93% of keys, so E[μ] rising with n is mostly the window growing.
- **What is left only helps.** The residual width effect is positive, at 2.2 and 3.0 standard errors. For windows up to 12 bits, §11.59's constructed keys showed none.

### 11.61.2 The window curve

The window curve f(w) is the mean over widths of the cell means, taken over both pinned files.

| w | 1–4 | 5–8 | 9–12 | 13–16 | 17–20 |
|---|---|---|---|---|---|
| f, differential | 0.76 | 1.28 | 1.90 | 2.36 | 2.60 |
| f, linear | 0.39 | 0.62 | 0.92 | 1.16 | 1.32 |

- **f rises block by block** on both axes.
- **Every window from 13 bits meets the criterion on average.** The mean margin y = W(⌊3n/4⌋) / (bar · n) is at least 1.21 differential and 1.15 linear.
- **Long-window keys still fail, and less often as the window grows.** 23% and 26% of keys are below the bar at w = 13–14, and 4% and 7% at w = 17–20.

The block increments shrink from +0.46 to +0.24 differential and from +0.24 to +0.16 linear. The gate prints this and does not score it. It is #257's levelling question, asked of the window instead of the width.

### 11.61.3 What it changes

At n = 256, every window measured here is negligible. P(w ≤ 20) is about 2^-119, and 93% of keys have windows of 250 bits or more.

**Established:** keys with windows of 13–20 bits behave like ordinary keys of that many bits. Most of E[μ]'s growth with n is the window growing, and the width adds a small positive residual. Under the deployed criterion the weak class is the windows of about 12 bits or fewer, as in §11.59.

**Closed as far as n ≤ 20 can close it:** windows of 13 bits or more. Above 20 bits a w-bit window is the width question at w. Because the residual width effect is not negative, a key at n = 256 is read as no weaker than a key with the same window measured at width w. That is a reading of n ≤ 20, not a bound. §11.64.1 withdraws it: with the arc held fixed instead of the window, μ falls with n.

**Unchanged:** every rating.

## 11.62 The series at n = 22 — TODO #343, tenth pass

Every item §11.60 and §11.61 left open needs a width past 20. n = 22 is the next width of n = 256's residue class n ≡ 1 (mod 3), and §11.53's implicit solver reaches it: one key costs about 32 minutes differential and 12 minutes linear, at about 0.87 GB. So this is a sample, not a census. 43 keys are drawn by key_series' rule, at least 3 per stratum of t = tz(p) and otherwise 30 keys in proportion, with seed 3431. Each is solved for W(1..16) on both axes, and 16 = ⌊3n/4⌋. The run took 6 h 17 min at seven solves in parallel on an aarch64 SBC. The gate is `SecurityProofsCode/v2_series_n22.py`. It reads the pinned file, so its verdicts cannot flake.

### 11.62.1 The sample and Fekete

The nine strata hold all 2^22 keys except key_series' 1536 affine-delta keys, and the pinned rows are exactly the seeded draw. W is superadditive and c(r) ≤ 0 at every round of every key, on both axes. That is §11.60.1's theorem, checked at a width where it had not been looked at. The control fires on W(r) + 1 at 40 of the 43 keys.

### 11.62.2 The class one step on

| n | 10 | 13 | 16 | 19 | 22 |
|---|---|---|---|---|---|
| E[μ], differential | 1.569 | 1.866 | 2.272 | 2.492 | 2.757 ± 0.038 |
| y\*, differential | 0.917 | 1.091 | 1.329 | 1.457 | 1.613 |
| below the bar, differential | 70.9% | 46.5% | 16.2% | 8.3% | 2.3% |
| E[μ], linear | 0.735 | 0.891 | 1.114 | 1.235 | 1.430 ± 0.025 |
| y\*, linear | 0.850 | 1.030 | 1.288 | 1.428 | 1.653 |
| below the bar, linear | 83.7% | 58.7% | 18.8% | 11.7% | 2.3% |

y\* uses §11.60.4's λ, pooled over n = 14–20.

- **E[μ] keeps rising**, by 5.1 standard errors differential and 6.1 linear from n = 19, and y\* rises with it.
- **The share holds at a fifth width.** λ(22) is 0.172 differential and 0.161 linear, within 0.015 of the pooled 0.165 and 0.172. The two axes move in opposite directions, by +2.0 and −2.8 standard errors. Both are under half the break-even λ at n = 22, 0.387 and 0.400.
- **E[μ] at n = 22 is 1.61× and 1.65× the share-held bar** of 1.71 and 0.865.
- **The keys below the bar fall to 2.3%** on each axis. Every sampled key below the bar has tz(p) ≥ 6, which means a window of 16 bits or less. In this sample the failures that remain are §11.61's short windows. §11.63.1 corrects that reading: a larger sample has a failing key whose window is 18 bits.

The gate prints the class increments of E[μ] and does not score them. They are +0.30, +0.41, +0.22, +0.27 differential and +0.16, +0.22, +0.12, +0.20 linear. §11.60.4's levelling reading took the 16 → 19 step's ratio, 0.54, and levelled y\* at 1.61 and 1.59. n = 22 alone reaches that, and its step is larger than the one before. The increments alternate instead of shrinking, so four steps show no level.

### 11.62.3 What it changes

**Established:** at n = 22, over a 43-key stratified sample, E[μ] still rises and λ still sits near 0.17. The deployed criterion's margin with the share held reads about 1.6× on both axes, up from about 1.45× at n = 19.

**Caveats:** 43 keys is a thin sample. The 2.3% below the bar is three keys, and the strata t ≥ 2 hold 3–5 keys each. The SEs above are the stratified ones and are honest for E[μ] and λ, but not for the tail share. This is a measurement at n = 22, not a bound at n = 256.

**Open (TODO #343, #257):** whether λ stays near 0.17 and E[μ] keeps rising past n = 22. The next width of the class is n = 25. If memory scales with 2^n, as it has so far, a solve there needs about 7 GB, so this 16 GB host could run only two at a time. That cost has not been measured.

**Unchanged:** every rating.

## 11.63 The tail at n = 22, and the arc the window misses — TODO #343, eleventh pass

§11.62's tail was thin. The strata t ≥ 2 held 3–5 keys each, and the share below the bar was three keys. This pass draws 33 more keys in a second seeded draw that does not overlap the first, bringing every stratum from t = 2 to t = 8 up to 8 keys. The union of two disjoint simple random samples of a stratum is itself one, so the stratified estimators carry over. The run took 4 h 04 min at seven solves in parallel. The gate is `SecurityProofsCode/v2_tail_n22.py`. It reads the two pinned files and counts five widths exhaustively, so its verdicts cannot flake.

### 11.63.1 The tail at n = 22

> **Correction (§11.78, v12.0.4).** The 0.8% below is the plain stratified error, which gives a stratum with no failure no variance. With each stratum's variance at its Jeffreys-smoothed share it is 3.3%, and 156 keys put the share at 3.1% ± 1.1%. The differential fall from n = 19 is then 1.7 standard errors, not 2.6, and a key with an arc of 19 bits fails, so §11.63.3's short arc is the strongest predictor of a weak key, not the whole class.

| 76 keys at n = 22 | differential | linear |
|---|---|---|
| E[μ] (43 keys: 2.757, 1.430) | 2.754 ± 0.030 | 1.429 ± 0.022 |
| λ (43 keys: 0.172, 0.161) | 0.172 ± 0.003 | 0.162 ± 0.003 |
| below the bar | 1.9% ± 0.8% | 1.9% ± 0.8% |
| below the bar at n = 19 | 8.3% ± 2.4% | 11.7% ± 2.8% |

- **The top-up leaves E[μ] and λ in place**, within one of §11.62's standard errors.
- **The share below the bar falls from n = 19**, by 2.6 standard errors differential and 3.4 linear. It now has a standard error, but it still rests on six keys.
- **Correction to §11.62.2.** One of the failing keys has t = 4, which is a window n − tz(p) of 18 bits. Its p is `0000000000100010010000`, with ten leading zeros as well as four trailing zeros, so the nonzero bits of its round constant fit in an 8-bit arc.
- **§11.61's fixed-window slope** with the 48 n = 22 keys of windows 15–20 added is +0.016 ± 0.008 differential and +0.012 ± 0.004 linear per bit. That is still 10 standard errors below random keys'.

### 11.63.2 The arc, not n − tz(p)

The nonzero bits of δ lie in a cyclic arc of length n minus δ's longest cyclic run of zeros. tz(p) is only one of those zero runs, so the window n − tz(p) bounds the arc from above. Over all 1319 pinned random keys, n = 10–22:

- **Within a width, the arc explains the margin far better than the window does.** R² is 0.62 and 0.63 for the arc, against 0.37 and 0.38 for the window. The control, with the arcs shuffled among the keys of each width, gives 0.001.
- **Long arcs rarely fail.** From n = 19 on, keys with an arc over 12 bits fall below the bar 3 times out of 237 on each axis, against 15 and 20 out of 268 for a window over 12 bits. Most of §11.61's long-window failures are short arcs.

### 11.63.3 What it changes

Counted exhaustively at n = 16, 17, 19, 20 and 22, the short-arc class (arc ≤ 12) is 2.25–3.63 times the short-window class (w ≤ 12), with no trend in n. The gate prints and does not score the reading at n = 256: at that ratio the class would weigh about 2^-121, against 2^-123 for w ≤ 12. That is an extrapolation, not a count.

**Established:** the weak class of v2 keys is the keys whose round constant's nonzero bits fit in a short cyclic arc. n − tz(p) is an upper bound on that arc, so §11.59–§11.61 read the class through a coarse proxy. The class stays negligible at n = 256.

**Corrected:** §11.59's suggested screen on tz(p) ≥ n − 12 misses most of the class. A screen should test the arc. None ships.

**Caveats:** §11.63.2's counts are unweighted, because the sample is stratified on t and not on the arc.

**Unchanged:** every rating.

## 11.64 The arc curve — TODO #343, twelfth pass

§11.63 found that the cyclic arc of δ, not the window n − tz(p), sets a key's margin. It left the arc curve open, because every pinned sample was stratified on t and not on the arc. This pass draws by the arc. For arcs 4, 8, 12 and 16 and every width n = 10–22 not divisible by 3, it draws 6 keys uniformly from the keys with exactly that arc, with distinct round constants. That is 162 keys in 27 cells, with μ and W(⌊3n/4⌋) solved on both axes. Widths divisible by 3 are left out because M is not invertible there and μ is 0 on every key; the gate checks this at n = 12. The gate is `SecurityProofsCode/v2_arc_curve.py`, and it reads the pinned file.

### 11.64.1 At a fixed arc, μ falls with the width

| differential μ | n = 10 | 11 | 13 | 14 | 16 | 17 | 19 | 20 | 22 |
|---|---|---|---|---|---|---|---|---|---|
| arc 4 | 0.81 | 1.15 | 0.90 | 1.00 | 0.84 | 0.95 | 0.68 | 0.95 | 0.80 |
| arc 8 | 1.90 | 2.03 | 1.71 | 1.66 | 1.59 | 1.77 | 1.48 | 1.50 | 1.33 |
| arc 12 | | | | 2.15 | 2.36 | 2.27 | 2.25 | 2.26 | 2.00 |
| arc 16 | | | | | | | 2.80 | 2.76 | 2.71 |

- **The fixed-arc slope is negative.** With one intercept per arc it is −0.030 ± 0.007 per bit differential and −0.013 ± 0.003 linear, at 4.4 and 4.0 standard errors. Random keys gain +0.107 and +0.061 per bit, so their growth with n is the arc growing with n, which more than offsets the fall.
- **It is not a residue-class mix.** At arc 8 it falls in both classes, n ≡ 1 and n ≡ 2 (mod 3).
- **It replicates** on the 1368 earlier pinned keys with an arc of at most 12, random and constructed: −0.025 ± 0.003 and −0.007 ± 0.001 per bit.
- At arc 8, differential μ falls 30% from n = 10 to n = 22, and no levelling is visible.

**This withdraws §11.61.3's reading** that a key at n = 256 is no weaker than a key with the same window measured at width w. That reading rested on a positive fixed-window slope, and a fixed window mixes arcs.

### 11.64.2 At a fixed width, μ rises with the arc

At every width the cell means rise from arc 4 to 8 to 12 to 16, on both axes. Every arc-4 key fails the deployed criterion at every width, and no arc-16 key does. The share failing is 43 and 46 of 54 at arc 8, and 6 of 36 at arc 12.

### 11.64.3 Where typical keys sit

| n | 13 | 14 | 16 | 17 | 19 | 20 |
|---|---|---|---|---|---|---|
| mean n − arc | 3.99 | 4.13 | 4.28 | 4.35 | 4.47 | 4.54 |
| P(n − arc ≤ 3) | 0.50 | 0.48 | 0.45 | 0.43 | 0.40 | 0.38 |

Counted over every key, a random key's arc falls a few bits short of n, and the gap grows the way the longest zero run of a random string does, about 0.9 bits per doubling of n. The gate prints and does not score the reading at n = 256, which is about 8 bits.

**Established:** μ is set by the arc, and at a fixed arc it falls slowly with the width over n = 10–22. Random keys gain with width only because their arc grows with it.

**For typical keys:** they sit near the diagonal, with an arc close to n, so §11.64.1's fall reaches them only through a gap of a few bits that grows like log n. Their n = 256 question is still the width question; §11.65 reads it at a fixed gap.

**For short-arc keys:** they get weaker as the width grows at a fixed arc, so at n = 256 they are weaker than the same arc measured here. They are already the class that fails, and it weighs about 2^-121 (§11.63.3, extrapolated).

**Caveats:** six keys per cell; arc 16 is measured only at n = 19, 20 and 22. The fall is a slope measured over n = 10–22, not a law.

**Unchanged:** every rating.

## 11.65 The gap curve — TODO #343, thirteenth pass

§11.64 found that at a fixed arc μ falls with the width, and that a typical key's arc sits a few bits short of n. It left open the question that matters for those keys: μ at a fixed gap n − arc as n grows, and whether the cost of a gap bit stays bounded. This pass needs no solves. It reads the gap off every pinned random key: the 1243 keys of the transient series at n = 10–20 and the 76 keys at n = 22 (§11.62, §11.63), 1319 in all. The 162 arc-drawn keys of §11.64 serve as an independent replicate. The gate is `SecurityProofsCode/v2_gap_curve.py`.

### 11.65.1 At a fixed gap, μ rises with the width

| differential μ | n = 10 | 11 | 13 | 14 | 16 | 17 | 19 | 20 | 22 |
|---|---|---|---|---|---|---|---|---|---|
| gap 2 | 1.94 | 2.10 | 2.18 | 2.45 | 2.49 | 2.60 | 2.79 | 2.69 | 2.99 |
| gap 3 | 1.73 | 1.81 | 2.12 | 2.36 | 2.45 | 2.63 | 2.75 | 2.83 | 2.95 |
| gap 4 | 1.38 | 1.78 | 1.89 | 2.08 | 2.44 | 2.53 | 2.71 | 2.70 | 2.84 |
| gap 6 | 0.94 | 1.30 | 1.51 | 1.66 | 2.12 | 2.26 | 2.20 | 2.34 | 2.63 |

- **The fixed-gap slope is the random-key slope.** With one intercept per gap, over the 770 keys with a gap of at most 4, it is +0.111 ± 0.003 per bit differential and +0.065 ± 0.002 linear. Random keys gain +0.107 and +0.061. So E[μ]'s growth with n is growth at a fixed gap, and none of it is carried by the gap moving.
- **It is not the stratification.** With one intercept per (gap, t) cell it is +0.125 and +0.069. On the t = 0 stratum alone it is +0.102 and +0.061, above 15 standard errors on both axes.
- **It replicates** on the independent arc-drawn keys with a gap of at most 10: +0.135 ± 0.008 and +0.069 ± 0.004.

This and §11.64.1 read one surface along two lines. At a fixed gap the arc grows one-for-one with n, and a bit of arc is worth more than the fixed-arc fall takes away.

### 11.65.2 The cost of a gap bit falls with the width

At each width the gate fits the slope of μ on the gap over gaps 2–10. Gaps 0 and 1 are rare, with at most 13 keys per width, and are not monotone.

| n | 10 | 11 | 13 | 14 | 16 | 17 | 19 | 20 | 22 |
|---|---|---|---|---|---|---|---|---|---|
| differential, per gap bit | −0.22 | −0.20 | −0.20 | −0.21 | −0.14 | −0.15 | −0.16 | −0.12 | −0.11 |
| as a share of mean μ | 15% | 12% | 11% | 11% | 7% | 6% | 7% | 5% | 4% |
| linear, per gap bit | −0.10 | −0.09 | −0.09 | −0.11 | −0.07 | −0.08 | −0.09 | −0.07 | −0.07 |

- **A gap bit always costs.** Every slope is below −5 standard errors.
- **The cost shrinks with the width.** Differential, it is −0.21 per bit at n = 10–11 and −0.11 at n = 20–22 (8.3 SE apart); linear, −0.094 and −0.072 (3.5 SE). As a share of the width's mean μ it falls by more than half on both axes, from about 13% to about 5%.
- The gate prints and does not score one reading: at n = 22, moving a key from gap 4 to the roughly 8 bits that §11.64.3 extrapolates for n = 256 costs about 0.45 of a mean μ of 2.56 differential.

**Established:** over n = 10–22, typical keys gain with width at a fixed gap at the full random-key rate. §11.64's fall at a fixed arc is the cost of a gap bit, and that cost is bounded and shrinking. §11.66.2 finds it flat from n = 20 to n = 23, so the shrinking is measured to n = 20.

**For typical keys:** this is the most direct reading of the n = 256 question these widths allow, and every part of it says the width helps. Their gap grows like log n (§11.64.3) while the cost of each gap bit falls.

**Caveats:** keys are stratified on t, not on the gap, so cell means are unweighted. The mean μ in the share row is the sample's, not E[μ]. Every trend is measured over n = 10–22, not proved, and nothing says how it continues.

**Unchanged:** every rating.

## 11.66 The gap at n = 23 — TODO #343, fourteenth pass

§11.65 measured μ at a fixed gap n − arc only to n = 22. This pass solves the next width not divisible by 3. At n = 23, for gaps 2, 4, 6 and 8, it draws 6 keys uniformly from the keys with exactly that gap, with distinct round constants. That is 24 keys, with μ and W(⌊3n/4⌋) solved on both axes. The run took 11 h 43 min at four solves in parallel, between 32 min and 5 h 23 min per key, with up to 2.2 GB per solve. The gate is `SecurityProofsCode/v2_gap_n23.py`, and it reads the pinned file.

### 11.66.1 The fixed-gap rise continues one class step

| differential μ | n = 19 | 20 | 22 | 23 |
|---|---|---|---|---|
| gap 2 | 2.79 | 2.69 | 2.99 | 3.00 ± 0.04 |
| gap 4 | 2.71 | 2.70 | 2.84 | 2.85 ± 0.06 |
| gap 6 | 2.20 | 2.34 | 2.63 | 2.73 ± 0.12 |
| gap 8 | 1.94 | 2.06 | 2.71 | 2.42 ± 0.10 |

- **From n = 20 to n = 23, within one residue class mod 3, μ rises at a fixed gap.** With one intercept per gap it is +0.097 ± 0.022 per bit differential and +0.061 ± 0.013 linear, at 4.4 and 4.8 standard errors.
- **That is in line with the n = 10–22 slope** over the same gaps, +0.122 and +0.068: within 1.2 standard errors on both axes.
- The gate prints and does not score the single step from n = 22 to 23. It is flat within its error, −0.007 ± 0.065 and +0.011 ± 0.043 per bit. It is one bit, it crosses residue classes, and the n = 22 cells at gaps 2 and 8 hold only 3 keys each, so it resolves nothing.

### 11.66.2 A gap bit still costs, and less than at small widths

At n = 23 the slope of μ on the gap is −0.093 ± 0.019 differential and −0.070 ± 0.013 linear, at 4.9 and 5.6 standard errors below zero. At n = 10–11, over the same gaps, it was −0.228 and −0.107, so the cost is 6.2 and 2.7 standard errors smaller. As a share of the sample's mean μ it is 3.4% and 4.9% per bit.

The gate prints and does not score how the cost compares at the widest widths. It did not shrink further from n = 22 (−0.090 and −0.069), and on the linear axis it has been flat since n = 20 (−0.072).

### 11.66.3 The margin

23 of the 24 keys clear the deployed criterion on both axes. The one that does not is a gap-8 key, below the bar on both axes (y = 0.97 and 0.83). The sample is drawn by gap, not by key, so that is not a population share.

**Established:** at n = 23, one residue-class step past n = 20, μ at a fixed gap still rises at the rate n = 10–22 measured, and a gap bit still costs less than it did at n = 10–11.

**Not established:** whether the cost of a gap bit keeps shrinking. From n = 20 to 23 it is flat within its error, so §11.65.2's shrinking is measured over n = 10–20, and past that a bounded cost is all these widths show.

**Caveats:** six keys per gap at one width. E[μ] at n = 23 is not estimated, because the sample covers four gaps, not the gap distribution.

**Unchanged:** every rating.

## 11.67 The series at n = 23 — TODO #343, fifteenth and sixteenth passes

§11.62 measured E[μ] and the discount's share λ over a key sample at n = 22, and §11.66's n = 23 keys are drawn by gap, so they estimate neither. Since TODO #344 an n = 23 solve fits in about 1.5 GB. These passes draw a key sample at n = 23 by key_series' rule scaled down, max(2, ⌈15 × stratum share⌉) per stratum, over the nine strata of t = tz(p). There are two replicates of 25 keys each: the first with seed 3431, the second with its own seed, skipping keys already drawn. Pooled, that is 50 keys. Each key is solved for W(1..17) = W(⌊3n/4⌋) on both axes. Each replicate took about 12 h at six solves in parallel, between 1.2 and 7.8 h per key. The gate is `SecurityProofsCode/v2_series_n23.py`, and it reads the pinned file.

### 11.67.1 Fekete at a new width

W is superadditive and c(r) ≤ 0 at every round of every key, on both axes (6800 pairs each). The control fires: adding 1 to W(r) breaks superadditivity at 46 of 50 keys.

### 11.67.2 The class n ≡ 2 (mod 3) one step on

| | n = 11 | 14 | 17 | 20 | 23 |
|---|---|---|---|---|---|
| E[μ] differential | 1.681 | 2.052 | 2.431 | 2.592 | 2.813 ± 0.030 |
| E[μ] linear | 0.784 | 0.998 | 1.199 | 1.329 | 1.482 ± 0.024 |
| below the bar, differential | 53.2% | 32.9% | 13.3% | 3.8% | 1.7% |
| below the bar, linear | 69.9% | 34.6% | 17.1% | 5.2% | 2.6% |

- **E[μ] rises from n = 20 to 23**, by 4.9 standard errors on both axes. The margin y* rises with it, to 1.645 and 1.713.
- **The share holds at a sixth width.** λ(23) is 0.171 differential and 0.158 linear. Both are within 0.015 of §11.60's pooled 0.165 and 0.172, at +2.2 and −3.7 standard errors, with opposite signs as at n = 22. Both are under half the break-even share, 0.395 and 0.413.
- **E[μ] is 1.65× and 1.71× the share-held bar** of 1.710 and 0.865.
- **The share of keys below the bar falls**, from 3.8% and 5.2% at n = 20 to 1.7% and 2.6%. *(§11.80: with 450 n = 20 keys and 150 n = 23 keys, 6.4% → 1.6% and 7.7% → 3.1%, 3.1 and 2.5 Jeffreys standard errors.)* Every sampled key below it has tz(p) ≥ 6, a window of 17 bits or less: the failures left are §11.61's short windows.
- The gate prints and does not score the class increments of E[μ]: +0.37, +0.38, +0.16, +0.22 differential and +0.21, +0.20, +0.13, +0.15 linear. The last step is larger than the one before, as in n = 22's class, so no level can be read off them. E[μ] per bit from n = 22 to 23 is +0.056 and +0.052.
- **The linear share is shrinking, not noisy.** The second replicate left λ(23) on the linear axis where the first put it, 0.158, now 3.7 standard errors below the pooled value. With λ(22) = 0.161, the linear discount looks to shrink with the width, which is the favourable direction.

**Established:** at n = 23 E[μ] still rises, λ stays near 0.17, and the fail share falls, on both axes. *(§11.78: the fail shares' plain errors leave out the large strata; with Jeffreys errors the fall from n = 19 is 1.4 and 1.9 standard errors; §11.79, with 450 n = 19 and 150 n = 23 keys: 4.0 and 3.7, established, and one n = 23 key below the bar has tz(p) = 1.)* Both residue classes the samples reach, n = 22 and n = 23, now say the same.

**Not established:** whether E[μ] levels. Two classes with alternating increments do not show a limit.

**Caveats:** the strata t ≥ 2 hold four keys each, and the fail shares rest on three and four keys. The linear λ sits 0.014 from the pooled value, inside the 0.015 tolerance by 0.001. If the drift continues, the gate's "share holds" check will fail in the favourable direction, and should then be restated rather than loosened. This is a measurement at n = 23, not a bound at n = 256.

**Unchanged:** every rating.

**TODO #343 is closed (v9.5.65).** Its two methodology errors are corrected and re-measured on key samples through n = 23, with this section as the last pass. The questions marked "Open (TODO #343)" in §11.54–§11.67 that are still unanswered — whether E[μ] levels, the gap-bit cost past n = 20, and larger samples at n = 22 — are now tracked under TODO #257, with n = 25's measured cost (17–26 h per key).

---

## 11.68 The v2 and v3 rating review — TODO #345

TODO #248 (§11.29, `v2_family_rating_review.py`) kept HSKE-NL-A2 and `twk` demo-only. It replaced their rationale, since the absent PRP/SPRP reduction is not the standard the rest of SECURITY.md uses, and it named what would earn the promotion: the linear axis measured at realistic width, landing where the trend pointed. TODO #343 (§11.54–§11.67) then corrected two methodology errors in that measurement and re-measured both axes over real keys to n = 23. This section is the review #248 asked for. It covers four rows, not two. HSKE-NL-A3 and `twk --v3` were demo-only for exactly A2's stated reasons, on evidence at least as strong, so promoting v2 alone would have left SECURITY.md recommending a demo-only variant over a production-track one. The gate is `SecurityProofsCode/v2_v3_rating_review.py`. It reads pinned records only, and it also holds SECURITY.md and spec/ to its verdict.

### 11.68.1 The standard

The six rows #248 named are still production-track, and none rests on a reduction: HSKE-NL-A1, HFSCX-256 / -DS, HKEX-RNL, HPKS-WOTS, HPKS-XMSS and ZKP-RNL. Each rests on a named conjecture, cryptanalysis at its criterion, and no known attack. HSKE-NL-A1 meets that bar with NL-FSCX v1's linear axis measured at n ≤ 10 over 64 rounds, and with its own criterion not yet derived. The gate fails if any of the six stops being production-track, since the consistency argument would then be gone.

### 11.68.2 The evidence

| | v2 (A2, `twk`) | v3 (A3, `twk --v3`) |
|---|---|---|
| differential | measured: key average 2.813 ± 0.030 at n = 23, 1.65× the share-held bar 1.710, 36 SE above it | **proven**: round-level floor 4 − log₂5 = 1.6781 against a bar of 1.6, at every width (1.049×) |
| linear | measured: key average 1.482 ± 0.024 at n = 23, 1.71× the bar 0.865, 26 SE above it | measured: every key clears 0.8; least 1.47× at n = 10 (all 1024 keys), 2.01× and 1.77× at n = 14 and 17 (sampled); median 2.08× at n = 17 |
| trend | rose from n = 20 by 4.9 SE on both axes | least and median rose from n = 10 to 17 on the comparable partitions |
| keys below the bar | 1.7% / 2.6%, all short-window | none measured |
| proven against | none per round: a probability-1 one-round differential for every key | a ceiling of 1.77× on the worst key's linear margin (§11.53.3) |

The gate reads v2's figures from `v2_series_n23.json` through `v2_series_n23.py`'s own estimator, and v3's from `nl_fscx_v3_linear_width.py`'s record. It constructs v2's probability-1 differential against the shipped round at n = 16: the input difference M⁻¹(2ⁿ⁻¹) leaves one round as 2ⁿ⁻¹ in 200 of 200 trials. The control is a random difference, which passes linearly in 3 of 200.

### 11.68.3 The conjectures

- **v2:** the key-averaged per-round trail cost at n = 256 stays at or above 1.71 differential and 0.865 linear. That allows a fall to 61% and 58% of its n = 23 value.
- **v3:** the per-round linear trail slope at n = 256 stays at or above 0.8 for every key outside a negligible class. The differential axis needs no conjecture.

Neither is a bound. What erodes the v2 margin is carried, not argued away. n = 23 to 256 is an 11× extrapolation. The discount share is a reading of eight widths, and its linear check passes by 0.001 in the favourable direction. Each class step adds less than the one before, so a level or a later turn-down is not excluded. Trails are not hulls (§11.44). The figures are key averages, and the short-arc class, about 2⁻¹²³ of keys at n = 256, stays weak at any width.

### 11.68.4 Verdict

**HSKE-NL-A2, `twk`, HSKE-NL-A3 and `twk --v3` move to Production-track (conjectured), together.** #248 withheld the promotion because the binding axis had one small-width measurement and an unresolved width trend. It is now measured exactly, over keys, on both axes, to n = 23, with the errors that flattered it corrected, and the margin rose at every width. On the linear axis A2 is better covered than HSKE-NL-A1. v3's evidence is at least as strong as v2's on both axes, so its rows move too.

**Unchanged:** the usage constraints. Both versions are deterministic, so embed a nonce or prefer HSKE-NL-A1 when messages share a key. v2 keeps its affine screen and leaves the short-arc class documented rather than screened, because a new refusal would make an existing `--algo` accept less. v3 has no key check. No wire format, key or ciphertext changes. HSKE-NL-A3 stays the variant to prefer when security is critical. It is better-founded, not proven: its round-level linear floor is 0.19 against 0.8.

**Out of scope:** HPKE-NL and HPKE-NL3, which are demo-only for Pohlig–Hellman, a reason no NL-FSCX result reaches. HSKE-Duplex and HSKE-Duplex-V3 stay research, since a sponge needs a different argument. FPE and FPE-V3 stay broken as named.

**What would undo it:** a v2 measurement past n = 23 below the bar, the linear share failing in the unfavourable direction, a v3 key below 0.8 outside a negligible class, or any attack. TODO #257 carries the measurements.

---

## 11.69 NL-FSCX v1 in its two n/4-round modes — TODO #346

§11.30.1's trail criterion was derived for a block cipher at 3n/4 rounds, and it does not transfer unexamined to the two constructions that run NL-FSCX v1 for n/4 rounds. HSKE-NL-A1 is a counter-mode PRF, and HFSCX-256 is a Davies–Meyer compression function. This section derives each mode's bar and holds v1 to it. The result is adverse. The gate is `SecurityProofsCode/v1_mode_criterion.py`: pure Python, seeded, about 10 s.

### 11.69.1 The two bars

The round is F_B(A) = M(A ⊕ B) ⊕ ROL(A + B, n/4). It is iterated with B held constant and no round constant. A difference β in B therefore enters every round, and a characteristic is a path over the state difference α with β held fixed.

- **HFSCX-256**, h′ = E_m(h) ⊕ h. A collision of the compression function needs Δ(E) = Δ(h). The attacker chooses the message and works offline, so the bar is the birthday bound: weight at least n/2 = 128 over the 64 rounds, or 2 bits per round.
- **HSKE-NL-A1**, ks = F_base^(n/4)(seed(base)) with base = K ⊕ nonce. A differential distinguisher needs about 2^w pairs with a fixed nonce difference, so the bar is the data handed out per key. At the full codebook that is n = 256, the bar HSKE-NL-A2 is held to, or 4 bits per round. Under a stated limit of D blocks per key it is log₂ D.

### 11.69.2 The trail model fails for v1

The usual model treats each round's B as fresh. In v1 the same B enters every round. For a fixed B the one-round transition probabilities are exact: a carry automaton matches brute force on 40 of 40 pairs (B, β) at n = 8. Two rounds already break the model. Of 29 pairs with a finite-weight two-round trail to a zero difference, 9 have no real two-round collision at all. So v1 is measured by exact probabilities on the real cipher, and the trail model is used only to find candidates.

Small widths mislead in a second way. At n = 8–11 the rotation n/4 is 2, which lines up with M's three-bit spread. That gives a 1-bit-per-round iterate, α = ¬3 under β = ¬1, which does not exist at n = 256. The key-averaged trail runs at n = 7–11 read exactly that artifact.

### 11.69.3 A width-independent iterative characteristic

Take β = 2^(n−2) + 1 and α = M(2^(n−1)) = 2^(n−1) + 2^(n−2) + 1. Then α ⊕ β = 2^(n−1), so the linear part returns α. If the addition's output difference is 0, the rotation never sees a difference and the round maps α back to α.

- **One round:** the addition (α, β → 0) holds with probability **exactly 1/4 for each of 256 random B** at n = 256, by the carry automaton. Averaged over random A and B on the shipped round it measures 2^−2.00.
- **Exhaustive at n = 16:** over all 2^16 states, rounds 1 and 2 hold for exactly 1/4 and 1/16, for every B tried.
- **The real cipher at n = 256, B fixed:** the characteristic holds r rounds with probability 4^−r to r = 9, using a model pinned to `nl_fscx_v1`. The gate checks r = 1..6 within 5 standard errors.
- **Control:** flipping one more bit of β (β ⊕ 2) stops it iterating, 0 of 20 000.

Nothing in it depends on n or on the rotation, so v1's per-round differential cost is **at most 2 bits at every width**. v2's margin came from its per-round cost growing with the width (§11.67). v1's cannot grow past 2.

### 11.69.4 What it caps

| mode | bar over 64 rounds | the characteristic | margin |
|---|---|---|---|
| HFSCX-256, semi-free-start (Δh = α, Δm = β) | 128 | 128 | **1.00×, a ceiling** |
| HFSCX-256, collision of the hash (Δh = 0) | 128 | 128 + entry + exit; none of weight ≤ 22 within 3 rounds | unknown, at most 1.0× in the core |
| HSKE-NL-A1, full codebook | 256 | 128 + entry from the nonce difference ROL(β, n/8) | below 1 unless entry costs over 128 |
| HSKE-NL-A1, 2^64 blocks per key | 64 | 128 in the core alone | 2× |

The semi-free-start characteristic is exactly the birthday bound. Every other path α → α only adds probability, so the true margin is at most 1.00×. That is a certificational result: the compression function is distinguishable from an ideal one at the birthday level. It is not a collision of the hash. A hash collision needs a zero chaining difference, and no entry into or exit from the core of key-averaged weight ≤ 22 within 3 rounds exists at n = 256. Longer entries were not searched.

### 11.69.5 Verdict

**HFSCX-256 / -DS, HPKS-WOTS and HPKS-XMSS move to demo-only.** A proven ceiling equal to the bar is not cryptanalysis at the criterion with room to spare, the bar #345 applied, and no measurement can raise it. WOTS and XMSS are this hash's security, so they move with it.

The hash's KDF, MAC and random-oracle uses under a secret or fresh input are not reached, because the finding needs a chaining difference the attacker sets. Those uses are HKEX-RNL's session key, ZKP-RNL's Fiat–Shamir challenge, and the `--aead` and `.hkx` tags. Their rows keep their ratings and record what they rest on.

**HSKE-NL-A1 stays production-track only under a per-key data limit of 2^64 blocks**, with the conjecture named in its row: no differential or linear distinguisher on the 64-round keystream generator has probability, or squared correlation, above 2^−64.

**Not done:** v1's linear axis in these modes, and a full search for a cheaper characteristic. The 2-bit core is the least the bounded searches saw, not a proven least. **The fix** is TODO #347: more rounds, the hash on the v3 round, or breaking the core directly. Each is a wire-format break and a MAJOR version.

---

## 11.70 The floor under v1's cores — TODO #347, first pass

§11.69 found an iterative differential at exactly 1/4 per round and left three questions before a fix could be chosen. Is anything cheaper? What does v1's linear axis cost? What does a real hash collision cost? This section answers all three at n = 256, the deployed width, in the trail-weight model. The gate is `SecurityProofsCode/v1_mode_floor.py`: pure Python and deterministic. It searches the class "every round costs ≤ 4 bits", which takes about 15 minutes, or ≤ 3 bits under `--quick` in about 5. Every instrument is pinned by brute force first: the LM weight, the least-weight DP and the γ enumerator at n = 8, and Wallén's linear weight at n = 4.

The model is not the cipher for v1 (§11.69.2), so every bound here is a bound on trail weights. The cheapest characteristics are checked exactly on the real round.

### 11.70.1 Two lemmas

Write S for the positions i ≤ n − 2 where α, β and γ are not all equal, so |S| is the round's weight. Write tr(β) for the positions where β changes value; bit 0 counts if β₀ = 1. Write δ = α ⊕ β and u = γ ⊕ β. Both vanish outside S ∪ {n − 1}.

- **Lemma 1 (transitions).** Lipmaa–Moriai validity says that where α, β and γ agree at bit i − 1, α_i ⊕ β_i ⊕ γ_i = β_(i−1). So β can change value only at a position in S or just above one: **tr(β) ⊆ S ∪ (S + 1)**. A round therefore costs at least ⌈|tr(β)|/2⌉. It costs ≤ 1 only if tr(β) lies inside one pair {s, s + 1}. The 1 020 betas with that property form B1. Under every other β, **every round costs ≥ 2**.
- **Lemma 2 (consecutive rounds).** α_(r+1) = M(δ_r) ⊕ ROL(β ⊕ u_r, n/4), so β ⊕ ROL(β, n/4) = M(δ_r) ⊕ ROL(u_r, n/4) ⊕ δ_(r+1). Counting bits gives **4 w_r + w_(r+1) + 5 ≥ wt(β ⊕ ROL(β, n/4))**. When that weight is ≥ 16, a 64-round characteristic costs at least 139.

Both lemmas are checked on sampled characteristics at n = 8 and n = 256. Together they leave a **residual of 538 betas**: 510 single bits and 24 short runs at the top, each counted with and without the MSB, plus 0, the MSB, ¬MSB and ¬0.

### 11.70.2 Nothing cheaper than 2 bits per round

Both lemmas also make a round's structure enumerable. A round is a covering of β ⊕ ROL(β, n/4) by sparse terms. The lowest uncovered bit must come from a round-r position next to it, from one n/4 below it, or from the next round's δ, so branching on those finds every solution. So the graph of "every round costs ≤ D" is built exactly for each residual β.

| question | result |
|---|---|
| a cycle averaging below 2 bits per round, D = 4 | **none**, for all 538 betas |
| least 64-round characteristic in the class | **128**, under β = 2^255 + 2^253 |
| that characteristic, exact | probability **exactly 1/4 per round for every B** (carry automaton, 64 keys); 4^−r on the shipped round to r = 5 |

The new characteristic is a second core of the same family. If α ⊕ β = 2^j, the linear part returns M(2^j), and α = M(2^j) iterates with γ = 0. The addition then costs one bit for each of j − 1, j and j + 1 that is not the MSB, and it is valid only if j ≠ 0. That is 3 bits in general. It is 2 at j = n − 1, which is §11.69's core, and at j = n − 2, which is this one. Outside the residual, Lemma 1 or Lemma 2 gives the floor directly.

### 11.70.3 HFSCX-256: a real collision

A one-block collision needs Δh = 0 at both ends of the 64 rounds.

- **Outside B1** every round costs ≥ 2, so a collision at exactly 128 needs every round to cost exactly 2. Its first round starts at α = 0, where δ = β, so β can have at most two bits below the MSB. All **64 768** such betas were searched. None has an all-2-bit walk 0 → 0, so the floor there is **≥ 129**.
- **B1 outside the residual** costs ≥ 139 by Lemma 2.
- **The residual** has no collision characteristic at all in its class.
- **Control:** the same walk finder recovers §11.69's 128-bit semi-free-start α → α.

So a real collision costs at least 129 in the model. That is one bit above the birthday bar, which is not a margin, and the row stays demo-only.

### 11.70.4 HSKE-NL-A1: entry from the nonce

The seed difference is ROL(β, n/8). Outside the residual the floor is 2 bits per round from any start, which is 128 over 64 rounds and 2× the 2^64-block bar. That is now a bound in the model rather than the least a search saw. In the residual's class no 64-round characteristic starts from the nonce difference at all.

### 11.70.5 The linear axis

Correlation matrices compose for any maps, so a linear trail's correlation is the product of its rounds' Wallén correlations. Only the hull sum is unknown.

- **Lemma L1.** Wallén's carry mask z forces the addition's output mask λ and input mask μ into Z ∪ (Z + 1) ∪ {0}, where Z = supp z. So wt(λ_r), wt(μ_r) ≤ 2 w_r + 1, and λ_r ⊕ μ_r ⊆ Z_r.
- **Consecutive rounds.** The A-mask entering round r is M(ROL(λ_r, n/4)) ⊕ μ_r and equals ROL(λ_(r−1), n/4). So T(λ_r) = ROL(λ_(r−1), n/4) ⊕ (λ_r ⊕ μ_r), with T = M ∘ ROL^(n/4) + I.
- **T's branch number is 5.** Its kernel is {0, 0x55…, 0xaa…, ¬0}, of weight ≥ 128. Weight ≤ 2 inputs give 5, and weight 3 gives 7. T commutes with rotation, so the checks fix bit 0.
- **So 3 w_r + 2 w_(r−1) ≥ 3.** A round costs 0 only after one costing ≥ 2, and two zero-cost rounds never touch. **Every R-round linear trail weighs ≥ R − 1**: 63 over 64 rounds, a squared correlation ≤ 2^−126.

The least found from single-bit masks is 3 bits over 2 rounds and 6 over 3, so the floor is not tight.

### 11.70.6 What it means for the fix

In the model, v1's floor is 2 bits per round. It is proven outside the residual and exhaustive inside it for rounds of ≤ 4 bits, and the two cores meet it exactly. So the round count is the lever, and it can be sized:

| rounds | differential floor | collision bar 128 | HSKE-NL-A1 full codebook 256 |
|---|---|---|---|
| 64 (today) | 128 | 1.00× | 0.50× |
| 128 | 256 | 2.00× | 1.00× |
| 192 (3n/4) | 384 | 3.00× | 1.50× |

Linear trails cost ≥ R − 1 at R rounds. Moving the hash onto the v3 round would replace this argument with §11.52's. A round constant that breaks the cores would need this argument redone.

**Not done:** the exact probability, since the model is not the cipher for v1; the linear hull; and rounds above 4 bits inside the residual. **Ratings:** none move. HFSCX-256 stays demo-only at a collision floor of 129. HSKE-NL-A1's 2^64-block conjecture now rests on a bound in the model rather than on a search.

---

## 11.71 Breaking the cores — TODO #347, second pass

§11.70 left three fixes. More rounds is sized by its table, and the v3 round by §11.52's floor of 1.678 bits per round. The third fix, "breaking the core directly, with a round-dependent B or a nonzero constant in the addition", had no number. This section measures it at n = 256 in the trail-weight model. The gate is `SecurityProofsCode/v1_core_break.py`: pure Python and deterministic. It reuses §11.70's edge finder, generalised to a key difference that changes from β_r to β_(r+1). That finder is checked against the fixed-β one, and under a fixed key its layered walk recovers both 128-bit cores.

The two cores are β = 2^254 + 1 with α = M(2^255), and β = 2^255 + 2^253 with α = M(2^254). Both have α ⊕ β = 2^j and an addition output difference of 0.

### 11.71.1 Round constants are transparent

A constant cannot touch either core, wherever it goes:

- **B ⊕ RC_r** keeps the key difference β. Each core holds with probability exactly 1/4 for every B, so it does for every B ⊕ RC_r too.
- **A ⊕ RC_r** keeps the state difference α, and the 1/4 is taken over a uniform A.
- **A + B + c_r** inside the addition: the core's event is A + B = A′ + B′, and adding c_r to both sides leaves the same event.

On the real round, with fresh random constants in each of the three places, both cores hold r rounds at 4^−r for r = 1 to 5. The linear bound of §11.70.5 is untouched as well. A trail's masks are on A, the B-side mask only fixes a key-dependent sign, and a constant only flips signs. **Round constants are ruled out.**

### 11.71.2 A rotating key schedule

Let round r use B_r = ROL(B, r·s). The key difference becomes β_r = ROL(β, r·s), so neither fixed-β core iterates. Once the key has rotated by 3, the round maps neither core's α back to itself: the transition is LM-impossible and has probability exactly 0 for every B (carry automaton). On the shipped round with s = 3, core 2 holds round 0 at 1/4 and never holds round 1.

The core family can follow the rotation: α_r = M(2^(j_r − s)), β_r = α_r ⊕ 2^(j_r), with j_r = j_0 + r·s and γ = 0, maps round r onto round r + 1. But LM validity at bit j_r needs bit j_r − 1 inside α_r's three-bit block {j_r − s − 1, j_r − s, j_r − s + 1}. So the family exists only for s ∈ {0, 1, 2}, as checked for every s and every j:

| s | rotating family | cost per round |
|---|---|---|
| 0 (today) | valid for j ≠ 0 | 3, or 2 at j = n − 2, n − 1 |
| 1 | valid for j ≠ 0 | 3, or 2 at j = 1, n − 1; **190** over 64 rounds |
| 2 | valid for j ≠ 0 | 3 or 4 |
| 3 to 255 | **invalid at every j** | — |

### 11.71.3 What the rotating schedule leaves

Under s = 3 the class search "every round costs ≤ 3 bits" ran over a structured family at every rotation: runs of 1 to 4 bits, their complements, and two bits at every distance. That is 135 betas per rotation. **None** has a 64-round characteristic in the class, and every one leaves it by round 2. Under a fixed key, the same walk finds both 128-bit cores.

That is a sampled family, not a floor. Lemma 1 holds round by round, so the **proven floor stays 2 bits per round**, 128 over 64 rounds. A higher floor needs §11.70's residual argument redone for the rotating schedule. Lemma 2's covered term becomes β ⊕ ROL(β, s − n/4), so s = n/4 makes it vacuous and is to be avoided.

### 11.71.4 What it means for the fix

| fix | proven floor at 64 rounds | status |
|---|---|---|
| more rounds, 192 (3n/4) | 384, 3.0× the collision bar | sized by §11.70.6 |
| the v3 round | 1.678 bits per round (§11.52) | sized |
| round constants | 128, the cores survive exactly | **ruled out** |
| rotating B, s ≥ 3 | 128 (Lemma 1) | cores broken; nothing above the floor proven |

A rotating schedule can be added to more rounds without losing anything, but it does not replace them. **More rounds remain the only fix sized by a proof in the v1 round.** Every option is a wire-format break and a MAJOR version.

**Not done:** Lemma 2 and the residual search for the rotating schedule, any exact multi-round probability, and the choice itself. **Ratings:** none move.

---

## 11.72 v1's modes at 3n/4 rounds — TODO #347, closed (v10.0.0)

§11.70 proved v1's floor of 2 bits per round in the trail-weight model and sized the fix by round count. §11.71 showed that round constants cannot break the cores and that a rotating key adds no proven margin. v10.0.0 takes the sized fix. The HFSCX-256 compression function, HSKE-NL-A1's keystream and MAC key, and the WOTS chain step now run NL-FSCX v1 for **3n/4 = 192 rounds** instead of n/4 = 64, through one named constant, `V1_MODE_STEPS`, in all four ports. The gate is `SecurityProofsCode/v1_mode_rounds.py`.

### 11.72.1 What ships

The gate reads each port's source and finds the constant and its use at the three sites, 24 sites in all, with no compression function left at 64 rounds. It then recomputes the shipped Python functions by hand at 192 rounds: `hfscx_256` on three messages, `hske_nla1_encrypt`'s keystream and `_wots_h`. Each is also compared with the same computation at 64 rounds, a control that must differ. Every KAT, PEM vector and replay row was regenerated. Four stream labels in `KAT/generate_kat.py` were re-chosen, because their streams come from HFSCX-256. Two that had only a comment behind them are now asserted.

### 11.72.2 The floors at 192 rounds

| quantity | 64 rounds (before) | 192 rounds |
|---|---|---|
| differential floor, β outside B1 (Lemma 1) | 128 | **384** |
| B1 outside the residual (Lemma 2) | ≥ 139 | ≥ 422 |
| residual, least in the class "every round ≤ 4" | 128 (β = 2^255 + 2^253) | **384**, same β |
| §11.69's core (β = 2^254 + 1), α → α | 128 | 384 |
| one-block collision in the residual's class | none | none |
| entry from A1's nonce difference in the class | none | none |
| linear trail, every R rounds ≥ R − 1 | 63 (2^−126) | **191 (2^−382)** |

Lemma 1 holds round by round and Lemma 2 for each pair of rounds, so neither depends on the round count. The class search over the 538 residual betas is re-run at 192 rounds.

### 11.72.3 The ratings

| mode | bar | floor in the model | margin |
|---|---|---|---|
| HFSCX-256, collision and semi-free-start | 128 | 384 | **3.0×** |
| HSKE-NL-A1, full codebook | 256 | 384 | **1.5×** |

**HFSCX-256 / -DS, HPKS-WOTS and HPKS-XMSS return to production-track (conjectured).** That is the standard the other production-track rows meet: a named conjecture, cryptanalysis at the criterion with room to spare, and no known attack. **HSKE-NL-A1's 2^64-block per-key data limit is lifted.**

The 32-bit assembly and Arduino demo targets kept n/4 in this release. They carry no rating and share no wire format with the four ports; TODO #349 moved them to 3n/4 (§11.74).

**Cost:** about 3× on everything that hashes or runs A1. **Wire format:** MAJOR, MIGRATING.md section 24.

**Not done:** the exact probability, since the model is not the cipher for v1 (§11.69.2); the linear hull; and rounds above 4 bits inside the residual.

## 11.73 v1's remaining sites — TODO #348, first pass (v10.0.1)

> **Closed by §11.76 (v12.0.0).** The two owed sites below no longer call v1. The planned round raise was dropped, because in both sites the attacker chooses v1's B (§11.75).

§11.72 raised three of NL-FSCX v1's modes to 3n/4 rounds. Every other v1 call kept n/4 = 64 rounds, and the ratchet kept one. At 64 rounds Lemma 1's floor of 2 bits per round is 128, which is the collision bar with no margin. §11.69 called that inadequate for HFSCX-256. This pass asks each remaining site the same question. The gate is `SecurityProofsCode/v1_remaining_sites.py`.

### 11.73.1 The census

The gate parses every `nl_fscx_revolve_v1` call in the shipped code: the library, the suite demos, the four CLIs, the Java port, the KAT generator and consumers, and `docs/examples`. That is 102 calls in 23 files. Python is read with `ast`; the C-family files have their comments and strings blanked first. Each call is recorded with its enclosing function and its step argument, and the record is held to a table in both directions. A new call, a vanished call or a changed step count fails the gate. Each row names the site it serves, and every n/4 site must take an n/4 expression. Two controls are shown to fire: a call injected into a copy of `herradura.h`, and a changed step count.

### 11.73.2 The sites

| site | rounds | bar | who sets a difference | verdict |
|---|---|---|---|---|
| Schnorr challenge e = v1(R, msg) — HPKS-NL, HPKS-T | n/4 | 128 per signing query | the forger, through msg | **owed** |
| Stern chain hash — commitments, Fiat–Shamir and ring challenges, the HPKE-Stern-F key | n/4 | 128 binding / collision | the prover and the message | **owed** |
| HDRBG state walk | n/4 | one-way state walk | nobody: secret state, fixed B | adequate |
| QC-MDPC PRF | n/4 | PRF whose outputs are never published | nobody: fresh secret seed | adequate |
| Stern matrix rows | n/4 | uniform rows, behind an HFSCX-256 finalizer | nobody: public seed and row index | adequate |
| RNL KDFs — HPAKE's, and the suite-level session KDF in the KAT and examples | n/4 | KDF of a secret | nobody: K is the ring secret | adequate |
| ratchet | 1 | one-way-ness (Theorem 16) | nobody | n/a |

A trail bound is a bar only where someone can choose the pair of inputs. The four adequate sites run over a secret or a public value that no party can difference. HDRBG's outputs and the matrix rows also pass through HFSCX-256 at 3n/4. The QC-MDPC PRF's counter differences enter as A1's nonce did; §11.70 bounds that entry at 128 outside the residual and finds none inside its class. The attack that bound prices also needs outputs, and nobody sees the PRF's. The ratchet's single round is a one-way-ness question, and this pass makes no claim on it.

### 11.73.3 The owed sites, at 64 rounds in the model

**Schnorr challenge.** A forger fixes m and m ⊕ β in advance, asks for a signature on m, and wins if e collides under the signer's fresh R. That is ΔA = 0, ΔB = β → 0, the shape §11.70 measured for the HFSCX-256 one-block collision. Outside the residual it costs at least 129, and in the residual's class there is none. The bar is 128, so the margin is one bit.

**Stern chain hash**, h ← v1(h ⊕ v, ROL(v, n/8), n/4). The first item that differs enters with Δh = 0, so ΔA = ROR(β, n/8) and ΔB = β. Lemma 1 holds for that item's 64 rounds whatever the later items do, so outside B1 the floor is 128. The gate searches the 538 residual betas in the class "every round ≤ 4" and finds no 64-round characteristic that leaves this entry. The control is the second core: the same search finds its 128-bit α → α. The bar is 128, so there is no margin.

### 11.73.4 What it means

Both owed sites are in the condition §11.69 called inadequate for HFSCX-256: a floor at the bar. **Neither moves a rating.** Every protocol they serve is already Demo-only or Research for an independent reason. HPKS-NL and HPKS-T fall to Pohlig–Hellman over GF(2^256)\*, at about 2^36.5. Stern-F and its ring, KEM and credential uses sit at N = 256, about 24–38 bits (TODO #382). The raise is owed so that no v1 hash in the suite sits at its own bar. It would be MAJOR, because every HPKS-NL, HPKS-T and Stern-F signature, ring signature and credential changes, and it is TODO #348's second pass.

**Not done:** the raise; the exact probability (§11.69.2); and the linear hull.

## 11.74 The 32-bit targets at 3n/4 — TODO #349, closed (v10.0.2)

The ARM Thumb-2, NASM i386 and Arduino suites run at `KEYBITS = 32`, so n/4 is 8 rounds and 3n/4 is 24. They share no wire format with the four ports and carry no rating. Until this release, though, they still showed the round count the four ports gave up in v10.0.0, with nothing to explain the difference.

### 11.74.1 What moves

The rule is the four ports' rule: a 32-bit construction moves to 3n/4 exactly when its four-port counterpart is now at 3n/4. Each of the five files with such a construction defines `V1_MODE_STEPS = 24`. Two constructions use it:

| construction | four-port counterpart | where |
|---|---|---|
| `hfscx_32`, both Davies–Meyer blocks | HFSCX-256 | ARM and NASM suites and test harnesses; Arduino suite |
| the HSKE-NL-A1 demo's keystream | HSKE-NL-A1 | the three suites |

Everything else stays at n/4 with the four ports' §11.73 sites: the Stern hashes and the Arduino harness's ZKBoo commit and PRG stand-ins (which say they use the Stern reduction), the HPKS-NL challenge, the RNL KDF, and the FPE, tweak and accumulator derivations, which are separate constructions on these targets. `SecurityProofsCode/v1_mode_rounds.py` §1 now checks the five files. It requires the constant, both `hfscx_32` blocks and the A1 keystream, and it rejects a literal 8 left inside `hfscx_32`. A control shows the check fires on an `hfscx_32` block put back at 8 rounds.

### 11.74.2 A defect found on the way

Running the ARM suite showed `- ZKP-RNL verify FAILED`, and the unmodified build printed the same. The signer gave up after all 200 attempts, while the NASM build verifies the same proof. The cause is in the ARM `rnl_poly_mul` and `rnl_ntt` reductions modulo q = 65537:

    sub     r0, r0, r1
    it      mi
    addmi   r0, r0, #RNL_Q

Under `.syntax unified` a plain `sub` assembles to `sub.w`, which sets no flags, as the disassembly confirms. So the `addmi` read stale flags, and each reduction was left unnormalised. Inside the NTT those values fed the next products, and the product c·s came out wrong: c has four entries of ±1 and s is small, so c·s should be small, yet the dumped coefficients were spread across [0, 2q). Every z = y + c·s then broke the bound |z| ≤ 4092. HKEX-RNL's demo and test did not notice: both parties run the same multiply, and they still agree.

The fix is `subs` at all twelve sites, six in the suite and six in the test harness. `scripts/build_arm.sh` now refuses a flagless arithmetic instruction directly before an `it` unless the line is marked `FLAGS-OK`. Run on the unmodified source, the check fires. ZKP-RNL now verifies on ARM.

That the failure went unseen for so long is a second defect, and it is filed as TODO #350. TODO #234's `[FAIL]` gate covers the 32-bit test harnesses only. The suite demos print `- … FAILED` with no marker, and CI runs only the harnesses (`scripts/run_arm.sh tests`). No demo failure on these targets can fail a build.

**Not done:** gating the suite demos (TODO #350). The Arduino suite's `hfscx_32` change compiles but has not been executed. Under simavr the suite demo never gets past HKEX-RNL, in this build or in the unmodified one, and its test harness has no `hfscx_32`.

*Resolved in v10.0.3 (TODO #350).* The three suite demos are now `[FAIL]`-gated and run in CI. The Arduino stall was a stack overflow: the demo's string literals took 3.4 KB of the ATmega2560's 8 KB of SRAM, leaving about 360 bytes of stack. With the strings in flash, every Arduino `hfscx_32` caller now runs, and every pass is clean.

## 11.75 HFSCX-256's compression moves to Matyas–Meyer–Oseas — TODO #351, closed (v11.0.0)

§11.72 raised HFSCX-256's compression function to 192 rounds and rated the hash production-track (conjectured) on the trail-weight model's floor of 384. That rating was wrong from v10.0.0 to v10.0.4. The compression had a free collision that the model, which prices differences, cannot see. v11.0.0 changes the compression from Davies–Meyer to Matyas–Meyer–Oseas. The gate is `SecurityProofsCode/hfscx_mmo_compression.py`.

### 11.75.1 The affine B values

The round is F_B(A) = M(A ⊕ B) ⊕ ROL(A + B, n/4), iterated on A with B fixed. The addition is the round's only non-linearity, and A + B is GF(2)-affine in A exactly when B has no set bit below n − 2. That gives four values: W = {0, 2^(n−2), 2^(n−1), 3·2^(n−2)}. Each carry is then a product with a constant, except the top carry, which falls off the word. The gate checks this exhaustively at n = 8, 10 and 12.

For B = 0 or B = 2^(n−1) the linear part is L = M ⊕ ROL^(n/4), the polynomial 1 + X + X^(n−1) + X^(n/4) in GF(2)[X]/(X^n + 1). Since X^n + 1 = (X + 1)^n, the ring is local, and L = (X + 1)^2·u for a unit u. **L is nilpotent:** rank L^k = n − 2k, and L^(n/2) = 0. The gate computes the ranks at n = 32 and n = 256. So v1(A, B, s) does not depend on A once s ≥ n/2; for B = 0 it is identically 0. TODO #159 had found the rank n/2 at n/4 rounds, where the Davies–Meyer feed-forward still made the zero-block compression a bijection (SecurityProofs-7.md §11.19.1). The other two values in W, and B = 1, do not collapse.

### 11.75.2 The collision

Davies–Meyer, C_DM(s, m) = F_m^r(s) ⊕ s, makes the **message block** v1's B. At r = 192 > n/2, a zero block gives C_DM(s, 0) = 0 ⊕ s = s, the identity, so

    H(b ‖ 0^32) = H(0^32 ‖ b)   for every 32-byte b.

These are two different messages of the same length, so the padding and the length block do not separate them. This is a free collision, reproduced on v10.0.4 and on a transcription in the gate. The block 2^255 likewise makes C_DM(s, 2^255) equal to s ⊕ a constant. **Control:** at r = 64, before v10.0.0, the collision is absent.

### 11.75.3 The fix

Matyas–Meyer–Oseas, C(s, m) = F_s^192(m) ⊕ m: the **chaining value** is B, the block is A, and the block is fed forward. The bare hash starts at the IV and the keyed form at key ⊕ IV, and neither IV is in W. From any other chaining value, W is reached only by solving F_s(m) ⊕ m = w for one of four targets, a preimage of about 2^254 work. The keyed form has four weak keys out of 2^256 (key = IV gives C(0, m) = m). No shipped caller lets anyone choose an HFSCX key: HMAC puts its key in a block, and the AEAD and `.hkx` MAC keys are v1 outputs under a secret. HFSCX-32 on the 32-bit targets moves the same way.

### 11.75.4 The new shape, in the trail-weight model

A one-block collision under one chaining value is now ΔB = 0, with ΔA = Δm, and needs v1's output difference to equal Δm, so the feed-forward cancels it. A path that reaches the zero difference stays there and cannot end on Δm. So the characteristic runs 192 rounds over nonzero differences under β = 0. β = 0 lies in §11.70's residual, where Lemmas 1–2 give nothing, so the gate measures it with `v1_mode_floor.py`'s complete class edges:

| D (class: every round ≤ D bits) | class edges | longest walk avoiding 0 |
|---|---|---|
| 3 | 31 | 2 |
| 4 | 242 | 2 |
| 5 | 2 795 | 2 |
| 6 | 27 598 | 2 |

A round costing at most D needs an input with at most D low bits. So in a run of m cheap rounds the first m − 1 form a walk of class edges, and m ≤ 3. Every 4 consecutive rounds therefore include one costing at least D + 1, and 192 rounds cost at least (D + 1)·48: **336 at D = 6**, 2.6× the 128-bit bar (288 under `--quick`). The cheap rounds are not credited. A differing chaining value is β ≠ 0, which §11.72 bounds at 384 outside the residual whichever input carries the message. **Control:** the same instrument finds #347's 128-bit core over 64 rounds at β = 2^255 + 2^253.

### 11.75.5 What it means

| quantity | v10.0.0–v10.0.4 (DM) | v11.0.0 (MMO) |
|---|---|---|
| zero-block collision | **free** | none: B is the chaining value |
| affine B reachable by the message | 4 blocks | a 2^254 preimage |
| one-block shape, trail-model floor | β = Δm ≠ 0: 384 | β = 0: **336** |
| differing chaining values | β = Δs: 384 | β = Δs: 384 |

**The rating stays production-track (conjectured)**, now for the MMO construction, which has no known attack. The lesson for the model is the one TODO #168 learned for v2: a trail bound says nothing about inputs that switch the carries off, and every v1 site must be asked who chooses B. Of the four ports' other 3n/4 sites, A1's keystream and MAC key put B behind the secret key, and the WOTS chain step's B is a secret or a chain output. TODO #348's owed sites let the attacker choose B, so its second pass needs a construction in which nobody does, not just more rounds.

**Fixed on the way:** C harness test [19] reported through `puts()` with a bare `FAIL`. The gate wraps `printf` and looks for `[FAIL]`, so the test's HFSCX-256 vectors could never fail a run, and it exited 0 on the stale vectors here. It now uses `printf` and `[FAIL]`, and a corrupted-vector control exits 1.

**Cost:** none; MMO runs the same 192 rounds. **Wire format:** MAJOR, MIGRATING.md section 25.

**Not done:** the exact probability (§11.69.2), the linear hull, and rounds above 6 bits in the β = 0 class.

## 11.76 The Schnorr challenge and the Stern hash leave NL-FSCX v1 — TODO #348, closed (v12.0.0)

§11.73 found two v1 sites owed at the 128 bar: the HPKS-NL / HPKS-T Schnorr challenge e = v1(R, msg, n/4), and the Stern-F chain hash h ← v1(h ⊕ v, ROL(v, n/8), n/4). Its plan was to raise both to 3n/4. §11.75 showed that this would have made both worse. v12.0.0 moves them onto HFSCX-256-DS instead. The gate is `SecurityProofsCode/v1_remaining_sites.py` §7.

### 11.76.1 Why the raise was dropped

In both sites the attacker chooses v1's B: the message in the challenge, the item in the chain. For B ∈ {0, 2^(n−1)} the round is affine with a nilpotent linear part, so v1 forgets A after n/2 rounds (§11.75.1). At 3n/4 rounds:

- **The challenge** v1(R, msg, 192) takes one value for every R when msg = 0 or msg = 2^255. Anyone could sign those messages: pick s, set R = g^s · C^e for the constant e.
- **The chain**, after a zero item, is in a state that does not depend on any earlier item. A commitment to (x, 0) would open to every x.

The gate reproduces both as **controls** against transcriptions of the retired shapes: two random R give one challenge, and two first items give one chain state. Even at n/4, L^(n/4) has a 2^(n/2) kernel, which leaves about n/4 bits of binding for a zero item. That is below §11.73's 128 bar, independently of the trail model.

### 11.76.2 The constructions

Both sites now hash with HFSCX-256-DS, whose compression since §11.75 puts the chaining value in v1's B and the input in A, with a feed-forward:

| site | 11.x | 12.0.0 |
|---|---|---|
| Schnorr challenge | v1(R, msg, n/4) | HFSCX-256-DS(0x30, R ‖ msg), high n bits |
| Stern chain hash | v1 chain, item as B, then HFSCX-256 | HFSCX-256-DS(0x31, ds ‖ item_0 ‖ … ‖ item_(k−1)) |

The Fiat–Shamir and ring challenges were the same chain with ds = 0, so they go through the one function. Tags 0x30 and 0x31 extend `hfscx_256_ds`'s namespace, where 0x01–0x03, 0x05, 0x06, 0x10–0x12, 0x20 and 0x21 are taken.

The 32-bit targets use HFSCX-32's step word by word:
- absorb(s, w) = v1(w, s, 24) ⊕ w, starting from the IV;
- a tag word first: 0x30000000 for the challenge, 0x31000000 | ds for the Stern hash;
- then the items, then the existing LB final block.

hfscx_32(x) is the one-word case.

### 11.76.3 What the gate checks

- **No remaining v1 site lets a party choose its B.** In each of the eight remaining sites, B is a chaining value, a secret, a public seed its owner chose, or a fixed constant. The fixed constants (HDRBG's and the ratchet's domains) are outside W.
- **The shipped functions are the spec.** The challenge equals a hand-built HFSCX-256(0x30 ‖ R ‖ msg) at n = 32, 64, 128 and 256, and the Stern hash equals HFSCX-256(0x31 ‖ ds ‖ items). Both depend on R and on every earlier item at the inputs where the retired shapes did not.
- **All four ports use the tags,** and all six 32-bit files use the HFSCX-32 form with no v1 chain left.
- **The census holds in both directions.** It now has 58 calls, down from 102.

### 11.76.4 What it means

The attacker's input reaches v1 only as A, and reaching an affine B from a chaining value is a 2^254-work preimage (§11.75.3). Both sites inherit HFSCX-256's analysis: the one-block shape is β = 0 at ≥ 336 and differing chaining values are at ≥ 384, both in the trail model (§11.75.4).

**No rating moves.** HPKS-NL and HPKS-T fall to Pohlig–Hellman over GF(2^256)* at about 2^36.5. Stern-F and its ring, KEM and credential uses sit at N = 256, about 24–38 bits (TODO #382). The change makes no hash in the suite rest on an input the attacker controls.

**Cost:** one HFSCX-256 call per challenge or Stern hash, at 192 rounds per 32-byte block. A Stern signature's Fiat–Shamir hash costs about three times what it did. **Wire format:** MAJOR, MIGRATING.md section 26. Keys do not change.

**Not done:** the exact probability and the linear hull of the remaining n/4 sites (§11.73).

---

## 11.77 Who sets NL-FSCX v2's and v3's B — TODO #352, closed (v12.0.2)

§11.75 and §11.76 came from one question the trail model cannot ask: an input fixed at a degenerate value is not a trail, so a trail-weight floor says nothing about it. `v1_remaining_sites.py` answers it for every v1 call. This section asks it of v2 and v3, which back four production-track rows (HSKE-NL-A2, `twk`, HSKE-NL-A3, `twk --v3`; §11.68). The gate is `SecurityProofsCode/v2_v3_b_setter.py`.

v2's two degenerate classes are both classes of B, through δ(B) = ROL(P, n/4) with P = B · ⌊(B+1)/2⌋ mod 2^n. The **affine class**, δ ∈ {0, 2^(n−1)}, is refused by `nl_v2_key_is_valid`. The **zero-weight-trail class**, tz(δ) ≥ 4 (§11.28.3), is accepted on purpose, because "a random key loses at most 3 rounds with probability 1/16" (§11.28.4). That argument is about a random key, so the question at each site is whether B is one.

### 11.77.1 The sites

The census covers 120 calls in 16 files (the files `v1_remaining_sites.py` covers), keyed by enclosing function and B argument and held in both directions, plus the 32-bit suites' call counts:

| site | calls | who sets B | screen | answered in |
|---|---|---|---|---|
| HSKE-NL-A2 | 14 | the key holder (the key itself) | affine class refused at enc and dec, all four CLIs | random key |
| HSKE-NL-A3 | 8 | the key holder | none, by design | §11.77.5 |
| HPKE-NL | 19 | **the sender**, through R (decrypt: B = R^a) | encrypt redraws r past the affine class; decrypt refuses it | §11.77.4 |
| HPKE-NL3 | 8 | the sender, through R | none, by design | §11.77.5 |
| FPE / `twk` | 16 | HFSCX-256-DS(len ‖ key ‖ tweak); the attacker picks the tweak | affine class rehashed away | §11.77.3 |
| FPE-V3 / `twk --v3` | 16 | the same, tags 0x22/0x23 | none, by design | §11.77.3, §11.77.5 |
| duplex, -V3 | 8 | HFSCX-256(DS ‖ key ‖ nonce); the nonce is public | none (research row; the affine class is about 2^−129) | §11.77.3 |

The rest are round internals (v3 = χ ∘ v2, revolve = rounds), pinned KAT vectors and one SelfTest control. The screens are checked in the source of all four ports, and a control removes one from a copy of `herradura.h` to show the check fires. The 32-bit suites are fixed-width demos whose B is a preshared key, a DH key or `hfscx_32` of key and tweak.

### 11.77.2 The tz tail, corrected

§11.28.4 took Pr[tz(δ) ≥ k] to be 2^−k. That holds to k = n/4 and no further. The low n/4 bits of δ are P's top n/4 bits, which behave as uniform. Above that, tz(δ) ≥ k also needs P's low k − n/4 bits zero, and those are structured. For even B = 2m, P = 2m², whose 2-adic valuation is 1 + 2·v2(m), so the zero bits come in pairs. The tail halves its slope past k = 64.

A case-split model (branch and valuation, each case's bits forced or uniform) agrees with exhaustive enumeration over all keys to within 0.049, 0.029 and 0.014 bits at n = 16, 20 and 24, and the error shrinks with width. At n = 256, for the keys the check accepts, with the exact free-round counts of §11.28.3 and §11.30.5 computed for every k:

| tz(δ) ≥ k | 4 | 16 | 64 | 128 | 190 | 253 | 254 |
|---|---|---|---|---|---|---|---|
| accepted density | 2^−4 | 2^−16 | 2^−64 | **2^−97** | **2^−128** | **2^−160** | 2^−256 |
| free rounds, differential | 3 | 9 | 33 | 65 | 96 | 127 | 192 |
| free rounds, linear | 3 | 9 | 33 | 65 | 96 | 127 | 192 |

A witness: **B = 2^95** has δ = 2^253, tz 253, 127 free rounds of 192, and passes `nl_v2_key_is_valid`; B = 2^96 has δ = 2^255 and is refused. §11.28.4's "losing all 192 requires tz = 254, one key in 2^254" stands as written, since the model puts tz = 254 at about 2^−256. But 127 free rounds come at about 2^−160, not at the 2^−253 the 2^−k reading gives. For a single random key this changes nothing. Where an attacker can try many B, it does.

### 11.77.3 Question 2: many tweaks

`twk` and FPE derive B = HFSCX-256-DS(len ‖ key ‖ tweak), and in the STPRP model the attacker chooses the tweak. Without the key they cannot compute B, so they cannot pick a cheap tweak. They can query many, though, and the best of 2^T has the tz whose accepted density is about 2^−T. The gate gives the attacker one extra bit. Exploiting that tweak needs data on every tweak queried, so at least

C(T) = T + s · (192 − g(k(T)))

bits, where g is the free-round count and s is the conjectured per-round cost: 1.71 differential, and 2 × 0.865 linear, since linear data is twice the weight. The comparison is the generic multi-target cost max(T, 256 − T): 2^T online instances leave a 2^(256−T) offline search for one of their keys.

| T | 0 | 64 | 79 | 96 | 128 | 160 | 255 |
|---|---|---|---|---|---|---|---|
| C(T), differential | 326.6 | 335.9 | 325.2 | 313.2 | 292.2 | 271.1 | 255.0 |
| C(T), linear | 330.4 | 339.1 | 328.1 | 315.7 | 294.1 | 272.4 | 255.0 |
| generic | 256 | 192 | 177 | 160 | 128 | 160 | 255 |

Up to T = 64 spreading gains under one bit, because each tweak bit buys half a free round, worth s/2 < 1. Past T = 64 each tweak bit buys about a whole round, so from T = 79 the differential C(T) is below the single-key figure. **§11.28.4's "a random key loses at most 3 rounds" is therefore not the many-tweak floor.** But on both axes C(T) stays at or above the generic cost for every T, meeting it only near T = 255, where both are exhaustion. It also stays above 256 across `twk`'s whole 96-bit tweak space (sector 64 bits, block index 32), with a minimum of 313. FPE's ctx and the duplex's nonce are unbounded, so for them the generic comparison is the one that applies, and it holds. A control at a bar of 1.0 fails the tweak-space check.

### 11.77.4 Question 1: HPKE-NL's decrypt-side refusal

The decryptor computes B = R^a from an R the sender chose, and all four CLIs refuse the affine class with an error, while the encryptor redraws r so that an honest R never triggers the refusal. Could the refusal be an oracle on a? A sender who picks R of small order d confines R^a to d values. The gate enumerates every element of each prime-order subgroup of GF(2^256)* of order 3, 5, 17, 257, 641, 65537 and 274177, and none lies in the affine class. So the refusal never fires on a small-order R. Outside a small subgroup it fires with probability about 2^−129 per query. Steering B into the zero-weight class needs the same small subgroup, where the key is already down to d candidates: the Pohlig–Hellman exposure behind HPKE-NL's demo-only rating. No change.

### 11.77.5 Question 3: v3 — already answered

#352's entry asked whether v3's χ removes the zero-weight class, on the reading that §11.34.4 covered only the affine one. **That reading was wrong.** §11.34.4(b) treats the zero-weight class explicitly: v3's worst one-round probability over it is 5/16, the floor every key sits on, so the class does not exist for v3. The gate holds that answer in place rather than re-deriving it. `nl_fscx_v3_weak_keys.py` is still a findings gate and still asserts the 5/16. χ on 5- and 7-bit rows is a bijection with no probability-1 differential and no correlation-1 mask, and v2 is a bijection in A, so no B can make a v3 round free.

### 11.77.6 What it means

**No rating moves, and no code changes.** Every v2/v3 B is set by the key holder, by a hash of the key, by the sender of an HPKE-NL ciphertext, or by a pinned vector. The two non-holder routes are answered: the HPKE-NL refusal is no oracle, and spreading over tweaks never beats the generic multi-target cost. The one correction is to §11.28.4: the tz tail is 2^−k only to k = 64, and the single-key "3 rounds at 1/16" is not what a many-tweak attacker faces.

**Caveats.** The bound is in the trail-weight model: a free-round prefix plus the conjectured per-round cost of §11.68, so it is no stronger than that conjecture, and it is not a bound on hulls. The density is a model, checked exactly only at n ≤ 24. The data count assumes a cheap tweak cannot be recognised without paying for its trail, which holds because tz(δ) is a function of the secret B.

## 11.78 The share of keys below the bar at n = 22, with an honest error — TODO #257, twelfth pass (v12.0.4)

§11.63 put the share of n = 22 keys below the deployed criterion at 1.9% ± 0.8% over 76 keys, and read it as falling from n = 19 by 2.6 standard errors differential and 3.4 linear. That error is the plain stratified one. A stratum with no failure in its sample adds no variance to it, however few keys it holds. Strata t = 0–3 hold 84% of the keys and had no failure in 36, so the 0.8% measured only the tail strata. The gate is `SecurityProofsCode/v2_fail_n22.py`. It reads three pinned files, so its verdicts cannot flake.

### 11.78.1 The draw

Each stratum's variance is put at its Jeffreys-smoothed share, (f + ½)/(k + 1), which is never zero. On the 76 keys that error is 3.3%, not 0.8%. This pass draws 80 more keys, Neyman-allocated to minimise that error, as a third seeded sample that does not overlap the first two. Most go to the large strata:

| stratum t | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | ≥ 8 |
|---|---|---|---|---|---|---|---|---|---|
| keys before | 8 | 12 | 8 | 8 | 8 | 8 | 8 | 8 | 8 |
| new keys | 28 | 33 | 1 | 14 | 0 | 2 | 0 | 0 | 2 |
| below the bar, of all | 0/36 | **1/45** | 0/9 | 0/22 | 1/8 | 0/10 | 1/8 | 1/8 | 5/10 |

The union of disjoint simple random samples of a stratum is itself one, so the stratified estimators carry over. The run took 14 h 50 min at seven solves in parallel, with a median of 59 min per key and a slowest of 231. c(r) ≤ 0 holds on every round of every new key, on both axes.

### 11.78.2 The share at n = 22

| n = 22 | 76 keys (§11.63) | 156 keys |
|---|---|---|
| below the bar, both axes | 1.9% | **3.1%** |
| plain SE | 0.8% | 1.1% |
| Jeffreys SE | 3.3% | 1.5% |

- **The share is 3.1% ± 1.1%** on both axes, 1.1 of its standard errors above §11.63's 1.9%. The old point was not far off; the old error was the understatement. A control clears the one t = 1 failure and the share falls by exactly that stratum's weight per key, 0.83%.
- **Correction to §11.63.3.** A key in t = 1, the largest stratum, fails on both axes with an arc of 19 of 22 bits: B = 802195, 0.30 below the differential bar and 0.50 below the linear one. The arc still predicts, since arcs of 12 bits or less fail 6 times in 13 and longer ones 3 times in 143. But a short arc is the strongest predictor of a weak key, not the whole weak class.
- The closest key to clear sits 0.004 above the differential bar. It is printed, not scored.

### 11.78.3 The fall from n = 19, re-read

| fall from n = 19 | differential | linear |
|---|---|---|
| §11.63: 76 keys, plain SE | 2.6 SE | 3.4 SE |
| 76 keys, Jeffreys SE | 1.5 SE | 2.2 SE |
| **156 keys, Jeffreys SE** | **1.7 SE** | **2.5 SE** |
| n = 23 (§11.67), Jeffreys SE | 1.4 SE | 1.9 SE |

- **Correction to §11.63.1.** On the differential axis the fall from 8.3% to 3.1% is 1.7 standard errors, so it is not established at 2. The linear fall, from 11.7% to 3.1%, survives at 2.5. A control holds §11.63's own reading, which clears 2 on both axes, so the change comes from the error, not the gate.
> **Corrected in §11.79.3 (v12.0.6).** With 450 n = 19 keys the differential fall from n = 19 to 22 is 2.7 standard errors, so it is established; the 1.7 above came from n = 19's 113 keys. With 150 n = 23 keys the fall from n = 19 to 23 is 4.0 and 3.7.

- **§11.67's n = 23 shares have the same understatement.** Their plain errors are 0.95% and 0.83%, against Jeffreys errors of 3.76% and 3.74%, and their fall from n = 19 is 1.4 and 1.9 standard errors. These are printed, not re-measured.

### 11.78.4 E[μ] and λ

E[μ] is 2.726 ± 0.023 differential and 1.413 ± 0.015 linear, less than one of §11.63's standard errors below its 76-key value, and 1.59× and 1.63× SECURITY.md's conjectured bars of 1.71 and 0.865. λ stays within §11.62's 0.015 of the pooled value, at +0.007 and −0.007. The linear λ moved up by 1.1 of §11.63's standard errors, toward the pooled value.

### 11.78.5 What it changes

**Established:** at n = 22 the share of keys below the bar is about 3%, with an error of about 1–1.5%. A short arc predicts failure but does not define it: one long-arc key fails.

**Corrected:** "the share falls from n = 19" holds on the linear axis and is not established on the differential one. The fail shares at n = 22 and n = 23 carried errors that left out the large strata.

**Unchanged:** every rating. The conjecture behind the four production-track rows (§11.68.3) is on the key-averaged E[μ], which moved by less than one standard error and stays near 1.6× its bar. The share below the bar is evidence about the trend, not the conjecture.

**Caveats:** the Jeffreys prior is one choice of smoothing, conservative where a stratum truly has no failure; the gate prints it beside the plain error, not in place of it. n = 23's fail share would need a similar draw to firm it up (done in §11.79). This is a measurement at n = 22, not a bound at n = 256.

## 11.79 The fall of the fail share from n = 19 to n = 23, with honest errors at both ends — TODO #257, thirteenth pass (v12.0.6)

§11.78 re-read the fall of the share of keys below the deployed criterion with Jeffreys-smoothed strata and found it not established on the differential axis from n = 19 to 22, and on neither axis from n = 19 to 23 (1.4 and 1.9 standard errors). Re-drawing n = 23 alone could not settle it: n = 19's own Jeffreys error, 2.7% and 3.0% on 113 keys, caps the fall near 2.4 standard errors however well n = 23 is measured. So this pass draws at both ends. The gate is `SecurityProofsCode/v2_fail_n23.py`; it reads the pinned files, so its verdicts cannot flake.

### 11.79.1 The draws

Both draws are Neyman-allocated to minimise the Jeffreys error of the share, as in §11.78.1, seeded and disjoint from every earlier sample of their width: n = 19 from 113 to 450 keys (337 new, median 2.2 min per key), n = 23 from 50 to 150 (100 new, median 165 min per key, slowest 639). The run took about 2 days and 9 h at six solves in parallel, almost all of it n = 23. c(r) ≤ 0 holds on every round of every new key, on both axes.

| stratum t | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | ≥ 8 |
|---|---|---|---|---|---|---|---|---|---|
| n = 19 keys, after | 95 | 151 | 21 | 73 | 8 | 52 | 8 | 24 | 18 |
| n = 19 below the bar, differential | 4 | 5 | 0 | 8 | 0 | 8 | 4 | 6 | 13 |
| n = 23 keys, after | 35 | 44 | 11 | 24 | 4 | 13 | 4 | 6 | 9 |
| n = 23 below the bar, differential | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 4 |

### 11.79.2 The shares

| | n = 19, 113 keys | n = 19, 450 keys | n = 22, 156 keys (§11.78) | n = 23, 50 keys | n = 23, 150 keys |
|---|---|---|---|---|---|
| below the bar, differential | 8.3% | **8.4%** | 3.1% | 1.7% | **1.6%** |
| below the bar, linear | 11.7% | **10.3%** | 3.1% | 2.6% | **3.1%** |
| Jeffreys SE, differential | 2.7% | 1.2% | 1.5% | 3.8% | 1.3% |
| Jeffreys SE, linear | 3.0% | 1.2% | 1.5% | 3.7% | 1.5% |

At both widths the draw more than halves the Jeffreys error and moves the share by less than one of its old plain errors: the old points held, the old errors were the understatement. A control clears one n = 23 failure in t ≥ 8 and the share falls by exactly that stratum's weight per key, 0.36%.

### 11.79.3 The fall from n = 19

| fall from n = 19, Jeffreys SE | differential | linear |
|---|---|---|
| to n = 23, old samples (113 / 50 keys) | 1.4 SE | 1.9 SE |
| **to n = 23, new samples (450 / 150 keys)** | **4.0 SE** | **3.7 SE** |
| to n = 22, 113 n = 19 keys (§11.78.3) | 1.7 SE | 2.5 SE |
| **to n = 22, 450 n = 19 keys** | **2.7 SE** | **3.6 SE** |

- **The fall from n = 19 to 23 is established on both axes**, from 8.4% to 1.6% differential and from 10.3% to 3.1% linear. A control holds the old samples' reading, under 2 on both axes, so the change comes from the new keys.
- **Correction to §11.78.3.** With 450 n = 19 keys the differential fall from n = 19 to 22 is 2.7 standard errors, so it is established after all. §11.78's 1.7 came from n = 19's 113 keys, not from n = 22.
> **Corrected in §11.80.3 (v12.0.7).** The flat step below is one bit wide, too small to resolve a fall, not the fall stopping: over a three-bit step within n = 23's class the share falls from n = 20 to 23 by 3.1 and 2.5 standard errors.

- Printed, not scored: from n = 22 to 23 the share moves 0.8 standard errors differential and none linear. The fall is from n = 19; the step after n = 22, which crosses residue classes, shows no further fall.

### 11.79.4 The arc

| | arc ≤ 12 fails | arc > 12 fails |
|---|---|---|
| n = 19, differential | 41 of 91 | 7 of 359 |
| n = 19, linear | 49 of 91 | 9 of 359 |
| n = 23, differential | 5 of 8 | 0 of 142 |
| n = 23, linear | 7 of 8 | 1 of 142 |

Short arcs fail more than ten times as often as long ones at both widths. §11.78.2's correction repeats one width on: at n = 23 a key in t = 1 fails on the linear axis with an arc of 17 of 23 bits. **Correction to §11.67.2:** "every sampled key below the bar has tz(p) ≥ 6" held for §11.67's 50 keys, not for the class. At n = 19 the long-arc failures all have arcs of 13 or 14 bits, just past the 12-bit line.

### 11.79.5 E[μ] and λ at n = 23

E[μ] is 2.794 ± 0.019 differential and 1.464 ± 0.013 linear, less than one of §11.67's standard errors below its 50-key value, and 1.63× and 1.69× SECURITY.md's conjectured bars of 1.71 and 0.865. λ(23) is 0.173 and 0.160, within §11.62's 0.015 of the pooled value at +0.007 and −0.012. The linear λ's margin to that tolerance, which §11.67 left at 0.001, widens to 0.003: the drift §11.67 read as the linear discount shrinking with the width is partly sample noise.

### 11.79.6 What it changes

**Established:** the share of keys below the bar falls from n = 19 to n = 22 and to n = 23 on both axes, by 2.7 standard errors or more, with Jeffreys errors at both ends.

**Corrected:** §11.78.3's "not established" on the differential axis. The thin end was n = 19, not n = 22. §11.67.2's short-window reading of n = 23's failures, as at n = 22, holds for the bulk of the weak keys, not all of them.

**Unchanged:** every rating. The conjecture is on the key-averaged E[μ], which moved by less than one standard error. The fall is evidence about the trend, not the conjecture.

**Caveats:** n = 22 and n = 23 sit in different residue classes, and the share shows no fall between them; whether it keeps falling, levels near a few per cent, or is an artefact of the class is not measured. *(§11.80: over three-bit steps within each class the share falls; the one-bit step is too small to resolve, and no class effect is shown.)* This is a measurement at n ≤ 23, not a bound at n = 256.

## 11.80 The fail share at n = 20, and the fall within each residue class — TODO #257, fourteenth pass (v12.0.7)

§11.79 established the fall of the share of keys below the deployed criterion from n = 19 to n = 22 and 23, and printed that from n = 22 to 23 the share does not fall. n = 22 and 23 sit in different residue classes of n mod 3, so that step mixes the width with the class. n = 20 is in n = 23's class, and its 3.8% and 5.2% (§11.57, 107 keys) carried only the plain error. This pass draws n = 20 to 450 keys, Neyman-allocated for the Jeffreys error as in §11.79.1, seeded and disjoint from §11.57's sample. The gate is `SecurityProofsCode/v2_fail_n20.py`; it reads the pinned files, so its verdicts cannot flake.

### 11.80.1 The draw

343 new keys, a median of 6.9 min each at seven solves in parallel and a slowest of 26; the run took about 6 h 15 min. c(r) ≤ 0 holds on every round of every new key, on both axes.

| stratum t | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | ≥ 8 |
|---|---|---|---|---|---|---|---|---|---|
| keys before | 19 | 28 | 8 | 12 | 8 | 8 | 8 | 8 | 8 |
| keys after | 85 | 106 | 51 | 66 | 13 | 57 | 8 | 32 | 32 |
| below the bar, differential | 2 | 2 | 1 | 4 | 1 | 5 | 1 | 8 | 24 |
| below the bar, linear | 4 | 3 | 2 | 3 | 2 | 7 | 1 | 8 | 25 |

### 11.80.2 The share at n = 20

| n = 20 | 107 keys (§11.57) | 450 keys |
|---|---|---|
| below the bar, differential | 3.8% | **6.4%** |
| below the bar, linear | 5.2% | **7.7%** |
| Jeffreys SE | 2.0% / 2.1% | 1.0% / 1.1% |

**Correction to §11.57.** Unlike n = 19, 22 and 23, where the old point held and only the error was understated, here the old point itself was low. The share rises by 2.2 and 1.8 of the old plain errors, and by 1.3 and 1.2 of the old Jeffreys errors, so only the Jeffreys error covered it. Most of the rise is the t ≥ 8 stratum, which fails 24 and 25 times in 32 against 5 and 6 in 8 before. A control clears one t ≥ 8 failure and the share falls by exactly that stratum's weight per key, 0.10%. The draw about halves the Jeffreys error (0.49× and 0.53×); the linear one stays above --plan's 0.97% projection because the share rose.

### 11.80.3 The fall within each residue class

| Jeffreys SE | differential | linear |
|---|---|---|
| class n ≡ 2 (mod 3): **n = 20 → 23** | **6.4% → 1.6%, 3.1 SE** | **7.7% → 3.1%, 2.5 SE** |
| the same on §11.57's 107 n = 20 keys | 0.9 SE | 0.8 SE |
| class n ≡ 1 (mod 3): n = 19 → 22 (§11.79) | 8.4% → 3.1%, 2.7 SE | 10.3% → 3.1%, 3.6 SE |
| across classes: 19 → 20, 20 → 22, 22 → 23 | 1.3, 1.8, 0.8 SE | 1.5, 2.4, 0.0 SE |

- **Within each class the share falls**, by 2.5 standard errors or more on both axes. A control holds §11.57's sample's reading, under 1, so the new keys are what establish it.
- **Correction to §11.79.3.** The flat step from n = 22 to 23 does not show the fall stopping. It is one bit wide, and so are 19 → 20 (1.3 and 1.5 standard errors): one-bit steps are too small to resolve the fall at these sample sizes, while each class falls over its three-bit step.
- **Correction to §11.57.4.** Its fall from 8.3% to 3.8% between n = 19 and 20 is 1.3 standard errors with these samples (8.4% to 6.4%), not established. Adjacent widths cross classes.

### 11.80.4 The arc

Short arcs fail more than ten times as often as long ones: 39 and 43 of 70 keys with arcs of 12 bits or fewer, 9 and 12 of 380 with longer ones. As at n = 22 and 23, long arcs fail too, up to 16 bits of 20 differential and 18 linear.

### 11.80.5 E[μ] at n = 20

E[μ] is 2.578 ± 0.017 differential and 1.318 ± 0.010 linear, within one of §11.57's standard errors of its 107-key value.

### 11.80.6 What it changes

**Established:** within each residue class of n mod 3 that the samples reach, the share of keys below the bar falls over a three-bit step, on both axes, with Jeffreys errors at both ends.

**Corrected:** §11.57's n = 20 shares, low at 3.8% and 5.2%; §11.57.4's fall from n = 19 to 20; and §11.79.3's reading of the step from n = 22 to 23.

**Unchanged:** every rating. The conjecture is on the key-averaged E[μ], which did not move. The fail share is evidence about the trend, not the conjecture.

**Caveats:** two classes with two widths each give a direction, not a rate. No class effect is shown either way: n = 20 fails less than n = 19 and more than n = 22, as a share falling with the width would, so the four widths are consistent with one fall read through two classes. This is a measurement at n ≤ 23, not a bound at n = 256.

## 11.81 Would a short-arc screen help? — TODO #354, items 2 and 3 (v12.0.8)

§11.78–§11.80 found most of the keys below the deployed criterion in the short-arc class, arc(δ(B)) ≤ 12, and TODO #354 asks whether `nl_v2_key_is_valid` should refuse that class as well as the affine one. Its item 1, the cut at n = 256, needs new solves. Items 2 and 3 need none, and they decide whether item 1 is worth running. The gate is `SecurityProofsCode/v2_arc_screen.py`; it reads the pinned samples, so its verdicts cannot flake.

### 11.81.1 What a screen catches (item 3)

The samples are Neyman-allocated, so the short-arc strata are over-drawn, and a raw count of caught failures overstates the catch. Weighted by stratum, on the pinned samples:

| width (keys) | below the bar, diff / lin | caught by arc ≤ 12, diff / lin | raw count, diff / lin | left, share of keys | all keys the cut rejects |
|---|---|---|---|---|---|
| n = 19 (450) | 8.4% / 10.3% | 82% / 82% | 41 of 48 / 49 of 58 | 1.5% / 1.9% | 14.7% |
| n = 20 (450) | 6.4% / 7.7% | 72% / 68% | 39 of 48 / 43 of 55 | 1.8% / 2.4% | 9.0% |
| n = 22 (156) | 3.1% / 3.1% | 59% / 59% | 6 of 9 / 6 of 9 | 1.3% / 1.3% | 3.9% |
| n = 23 (150) | 1.6% / 3.1% | 100% / 73% | 5 of 5 / 7 of 8 | 0.0% / 0.9% | 2.7% |

The stratified bootstrap errors on the caught fraction are 5–8% at n = 19 and 20 and about 19% at n = 22 and 23, where 150–156 keys hold 5–9 failures. Like the plain error of the share, the bootstrap gives a stratum with no failure in its sample no variance, so it is printed, not scored.

- **A screen at arc ≤ 12 removes most of the weak share, not all of it:** 59–100% differential, 59–82% linear. On the linear axis a long-arc failure exists at every width, so there is no width at which it catches everything.
- **Correction to TODO #354.** Its "5 of 5 differential and 7 of 8 linear at n = 23" are raw counts. Weighted, they are 100% and 73%.
- **No cut transfers across widths.** The first cut that catches every n = 19 failure, arc ≤ 14, rejects 39% of all n = 19 keys. At n = 22 and 23, no cut up to 16 bits catches every linear failure (73% at both). A cut is a fraction of the width at small n and a negligible class at n = 256, so the small widths cannot pick it.
- **Controls.** A cut at arc ≤ n catches exactly all failures, and a cut at 0 none. Weighting each stratum by its own sample size returns the raw count, and the stratified catch differs from it.

### 11.81.2 Who can make B non-uniform (item 2)

§11.77's census lists every v2 call and who sets its B. For a uniform B the class is out of reach: about 2^−121 of keys at n = 256 (§11.63's extrapolation from exhaustive counts, not a count). So the question at each site is whether B can be non-uniform.

| site | who sets B | can B be short-arc? | what a screen would do |
|---|---|---|---|
| HSKE-NL-A2 | the key file | **yes, by hand.** A SESSION KEY PEM is two DER integers anyone can write, and the Python and Go CLIs also read a raw `0x…` hex key. 0x8000…0001 has arc 3 and passed `nl_v2_key_is_valid` until v14.0.0 | refuse a hand-chosen key: misuse protection (shipped in v14.0.0, §11.81.4) |
| HPKE-NL | the sender, through R | yes, but only to the sender's cost: R = 1 gives B = R^a = 1, arc 1, accepted, and the key is then public whatever its arc | nothing to protect |
| `twk` / FPE / duplex | a hash of the key and the context | by search only: `twk`'s 2^96 tweaks expect 2^−25 keys in the class | see below |

- **A decrypt-side screen in HPKE-NL would not be an oracle on a.** Off the identity, no element of a subgroup of GF(2^256)* of order 3, 5, 17, 257, 641, 65537 or 274177 has an arc under 194. A refusal at any cut below that never fires on a small-order R, so it cannot reveal a mod d.
- **Unbounded contexts.** FPE's ctx and the duplex nonce are unbounded, so 2^121 queries find one key in the class. In §11.77.3's terms, that beats the generic multi-target cost max(T, 256 − T) = 135 only if exploiting the key costs under 256 − 2 · 121 = **14 bits**. This is item 1's question in a sharper form. It no longer needs the cut A at n = 256. It needs only whether a short-arc key costs under 14 bits there.
- **A parity gap, found on the way.** Only the Python and Go CLIs read a raw hex key, the gap is not in `cli_surface_gaps`, and the key's width is set by the hex value's bit length. TODO #355, closed in v13.0.0: all four CLIs now read the hex form, and its width is set by the digit count.

### 11.81.3 What it changes

**Established:** a keygen-only screen protects nothing, because every key the suite mints is a DH output, a kex output or a hash. A load-time screen acts at one site, HSKE-NL-A2, and only against a hand-chosen key. There it removes 59–100% of the weak share, not the long-arc failures. Refusing on load changes what `--algo hske-nla2` accepts, which is MAJOR with a MIGRATING.md entry.

**Corrected:** TODO #354's n = 23 catch (raw counts, now weighted), and its 2^−123 (that is the short-window class; the short-arc class is about 2^−121, §11.63).

**Unchanged:** every rating, and every line of shipped code.

**Caveats:** the weighted catch at n = 22 and 23 rests on 5–9 failures. The 2^−121 density is extrapolated. The 14-bit break-even uses §11.77.3's data model, which is no stronger than the trail-weight conjecture it sits on.

### 11.81.4 The screen ships (v14.0.0, TODO #354 items 4 and 5)

**The rule.** `nl_v2_key_is_valid` accepts B iff arc(δ(B)) > n/4. It replaces the affine-class check, which it contains: δ ∈ {0, 2^(n−1)} has arc 0 or 1. The cut is deliberately far wider than the 12 bits §11.59–§11.80 measured weak. At n = 256 an arc of 64 bits is about a width-64 key, and a uniform key falls at or below it with probability about 2^−(3n/8) = 2^−96. So no key the suite mints is refused in practice. What the cut refuses is a hand-chosen key: B = 1 (δ = 2^64), B = 2^95 (δ = 2^253, §11.77's witness), 0x8000…0001 (arc 3), and every key from 2^256 − 2 down to 2^256 − 39 (arcs of 11 or less).

**The measure, in every port.** C, Go and Java walk the ring once from a set bit. Python erodes z = ~δ by z &= ROL(z, 1) until it is zero, which counts δ's longest zero run. The ARM, NASM and Arduino ports run the erosion for a fixed 3n/4 − 1 = 23 passes and accept iff z is then 0. Before shipping:

- C, Go, Java and an independent Python reference agree byte for byte on every key at n = 16 and 24.
- Python alone ran n = 20, a width the BitArray ports refuse.
- The four 256-bit ports agree on 24,021 keys, 3,000 of them constructed near the cut.
- The 32-bit erosion equals the run walk on all 2^32 keys, and the ARM and NASM routines (under qemu) and the Arduino function agree with it on millions more.
- The measured refusal rate is 2^−5.92, 2^−7.38, 2^−8.98 and 2^−12.00 at n = 16, 20, 24 and 32, against 2^−6, 2^−7.5, 2^−9 and 2^−12 predicted.

The check costs 2–3 µs in C, Go and Java and about 4 µs in Python. That is under 1.5% of one 192-round encryption, once per key.

**Who it acts on.**

| site | effect |
|---|---|
| HSKE-NL-A2 | `enc` and `dec` refuse a short-arc key in all four CLIs. This is the MAJOR change: a key file accepted before can now be refused (MIGRATING.md). |
| HPKE-NL encrypt | redraws r past the class, about 2^−96 per draw |
| HPKE-NL decrypt | refuses a short-arc B = R^a. In a subgroup of order d, only the identity (B = 1, arc 1) is refused, so a refusal shows R^a = 1, i.e. d divides a. The public key already shows that, since C^((2^n − 1)/d) = 1, so the refusal is still no oracle (`v2_v3_b_setter.py` §6, `v2_arc_screen.py` §2). |
| FPE / `twk` | rehash the subkey until it passes, so a context search can no longer land on a short-arc subkey |
| the v2 duplex | **not screened, by decision** (TODO #359, v14.0.2). Its tweak, HFSCX-256 of the key and nonce, is used as B without the check. Encrypt draws the nonce, so a search is open only to a chosen-nonce decrypt querier, and it is blind: about 2^121 queries per short-arc tweak (2^96 per tweak below the cut), worthwhile only under §11.81.2's 14-bit break-even. Rehashing would change the wire format of a do-not-deploy row, so the gap is recorded in SECURITY.md instead |
| HSKE-NL-A3, `twk --v3` | no check, by design: v3 has no weak class (§11.34, TODO #255) |

**Tests.** C/Go/Python [45] and Java [7] refuse constructed keys at arc 64, at arc 1 (B = 1 and B = 2^95) and at δ = 0. They accept a constructed key at arc 65 and a random key, with those accept-controls checked first. The 32-bit [18] does the same at n = 32: arc 9 is accepted, while arc 8 and B = 1 are refused. `tests/cli/test_sym_width.sh` refuses 0xff…fe in all four CLIs and accepts an ordinary hex key first.

**Unchanged:** every rating; every pinned KAT and PEM artifact (none has a short-arc key); the long-arc failures (§11.81.1), which no cheap test sees.

## 11.82 v3's worst LSB class at n = 17 — TODO #257, item (3), fifteenth pass (v20.0.0)

§11.53.3 proved a ceiling on v3's linear slope. Every key with δ(B) ≡ 5 (mod 8) has slope at most 1.4150 at every width, so the worst-key linear margin is at most 1.77×. What it left open is the floor: whether a cycle through rows that receive a carry undercuts the LSB-row value. Its n = 17 evidence was 24 uniform keys, and only a few of them are in the worst class. If a carry-receiving cycle can beat the ceiling, the first place it would show is a key whose ceiling is already the lowest. So this pass samples that class. The gate is `SecurityProofsCode/nl_fscx_v3_worst_class_n17.py`. It reads the pinned `nl_fscx_v3_worst_class_n17.json`, so its verdicts cannot flake.

### 11.82.1 The draw

96 keys B < 2^17 were drawn uniformly from the class δ(B) ≡ 5 (mod 8), with seed 2570317, disjoint from §11.53's 24. The class is 12.3% of all 2^17 keys, about one in eight as §11.53.3 predicts, and the gate checks that fraction as a control. Each key was solved with §11.53.1's certified solver (rows 5, 5, 7) in 161–182 s at 8 threads, about 4.5 h in all.

### 11.82.2 The finding

| n = 17, δ(B) ≡ 5 (mod 8) | keys | certified | above the ceiling | on it | below it | least / 0.8 |
|---|---|---|---|---|---|---|
| this pass | 96 | 96 | 0 | **96** | **0** | 1.77× |

Every key's exact slope is 1.4150374993 = −log2(3/8), the LSB-row value, to 10⁻⁹, and every optimal cycle has length 1. No key above the ceiling means the solver agrees with the lemma on all 96 keys. No key below it means no carry-receiving cycle beats the LSB row anywhere in the sample. A control moves one pinned slope 10⁻⁶ below the ceiling and another 10⁻⁶ above it, and the gate counts them as below and above, so a key under the ceiling would have shown. In the default mode the gate also re-solves the least key, and its slope must reproduce.

With a sample of 96 and no key below, the share of the class below the ceiling at n = 17 is under 3.1% at 95% confidence, by the rule of three.

### 11.82.3 What it changes

**Established:** at n = 17, floor = ceiling on every sampled key of the worst class. The least linear slope of the class is 1.4150, so v3's worst-key linear margin at n = 17 is the ceiling's 1.77×, not less, in sample.

**Still open:** the floor at n = 256. A carry-receiving cycle needs rows that wider widths have more of, so a floor at n = 17 is not a floor at n = 256. This pass covers one width, and a sample rather than the class. TODO #257's item (3) stays open, now as a lower bound on the carry-receiving cycles at widths past 17. *Superseded: TODO #257 closed in v20.0.25; a floor of 0.8099 bits per round for every key at n = 256, above the 0.8 bar though below the 1.4150 ceiling, was proven in v20.0.10 (§11.94).*

**Unchanged:** every v3 rating. HSKE-NL-A3's status already reads "linear axis only", and SECURITY.md already quotes 1.77× as a ceiling.

## 11.83 The literature, June–November 2026 — TODO #428 (v20.0.0)

A review of six months of public cryptography and cryptanalysis, held to what the suite ships. Each result is mapped to the SECURITY.md row whose assumption it could move, then checked against our parameters and code where that is possible. Peer-reviewed papers and ePrint/arXiv preprints come first. Informal work is assessed on its merit, not dismissed. Searches ran on 2026-11-28. Most ePrint PDFs refused automated download (HTTP 403), so for those papers the abstract is the source, and a verdict here rests on the abstract plus our own code and numbers.

**Verdicts.** *No impact*: the result does not reach a shipped assumption. *Documented*: it touches one, with no change to a rating or number. *Needs action*: it can move a number, so it becomes its own TODO.

### 11.83.1 Lattices (HKEX-RNL, ZKP-RNL)

| source | kind | claim | our check | verdict |
|---|---|---|---|---|
| Luo, arXiv 2605.17412 (v1 2026-05-17, v2 05-25) | single-author preprint | polynomial-time quantum attack on Module-LWE over power-of-two cyclotomics, via a tower PIP and short-generator recovery | Our ring is Z_q[x]/(x^1024 + 1), so it would be in scope. Merit is low. The module-to-ideal step is exactly the gap Module-LWE's hardness rests on, and the text leaves it to a heuristic bound and GRH. It is internally inconsistent: success 0.99 in the abstract against 0.90 in Theorem 4.1, γ ≈ 21 against ≈ 103, and two different classical costs. It reports no experiment, and three prerequisite parts are cited but not included. | no impact; watch |
| Simon, ePrint 2026/1591; Gupte, Ragavan, Zhandry, ePrint 2026/1693 | preprint and refutation | a polynomial-time quantum algorithm for the dihedral coset problem | 2026/1693 proves the algorithm uses only the top third of the Fourier labels and so cannot recover the secret, with Lean 4 code. 2026/1591 has been revised seven times (last 2026-11-03) with a note answering it, and is not withdrawn. | no impact |
| ePrint 2026/366 + 2026/279 (merged, CRYPTO 2026) | peer-reviewed | hybrid attacks that use the coefficient isometries of power-of-two cyclotomics: up to 13–14.2 bits for SPARSE secrets, about 1 bit for ML-KEM | HKEX-RNL's secret is CBD(1), {−1, 0, 1} with about N/2 nonzero, so it is dense, not FHE-sparse. Its binding attack is primal uSVP at β = 704: 0.292 · 704 = 205.6 and 0.265 · 704 = 186.6, matching SECURITY.md's 206 / 187. Even the sparse-secret 14 bits would leave 191 / 172 against 128. | documented: our estimator has no hybrid-MITM model (§11.83.7) |
| ePrint 2026/1060 | preprint | hybrid dual with May's MITM, up to 18 bits on sparse-ternary FHE | sparse-secret regime, as above | documented |
| ePrint 2026/2117, 2026/2388; 2025/2189 (CRYPTO 2026) | preprints / peer-reviewed | provable dual attack (still short of the heuristic one); provable sieving; quantum 3-tuple sieve at time exponent 0.2846 | Our quantum Core-SVP uses 0.265, below 0.2846, so the 3-sieve does not lower it. | no impact |
| ePrint 2026/2078 (Radical Ring-LWR) | preprint | existing failure-probability estimators for power-of-two cyclotomics are insufficient | HKEX-RNL's reconciliation failure is measured (0 in 6000 trials), not bounded analytically. It is a correctness figure for an unauthenticated one-shot exchange, not a key-reuse oracle. | documented |

### 11.83.2 Codes (HPKS-Stern-F, HPKS-Ring, HPKE-Stern-KEM)

| source | kind | claim | our check | verdict |
|---|---|---|---|---|
| ePrint 2026/633 (progressive sieving-ISD); 2026/1498 (MAGE); 2026/1411 (quantum ISD circuits) | preprints | concrete ISD gains: 5–12 bits over the earlier sieving-ISD and 7–9 bits on HQC; about 3 bits on HQC from amortized elimination; 22% fewer qubits | §11.8.9's table puts the long form, N = 2304, t = 144, at BJMM 137.4, **9.4 bits** above 128. Its estimator models Prange, Dumer and BJMM, but not sieving-style ISD (Ducas, Esser, Etinski, Kirshanova 2024, which 2026/633 builds on) or depth-3 BJMM. A gain of the reported size would put the 128-bit set at or below its bar. | **needs action: TODO #429** (done: §11.84 — sieving stays above depth-3 BJMM, which binds at 2^133.5) |
| ePrint 2026/2935 (TRIKE) | preprint | near-codeword decoding failures give key recovery for TRIKE's QC-MDPC structure, and weak-key filtering does not stop them | TRIKE's matrix structure differs from BIKE's. Our KEM runs BIKE-128's parameters and decoder, and near-codewords at those parameters are already measured (§11.8.10, TODO #250). The row is demo-only. | no impact |
| Sādhanā 51 (2026), "Cryptanalysis of post-quantum linkable ring signature schemes" | journal | an anonymity attack on a linkable ring signature built on an N-member extension of Stern | Paywalled, so the mechanism was not read. HPKS-Ring is a different construction (#415): one proof over diag([H_i \| s_i]), a per-round block shuffle τ, per-block π_i, and salted c1 / c2. | not verified; documented |
| Chailloux, Etinski, DCC 92 (2024) | peer-reviewed (older; surfaced by the search) | Stern signatures that derive r and π pseudo-randomly from seeds, with deterministic commitments, fall in 2^(λ/2) | Every round draws r and π fresh from the RNG: `herradura.h` `hpks_stern_f_sign` (short form) and the long form's per-round `fread`, which is also salted. | not applicable |

### 11.83.3 Hash-based signatures (HPKS-WOTS, HPKS-XMSS)

| source | kind | claim | our check | verdict |
|---|---|---|---|---|
| Strenzke, ePrint 2026/2635 | preprint | a Kelsey–Kohno herding variant gives multi-target second preimages on LMS/XMSS message digests: about 2^156–2^166 compression calls for SHA-256 at 2^64 signatures, against a nominal 2^256. The key/index prefix does not stop it; SHAKE256 sets are unaffected. | Our digest is HFSCX-256(msg), a Merkle–Damgård hash with a 256-bit chaining value and length strengthening, with no key, index or randomizer prefix (`hpks_wots_sign`). Structurally it has the same exposure, and its multi-target cost is generic, 2^(256 − T) over 2^T signed digests. Both stay above the 128-bit bar. A chosen-message collision at 2^128 already binds, as for any hash-then-sign. | documented |
| NIST SP 800-208 revision (CSRC project page) | standards | in progress; would allow key export | Our XMSS state rules (#419, #420) are stricter than export | no impact |

### 11.83.4 Symmetric (NL-FSCX v1/v2/v3, HSKE-NL-A1/A2/A3, twk, HFSCX-256)

| source | kind | claim | our check | verdict |
|---|---|---|---|---|
| ePrint 2026/775 | preprint | DDT/LAT construction for modular addition; carry probability tends to 1/2 | As far as the abstract shows, there is no constant-addition model and nothing past Lipmaa–Moriai, Wallen or Schulte-Geers. Our v1/v2/v3 round tables are exact (§11.34–§11.53). | no impact |
| ePrint 2026/3041, 2026/2107, 2026/2998 | preprints | collisions on 6-round Keccak variants, χ transition conditions, Keccak-DM | These are specific to Keccak-f's θ/ρ/π, which v3 does not have. v3's χ floor is a one-round proof (§11.34.3), and none of them touches it. | no impact |
| ePrint 2026/2959 (ToSC 2026) | peer-reviewed | free-start collisions on full AES-256-DM / -MMO at 2^60 | the same reading as HFSCX-256's row: a free-start collision needs a chaining value the attacker sets, and plain hashing does not allow that | no impact |

### 11.83.5 Fiat–Shamir and MPC-in-the-head (ZKBoo/KKW, HCRED, HPKS-ZKP-NL), OPRF/PAKE, DLP

| source | kind | claim | our check | verdict |
|---|---|---|---|---|
| Fenzi, ePrint 2026/1838 (after Khovratovich–Rothblum–Soukhanov 2025) | preprint | Fiat–Shamir fails when the prover chooses a program expressive enough to evaluate the hash | Our ZKBoo/KKW relations are fixed circuits chosen by the scheme, not by the prover | no impact |
| ePrint 2025/1745 | preprint | faults on the MPCitH challenge computation | an implementation attack; these rows are demo-only | no impact |
| ePrint 2026/2928, 2026/2043 | preprints | key recovery and selective-abort attacks on Dark-Matter / HE-based OPRFs | our OPRF and aPAKE are GF(2^n) Diffie–Hellman, demo-only for Pohlig–Hellman (SECURITY.md) | no impact |
| Babbush et al. (2026); Eurocrypt 2026 ECDLP circuit (1,193 logical qubits) | whitepaper / peer-reviewed | lower quantum cost for 256-bit ECDLP | The classical quartet is already demo-only, for a classical ~2^36.5 Pohlig–Hellman key recovery. No 2026 binary-field DLP record was found. | no impact |

### 11.83.6 Implementations and informal work

- **Side channels.** No 2026 result targets Go's `math/big`, Java's `BigInteger` or our samplers. SECURITY.md's implementation table already declares Go and Java not audited, and Python not constant-time. *No impact.*
- **AI-assisted cryptanalysis** (Anthropic, July 2026: key recovery on a weakened HAWK variant and an improved 7-round AES-128 attack; an independent team reached HAWK by another route; MiniMax, November 2026: 55 challenge keys, unverified). Merit: the HAWK result is reported by two teams and concerns a reduced variant, and the MiniMax claim is unchecked. It does not attack anything here. It does mean the cost of cryptanalysing a new, little-reviewed design is falling, and the NL-FSCX family is exactly that. That strengthens, rather than changes, SECURITY.md's stance that every production-track row rests on a named conjecture. *Documented.*
- **Trackers** (M. Green's bits-of-work bibliography; postquantum.com and fprox on the DCP dispute) were used to find sources and cross-check status, not as evidence.

### 11.83.7 What it changes

**Needs action, filed as TODO #429:** the long Stern form's 128-bit claim, N = 2304, has 9.4 bits over the BJMM crossing, and the estimator behind it models neither sieving-style ISD nor depth-3 BJMM. 2026's concrete sieving-ISD gains are of that size.

**Documented, no rating moves:**
- HKEX-RNL's margin to 2026's ring-structure hybrid attacks: dense CBD(1) secrets, at most about 14 bits even at the sparse-secret upper end, against 78 bits of headroom. The estimator also lacks a hybrid-MITM model.
- XMSS/WOTS message hashing has the Kelsey–Kohno exposure of any 256-bit Merkle–Damgård digest, still above the bar.
- The trend in AI-assisted cryptanalysis.

**Not verified:** the Sādhanā anonymity attack (paywalled). The two quantum-lattice claims are not credited: one is refuted, the other is internally inconsistent and unreviewed.

**Caveats:** six months, public sources only, and abstracts where PDFs were refused. A "no impact" here means no result found reaches the assumption, not that the assumption is proven.

**Sources.**
- **Lattices:**
  - [arXiv 2605.17412](https://arxiv.org/abs/2605.17412)
  - [ePrint 2026/1591](https://eprint.iacr.org/2026/1591)
  - [ePrint 2026/1693](https://eprint.iacr.org/2026/1693)
  - [ePrint 2026/366](https://eprint.iacr.org/2026/366)
  - [ePrint 2026/279](https://eprint.iacr.org/2026/279)
  - [ePrint 2026/1060](https://eprint.iacr.org/2026/1060)
  - [ePrint 2026/2117](https://eprint.iacr.org/2026/2117)
  - [ePrint 2026/2388](https://eprint.iacr.org/2026/2388.pdf)
  - [ePrint 2025/2189](https://eprint.iacr.org/2025/2189.pdf)
  - [ePrint 2026/2078](https://eprint.iacr.org/2026/2078)
- **Codes:**
  - [ePrint 2026/633](https://eprint.iacr.org/2026/633)
  - [ePrint 2026/1498](https://eprint.iacr.org/2026/1498)
  - [ePrint 2026/1411](https://eprint.iacr.org/2026/1411)
  - [ePrint 2026/2935](https://eprint.iacr.org/2026/2935)
  - [Sādhanā 2026](https://link.springer.com/article/10.1007/s12046-026-03281-8)
  - [arXiv 2408.15843](https://arxiv.org/abs/2408.15843)
- **Hash-based signatures:**
  - [ePrint 2026/2635](https://eprint.iacr.org/2026/2635)
  - [NIST stateful HBS project](https://csrc.nist.gov/projects/stateful-hash-based-signatures)
- **Symmetric:**
  - [ePrint 2026/775](https://eprint.iacr.org/2026/775)
  - [ePrint 2026/3041](https://eprint.iacr.org/2026/3041)
  - [ePrint 2026/2107](https://eprint.iacr.org/2026/2107.pdf)
  - [ePrint 2026/2998](https://eprint.iacr.org/2026/2998.pdf)
  - [ePrint 2026/2959](https://eprint.iacr.org/2026/2959)
- **Fiat–Shamir, MPC-in-the-head and OPRF:**
  - [ePrint 2026/1838](https://eprint.iacr.org/2026/1838)
  - [ePrint 2025/1745](https://eprint.iacr.org/2025/1745.pdf)
  - [ePrint 2026/2928](https://eprint.iacr.org/2026/2928.pdf)
  - [ePrint 2026/2043](https://eprint.iacr.org/2026/2043.pdf)
- **Quantum cost and AI-assisted cryptanalysis:**
  - [Quantum ECC estimates (postquantum.com)](https://postquantum.com/security-pqc/algorithm-quantum-ecc/)
  - [AI cryptanalysis (postquantum.com)](https://postquantum.com/security-pqc/ai-cryptanalysis-hawk-aes/)
- **Trackers:**
  - [bits-of-work bibliography](https://bitsofwork.org/bibliography.html)

## 11.84 Stern-L against sieving-style ISD and depth-3 BJMM — TODO #429 (v20.0.0)

§11.83.2 found that the long Stern form's 128-bit set, N = 2304, k = 1152, t = 144, had 9.4 bits over 128 by depth-2 BJMM, and that the estimator behind that figure (§11.8.9) modelled neither sieving-style ISD nor depth-3 BJMM. 2026's concrete sieving gains (ePrint 2026/633: 5–12 bits over non-progressive sieving, 7–9 off HQC's state of the art) are of the margin's size. `SecurityProofsCode/stern_l_sieving_isd.py` writes both attacks as cost formulas and costs the instance.

**The models.** Sieving-ISD follows Ducas–Esser–Etinski–Kirshanova (Eurocrypt 2024, "DEEK24"), Algorithms 2 and 3 with Theorem 3.1:
- Puncture the code to n′ positions, where e must put weight w′.
- Sieve N weight-w′ codewords through a tower of n′ − k codes, with N set by DEEK24's list-size constraint (C 2).
- The cost is the near-neighbour search over the two success probabilities.

Two near-neighbour searches are modelled. GJN's deterministic filters (Lemma 4.2) are what 2026/633's progressive sieve builds on. DEEK24's coded-hash LSF is Theorem 4.3. DEEK24's best variant, RPC, sits 0.0006 under coded hashing at the worst case, so it is not modelled separately. Depth-3 BJMM fixes, at each merge level, as many syndrome bits as that level has representations.

**Calibration.** The same formulas, run asymptotically and maximised over the rate on the Gilbert–Varshamov distance, reproduce DEEK24's Table 1 to within 0.0003:

| model | ours | DEEK24 Table 1 |
|---|---|---|
| Prange | 0.1207 | 0.1207 |
| MMT | 0.1115 | 0.1116 |
| BJMM (depth 3) | 0.1018 | 0.1020 |
| Sieving-ISD, GJN filters | 0.1169 | 0.1169 |
| Sieving-ISD, coded hash | 0.1006 | 0.1007 |

Depth-2 BJMM lands at 0.1053, so the check tells the depths apart (the gate's control). Run concretely, depth-3 BJMM meets BIKE's three published levels to within 2 bits (+1.6, +0.9, +1.2), as depth 2 does.

**At Stern's weight, R = 1/2 and t/N = 1/16, sieving-ISD trails BJMM.** These are asymptotic exponents, times 2304, before polynomial factors:

| model | exponent | × 2304 |
|---|---|---|
| Prange | 0.06551 | 150.9 |
| MMT | 0.06077 | 140.0 |
| BJMM depth 2 | 0.05698 | 131.3 |
| BJMM depth 3 | 0.05563 | 128.2 |
| Sieving-ISD, GJN filters | 0.06202 | 142.9 |
| Sieving-ISD, coded hash | 0.05721 | 131.8 |

DEEK24's sieving gains are at full distance. At R = 0.4 on the GV distance, the same code puts coded-hash sieving under BJMM (0.1002 against 0.1016), which is the gate's second control. Stern's weight is about 0.57 of the GV distance, and there the best sieve is 0.5 bits behind depth-2 BJMM and 3.6 bits behind depth 3.

**Concretely, at N = 2304** (§11.8.9's polynomial conventions; the sieve also pays for its n′ − k layers):

| attack | log2 cost |
|---|---|
| BJMM depth 2 (§11.8.9) | 137.4 |
| **BJMM depth 3** | **133.5** |
| Sieving-ISD (best of the two searches; GJN filters at n′ = 1203, w′ = 10) | 152.4 |
| Sieving-ISD less 2026/633's full 12 progressive bits | 140.4 |

**The finding.** The binding attack is depth-3 BJMM, not sieving. Sieving-ISD stays 6.9 bits above depth-3 BJMM even after the top of 2026/633's reported gain.

N = 2304 keeps its 128-bit claim at **2^133.5, 5.5 bits over 128**, down from §11.8.9's 9.4. Depth 3 moves the 128-bit crossing from N = 2144 to N = 2240 (step 32). The parameter set is unchanged; changing it would be a MAJOR, wire-format change, and the instance still clears its bar.

The headline figure moves from ~2^137 to ~2^133 in:
- SECURITY.md, SPEC.md §11.1 and SecurityProofs-4's tables;
- the generated parameter-set notes in all four CLIs;
- the tutorial and the benchmark notes.

**Caveats.**
- These are heuristic cost models: DEEK24's Binary-Sieve Heuristic and BJMM's usual independence assumptions.
- Memory is unconstrained, and polynomial factors carry a few bits of error, which BIKE's calibration bounds to about 2.
- The progressive sieve is modelled only as its reported gain. 2026/633's PDF refused automated download, so the 5–12 bits come from its abstract, taken at the top end.
- Both–May and May–Ozerov are not modelled (galactic at these lengths, §11.8.3). Their worst-case exponent, 0.0951, is 7% under BJMM's at full distance. Their gain at t/N = 1/16 is unmeasured here, and it is the residual risk to the 5.5-bit margin.

**Sources.**
- **The model's source:** [DEEK24, "Asymptotics and Improvements of Sieving for Codes" (ePrint 2023/1577)](https://eprint.iacr.org/2023/1577), Algorithms 2–4, Theorems 3.1 and 4.3, Lemma 4.2, Table 1.
- **The reported gain:** [ePrint 2026/633](https://eprint.iacr.org/2026/633), from its abstract.

---

## 11.85 v3's linear cycles by row window — TODO #257, item (3), sixteenth pass (v20.0.1)

§11.53 proved a ceiling of 1.4150 on v3's worst-key linear slope, from the LSB row alone. §11.82 found the worst class sitting on it at n = 17. The open question is the floor: does a cycle through rows that receive a carry undercut the ceiling as n grows? This section extends §11.53's lemma from the LSB row to every row, and to every contiguous window of rows. That gives three things: floors that hold at every width for cycles confined to one or two rows, exact single-row values at n = 256 for real keys, and a test at the solvable widths of whether the exact slope is a single-row cycle. The gate is `SecurityProofsCode/nl_fscx_v3_row_windows.py`, with the C helper `v3_row_window.c` and the pinned `nl_fscx_v3_row_windows.json`.

### 11.85.1 The lemma, for every row

Write x′ = x ⊕ B and y = M(x′), so the round is x ↦ χ(y + δ(B)).

**Lemma.** Take masks u and v inside the rows [p, p + W), with p + W ≤ n − 2. Then the LAT entry |corr(u·x, v·T(x))| is a function of δ's bits in the window, and of four numbers, q(a, b) = P(c_p = 1 | x′_{p−1} = a, x′_p = b), where c_p is the carry into bit p.

*Proof.* v·T(x) reads the window's sum bits. These are the window's y bits plus δ's bits plus c_p. The window's y bits read x′ at positions p − 1 to p + W. The carry c_p reads y's bits 0 to p − 1, that is x′ at positions n − 1 and 0 to p. The two sets share x′_{p−1} and x′_p, and nothing else. The bits x′_{p−1} and x′_p are uniform, so the joint law is uniform on them times q. A carry recursion over δ's bits 0 to p − 1, whose state is (carry, x′_{i−1}, x′_i), gives q exactly. ∎

The top row and the **wrap window** (the top row together with the LSB row) have the same shape. The top row's law also conditions on x′_{n−1} and x′_0, and the wrap window's on the bottom row's carry out and four boundary bits (32 entries). For the LSB row and the bottom window, q = 0. In every case the LAT entry is **affine in q**.

The gate holds the local tables to the full-width LAT at n = 17 (rows 5, 5, 7). It checks a carry-receiving row, the top row, the two LSB rows as one window, and the wrap window, on random keys and output masks, and the entries agree exactly. As a control, the same carry-receiving row with its carry dropped misses by 0.48.

### 11.85.2 Floors at every width, for every carry law

An affine function's extremes over a box are in closed form. So for each edge, the largest |corr| over **every** carry law in the box can be computed directly. The least cycle mean of those per-edge weights is a floor for every law at once, and so for every key, every row position and every width.

| window | classes | floor |
|---|---|---|
| one 5-row | all 32 row-deltas | exactly 1.0 |
| one 7-row | all 128 row-deltas | exactly 1.0 |
| two adjacent rows, 5 + 5 | all 1024 window-deltas | no cycle below 1 − 10⁻⁶ |
| two adjacent rows, 5 + 7 | all 4096 | no cycle below 1 − 10⁻⁶ |
| the wrap window, 7 + 5 (32-entry law) | all 4096 | no cycle below 1 − 10⁻⁶ |

The single-row values are exact cycle means (Karp). The window checks are Bellman–Ford in double precision, with an early exit when the predecessor pointers close a cycle. For each shape, a control shows a cycle reported below 1 + 10⁻⁶.

So **a linear cycle confined to one row, to two adjacent rows (5 + 5 or 5 + 7), or to the wrap window costs at least 1 bit per round, at every width.** That is above v3's 0.8 bar. This holds even though the round's largest correlation, 0.875, which is behind §11.34.2's round-level floor of 0.1926, does occur inside a 5 + 5 window: no cycle can keep paying it. A cycle cheaper than 1 bit per round must span three or more rows, or use the 7 + 7 pair. The 7 + 7 pair has 16 384 nodes and is not checked here; §11.86 checks it, and the 5 + 5 + 5 window.

### 11.85.3 The bottom window

The two LSB rows get no carry, so their window's cycles are exact at every width, like §11.53's single row. Over all 1024 classes of δ mod 2¹⁰ the least is **1.4150 again**. It is reached at the 128 classes with δ ≡ 5 (mod 8), and at four more, δ ≡ 0xa0 (mod 2⁸). In those four, the bottom row's δ bits are zero, so it never carries, and the second row behaves as an LSB row with δ ≡ 5 (mod 8). The second row adds no cheaper cycle, so the ceiling stands.

### 11.85.4 n = 256

At n = 256, all 50 rows' single-row cycles are exact for any key. The top row and its 7-row neighbours are included, and the cost is about a second per key. Over 2000 real keys (`random.Random(s).getrandbits(256)` for s = 11 to 14, 500 each), that is 100 000 single-row cycles:

- **None is below 1.4150.** The least per key is 1.4150 at 256 keys (12.8%). For 245 of them that value comes from the LSB row. The other 11 are all the second row, in keys whose bottom-row δ bits are all zero: those are §11.85.3's four extra classes, where the second row's carry is exactly 0. No deeper row reaches 1.4150. They approach it from above: the least over rows 2 to 49 is 1.41504, 2.4 × 10⁻⁶ over the ceiling, in a row whose carry is nearly certain. That is the direction a ceiling-tight floor would take, though nothing here proves it.
- **The wrap window undercuts none of the 2000.** For each key, Bellman–Ford finds no wrap-window cycle below the key's least single-row cycle minus 10⁻⁶. As a control, the same check placed 10⁻⁶ above the window's own rows' least does report a cycle.

### 11.85.5 The solvable widths

The exact slope μ (v3_round_mmc.c, certified) is compared with the least single-row cycle:

| n | rows | keys | μ = least single-row cycle | μ below it |
|---|---|---|---|---|
| 10 | 5, 5 | all 1024 | 258 | 766 |
| 14 | 7, 7 | §11.53's 2048 | 1914 | 134 |
| 17 | 5, 5, 7 | §11.53's 24 + §11.82's 96 | **120** | **0** |

No key's μ exceeds its least single-row cycle, which would be a solver bug, since every single-row cycle is a cycle of the full graph. At n = 10 and 14 the ring has only two rows, each the other's wrap neighbour. Neither the two-row nor the wrap model applies there (both need a third row between the boundaries), and cycles using both rows undercut often. At n = 17, the first width with a row between them, μ is the least single-row cycle for every one of the 120 keys.

### 11.85.6 What it changes

**Established:**
- A width-independent floor of 1 bit per round for every linear cycle confined to one row, to two adjacent rows (5 + 5, 5 + 7), or to the wrap window, for every key and every carry law.
- Exact single-row values at n = 256, none below 1.4150 on 2000 keys, with the wrap window undercutting none.
- At n = 17, the exact slope equals the least single-row cycle on every sampled key.

**Narrowed:** item (3)'s floor question is now only about cycles that span **three or more rows**, or the 7 + 7 pair. For those, the only proven floor is still §11.34.2's 0.1926. The undercutting seen at n = 10 and 14 comes from rings too small to separate rows from their wrap neighbours. At n = 17 it is gone in sample, but that is one width.

**Unchanged:** the ceiling (1.4150, a linear margin of at most 1.77×) and every v3 rating.

**Caveats.**
- The window floors are double-precision computations against 1 − 10⁻⁶, not exact-arithmetic proofs. The single-row floors are exact cycle means of finite tables.
- §11.85.4 and §11.85.5 are samples.
- Above n = 17, the solvable-width comparison has not been run (n = 20, rows 5, 5, 5, 5, is the next width with a middle row). §11.87 runs it.

## 11.86 v3's linear cycles in wider windows — TODO #257, item (3), seventeenth pass (v20.0.2)

§11.85 left two shapes open: the 7 + 7 pair, and every window of three or more rows. Its helper holds the window's graph as a dense matrix, which at 14 bits is 2²⁸ entries, about 60% of them non-zero. This section checks the 7 + 7 pair and the 5 + 5 + 5 window with a helper that never stores the graph. The gate is `SecurityProofsCode/nl_fscx_v3_wide_windows.py`, with the C helper `v3_window_cert.c` and the pinned `nl_fscx_v3_wide_windows.json`.

### 11.86.1 A certificate instead of a matrix

The model is §11.85.1's: masks in a window see the rest of the word only through the carry into it, and every LAT entry is affine in that carry's law. The question asked is the one §11.85's window checks asked: does some cycle have mean below λ? The helper answers it the way v3_round_mmc.c certifies the whole round:

1. Keep the edges of weight at most 1.5 bits, as a subgraph G′.
2. Run Bellman–Ford on G′ with weights w − λ. If the predecessor pointers close a cycle, that cycle is in the full graph and its mean is below λ: report it, with its mean recomputed from its edges.
3. Otherwise the distances are a potential d with d(v) ≤ d(u) + w − λ on every edge of G′. Stream over **every** edge of the full graph, one output mask at a time, and check that inequality. Edges that break it join G′, and the solve repeats.
4. When a pass finds none, every cycle of the full graph has mean at least λ − 10⁻⁹.

So each run ends with a cycle (an upper bound that is attained) or a potential (a lower bound over every cycle). Under the box, every |corr| is an exact integer count over the window's local inputs, divided by their number; only the logarithm and the potentials are floating point, and a 10⁻⁹ tolerance absorbs them.

The gate holds the new helper to the dense one. On 5 + 5 windows, under the box and under random carry laws, and on the wrap window, it reports no cycle 10⁻⁶ below each exact cycle mean (Karp), and a cycle of that mean 10⁻⁶ above it. A 7 + 7 class takes about 10 seconds on 8 threads, and a 5 + 5 + 5 class about 40; the dense helper took 90 seconds for a single 5 + 7 class.

### 11.86.2 Floors under every carry law, sampled

| window | classes checked | of | result |
|---|---|---|---|
| 7 + 7 | 64, random | 16 384 window-deltas | no cycle below 1 − 10⁻⁶ in any |
| 5 + 5 + 5 | 16, random | 32 768 window-deltas | no cycle below 1 − 10⁻⁶ in any |

For each shape, the same check at 1 + 10⁻⁶ reports a cycle whose mean is 1.000000000000. So the floor is 1 bit per round, the value every shape in §11.85.2 has. Unlike §11.85.2, these are **samples** of the window-deltas, not every class: the full sweeps would take about 45 hours (7 + 7) and 15 days (5 + 5 + 5) on this machine.

### 11.86.3 n = 256

With each window's exact carry law, at real keys (§11.85.4's keys, in order):

- **The 7 + 7 pair (rows 47 and 48), on 200 keys:** no cycle in the window is below the key's least single-row cycle minus 10⁻⁶.
- **A 5 + 5 + 5 window, on 32 keys:** rows 1 + (i mod 44) to 3 + (i mod 44) for key i. Again, none undercuts.

As a control, the 7 + 7 check, placed 10⁻⁶ above the window's own rows' least, reports a cycle.

### 11.86.4 What it changes

**Established, in sample:** the 7 + 7 pair and the 5 + 5 + 5 window cost at least 1 bit per round under every carry law, on every window-delta checked, and neither undercuts any checked key's least single-row cycle at n = 256.

**Narrowed:** what §11.85.6 left open was cycles across three or more rows, and the 7 + 7 pair. For one three-row shape, and for the 7 + 7 pair, the evidence now matches the shapes §11.85 proved, but only in sample. The 5 + 5 + 7, 5 + 7 + 7 and three-row wrap windows (17 bits and more) and windows of four or more rows are not checked. For those, the only proven floor is still §11.34.2's 0.1926. §11.87 checks every shape at once, at n = 20, where the whole ring is four rows.

**Unchanged:** the ceiling (1.4150, a linear margin of at most 1.77×) and every v3 rating.

**Caveats.**
- §11.86.2 samples 64 of 16 384 and 16 of 32 768 window-deltas, so it is evidence, not a floor at every width.
- §11.86.3 samples keys and, for 5 + 5 + 5, positions.
- The certificates are exact up to the floating-point logarithm and potentials, held to a 10⁻⁹ tolerance against λ = 1 − 10⁻⁶.

## 11.87 v3's exact linear slope at n = 20 — TODO #257, item (3), eighteenth pass (v20.0.4)

§11.85.5 compared the exact slope μ with each key's least single-row cycle at n = 10, 14 and 17, and named n = 20 (rows 5, 5, 5, 5) as the next width. It is the first width where the ring has two middle rows, so the whole-round slope there covers every multi-row shape at once: the 5 + 5 + 5 window, four-row cycles, and three-row wraps, including the shapes §11.86 could not reach. v3_round_mmc.c cannot get there in useful time: its first pass on one n = 20 key ran over four hours without finishing. This section solves the question with a factored LAT. The gate is `SecurityProofsCode/nl_fscx_v3_n20.py`, with the C helper `v3_ring_cert.c` and the pinned `nl_fscx_v3_n20.json`.

### 11.87.1 The LAT, factored

v3_round_mmc.c computes each column of the round's LAT with a Walsh–Hadamard transform, n · 2ⁿ operations per output mask. The new helper computes each entry from the round's structure instead:

- M = I ⊕ ROL ⊕ ROR is symmetric. When it is invertible (n not divisible by 3), |corr_T(u, v)| = |corr_F(a, v)| with u = M a and F(y) = χ(y + δ). The XOR with B only flips signs.
- corr_F(a, v) is a sum over the mask b between the addition and χ. Adding a constant is a two-state carry chain, so the addition's correlation is a product of one 2 × 2 matrix per bit. χ is row-wise, so its correlation is a product of the rows' LAT entries.
- Summing b one row at a time leaves one 2 × 2 matrix per row and per pair of row masks. An entry is then a product of k such matrices, k the number of rows. With the two halves of the product tabulated once per output mask, each entry costs one product of two 2-vectors.

Every number in this is a dyadic rational with a small denominator, so double arithmetic computes the entries exactly. The gate checks this rather than assuming it: at n = 10, 13 and 14 every one of the 4ⁿ entries equals the Walsh transform's. As a control, at n = 12, where M is singular and u = M a is not a bijection, the factoring misses by up to 1.

The certificate around it is §11.86.1's: Bellman–Ford on the edges of weight at most 3 bits, then a streamed pass that checks the potential against every edge of the round. Each run ends with a cycle below λ, or a proof that every cycle has mean at least λ − 10⁻⁹. On keys whose μ §11.85 pinned (n = 14 and 17, including n = 14 keys where a two-row cycle undercuts the single-row one), the helper reports no cycle at μ − 10⁻⁶ and a cycle of mean exactly μ at μ + 10⁻⁶. At n = 17 a pass takes about 9 seconds, against v3_round_mmc.c's 2 minutes; at n = 20 it takes about 10 minutes.

### 11.87.2 The sample

24 keys B < 2²⁰, seeded: 12 uniform, and 12 from the worst LSB class (δ(B) ≡ 5 mod 8), whose LSB row sits on the 1.4150 ceiling. One of the uniform keys falls in that class too. For each key, the least single-row cycle comes from §11.85's exact local tables, and the helper asks whether any cycle of the whole round has mean below that value minus 10⁻⁶. The run took about 8.2 hours on 8 threads, 17 to 33 minutes per key.

| keys | least single-row cycle | a cycle of the round below it | μ |
|---|---|---|---|
| 12 uniform | 1.4150 to 1.8666 | none | equal to the least single-row cycle for every key |
| 12 worst class | 1.4150 for all | none | exactly 1.4150 for every key |

Every key was certified in a single run: the first certificate, at the key's own single-row value, came back with no cycle below it. Since that single-row cycle is itself a cycle of the round, μ equals it for all 24 keys. A control in the gate shows that a key whose first certificate reports a cycle below the row value is counted as an undercut.

### 11.87.3 What it changes

**Established, in sample:** at n = 20, for all 24 keys, no linear cycle of the whole round undercuts the key's least single-row cycle, whatever rows it uses. That includes the four-row ring and the three-row windows §11.86 left open. Together with §11.85.5 the comparison now reads:

| n | rows | keys | μ below the least single-row cycle |
|---|---|---|---|
| 10 | 5, 5 | all 1024 | 766 |
| 14 | 7, 7 | 2048 | 134 |
| 17 | 5, 5, 7 | 120 | 0 |
| **20** | **5, 5, 5, 5** | **24** | **0** |

So the undercutting seen at n = 10 and 14, in rings too small to separate a row from its wrap neighbour, does not come back when the ring gets middle rows; and the worst class sits exactly on the 1.4150 ceiling at n = 20, as it does at n = 17 (§11.82).

**Not established:** a floor at n = 256. At n = 20 a cycle can use at most four rows; at n = 256 there are fifty, and the only proven floor for cycles across three or more of them is still §11.34.2's 0.1926. §11.89 extends the sample to n = 22 and 25.

**Unchanged:** the ceiling (1.4150, a linear margin of at most 1.77×) and every v3 rating.

**Caveats.**
- A sample of 24 keys at one width.
- The certificates are exact up to the floating-point logarithm and potentials, held to a 10⁻⁹ tolerance against λ = the key's single-row value − 10⁻⁶. The LAT entries themselves are exact.
- The factoring needs M invertible, so it does not apply at n divisible by 3.

## 11.88 The suite's outputs under CIAT's randomness tests — TODO #431 (v20.0.5)

CIAT's CryptoLocator (https://github.com/Caume/CIAT, `src/CL_Tests.c`) defines five statistical tests after NIST SP 800-22, all at α = 0.01: frequency (monobit), runs, serial (m = 2), approximate entropy (m = 2) and the discrete Fourier transform. It runs them over short byte windows of 13, 13, 32, 32 and 125 bytes, to find stretches of a file that look random. Until now no test in this repository applied any of them to what an algorithm emits; test `[4]` checks only FSCX's per-position bit balance. The gate is `SecurityProofsCode/ciat_randomness.py`, with the pinned `ciat_randomness.json`.

### 11.88.1 The tests, checked before use

- **CIAT's own code.** The gate ports CIAT's five functions as written and holds the port to p-values computed by CIAT's C code: 70 windows, built from CIAT's source and its bundled cephes, with a naive DFT in place of FFTW, its only external library. The port agrees to 10⁻¹³ or better. One window, where a 3-bit pattern never occurs, gives NaN in C, and the port does the same.
- **SP 800-22.** The SP 800-22 versions of the same tests reproduce the published worked examples of Rev. 1a §2.1, §2.3, §2.6, §2.11 and §2.12 to six digits. For the DFT, the example counts the moduli from k = 1, without the DC term, although the text says "the first n/2". The gate follows the example, as CIAT's loop does.
- **Where CIAT departs from SP 800-22.** Its runs test counts equal neighbours, where SP 800-22 counts unequal ones, and it has no frequency prerequisite. Its approximate-entropy wrap bit is written `byteStr[0]&0x80>>7`, which C parses as `byteStr[0] & 1`: the first byte's low bit, not the first bit. Its DFT uses Rev. 1's threshold √(3n) and variance n · 0.95 · 0.05 / 2. The gate shows that the port reproduces CIAT only as written: corrected, the runs port misses 14 of 14 windows and the approximate-entropy port 3 of 13. On balanced windows these departures are statistically mild, but they are departures from the standard.

### 11.88.2 How the streams are read

Every stream is 100 sequences of 8192 bits from one fixed, seeded key, with structured inputs on purpose: counter plaintexts, counter nonces, all-zero blocks. The suite's `os.urandom` is replaced by a seeded SHAKE-256 stream, so HPKE's ephemeral keys, HKEX-RNL's ring samples and the KEM's errors are reproducible.

- **SP 800-22's way.** For each of the six p-values (serial gives two), the share of sequences with p ≥ 0.01, and the uniformity of the p-values (SP 800-22 §4.2). A stream fails a test when it crosses a **family-wise** threshold, with FWER 0.01 over every check: at least 8 of 100 failing sequences, or uniformity below 6.4 × 10⁻⁵. SP 800-22's own per-check rule is printed beside it. Over 78 checks that rule flags about one by chance, so a stream it flags is re-drawn on an independent sample of 400 sequences.
- **CryptoLocator's way.** The same bytes are cut into CIAT's windows, non-overlapping so the windows are independent. Each test's pass share is compared with a SHAKE-256 stream of the same length, with a family-wise two-proportion test.
- **One exception, computed exactly.** The DFT's p-value is a function of one integer count, so it lies on a lattice of a few dozen values. Under the test's own null model, the ten uniformity bins get masses from 0.073 to 0.121 instead of 0.1. The uniformity rule therefore fires on an ideal source with probability 1.6 × 10⁻³ at 100 sequences and 5.6% at 400, against a nominal 10⁻⁴. A sampled check confirmed it: 400 SHAKE-256 sequences gave a DFT uniformity P_T of 1.9 × 10⁻⁷. The DFT is judged by its pass proportion only.

**Controls.** The SHAKE-256 stream fails nothing. A stream biased to P(1) = 0.52 fails the frequency test, a Markov stream (each bit repeats the last with probability 0.55) fails runs, serial and approximate entropy, and a periodic stream fails the DFT. So every test fires, in both readings.

### 11.88.3 The results

| stream | SP 800-22 (family-wise) | CIAT windows |
|---|---|---|
| HSKE-NL-A1 keystream, A2, A3, `twk`, `twk --v3`, Duplex-V3 | passes | passes |
| HFSCX-256 of counters | passes | passes |
| HKEX-GF secrets, HKEX-RNL raw keys (n = 1024), KEM keys | passes | passes |
| HPKE-NL ciphertexts | passes | passes |
| **classical HSKE**, counter plaintexts | **fails all five** | fails four |
| **classical HPKE** ciphertexts | passes | **fails serial and approximate entropy** |

SP 800-22's per-check rule flagged one passing stream, A1, on runs and on serial's second p-value, each at 4 of 100: the smallest count that trips the rule. The independent re-draw of 400 sequences flags nothing (3, 5 and 3 failing).

**Why the two classical rows fail.**
- **HSKE** is fscx_revolve, an affine map of the plaintext. On counter plaintexts its output is a linear image of a counter, so it fails every test.
- **HPKE's** ciphertext of a fixed plaintext is a linear image of the El Gamal key through fscx_revolve's key map. That map has rank 130 at n = 256, which is §2's co-rank 126 (TODO #210). The gate measures the 3200 ciphertext blocks directly: they span 130 dimensions, where HPKE-NL's span all 256. CIAT's 32-byte windows hold one block each and catch it; SP 800-22's tests at 8192 bits do not.

Both rows are already demo-only in SECURITY.md, for these reasons among others.

### 11.88.4 What it changes

**Established:**
- Every non-linear stream passes CIAT's five tests, in both readings.
- Two known structural weaknesses of the classical layer show up in randomness tests too, one of them only in CIAT's short windows.
- CIAT's code has three departures from SP 800-22, documented with evidence.

**Unchanged:** every rating. Passing randomness tests is necessary, not sufficient: these tests say nothing about attacks they do not model, such as the trail analyses of TODO #257 or Pohlig–Hellman on GF(2²⁵⁶)*.

**Caveats.**
- One key per stream and structured inputs. Other inputs, such as low-weight plaintexts or related keys, are not run.
- 100 sequences of 8192 bits per stream is SP 800-22's minimum sample size, so the tests have little power against small biases.
- The CIAT reference values come from a build that replaces FFTW with a naive DFT. The DFT values agree with the port to rounding, so the replacement is not a source of error at this size.


## 11.89 v3's exact linear slope at n = 22 and 25 — TODO #257, item (3), nineteenth pass (v20.0.6)

§11.87 certified 24 keys at n = 20, at 17 to 33 minutes per key. That cost set how far it could go. This pass makes the helper `v3_ring_cert.c` skip work it can prove irrelevant, so the comparison reaches two more widths: n = 22 (rows 5, 5, 5, 7) and n = 25 (rows 5, 5, 5, 5, 5). The gate is `SecurityProofsCode/nl_fscx_v3_wider.py`, with the pinned `nl_fscx_v3_wider.json`.

### 11.89.1 Block pruning

The helper builds each LAT entry from two tabulated halves: a 2-vector L(aL) for the left rows and a 2-vector r(aR) for the right rows, with entry |L(aL) · r(aR)|. Fix an output mask v and a right-half mask aR. Then every entry of that block is at most mL · (|r0| + |r1|), where mL is the largest component of any L(aL). Each pass of the certificate only needs entries above a threshold:

- when collecting edges, entries of at least 2^−CAP;
- when looking for violators of the potential, entries above 2^pot[u] · 2^(−pot[v] − λ) for some u, and so above that value at the smallest pot[u].

A block whose bound is below the pass's threshold contains no entry the pass would use, so the helper skips the whole block. The skip is exact: it relies only on an upper bound. The helper prints the same result with and without it: verdict, mean, number of passes, number of edges kept, least edge weight and cycle.

The gate checks this directly. On keys whose exact μ §11.85 pinned, at n = 14 (5 keys, 2 of them with μ below their least single-row cycle) and n = 17 (3 keys), the helper runs at μ − 10⁻⁶ and μ + 10⁻⁶, once pruned and once with `NOPRUNE=1`. Both runs print identical lines, and both give the pinned verdicts. The pruned runs skip blocks in every pass. As a control, a threshold made deliberately unsound (`PRUNE_X=8`) keeps only 63 of 27 837 edges on an n = 14 key and certifies "no cycle" at μ + 10⁻⁶, where a cycle of mean μ exists. So a pruning that dropped a needed edge would show.

Most blocks are skipped: at n = 22, all but about one in 10⁵. One certificate now takes about 3 seconds at n = 17 (17 s without pruning), 13 seconds at n = 20 (formerly 17 to 33 minutes), 2 to 5 minutes at n = 22 and about 1.9 hours at n = 25, all on 8 threads. The gate re-certifies all 24 of §11.87's n = 20 keys with the pruned helper and gets the pinned verdicts.

### 11.89.2 The samples

The keys are seeded as in §11.87. For each key, the least single-row cycle comes from the exact local tables, and the helper asks whether any cycle of the whole round has mean below that value minus 10⁻⁶.

| n | rows | keys | least single-row cycle | a cycle of the round below it | μ |
|---|---|---|---|---|---|
| 22 | 5, 5, 5, 7 | 12 uniform | 1.4245 to 1.9860 | none | equal to the least single-row cycle for every key |
| 22 | 5, 5, 5, 7 | 12 worst class | 1.4150 for all | none | exactly 1.4150 for every key |
| 25 | 5, 5, 5, 5, 5 | 1 worst class | 1.4150 | none | exactly 1.4150 |

Every key was certified in a single run, at its own single-row value. The run took about 2.9 hours: 59 minutes for n = 22 and 113 minutes for the n = 25 key.

### 11.89.3 What it changes

**Established, in sample:** the series §11.85.5 began now reads:

| n | rows | keys | μ below the least single-row cycle |
|---|---|---|---|
| 10 | 5, 5 | all 1024 | 766 |
| 14 | 7, 7 | 2048 | 134 |
| 17 | 5, 5, 7 | 120 | 0 |
| 20 | 5, 5, 5, 5 | 24 | 0 |
| **22** | **5, 5, 5, 7** | **24** | **0** |
| **25** | **5, 5, 5, 5, 5** | **1** | **0** |

n = 22 puts a 7-bit row in a ring with middle rows, which n = 20 did not have. At that width the round's cycles include the 5 + 5 + 7 window and the three-row wraps through the 7-bit row, shapes §11.86 left unchecked. n = 25 is the first width with five rows, so a cycle can cross three middle rows. In both, no cycle undercuts the least single-row cycle, and the worst class still sits exactly on the 1.4150 ceiling.

**Not established:** a floor at n = 256. These are samples at two more widths, and the n = 25 sample is a single key. The only proven floor for cycles across three or more of n = 256's rows is still §11.34.2's 0.1926.

**Unchanged:** the ceiling (1.4150, a linear margin of at most 1.77×) and every v3 rating.

**Caveats.**
- The n = 22 sample is 24 keys, and n = 25 has one key. n = 23 has no partition into 5- and 7-bit rows, and n = 24 is divisible by 3, where the factoring does not apply.
- The certificates are exact up to the floating-point logarithm and potentials, held to a 10⁻⁹ tolerance against λ = the key's single-row value − 10⁻⁶.

## 11.90 A floor on v3's linear slope at n = 256 for every key — TODO #257, item (3), twentieth pass (v20.0.7)

§11.87 and §11.89 measured μ exactly at n = 20, 22 and 25, but only on samples of keys. At n = 256, the only floor that held for every cycle of the round was §11.34.2's 0.1926. This section proves a better floor from the round's row structure, valid at any width and for any key. The gate is `SecurityProofsCode/nl_fscx_v3_top_row.py`, with the C helper `v3_top_row.c` and the pinned `nl_fscx_v3_top_row.json`.

### 11.90.1 The LAT as a chain of row matrices

The masks here are input masks u on x, not masks on M x as in §11.87. In these coordinates M is local: y_i = x_{i−1} ⊕ x_i ⊕ x_{i+1}. A χ row therefore depends on its own x bits, on the two x bits next to it, and on the carry from below.

So every LAT entry is a product of one 8 × 8 matrix per row. The state between two rows is (carry, the top x bit of the lower row, the bottom x bit of the upper row). The two x bits that close the ring, x_{n−1} and x_0, are summed outside the product. Every matrix entry is an exact dyadic rational, and the factoring needs no inverse of M, so it holds at every n, including n divisible by 3.

The gate checks every entry against the Walsh transform: all 2²⁰ entries at n = 10 and all 2²⁴ at n = 12, with zero difference. Flipping one δ bit of the top row's matrix makes the chain miss by 1.03, which shows the check would catch a wrong chain.

### 11.90.2 The topmost active row

Let h(u) be the highest row in which a mask u is non-zero. Three facts about the round constrain how h can change from one round to the next:

- Rows below a row see it only through its lowest x bit, which feeds the y bit just below it.
- Carries only go up.
- x_{n−1} wraps into y_0.

Together they give a structure lemma. A move u → v with non-zero correlation does exactly one of the following:

- It stays in the same top row.
- It rises, but only to the top row.
- It falls by exactly one row, and only when u's row mask is that row's lowest bit.
- It leaves the top row from its highest bit (or from both end bits) for any lower row, through the wrap and the carry chain.

Each move is charged to its topmost active row. Every row below that one has a matrix norm of at most 1. Every row above it is inactive and passes on a vector of ones. That gives a lower bound on the weight of each kind of move:

- **staying:** the row's largest correlation over every carry-in and boundary state, with the carry-out summed;
- **falling:** the same, with the sign of the upper row's lowest bit carried along;
- **rising:** the top row's correlation with input mask 0. For any other row this correlation is exactly 0, which is why h can rise only to the top row.

In the top row, the bound has to handle the wrap bits x_{n−1} and x_0. It can either average over them or couple the top row's matrix to row 0's. The middle rows cannot undo the coupling, because their product has norm at most 1.

The gate checks the lemma and the bounds against every non-zero LAT entry at n = 10, 12 (rows 5, 7 and 7, 5), 14 and 15, and at n = 17 under `--full`. At n = 17 that is 7.8 × 10⁹ entries. None has a shape the lemma forbids, and none weighs less than its bound, in the plain or the coupled form. As a control, a bound that assumes a carry-in of 0 in every row (true only of row 0) puts 66 059 entries at n = 15 below it.

### 11.90.3 The floor

By the lemma, h can only stay or fall by one row, except for a jump to the top row. So a cycle either stays inside one row, or it is a chain of loops through the top row:

1. jump into the top row;
2. walk within the top row to an exit mask;
3. descend row by row, or wrap down;
4. walk within the row where the descent stops;
5. jump back to the top row.

For a candidate λ, every stay cycle and every loop is checked to be non-negative with edge weights (cost − λ). Each row's part is a shortest walk among its 2⁵ or 2⁷ masks. The largest λ that passes, found by bisection, is a lower bound on μ. On every key whose exact μ earlier passes pinned (n = 14, 17, 20, 22), the floor is at most μ.

| at n = 256 | floor on μ |
|---|---|
| every key: every row's δ chosen by an adversary | **0.5406** |
| per key, top row coupled with row 0: 400 uniform keys | 0.7471 to 0.8535, median 0.8119; 303 (76%) at least 0.8 |
| per key, 100 keys of the worst LSB class | 0.7473 to 0.8506, median 0.8085; 65 (65%) at least 0.8 |

In the every-key bound, the binding constraint is the top row's stay cycles, where averaging over the wrap bits gives up most. Coupling the top row with row 0 removes that. What then holds the remaining keys below 0.8 is a loop that descends deep into the word and jumps back to the top row. The bound charges such a jump only for the top row, although the carry has to cross every row in between. Forbidding jumps from any row below the top's neighbour lifts 79 of 80 sampled keys above 0.8. That is an upper limit on what a better treatment of the jump could give, not a result.

### 11.90.4 What it changes

**Established:** at n = 256, every linear cycle of v3's round costs at least 0.5406 bits per round, for every key. This is a proof, not a sample: about 2.8 times §11.34.2's 0.1926. It also proves the structure lemma at every width.

**Established, per key:** for 76% of the uniform keys sampled (65% of the worst class), μ ≥ 0.8. For those keys, this certifies the bar the v3 rating conjectures.

**Not established:** μ ≥ 0.8 for every key. For the other sampled keys this bound stays between 0.747 and 0.8, against an exact μ that every measured width puts much higher. The gap is the bound's, in how it charges deep jumps, not a measured weak key.

**Unchanged:** the ceiling (1.4150) and every v3 rating, since the conjecture stays a conjecture for the keys the bound does not certify.

**Caveats.**
- The matrices are exact. The logarithms, shortest walks and bisection are in double precision, to about 10⁻⁹.
- The per-key floors certify the sampled keys only.
- The every-key floor is for n = 256's row layout (47 rows of 5 bits, then 3 of 7). The helper computes it for any layout of 5- and 7-bit rows.

## 11.91 A sharper per-key floor on v3's linear slope — TODO #257, item (3), twenty-first pass (v20.0.8)

§11.90 left 97 of 400 sampled uniform keys (35 of 100 worst-class) with a floor below 0.8. It blamed the jump back to the top row from deep rows, which its bound charges only to the top row. Instrumenting the bound shows that this is only part of the story. For the largest group of those keys (floor 0.7473), the binding constraint is a stay cycle inside the top row, not a jump. This pass tightens both moves. It reuses §11.90's helper `v3_top_row.c` (environment `JUMP=1`, `BELOW=1`) and its gate `nl_fscx_v3_top_row.py`, §6.

### 11.91.1 A rise pays for the rows it crosses

A rise from row h to the top row crosses rows h+1 to top−1, where u = 0. In the chain of §11.90.1, the top row's vector x_w (for each wrap value w) reaches row h through these rows. Below row h every matrix has norm at most 1, so the correlation is at most the sum over w of |T_h · A_{h+1} ⋯ A_{top−1} · x_w|∞.

Split any vector g on the 8 states (carry c, and the two shared x bits) into three parts:

- its uniform mean;
- its carry-even, zero-mean part;
- its carry-odd part.

The sup norm of g is at most the sum of the three parts' sup norms. For each row and each mask pair (u, v), the 3 × 3 matrix of block-to-block induced norms is exact: each block's unit ball is a polytope, so the maximum is reached at one of its 1, 6 or 16 vertices. Carrying the three norms down from the top row, maximised over v at every crossed row, bounds what reaches row h. Two exact facts make this bite. Given a row's input state, that row's y bits are uniform:

- A row with v = 0 sends the carry-even, zero-mean part to 0 and keeps the mean.
- A row with v ≠ 0 sends the mean to 0.

So the signal either decays on its way down or arrives at row h as a constant, and a constant pays row h's own stay cost.

The rise's cost now depends on (h, u_h, m), where m is the top-row mask it lands on. The floor therefore becomes a graph on the top row's entry masks. Each edge m → m′ is the cheapest loop: walk in the top row, descend or wrap, walk in row h to u_h, and rise to m′. λ is feasible when this graph and every row's stay walks have no negative cycle.

### 11.91.2 The top row meets the row below

A stay in the top row is bounded by the sum over w of max_s |x_w[s]|. This charges the rows below for nothing, but the row just below must turn the top row's vector into a vector on its own states. The rows under that one still have norm at most 1, so the stay's correlation is at most the sum over w of max_s |(T′ x_w)[s]|. Here T′ is the row below's matrix for its mask pair (u′, v′), and the bound is maximised over every such pair: 128 × 128 of them when that row has 7 bits. This is never above the old bound, because |T′|∞ ≤ 1. It holds alongside §11.90's coupling with row 0, and the larger of the two costs is used. Both refinements are applied as max(old cost, new cost), so no floor can fall.

### 11.91.3 Checks

- **Sound.** Every non-zero LAT entry respects the refined bounds:
  - at n = 10, at n = 12 (rows 5/7 and 7/5) and at n = 15 (rows 5/5/5);
  - at n = 14 (rows 7/7) in the default run;
  - at n = 15 with rows of 3, where a rise from row 0 crosses three rows.
- **Controls.** Each control puts entries below its bound, so a wrong refinement would show:
  - keeping only the mean's path through the crossed rows: 25 179 049 entries at n = 15, rows of 3;
  - taking the row below the top as inactive: 87 786 entries at n = 10.
- **Never above μ.** The refined floor is at most the pinned exact μ on every key checked: 16 keys at n = 14 (the gate checks 8), 120 at n = 17, and 24 each at n = 20 and n = 22. The least gaps are 0.805, 0.415, 0.564 and 0.438.

### 11.91.4 The floors

The same seeded keys as §11.90.3, at n = 256:

| per key | §11.90 | this pass |
|---|---|---|
| 400 uniform keys: least / median floor | 0.7471 / 0.8119 | 0.7744 / 0.8242 |
| uniform keys certified μ ≥ 0.8 | 303 (76%) | **383 (96%)** |
| 100 worst-class keys: least / median floor | 0.7473 / 0.8085 | 0.7831 / 0.8205 |
| worst-class keys certified μ ≥ 0.8 | 65 (65%) | **94 (94%)** |

Every key's floor rose, and none fell.

### 11.91.5 What it changes

**Established, per key:** μ ≥ 0.8 for 383 of the 400 sampled uniform keys and 94 of the 100 worst-class keys. These are certificates for those keys, at n = 256, in the sense of §11.90.4.

**Not established:**

- μ ≥ 0.8 for every key.
- A better every-key floor than 0.5406. Coupling with the row below depends on two rows' deltas and costs about half a minute per key, so it was not run with every row's delta adversarial.

The 23 sampled keys still below 0.8 sit at 0.774–0.8. That is the bound's shortfall: every exact μ measured on these rows (n = 14–25) is far higher.

**Unchanged:** every v3 rating and the conjecture behind it.

**Caveats.**

- The precision is §11.90.4's: exact tables, double-precision logarithms and shortest walks, to about 10⁻⁹.
- Regenerating the pinned sample takes about 9 hours at 8 threads on an aarch64 SBC, because coupling with the row below is memory-bound. The gate re-derives only one key in quick mode and four by default.

## 11.92 An every-key floor, coupled — TODO #257, item (3), twenty-second pass (v20.0.9)

§11.91 certified μ ≥ 0.8 for most sampled keys but left the every-key floor at §11.90's 0.5406, because its couplings depend on the deltas of two rows and were never run with the deltas adversarial. This pass runs the coupling of §11.90.3 (the top row with row 0, through the wrap bits) for every pair of deltas, and finds what stops the bound from going further. It reuses `v3_top_row.c` (`worst` mode, now with `WTOP` and `W0`, and a new `descent` mode) and adds §7 to the gate `nl_fscx_v3_top_row.py`.

### 11.92.1 Why the floor was 0.5406

In `worst` mode every row's delta is adversarial: each move's cost is the minimum over that row's deltas. Fixing only the top row's delta and leaving the rest adversarial gives floors from 0.5406 to 0.734 across its 128 values. The low ones are bound by the top row's own stays, which `worst` mode cannot couple with row 0 because it does not know row 0's delta. The fix is to fix both.

### 11.92.2 Every pair of deltas

Coupling the top row with row 0 depends only on their two deltas: d_top, 7 bits, and d_0, 5 bits. That is 128 × 32 = 4096 pairs. For each pair the gate's helper fixes those two deltas, couples the two rows as in §11.90.3, leaves the other 48 rows' deltas adversarial and computes the floor. Every key has some pair, so the least of the 4096 floors is a floor for every key:

| | §11.90 (every key) | this pass |
|---|---|---|
| every-key floor on μ at n = 256 | 0.5406 | **0.7331**, at (d_top, d_0) = (40, 7) and (104, 7) |
| the 4096 pair floors: least / median / largest | — | 0.7331 / 0.7407 / 0.7472 |

The sweep takes about 2.4 hours at 8 threads on an aarch64 SBC. The floors are pinned in `nl_fscx_v3_top_row_pairs.json` (`--regenerate-pairs` rebuilds them), and the gate re-derives the least pair, plus three seeded pairs by default. It also checks that each of §11.90.3's 500 sampled keys has a per-key floor at least its own pair's floor. It should, since the adversary's choice of the other deltas is a relaxation of the key.

### 11.92.3 What binds now

All 4096 pair floors are below 0.8, so this pass does not reach the conjecture for every key. The reason is a cycle that the bound allows in the rows nobody couples:

- land on a 5-bit row at mask i, paying that row's descent cost;
- walk in the row to its lowest bit;
- descend one row and repeat.

Its least mean over a 5-bit row's 32 deltas is **0.7309, at delta 2**. A long run of such rows drives the floor down toward it. On a 7-bit row the same chain costs 0.9019 (delta 14), so the 5-bit rows set the limit. Two attempts to lift it both failed:

- **Coupling each 5-bit row with the row below it**, that row's delta adversarial (`descent` with `BELOW=1`): the chain stays at 0.7309.
- **The rise refinement of §11.91.1, run with the deltas adversarial:** it does not move the floor at 50 rows, although it helps on short layouts.

The chain is a weakness of the bound, not of the round. On a key with delta 2 in every row, `v3_ring_cert.c` (new environment `DELTA`) certifies exact μ ≥ 1.4 at n = 10 (rows 5/5) and n = 20 (rows 5/5/5/5). §11.91's refined floor for the same keys is only 0.869 and 0.777.

### 11.92.4 What it changes

**Established:** at n = 256, every linear cycle of v3's round costs at least 0.7331 bits per round, for every key. Like §11.90.4's 0.5406, which it replaces, this is a proof over every key, not a sample. It is about 3.8 times §11.34.2's 0.1926.

**Not established:** μ ≥ 0.8 for every key. Within this family of bounds the descent chain caps any every-key floor near 0.7309 + ε. Getting past it needs a bound that charges a descent for the rows that follow, which the chain shows the round does charge.

**Unchanged:** every v3 rating and the conjecture behind it.

**Caveats.**

- The precision is §11.90.4's, to about 10⁻⁹.
- The floor is for n = 256's row layout, as in §11.90.4.
- The pinned pair table is checked against a re-derivation of only one to four pairs per run. Rebuilding all of it takes the 2.4 hours above.

## 11.93 Pair rows: the row below keeps its mask — TODO #257, item (3), twenty-third pass (v20.0.9)

§11.92 traced the every-key floor's limit to a descent chain through the 5-bit rows, at 0.7309. This pass finds why that chain is so cheap, removes the cause, and recomputes the every-key floor. It extends `v3_top_row.c` (environment `PAIR=1`, new mode `pairsweep`) and adds §8 to the gate `nl_fscx_v3_top_row.py`.

### 11.93.1 Why the chain was cheap

The bound charges each move to the topmost active row and lets every row below it act as a matrix of norm at most 1. That lets the row just below choose, at every step, whichever mask makes the active row's carry state worst, with no cost and no memory of the mask it chose the step before. Restricting the row below to mask (0, 0) in §11.92's chain lifts the chain from 0.7309 to 1.0. So the slack is the row below picking a fresh mask at every step.

### 11.93.2 Pair rows

A pair row tracks the row below's mask. In each 5-bit row r with a 5-bit row under it (rows 1 to 46 at n = 256), the nodes become pairs (a, b): a is the row's own mask and b is row r−1's mask, 31 × 32 = 992 nodes per row.

- **A stay** (a, b) → (a′, b′) costs −log₂ max_s |T_{r−1}[b][b′] · y_r[a][a′]|_s, where y_r[a][a′] is the stay vector of §11.90 (row r's matrix applied to a vector of 1s). Rows below r−1 still have norm at most 1.
- **A descent** onto row r, from row r+1 at its lowest bit, costs −log₂ max over u″ of max_s |T_{r−1}[u″][c] · y′_r[b][i]|_s. Here y′ is the signed vector of §11.90's descent, and row r−1's starting mask u″ is not tracked, so the worst one is taken.
- **Rises and wraps** keep their old costs, which do not depend on b.

Every pair cost is at least the old one, because |T|∞ ≤ 1. For every key, each edge takes its rows' worst deltas, independently of the deltas on any other edge. That is a relaxation, so the result holds for every key.

### 11.93.3 Checks

- **Sound.** Every non-zero LAT entry respects the pair costs with the actual masks, which are never below the graph's:
  - at n = 15 with rows 5/5/5, for two keys;
  - at n = 15 with rows of 3;
  - in the prototype also at n = 10, 12 and 15 for five further deltas, about 7 × 10⁸ entries in all.
- **Control.** Taking the row below as inactive, whatever its masks, puts 147 590 entries at n = 15 (312 601 with rows of 3) below the bound.
- **Never above μ.** On 36 keys with pinned exact μ (24 at n = 17, 6 each at n = 20 and n = 22), the pair floor is at most μ (least gap 0.415). It raises 32 of the 36 floors.

### 11.93.4 The chain and the floors

| | §11.92 | pair rows |
|---|---|---|
| descent chain, delta 2 in every row | 0.7309 | **1.4700** |
| descent chain, every edge's deltas adversarial | 0.7309 | **0.9111** |
| floor at n = 20, delta 2 in every row (exact μ ≥ 1.4) | 0.7770 | 0.8159 |
| floor at n = 256, (d_top, d_0) = (40, 7) | 0.7331 | 0.7723 |
| **every-key floor at n = 256** | 0.7331 | **0.7473** |

The chain no longer binds for any key: even with the adversary choosing every edge's deltas, it costs 0.911.

The every-key floor needs all 4096 (d_top, d_0) pairs. With rises costed as before, everything below the top row reduces, for each λ, to two numbers that depend only on d_0. The best loop from the top is min(seg + α, wrap + β), where seg and wrap are the top row's two exits and α, β depend only on d_0. `pairsweep` therefore computes the 4096 coupled top-row tables once, then bisects on λ with all pairs at each step. That takes 44 minutes at 8 threads on an aarch64 SBC, against an estimated 110 hours one pair at a time. At n = 20 its result matches a direct run of its binding pair to 10⁻¹⁰. The gate re-derives the n = 256 floor at its binding pair, (81, 31), and re-runs the whole sweep under `--full`.

### 11.93.5 What binds now

The 64 pairs that bind are the top deltas 16, 17, 80 and 81, each with every d_0. For those four, the top row's own stay cycle, coupled with row 0, costs 0.7473. Every other top delta's coupled stay cycle costs at least 0.8924. Coupling the top row with the row below it (§11.91.2) lifts this cycle: for top delta 81, on 8 of row 48's 128 deltas, it reaches 0.9536. That is an upper limit, not a result. At this width the coupling costs about 6 CPU-minutes per row-48 delta, so running it over all 128 for the four deltas would take about 7 hours at 8 threads.

Even then, the next limit is already visible. For the pair (40, 7), the cheapest loop descends from the top into row 48, a 7-bit row, walks there and rises back, at 0.7723. Pairing two 7-bit rows means 16 256 nodes per row, which the current method cannot handle.

### 11.93.6 What it changes

**Established:**

- At n = 256, every linear cycle of v3's round costs at least 0.7473 bits per round, for every key. This replaces §11.92's 0.7331. It is about 3.9 times §11.34.2's 0.1926.
- The 5-bit descent chain is not a limit of the round: tracking one more row puts it at 0.911 for every key.

**Not established:**

- μ ≥ 0.8 for every key.
- Per-key floors with pair rows on §11.90's 500-key sample. At n = 256, with every row's delta distinct, each key would take about 7 minutes.

**Unchanged:** every v3 rating and the conjecture behind it.

**Caveats.**

- The precision is §11.90.4's, to about 10⁻⁹.
- Pairing applies only to rows whose width plus the width of the row below is at most 10 bits; the 7-bit rows keep §11.92's costs.
- The every-key floor is for n = 256's row layout.

## 11.94 The row below the top: the rise and the top row's stays coupled — TODO #257, item (3), twenty-fourth pass (v20.0.10)

§11.93.5 left two limits on the every-key floor: the top row's own stay cycle for four top deltas (0.7473), and behind it a loop through row 48, the 7-bit row just below the top (0.7723). Both are lifted by coupling the top row with row 48. This pass adds that coupling to `v3_top_row.c` (environment `RISE=1`, with `PAIR=1`) and §9 to the gate `nl_fscx_v3_top_row.py`. **The every-key floor at n = 256 becomes 0.8099, above the 0.8 bar.**

### 11.94.1 The loop that bound (40, 7)

At (d_top, d_0) = (40, 7) the cheapest loop is three rounds:

| move | cost (bits) |
|---|---|
| rise from row 48, at mask 76, into the top row at mask 68 | 0.7473 |
| top-row stay 68 → 1 | 1.0930 |
| descent from the top row's lowest bit into row 48 at mask 76 | 0.4764 |
| **mean** | **0.7722** |

The rise was charged the top row's jump cost at[0][m], as if row 48 passed a vector of norm at most 1. But in this loop row 48 is active, at the mask its walk ended on.

### 11.94.2 The rise, coupled

For a rise u → v with h(u) = top − 1 = 48 and the top row going from mask 0 to m, the correlation is

corr = Σ_w e_(0,w)ᵀ · T_0 ⋯ T_47 · T_48[u′][v′] · x^m_w,

where x^m_w[s] sums the top row's matrix T_top[0][m] over the carry out, with the ring closed at w. The rows below 48 have |T|∞ ≤ 1, so

|corr| ≤ Σ_w max_s |(T_48[u′][v′] · x^m_w)[s]|.

This depends on row 48's own mask u′, which is where its walk in the loop ended. It is maximised over v′ and, for every key, over row 48's 128 deltas. For the loop above it costs 1.2585 instead of 0.7473. The rise is charged the larger of this and the old cost, so no cost falls.

Because the rise's cost now depends on u′, loops are no longer independent. The cycle check becomes a graph W on the top row's entry masks: W[m][m′] is the cheapest loop from entering at m to re-entering at m′. Rises from rows below 48 keep the old cost; rises from row 48 at mask u′ cost max(at[0][m′], R[u′][m′]). λ is feasible when W has no negative cycle and no row has a negative stay cycle.

### 11.94.3 The top row's stays, coupled

The top row's stay cycle that bound §11.93 at 0.7473 is lifted by §11.91.2's coupling with the row below, now with row 48's delta adversarial. Every stay cheaper than 1.6 bits (about 3 700 of the top row's 16 256 stays) gets −log₂ of the maximum, over row 48's masks (u′, v′) and deltas, of Σ_w max_s |(T_48[u′][v′] · x_w)[s]|. The other stays keep their cost. That takes about 3.5 minutes per top delta at 8 threads. For (81, 31), §11.93's binding pair, the floor goes from 0.7473 to 0.9128.

### 11.94.4 Checks

- **Sound.** Every non-zero LAT entry respects the costs with the actual masks, at n = 14 (rows 7/7, where the row below the top is row 0) and at n = 15 (rows 3/5/7, 3/7/5, 5/5/5, 5/3/7 and 3/3/3/3/3), about 1.4 × 10⁹ entries. The coupling lifts all but a few of the rises from the row below the top above the old bound (4 of 814 413 at 7/7 and 1 532 of 6 955 005 at 5/5/5 sit exactly at it, none below), and at 7/7 the coupling is exact for some entries (least slack 0).
- **Control.** Counting only one of the four ring states w in the rise's coupling puts 577 465 entries at n = 14 (530 068 at n = 15, rows 3/5/7) below the bound.
- **Never above μ.** On 52 keys with pinned exact μ (40 at n = 17, 6 each at n = 20 and 22), the floor is at most μ (least gap 0.415). It raises 30 of the 52 floors over §11.93's.
- **The sweep.** `pairsweep` with `RISE=1` adds, per d_0, row 48's walk-end values per mask beside §11.93.4's α and β. It computes the rise tables and the top-stay coupling lazily, only for top deltas with an infeasible pair at the λ being tested, and at most `LAZYCAP` (8) per λ. A λ whose infeasible pairs would need more is declared infeasible, which can only lower the result. At n = 256 the sweep built rise tables for 12 top deltas and coupled the stays of 6. It took 74 minutes at 8 threads on an aarch64 SBC. A direct run of its binding pair reproduces it to 10⁻¹⁰.

### 11.94.5 The floors

| | §11.93 | this pass |
|---|---|---|
| (40, 7) | 0.7723 | 0.8082 |
| (81, 31) | 0.7473 | 0.9128 |
| **every-key floor at n = 256** | 0.7473 | **0.8099**, at (104, 25) |

### 11.94.6 What it changes

**Established:** at n = 256, every linear cycle of v3's round costs at least 0.8099 bits per round, for every key. That is above the 0.8 bar that the ratings of HSKE-NL-A3 and `twk --v3` conjecture for v3's linear slope (TODO #345), and about 4.2 times §11.34.2's 0.1926.

**Not established:** anything about v2. The v2 conjectures (key-averaged cost ≥ 1.71 / 0.865) are untouched, so HSKE-NL-A2 and `twk` stay where they are, and item (1)'s monotonicity question is still open.

**Rating, by the maintainer's decision (v20.0.10):** HSKE-NL-A3 and `twk --v3` drop "(conjectured)" and read "Production-track", since the one conjecture they were rated on is now proven at n = 256. They are the only symmetric production-track rows without it, and the step is narrow. What is proven is a trail bound with a margin of 0.0099. v3 still has no PRF/SPRP reduction, so `twk --v3`'s STPRP question stands, and linear hulls are not covered. A flaw in this section's bound would put "(conjectured)" back. HSKE-NL-A2 and `twk` keep it. `v2_v3_rating_review.py` holds SECURITY.md to this, with a control that fires on a v3 row still marked conjectured.

**Caveats.**

- The row tables are exact dyadic rationals; logarithms, shortest walks and the bisection are in double precision, to about 10⁻⁹. The margin over 0.8 is 0.0099.
- For every key, the adversary picks each row's delta per edge, independently of the deltas on any other edge. That is a relaxation, so the floor holds for every key but is not tight.
- The floor is for n = 256's row layout (47 rows of 5 bits, then 3 of 7).
- It bounds the linear slope μ, the mean cost of a cycle of the mask graph; it says nothing about v3's differential axis.

## 11.95 v2's linear slope from the sweep of the highest mask bit — TODO #434, split from #257 (v20.0.11)

HSKE-NL-A2 and `twk` rest on v2's key-averaged linear per-round cost at n = 256 staying at or above 0.865 (TODO #345). §11.46 and §11.47 showed that one v2 round can cost about 0, so no per-round floor exists and any bound has to amortise over a cycle. They also closed the edge-local potential routes. This section tries a cycle-level route that uses a structural fact no earlier pass turned into a bound. Script: `SecurityProofsCode/v2_sweep_bound.py`, with `v2_sweep_bound.c`.

### 11.95.1 The sweep lemma

Write the round as x ↦ Mx + δ, with M = I ⊕ ROL ⊕ ROR. M is symmetric, and B's XOR and #245's round constants only flip signs. A linear trail is a sequence of masks γ before the addition. The edge γ → γ′ costs −log₂|C_δ(γ, Mγ′)|, where C_δ is the correlation of x ↦ x + δ, a product of 2×2 carry transfer matrices.

- **Equal highest bits.** C_δ(γ, β) ≠ 0 needs msb(γ) = msb(β). At the higher of the two, the carry vector's two entries come out equal and opposite, and every bit above preserves their sum, so the correlation is 0.
- **The highest bit descends.** If msb(γ′) ≤ n − 3, then msb(Mγ′) is msb(γ′) + 1 when γ′₀ = 0, and n − 1 when γ′₀ = 1.

So every edge is one of three kinds:
- a **descent** from highest bit h to h − 1;
- a **wrap** from h = n − 1 down to any lower highest bit, with γ′₀ = 1;
- a **return** into the top two positions, n − 2 or n − 1.

Outside the top two positions the highest bit can only fall, so every cycle passes through them.

### 11.95.2 The bound

A node is (h, the w − 1 mask bits below h). Everything below the window is left free, and the bound on an edge is the best correlation over every completion of those bits. That maximum is computed exactly. The correlation is a linear function of the carry vector after the free prefix, so its largest absolute value is reached at a vertex of the 2-D convex hull of the vectors that prefix can produce, and that hull is built bit by bit from the transfer matrices. Bits of Mγ′ that the target's window does not fix are minimised over. The least cycle mean of this graph is a lower bound on μ. It is computed by bisection: at each λ, the shortest paths between the top two layers, then Floyd–Warshall on those layers.

### 11.95.3 Checks

- **The chain is exact.** The transfer matrices give every correlation at n = 6 (all 262 144 (δ, γ, β) triples), against brute force.
- **Sound.** At n = 10 (three keys, w = 3 and 5; default: also n = 12 at w = 7), every non-zero edge of the real mask graph is an edge of the window graph and costs at least its bound.
- **Control.** Dropping the hull, so that the free prefix is the single vector (1, 0), puts 1 538 edges below their bound and 2 816 outside the graph at n = 10.
- **Never above μ.** On pinned n = 20 keys with exact μ (12; default 40), the floor is at most μ (least gap 0.62).

### 11.95.4 What it reaches

| | w = 5 | w = 7 |
|---|---|---|
| n = 20, 12 pinned keys, mean floor / mean μ | 0.148 / 1.190 | 0.191 / 1.190 |
| n = 256, eight keys, floor | 0.04 – 0.30 (mean 0.19) | 0.23 – 0.31 on four |
| n = 256, top-only steps removed | 0.18 – 0.52 | |

This is v2's first nonzero linear floor at n = 256, and it is far below 0.865. Widening the window from 5 to 7 bits raises it by a few hundredths; w = 9 costs about 16 times w = 7 and was not run to completion.

### 11.95.5 Why it stops there

The lemma constrains only the HIGHEST mask bit, and a cycle can keep that bit in the top two positions forever. For such a cycle the lemma says nothing about the lower bits, which carry the whole carry chain, so the bound collapses to one round with them free. On 34 of 40 pinned n = 20 keys the least cycle uses such top-only steps, and on 17 it consists of nothing else. Removing those steps does not rescue it either: cycles that do sweep can wrap after a few rounds, so the sweep never charges them for the width. The floor with them removed is no higher at n = 256 than at n = 20. A bound driven by the highest bit cannot amortise over the width; what it would need is a handle on the lower bits of consecutive masks, and that is the edge-local territory §11.43–§11.46 measured falling as 1/n.

### 11.95.6 What it changes

No rating moves: HSKE-NL-A2 and `twk` stay conjectured. TODO #434 closes with this finding. TODO #433, the window certificate on the linear axis, is the other route split from #257 and stays open. *Superseded: TODO #433 closed in v20.0.11 (§11.96).*

## 11.96 v2's linear axis: the window certificate, made exact with signed hulls — TODO #433, split from #257 (v20.0.11)

§11.44 solved #257's window certificate at n = 256 on the differential axis only: four keys got 0.54–0.90 against 1.71. This section builds the linear one. Script: `SecurityProofsCode/v2_lin_cert.py`, with `v2_lin_cert.c` and the pinned tables in `v2_lin_cert.json`.

### 11.96.1 The certificate

The linear mask graph has a node γ (the mask before the addition) and edges γ → γ′ of weight −log₂|C_δ(γ, Mγ′)|. For any potential φ, μ ≥ min over edges of w + φ(γ) − φ(γ′), because φ cancels around a cycle. As in §11.44, φ(x) is a sum over positions s of a shared table F[the k bits of x at s][the k bits of δ at s], with k = 4 here.

The minimum is a pass over bit positions. The state is the last k − 1 bits of γ and γ′ plus two non-zero flags, and the first k − 1 bits of both masks and γ′ at position n − 1 are enumerated, because the windows and M wrap around.

### 11.96.2 Why the seventh pass's DP does not carry over, and what replaces it

§11.44's DP kept the carry vector as two non-negative slots and merged states by componentwise maximum. For probabilities that is nearly exact. A correlation, however, is a signed sum, and taking absolute values drops every cancellation: a single top-bit mask, for example, has true |C| = |1 − 2·frac| but relaxed value 1. At this pass's own tables, that relaxation certifies nothing: every value is negative.

Here each state carries instead the convex hull of the signed carry vectors that reach it, together with their negations. Every step is linear in the vector, and the objective is the largest |linear functional|, which is reached at a hull vertex. Merging by hull therefore loses nothing, and the DP's value IS the minimum. This is the same tool as §11.95.2, used inside a DP.

The table F is chosen by trust-region constraint generation in HiGHS. The candidate edges are traced from the DP through back-pointers kept on the hull vertices. Whatever table the search stops at, the DP's value at that table is a sound floor.

### 11.96.3 Checks

- **Exact.** On random tables at n = 7 and 8 (k = 3 and 4), the DP equals the brute-force minimum over every edge, to 5·10⁻¹¹.
- **Control.** Keeping one vertex per hull, an inner approximation, overshoots that minimum on 4 of 6 tables.
- **Never above μ.** The eight pinned n = 20 certificates are each at most exact μ (least gap 0.54).
- **The solver reproduces.** One n = 20 key, re-solved from F = 0, gives its pinned value. This check needs highspy; without it the gate prints a NOTE and skips it.

### 11.96.4 The floors

| | certified | against |
|---|---|---|
| n = 20, eight keys with exact μ | 0.09 – 0.75 | 0.14 – 0.54 of μ, mean 0.41 |
| n = 256, four keys (seed 4340) | 0.275, 0.288, 0.065, 0.450 (mean 0.27) | the 0.865 bar |

Each n = 256 search stopped when the LP inside its final trust region (radius 0.001) agreed with the certificate to 10⁻⁴. The certified value is concave in the table, so this is close to the certificate's best for 4-bit windows, but the stopping rule does not bound the gap. A 5-bit window costs about 25 times as much per DP call (35 s at n = 256) and was not run.

### 11.96.5 What it changes

v2's linear axis now has the window certificate at the deployed width, and it does not reach the bar. Its share of the bar (0.08–0.52) is about what the differential certificate reached against 1.71 (0.32–0.53), as the falling share of §11.43–§11.44 predicted. Together with §11.95, both routes split from #257 give sound, positive v2 linear floors at n = 256, and both are far below 0.865.

No rating moves: HSKE-NL-A2 and `twk` stay conjectured. TODO #433 closes with this finding.

## 11.97 The period series to n = 22 — TODO #257, twenty-fifth pass (v20.0.12)

§11.51 left #257's item (1) at one question: does the per-period increment P(n) = E[μ at n + 3] − E[μ at n] keep falling by a steady ratio, or does the ratio itself fall? A steady ratio levels E[μ] well above the bars; a falling one leaves it near 2× them or lower. The next period in n = 256's residue class (1 mod 3) is P(19), and it needs one exact solve at n = 22 per pair. §11.53's implicit-edge mode of the certified solver does that in about 9 min (linear) to 19 min (differential) at under 1 GB, so the cell was solved at §11.50's size. Script: `SecurityProofsCode/period_series_n22.py`, with the pinned `period_series_n22.json`.

### 11.97.1 The sample

500 pairs per axis from `period_series_n19.py`'s own draws (seed 2257, start n = 19): a uniform non-degenerate 19-bit delta and the same delta with three uniformly random bits inserted, solved exactly at both widths. The run took 36 h at 7 solves in parallel on an aarch64 SBC, so it is pinned. The gate shows the file is the whole seeded sample in draw order, and re-solves the cheap n = 19 end of a prefix plus one whole pair, n = 22 included (max difference 4.5·10⁻¹⁰).

### 11.97.2 The period

With §11.50's estimator (the run-count control variate at its exact mean):

| | differential | linear |
|---|---|---|
| P(13), 13 → 16 (§11.50) | 0.357 ± 0.006 | 0.199 ± 0.003 |
| P(16), 16 → 19 (§11.50) | 0.244 ± 0.010 | 0.157 ± 0.005 |
| **P(19), 19 → 22 (new)** | **0.191 ± 0.008** | **0.137 ± 0.004** |
| P(16) / P(13) | 0.684 ± 0.030 | 0.789 ± 0.028 |
| **P(19) / P(16)** | **0.783 ± 0.045** | **0.872 ± 0.038** |
| local exponent, 13 → 16 then 16 → 19 | −2.02 then −1.55 (change +0.47 ± 0.55) | −1.26 then −0.87 (change +0.39 ± 0.43) |
| E[μ] at n = 22, uniform deltas | 2.774 ± 0.012 | 1.452 ± 0.008 |

1. **E[μ] still rises**: P(19) is 25 and 34 standard errors above zero.
2. **P still falls**, from P(16), by 4.2 and 3.1 standard errors.
3. **The ratio does not fall further.** P(19)/P(16) is at or above P(16)/P(13) on both axes, +1.8 standard errors each. That is not a significant rise, but it is not the further fall §11.51 left open, and the local exponent does not steepen either. A control lowers every pinned n = 22 value by 0.04 (differential) or 0.03 (linear), about one period's further fall, and the ratio check fires on it.
4. **The two samples of E[μ] at n = 19 agree**: the end of P(16) and the start of P(19) differ by 1.1 and 0.8 standard errors.

E[μ] at n = 22 over uniform deltas, 2.774 / 1.452, sits slightly above the key-sampled 2.757 / 1.430 of §11.60, as §11.54 found uniform deltas do.

### 11.97.3 Where the measured ratios would leave E[μ]

If every later period kept one measured ratio r, E[μ] would level at E[μ at 22] + P(19)·r/(1 − r). These are scenarios, not bounds, and the gate prints them without scoring them:

| ratio held | differential | linear |
|---|---|---|
| the new one, P(19)/P(16) | 3.46 (2.02× the bar 1.710) | 2.38 (2.75× the bar 0.865) |
| the previous one, P(16)/P(13) | 3.19 (1.86×) | 1.96 (2.27×) |

### 11.97.4 What it changes

Item (1) of #257 asked whether the ratio holds or keeps falling. Over the first period past n = 20, in n = 256's class, it holds: the fall did not steepen. This is evidence for the v2 conjecture behind HSKE-NL-A2 and `twk`, not a proof of it: one more measured period, and nothing here excludes a later period falling faster. No rating moves; both rows stay production-track (conjectured).

---

## 11.98 Exact trail search at n = 256 cannot prove v2's bar — TODO #436, split from #257 (v20.0.13)

Reproduce with `python3 SecurityProofsCode/v2_trail_search_reach.py`; it exits non-zero if a finding below stops reproducing. It reads the pinned exact W(1..2n) of `v2_transient_series.json` and solves nothing.

### 11.98.1 The route

For one key let W(r) be the least weight of any r-round trail. W is superadditive, so by Fekete's lemma μ = sup W(r)/r (`v2_discount_share.py` §1 gates both facts). So W(r)/r is a **proven** floor on that key's μ for every r. An exact r-round search at the deployed width — a SAT/SMT model of addition by a constant, as in Azimi et al. (ePrint 2020/1025), with its weight error subtracted — would give proven per-key floors at n = 256, leaving only the average over keys statistical. The literature review that split #436 and #437 from #257 ranked it first.

It stands or falls on r*, the fewest rounds at which W(r)/r clears the bar on μ (1.71 differential, 0.865 linear), because W(r) = μ·r + c(r) with a start-up discount c < 0 (§11.57).

### 11.98.2 The rounds it needs

Over the 1243 pinned stratified keys, n = 10..20, among keys whose μ is at least 1.3× the bar (so that "never reaches" does not set the median):

| n | differential: median r*/n | linear: median r*/n |
|---|---|---|
| 14 | 0.57 | 0.57 |
| 16 | 0.56 | 0.56 |
| 17 | 0.47 | 0.53 |
| 19 | 0.47 | 0.53 |
| 20 | 0.45 | 0.45 |

The median drifts down slowly, so scaling it to n = 256 (115–128 rounds) is not the argument. The argument is the discount. W(r)/r ≥ bar means r ≥ |c(r)| / (μ − bar), and |c| grows with n: E[c(2n)]/n is −0.45 differential and −0.24 linear at n = 20, and still deepening, and c(r) is already about that deep a few rounds in (§11.57.3(b)). Holding the discount at its n = 20 share and setting μ to the highest level any measured period ratio extrapolates to (3.46 and 2.38, §11.97.3) — both choices favour the search — the typical key at n = 256 still needs about **66 rounds differential and 40 linear**. Exact trail searches over ARX words of 64–128 bits reach roughly 20 rounds.

Every key whose own μ is below the bar never reaches it, as Fekete's bound W(r)/r ≤ μ requires. The control removes the discount (W(r) := μ·r): the median r*/n then falls below 0.1 at every width, so the 0.4 check fires — the finding is the discount, not the bar.

### 11.98.3 What it changes

An exact search proves floors only for r far below n/2 at n = 256, where W(r)/r is still mostly discount. TODO #436 is closed with this adverse finding. No rating moves: HSKE-NL-A2 and `twk` stay "Production-track (conjectured)". TODO #437, the annealed model of §11.37 made rigorous by Markov's inequality over δ, was its sibling. It was closed adverse in v20.0.19: an exact expectation over δ can be computed at n = 256 only for cycles up to length 5–6, and the measured optimal cycles are 10–22 long (TODO_DONE.md #437).

---

## 11.99 A KEM on HKEX-RNL's ring — TODO #455 (v22.0.1)

HKEX-RNL is a two-round key exchange, not a KEM. TODO #455 asked whether the ring it already deploys — $n = 1024$, $q = 65537$, CBD(1) secrets, about 206 classical Core-SVP bits (§11.4.3) — can carry a KEM in the style of Saber, reusing that analysis instead of adding a problem family. It set six questions. The gate is `SecurityProofsCode/rnl_kem_lwr.py`, which answers the four that are computations and is deterministic in every verdict.

The answer is yes, and the interesting part is not that it works. It is **which modulus it works at**. The suite holds HKEX-RNL at $p = 4096$ deliberately, with the comment that lowering it "buys security bits but costs DFR (p=1024 -> ~1 failure in 1500)". That cost belongs to Peikert reconciliation, not to the ring, and a KEM does not reconcile.

### 11.99.1 The construction, and what its error is made of

Saber's shape over $R = \mathbb{Z}\lbrack x\rbrack/(x^n + 1)$ modulo $q$, with one message bit per coefficient at scale $(q+1)/2$:

$$\text{KeyGen: } s \leftarrow \text{CBD}(1)^n, \quad b = \text{round}(a s, p), \quad \text{pk} = (\text{seed}, b)$$

$$\text{Encaps: } u = \text{round}(a s', p), \quad v = \text{round}(\text{lift}(b, q) s' + \text{encode}(m), T)$$

$$\text{Decaps: } x = \text{lift}(v, q) - \text{lift}(u, q) s, \quad m' = \text{decode}(x)$$

Write $\text{lift}(b, q) = a s + e_b$ and $\text{lift}(u, q) = a s' + e_u$. The encapsulator holds $(a s + e_b) s'$ and the decapsulator holds $(a s' + e_u) s$. The shared $a s s'$ cancels, leaving

$$D = e_b s' - e_u s + e_T$$

with $e_T$ the compression error on $v$. No secret-times-secret term survives and no $q$-dependent bias appears, so the whole correctness question is a statement about three rounding errors and two CBD(1) secrets. Decoding a coefficient fails when $|D| \geq q/4$.

This is the same cancellation HKEX-RNL relies on. What differs is what the protocol then does with $D$. The key exchange **reconciles**: it publishes a two-bit cross-rounding hint per coefficient and needs $D$ inside an eighth of $q$. A KEM **encrypts**: it needs $D$ inside a quarter of $q$ and publishes no hint at all.

### 11.99.2 The failure rate, and the modulus the key exchange could not afford

$q$ is prime, so $q/p$ is never an integer and the rounding error is not uniform on a window — it has unequal-mass atoms. §2 of the gate walks all $65537$ residues to get the law exactly rather than modelling it, then §3 bounds the tail by Chernoff over the exact moment generating function. That direction matters: an FO proof needs an **upper** bound on the failure rate, and Chernoff can only overstate it.

| $p$ | $T$ | $\log_2$ per coefficient | $\log_2$ per ciphertext | clears $2^{-128}$ |
|---|---|---|---|---|
| 512 | 8 | −82.9 | −74.9 | no |
| 512 | 32 | −124.7 | −116.7 | no |
| **1024** | **8** | **−315.7** | **−307.7** | **yes** |
| 1024 | 32 | −485.6 | −477.6 | yes |
| 2048 | 8 | −1220.6 | −1212.6 | yes |
| 4096 | 32 | −8525.2 | −8517.2 | yes |

$p = 512$ fails at every compression level, so $p = 1024$ is the smallest power of two the construction supports — and it clears the bar by about 180 bits, not by a whisker. Raising $p$ past 1024 buys a KEM nothing: the rate is already far below the bar, and the only effects are a larger ciphertext and *less* lattice work.

So both statements about $p = 1024$ are true at once. On the same ring, with the same secrets and the same arithmetic, a reconciled key exchange has a percent-scale failure rate there and a one-bit KEM has one below $2^{-300}$. **The binding constraint was never the ring; it was reconciliation.**

### 11.99.3 Hardness: the second sample, and the lower modulus

TODO #455 asked whether the existing Core-SVP estimate still applies when the ciphertext adds a second LWR sample under a fresh secret. The estimator is this repo's own, pinned before use to six published figures — Kyber-512/768/1024 and the three Saber sets, Saber being the only standardisation-track LWR scheme and so the only published check on the rounding-error translation this section rests on. All six reproduce within 1.5 bits.

| $p$ | samples | $\beta$ | classical | quantum |
|---|---|---|---|---|
| 4096 | $m = n$ | 704 | 205.6 | 186.6 |
| 4096 | $m = 2n$ | 704 | 205.6 | 186.6 |
| 1024 | $m = n$ | 825 | 240.9 | 218.6 |
| 1024 | $m = 2n$ | 825 | 240.9 | 218.6 |

Two answers. **(a) The second sample does not move the binding attack.** $\beta$ is identical at $m = n$ and $m = 2n$ at both moduli, because the primal attack's optimal embedding already uses fewer than $n$ samples — handing it $n$ more changes which samples it may choose, not how many it wants. The dual attack does get cheaper with $2n$ samples and remains far more expensive than the primal, so it is not binding either way. The existing estimate therefore **transfers**; it does not have to be redone.

**(b) The lower modulus raises it.** For LWR the relative noise is set by $p$ alone, so $p = 1024$ is about 35 classical bits *more* work than the deployed $p = 4096$. §11.99.2 chose $p = 1024$ on correctness grounds; it is also the more conservative choice on hardness.

What this does not settle: both figures come from the same in-repo estimator on the same ring, so the KEM inherits every caveat §11.4.3 records about that estimate — including that it is not externally reviewed. Reusing the ring means reusing its uncertainty, which is the honest form of "reuses that analysis".

### 11.99.4 The FO hashes, and the one piece of machinery the KEM needs

An FO transform with implicit rejection needs three unkeyed functions the adversary queries on chosen inputs, plus an expander. Following §11.8.12's shape, with $0x16$–$0x19$ free against the tag table that section holds in both directions:

```
G(m)      = HFSCX-256-DS(0x16, m)          -> (Kbar, r), r seeds s'
H(x)      = HFSCX-256-DS(0x17, x)          public values (pk, ct)
K(x, c)   = HFSCX-256-DS(0x18, x || H(c))  session key; x = Kbar or the
                                           per-key rejection secret z
A(seed)   = HFSCX-256-DS(0x19, ...) in counter mode -> a, by rejection to [0, q)
```

The expander is **required** here, not optional. The FO transform re-encrypts on decapsulation and compares, so $s'$ must be a deterministic function of $m$. HKEX-RNL samples its secrets straight from the OS; a KEM cannot. This is the one piece of machinery the KEM needs that the key exchange does not — and it is why TODO #453's seed expansion, cancelled as an optional wire saving, would be mandatory for a KEM.

It is cheaper than that sounds. The suite already ships a counter-mode HFSCX-256 expander producing uniform draws over **this** $q$ with the rejection rule the ring needs: `_HcredTape`, used by HCRED. It prefixes a literal rather than a DS tag, so the KEM would need its own tagged variant, but the construction and its sampling argument exist and are exercised today.

### 11.99.5 The hybrid: why this KEM must not become its second half

TODO #455 asked how a ring KEM affects TODO #451. The answer is a prohibition rather than an improvement.

HYBRID-RNL-STERN combines HKEX-RNL with HPKE-Stern-KEM, and its value is that the two halves rest on **different problem families**: Ring-LWR and quasi-cyclic syndrome decoding. §11.8.11 and TODO #451 both lean on that — every HPKE-Stern-KEM finding reaches only $K_2$, and the RNL half still contributes about 206 Core-SVP bits against an attacker who has the QC-MDPC private key.

Pairing this KEM with HKEX-RNL would destroy exactly that. Both halves would be Ring-LWR, over the **same ring**, at the **same $q$**, with CBD(1) secrets — so one lattice advance takes both, and the combiner would be hashing two values that stand or fall together. It would still be a two-key construction; it would no longer be a hybrid in the sense the rating depends on.

So the KEM's place is as an *alternative* to HKEX-RNL, or as a standalone, or paired with a code-based half — never as HKEX-RNL's partner. TODO #451's resolution is untouched either way: it settled on Demo-only for reasons on the ZKBoo/OPRF-independent grounds and the parameters, after TODO #456 closed the key-reuse reason, and nothing here moves that.

### 11.99.6 What it changes

Nothing, yet — this section is analysis, and shipping is a maintainer decision. What it would cost is a new `--algo` tag in all four ports with PEM labels, KATs and spec rows, plus the tagged expander of §11.99.4; a MINOR bump, as TODO #455 estimated.

What the analysis settles is narrower and worth stating plainly. The ring carries an IND-CCA KEM at $(p, T) = (1024, 8)$ with a decapsulation-failure rate bounded below $2^{-307}$, about 241 classical / 219 quantum Core-SVP bits on the in-repo estimator, a 1312-byte public key and a 1376-byte ciphertext — both *smaller* than ML-KEM-1024's 1568, and about a quarter of HKEX-RNL's 6176-byte initiator message. Most of that last gap is not this construction's doing: it is that HKEX-RNL sends $m$ blinded in full, which is what TODO #453 was about before it was cancelled.

No rating moves. HKEX-RNL stays "Production-track (conjectured PQ-resistant)" and HYBRID-RNL-STERN stays Demo-only.

**Shipped in v22.1.0 (TODO #455)** as `--algo hpke-rnl-kem`, rated *research*, at exactly the parameters above; SPEC.md §9.5 is the normative text and `KAT/operation_replay.json` pins keygen, encapsulation and both decapsulation paths in all four ports. Two details differ from the sketch in §11.99.4, both in the direction of the literature. `G` takes `H(pk)` as well as `m`, as ML-KEM's does, so one `m` does not yield the same coins under two recipients' keys; and it is two calls with a one-byte selector (0x00 for the pre-key, 0x01 for the coins) rather than one output split in two. The expander also derives the secrets: `X(0x01, ·)` feeds CBD(1) the way `X(0x00, ·)` feeds `a`. The private key is `d ‖ z` (64 bytes) and the public key is re-derived from `d`, so no stored key can carry a public half that disagrees with its secret. None of this moves a figure above, and `rnl_kem_lwr.py` now checks that the tags it proposed are the ones the shipped suite uses. Not measured: decapsulation's timing. It is constant-time by construction — an accumulated ciphertext difference and a mask select — and that is all that is claimed.

---

## 11.100 HQC as a second code-based KEM — TODO #454 (v22.1.1)

HPKE-Stern-KEM is Demo-only for two reasons (§11.8.11). TODO #447 fixed the first, the sender-chosen error. The second remains: its $2^{-128}$ decoding-failure rate is BIKE's, obtained by simulation and extrapolation, and the suite runs its own reimplementation of BIKE's iterative decoder. HQC, which NIST selected on 2025-03-11 as ML-KEM's backup, computes its failure rate instead of simulating it. TODO #454 asked whether that removes the second reason, and set six questions. The gate is `SecurityProofsCode/hqc_evaluation.py`. It answers the four that are computations, is deterministic, and carries controls that are shown to fire.

The short answer is **partly**. HQC's rate is a computation, but a computation *under a model of the error*. Under the model HQC used until 2026, HQC-1 does not clear $2^{-128}$.

### 11.100.1 Which HQC

#454 asked for the draft standard to win where it differs from the round-4 submission. There is no draft standard. NIST's project page (updated 2026-12-14) still records only the selection, and an October 2026 IETF draft says FIPS 207 has not appeared even as an initial public draft. The newest document is the HQC team's **specification v5.1, dated 2026-11-09**, and that is what the gate pins, as literals cited by table number.

The pin is provisional because the design is still moving. v5.0 (2025-08-22) replaced the FO transform with a salted one with implicit rejection, after a public IND-CCA2 comment. It also made the keygen sampler exactly uniform by rejection and moved the hashes to SHA3 as in FIPS 203. v5.1 raised $w$ and $w_r$ by one at HQC-1 (66 → 67, 75 → 76), cut the decapsulation key to its 32-byte seed, and changed the GF(256) polynomial. Each release changes every known-answer vector. The latest landed five weeks before this section.

The pinned tables are consistent with one another, which the gate checks rather than assumes. At each level, $n$ is exactly the smallest prime above the concatenated code's length for which $x^n - 1$ has only two irreducible factors over GF(2), the condition §11.8.9 imposed on BIKE's $r$. Each Reed–Solomon code carries exactly the security level's message bits. The specification's size formula reproduces its size table:

| set | $n$ | $w$ | $w_r = w_e$ | outer code | inner code | public key | ciphertext |
|---|---|---|---|---|---|---|---|
| HQC-1 | 17669 | 67 | 76 | RS [46, 16, 31] | RM(1,7) × 3 | 2241 B | 4433 B |
| HQC-3 | 35851 | 101 | 114 | RS [56, 24, 33] | RM(1,7) × 5 | 4514 B | 8978 B |
| HQC-5 | 57637 | 132 | 150 | RS [90, 32, 59] | RM(1,7) × 5 | 7237 B | 14421 B |

### 11.100.2 The failure bound: what is a theorem, and what is a model

HQC decrypts correctly when the concatenated code corrects the error $e' = x r_2 - r_1 y + e$. Its failure analysis has three layers:

1. **Each coordinate of $e'$ is Bernoulli with an exact parameter $p^\star$** (spec Propositions 6.1.1–6.1.2). This is a theorem for uniformly random fixed-weight $x, y, r_1, r_2, e$.
2. **The joint law of those coordinates** is a *model*. Model 1 treats them as independent, a binary symmetric channel. Model 2 (Bitzer et al., EUROCRYPT 2026) keeps the weight constraint that the integer products satisfy exactly. Both are validated by simulation, and neither is proved.
3. **Given the model, the inner Reed–Muller decoder's failure is bounded above** (Proposition 6.1.4), and the outer Reed–Solomon tail follows (Theorem 6.1). This layer is a theorem.

The gate recomputes layers 1 and 3 and takes Model 2's figure from the specification's Table 16. It does not reproduce Model 2's weight distribution, which is a hypergeometric convolution under a sum constraint. Two checks confirm that the recomputation is the specification's own. $p^\star$ at HQC-1 is 0.3449, matching Table 12. Proposition 6.1.4 matches Table 14's three inner-code figures to within 0.01 bits, which the simpler Proposition 6.1.3 does not.

| set | $p^\star$ | inner RM, $\log_2$ | Model 1, $\log_2$ DFR | Model 2, $\log_2$ DFR (Table 16) | level |
|---|---|---|---|---|---|
| HQC-1 | 0.3449 | −9.82 | **−117.4** | −127.9 | 128 |
| HQC-3 | 0.3636 | −13.65 | −185.6 | −196.4 | 192 |
| HQC-5 | 0.3750 | −10.72 | −242.4 | −257.0 | 256 |

**Under Model 1, HQC-1 is about 11 bits short of the $2^{-128}$ an FO proof wants.** This is the same bar §11.99 held HPKE-RNL-KEM to, and that KEM clears it by about 180 bits. HQC-3 and HQC-5 fall short of their levels under Model 1 in the same way. The published $2^{-127.9}$ exists only under Model 2, and even that is a tenth of a bit on the wrong side of $2^{-128}$: the specification writes HQC-1's rate as "$< 2^{-127}$".

The versions sharpen this. v5.0's lighter weights give $2^{-132.9}$ under Model 1, which clears the bar. v5.1 raised the weights, which raises the failure rate, so the team spent Model 2's new margin on attack cost rather than on correctness. **Choosing v5.1 therefore means choosing Model 2.** The version question and the failure-model question are one question.

So #454's premise, "an analytic upper bound rather than only a simulated one", is half true. What HQC does improve is *what* is simulated. BIKE's rate is a measurement of an iterative decoder, extrapolated across about 100 bits, and it belongs to that decoder's exact threshold rule (§11.8.9 found the rule and the parameters fail outright when separated). HQC's simulated object is the weight law of a sum of sparse products, which involves no decoder at all. Reed–Solomon bounded-distance decoding and maximum-likelihood Reed–Muller decoding fail on exactly the same inputs in every correct implementation; the specification's §6.1.5 covers the Reed–Muller tie-break. A suite reimplementation would therefore inherit the specification's rate as soon as it decodes correctly, which a bit-for-bit comparison can establish, and that is something HPKE-Stern-KEM's decoder can never have.

**What a reimplementation must preserve.** The model assumes $x, y, r_1, r_2, e$ uniform of fixed weight. HQC's keygen sampler is exactly uniform. Its encapsulation sampler (Lemire reduction, no rejection) is slightly biased, and the specification relies on Sendrier's ePrint 2021/1631 for that bias being negligible. A port that replaced SHAKE256 with HFSCX-256-DS would carry the rate only under a random-oracle assumption on HFSCX-256-DS. That is the same assumption TODO #450's tags already make.

**A sender-chosen error cannot reach the model** (#445's question). The ciphertext's randomness is $\theta = G(H(\text{ek}) \Vert m \Vert \text{salt})$, and decapsulation re-encrypts and compares, so an accepted ciphertext's error is the hash's choice, not the sender's. A sender can still submit an arbitrary $(u, v)$. It is decoded, fails the comparison, and receives the implicit-rejection key. The only remaining signal is decoding *time*, which is why §11.100.4 matters more for HQC than it did for BIKE. Grinding $m$ and the salt for failing ciphertexts costs about one failure per $1/\text{DFR}$ hash calls, with no knowledge of $(x, y)$ to steer it. That is the HHK bound's $q_G \cdot \delta$ term, and at $\delta = 2^{-127.9}$ it is the binding one.

### 11.100.3 Hardness on §11.8.9's model

The gate imports §11.8.9's estimator (`qcmdpc_parameter_selection.py`): Dumer ISD minimised over its internal parameters, a quasi-cyclic credit, and the flat correction calibrated against BIKE's three published levels (Dumer overstates by +8.0 bits). This places HQC and BIKE on the same scale.

One credit differs, and the difference is structural. BIKE's private key is a low-weight **codeword** of the public code, so all $r$ cyclic shifts of it are answers and key recovery is credited the full factor $r$. HQC's key is the solution of a **decoding** problem, $s = x + h y$. A shift of $(x, y)$ solves a shifted syndrome, not this one, so key recovery earns only DOOM's $\sqrt{n}$, the same credit as message recovery.

| set | key: $(2n, n)$, weight $2w$ | message from $u$: weight $2w_r$ | message, 3-block: $(3n, n)$, weight $3w_r$ | calibrated | quantum (Grover–Prange) |
|---|---|---|---|---|---|
| HQC-1 | $2^{137.7}$ | $2^{154.4}$ | $2^{138.9}$ | $2^{129.8}$ | $2^{103.0}$ |
| HQC-3 | $2^{204.4}$ | $2^{229.2}$ | $2^{204.3}$ | $2^{196.3}$ | $2^{139.6}$ |
| HQC-5 | $2^{265.6}$ | $2^{300.3}$ | $2^{266.6}$ | $2^{257.6}$ | $2^{172.3}$ |

BIKE-128 on the same calibrated model is $2^{128.3}$, so **HQC-1 and BIKE-128 are the same strength on this scale**, as their shared NIST level says they should be. The binding attack is key recovery or the joint 3-block decode, within about a bit of each other. Recovering $(r_1, r_2)$ from $u$ alone is 17 bits harder. Two caveats from §11.8.9 carry over. The calibration was fitted on rate-1/2 QC-MDPC instances, so the rate-1/3 column borrows it. The quantum column is an upper bound on quantum security.

### 11.100.4 Constant time

Decapsulation decodes a ciphertext the attacker may have chosen, and any secret-dependent timing in that decode is a plaintext-checking oracle that implicit rejection does not close. Guo, Hlauschek, Johansson, Lahr, Nilsson and Schröder (TCHES 2022) recovered HQC and BIKE keys from rejection-sampling timing alone. That attack is why the specification's samplers now take the form they do. A C port would have to do all of the following:

- Decode Reed–Muller by a fast Hadamard transform with a branch-free arg-max over all 256 candidates per block.
- Decode Reed–Solomon (syndromes, Berlekamp–Massey, Chien search, Forney) with a fixed iteration count and **no secret-indexed log/antilog tables**. The table lookups are the classic cache channel in this decoder.
- Implement both samplers without secret-dependent branches. The encapsulation sampler (Lemire reduction, fixed draw count) needs only a masked duplicate fix-up. Keygen's rejection sampler is the harder one: how many candidates it discards depends on collisions within the secret support, which is the kind of count GHJLNS turned into a key-recovery channel.
- Compare the re-encryption in constant time and select the rejection key with a mask, as TODO #448 did for `qcmdpc_decap_bgf`.

The four items are directly analogous to #448's four changes, and the same dudect harness (§11.11 Batch 10) is the instrument that would check them. The other three ports cannot promise any of this, for the reasons SECURITY.md already gives: Go is unaudited, and Java and Python run their arithmetic on variable-time big integers. An HQC there would carry the same "must not be used where a local attacker can time decapsulation" restriction that HPKE-Stern-KEM carries now.

### 11.100.5 Hashes, testing, and the route the choice forces

HQC v5.1 uses five symmetric functions, all from FIPS 202: SHAKE256 as the XOF that expands every seed, SHA3-512 for $G$ and $I$, and SHA3-256 for $H$ and $J$, each with a one-byte domain suffix. The suite's shipped primitives contain **no Keccak-f[1600], SHA3 or SHAKE in any port**. The gate searches all four for the permutation's round constants and the usual names and finds nothing. (NL-FSCX v3 uses Keccak's χ step on its own rows, which is not the permutation.)

That makes two of #454's goals pull against each other:

- **Bit-for-bit HQC.** #454's own test plan is a differential against HQC's reference implementation (gitlab.com/pqc-hqc/hqc), an analysis-only dependency as BIKE's was for TODO #449. That plan, and any interoperability with other HQC implementations, needs FIPS 202 in all four ports. Python's `hashlib` and Java's `MessageDigest` have SHA3. Java has no public SHAKE. Go has `crypto/sha3` only from Go 1.24, and `go.mod` says 1.20. C must implement Keccak itself. None of this is a third-party dependency, but it is a new primitive with its own KAT family.
- **Suite-hashed HQC.** Instantiate $G, H, I, J$ and the XOF as HFSCX-256-DS under new tags, following #450's method; 0x1A–0x1F are free. The reference implementation could then check only the code layer (Reed–Solomon and Reed–Muller encoding and decoding, and the ring product), not one ciphertext end to end. The failure rate would hold only under a random-oracle assumption on HFSCX-256-DS, and the result would be HQC-shaped, not HQC.

#454 asked for "its own tags", which assumed the second route. The first route is the one that delivers what #454 wanted HQC *for*: a failure rate that transfers because the implementation is provably the specification's.

### 11.100.6 What it changes

Nothing yet. This section is analysis, and the choice belongs to the maintainer. The three options #454 named, priced:

- **Add HQC** as `--algo hpke-hqc` alongside HPKE-Stern-KEM: a MINOR bump. It needs four ports, PEM labels, KATs and spec rows, plus FIPS 202 in four ports on the bit-for-bit route.
- **Replace HPKE-Stern-KEM** with it: MAJOR, with a `MIGRATING.md` entry. HYBRID-RNL-STERN's KEM half would move with it.
- **Keep BIKE only**, and record why.

Three findings bear on the choice and do not depend on it. First, **the version is not settled**. Two KAT-breaking releases in sixteen months, no FIPS 207 draft, and a draft standard may yet move again. Anything built now is built to be rebuilt. Second, **HQC-1's correctness claim stands on Model 2**. That is better grounded than BIKE's extrapolated decoder measurement, and it does not depend on the implementer, but it is not the unconditional bound #454 assumed, and at HQC-1 it lands within 0.1 bit of the bar. Third, **the size cost is about 3×**. HQC-1's ciphertext is 4433 B against HPKE-Stern-KEM's 1541-byte syndrome and HPKE-RNL-KEM's 1376 B.

No rating moves. HPKE-Stern-KEM stays Demo-only.

**Decision (v22.2.1): keep BIKE only, for now.** The maintainer chose the third option, and #454 is closed. The reasons are the three findings above, in that order. The specification is not settled, so anything built now would be rebuilt against FIPS 207. HQC-1 does not clear the 2^-128 bar under Model 1, and clears it under Model 2 by no margin at all, so it would not yet remove HPKE-Stern-KEM's second demo-only reason; it would replace one model-dependent failure claim with another. And it costs about 3× the ciphertext plus FIPS 202 in four ports. The question reopens when FIPS 207 is published as a draft: re-run `hqc_evaluation.py` against that draft's parameters, and if its failure rate clears 2^-128 under Model 1 the add-as-MINOR route above is the one to price again.
