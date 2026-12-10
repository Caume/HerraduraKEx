# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

### #257: the width extrapolation for both trail axes (merges #252 and #254)

**This item is the merger of TODO #252 and TODO #254**, closed in v5.2.4.  Both had been
reduced, by three passes each, to the same remaining question about the same kind of
object, and were carrying it in two entries whose third-pass blocks were byte-identical.
Nothing was dropped in the merge; the state below is the union of what they left.

**What is settled, and stays settled.**  The asymptotic per-round trail weight is a
MINIMUM MEAN CYCLE -- of the difference graph on the differential axis (SecurityProofs-8.md
§11.35), of the mask graph on the linear one (§11.36) -- and is therefore exactly
computable per key by Howard's policy iteration, with the transient and the `0.6n`
codebook ceiling both cancelling rather than being defeated.  Measured:
`s_diff` = 1.279 / 1.349 / 1.717 / 1.903 at `n` = 7 / 8 / 10 / 11, and `s_lin` reaching
`n = 13` at 1.154.  Both clear their criteria (`4/3`, `2/3`) at the widest exact width,
both rise monotonely, and the failing fraction thins at every step.

**What is owed.**  The criteria are stated at `n = 256` and the graphs have `2^n` nodes,
so no width above 13 is exactly reachable.  Since both criteria are already met where the
answer is exact, what is owed is not a limit but MONOTONICITY: that the sequence never
turns around between 13 and 256.

**What will not supply it** (all closed by measurement in SecurityProofs-9.md §11.37, none to be retried):
an embedding between widths -- there is none, `M` and `delta` both depend on `n` and only
a third of optimal-cycle nodes keep their image at `n+1`, so no proof can come from
comparing two graphs; sparse-subgraph search at `n = 256` -- optimal cycles are dense,
`0.6n` to `0.86n`; a guessed LP-dual potential -- Howard's bias correlates with no natural
node statistic, largest 0.37; and SAMPLING the edge-weight distribution at `n = 256` --
the threshold is a `2^-n` quantile, and the sampler returns 157 there against 0.48 at
`n = 13` where the exact answer is 1.154.

**What is left to try.**  SecurityProofs-9.md §11.37's annealed first-moment model, which predicts the slope
from the edge-weight distribution and the out-degree alone and tracks the exact answer to
within a few percent by `n = 11` on both axes.  It reduces the width question to one
statement with no FSCX in it -- the largest correlation and the largest `xdp+` of addition
with a CONSTANT, as a function of `n`.  Wallen does not apply to it (§11.30.4), so it
needs its own argument.

**First pass done in v5.2.4 — the model is EVALUATED at n = 256, and the shape of the
answer is not what any earlier pass assumed.**  See SecurityProofs-9.md §11.38 and
`SecurityProofsCode/annealed_moment_ladder.py`.

* **The sampling route is reopened and walked.**  §11.37.5 closed it because the annealed
  threshold sits in a `2^-n` quantile.  True, and not the obstacle: the model consumes the
  weight distribution only through its MOMENTS, and `A_t` = sum of (path count)^t counts
  t-TUPLES of paths, so it is one linear DP over a tensor power -- `O(n * t * 2^t)`, with
  no dependence on the number of edges.  Exact at n = 256 in milliseconds.  The 157 that
  §11.37.5 recorded as an artefact, with the instruction not to quote it, is **48.44**.
* **Two pieces of machinery, both validated exhaustively.**  A carry-pair automaton for
  `xdp+` of addition with a CONSTANT -- the output difference is not free, since
  `beta_i = alpha_i xor c_i xor c'_i`, so a differential is a prescribed constraint
  sequence and its probability is a path count (checked against the full DDT at n = 6, 7,
  every addend, every pair).  And a concavity lemma making the INTEGER lattice exact
  rather than merely a lower bound: the threshold's numerator is concave in t, so it lies
  above its chord and below either flanking secant, and both bounds are extremal at the
  endpoints.  The bracket closes to 1e-12.
* **THE SLOPE IS LINEAR IN n.**  This item, #252, #254 and #247 all asked what the
  per-round slope CONVERGES to.  It does not converge; `lambda*/n` does, at about 0.19
  differential and 0.088 linear, with the per-key spread of that ratio narrowing as the
  width grows.  The criteria are fixed numbers, so the margin GROWS with width and
  **n = 256 is the easiest width in the table, not the hardest**: 48.4 against `4/3` and
  22.4 against `2/3`, margins of 36x and 34x, at every key and every tz class sampled.
* **It retro-explains the inherited measurements.**  §11.35.6 and §11.36.5 both reported
  mu rising monotonely over n = 7..13 and neither could say why a bounded-looking quantity
  kept climbing.  It is not bounded: their EXACT medians 1.279 / 1.349 / 1.717 / 1.903 are
  0.183 / 0.169 / 0.172 / 0.173 of n, the same constant the model approaches from below.
* **Two corrections.**  §11.30.2's scale-invariance theorem stands -- the CRITERION does
  not depend on n -- but its reading that "no key size moves it" is wrong taken as
  *widening buys nothing here*; widening faces the same criterion with proportionally more
  margin.  Nothing recommends widening: 36x is already the margin.  And §11.37.6's
  per-trailing-zero offset is NOT width-independent (0.40 and 0.19 per zero against
  0.10-0.13 at n <= 11), while its conclusion survives a fortiori -- the whole tz span is
  under 6% of the largest class where one zero cost 5-7% before.
* **The linear axis reaches only EVEN moments**, because a correlation's sign is not
  affine in the masks -- fitted over GF(2) and rejected at every addend, exactly half the
  nonzero entries negative.  It brackets to 1-7% instead of closing, and the lower end is
  the conservative one.

**Item (1) is CLOSED as posed (v6.5.7).**  See SecurityProofs-9.md §11.39 and
`SecurityProofsCode/pair_correlation_second_moment.py`.  #257 was right that it needed
no new machinery: the whole pair correlation is one ratio, R(t) = M(2t)/M(t)^2, because
a shared edge contributes M(2t) to the joint exponential moment where independence
would give M(t)^2 -- and M(2t) is a higher rung of the SAME A_t ladder (t* = 3
differential needs A_6; t* = 4-6 linear needs A_8..A_12, both already inside TD/TL).

  * **The ratio that matters is R/E, and it is LINEAR IN n:** log2(R/E) ~ -0.653n
    differential, -0.917n linear, over n = 10..256 on both axes.  R alone is enormous
    (2^226 at n = 256) but the edge count grows faster.  L enters only as 2*log2(L), so
    ANY polynomial cycle length is swamped -- even the absurd L = n^2 only shifts the
    curve by a constant.
  * E[N^2]/E[N]^2 = 1 + 2^-151 (differential) and 1 + 2^-219 (linear) at n = 256.
    Within the annealed ensemble the first moment is NOT carried by rare graphs, which
    is exactly the objection item (1) raised.
  * **It also explains the gap it was asked about.**  §11.38 reported the model 3-15%
    BELOW exact mu at n <= 13 "and converging upward" with no account of why.  The
    correction crosses 1 at n ~ 11-12 and is O(1) across n = 10..13 -- the entire range
    where exact mu exists, and nowhere above -- and its SIGN matches: an over-count
    inflates E[N], moving the E[N] = 1 crossing to a cheaper threshold, so the model
    runs low.  The discrepancy is a property of the validation range, not of the model.
  * Validated against a brute-force enumeration of the whole edge set at n = 6..9, four
    addends each: edge counts exact, every moment and R to 4e-15.

**What is left.**  (1') The residue of item (1): this is CONCENTRATION OF AN ANNEALED
ENSEMBLE, not a bound on the deterministic object.  It says the ensemble's typical
member is representative; it does not say one fixed round function is a typical member.
That is a QUENCHED argument and none is attempted, so §11.38's n = 256 figures remain an
exactly-evaluated ESTIMATOR -- now with its internal consistency established rather than
assumed.  (2) The LINEAR HULL, unchanged from §11.36.9: a trail statement is not a hull
statement, and nothing in this line of work reaches the hull.

**Third pass (v9.5.24) — the quenched check, by measurement, and the model is NOT
conservative.**  See SecurityProofs-9.md §11.40 and
`SecurityProofsCode/quenched_exact_ladder.py`.  No proof is attempted; what is done is
the comparison §11.39.3 made a prediction about and nobody had run past n = 11.

  * **Exact mu was limited by construction, not size.**  `diff_cycle_mean.py` built each
    graph from a 2^(2n) DDT.  Enumerating a node's out-edges from §11.38.1's carry-pair
    automaton costs (out-degree x n), so the FIXED round's exact minimum mean cycle now
    reaches n = 13, 14, 16 and 17 (~30 s per key at 16).  n = 19 is offered under
    `--full` and no key completed (one passed 4.6 GB and half an hour of CPU).
    Checked edge for edge against the DDT-built graph at n = 8, 10, 11.
  * **The model's error changes sign.**  §11.39.3 said the gap was an over-count dying as
    2^-0.65n, so the model would converge from the SAFE side.  Measured, exact/annealed
    falls 1.18 -> 1.10 -> 1.07 -> 1.04 over n = 7, 8, 10, 11, crosses 1 between 11 and
    13, and is below 1 for EVERY sampled key at n = 14, 16 and 17 (median 0.94, 0.93,
    ~0.93; the fall slowing).  §11.39.3's account is WITHDRAWN.  The linear axis (exact
    only to n = 11 here) falls the same way, 1.23 -> 1.08, and has not crossed.
  * **What that does to §11.38's n = 256 figures.**  They become an estimator of UNKNOWN
    sign.  The 36x margin is UNSUPPORTED, not lost: losing 4/3 would need the ratio to
    fall to ~1/36, against ~0.93 at the widest width measured.
  * **The measured lead on mechanism.**  The keys the model over-states most have long
    RUNS of equal bits (and many trailing zeros) in delta.  Over a run the carry is near-
    deterministic, so a difference at its top passes addition for ~2^-run bits.  Where the
    runs sit is a property of ONE constant, which an independent-edge ensemble cannot
    see -- the quenched effect itself.  At n = 256 six fixed keys each carry an explicit
    two-round trail under half a bit, cheapest on the longest run.
  * **A rigorous route tried and dropped**, recorded so it is not re-derived: mu >= W_k/k
    via a componentwise-max relaxation of the k-round carry-pair product automaton is
    sound and nearly tight at n = 8 (1.54 exact at k = 2, 3.41 vs 3.54 at k = 3) once the
    cyclic boundary of M is enforced, and useless without it (0 at k = 1..3).  But at
    n = 256 the k-round transient is nearly free for exactly the run reason above, and
    the state grows as 2^(3(k+1)), so no affordable k gets W_k/k anywhere near 4/3.

**What is left**, sharpened: (1') a quenched argument, which must now control the RUN
STRUCTURE of delta rather than the weight distribution alone, since the latter is
demonstrably not enough; and (2) the linear hull, unchanged.

**Fourth pass (v9.5.25) — exact mu on both axes to n = 20, and the ratio does NOT
settle.**  See SecurityProofs-9.md §11.41 and `SecurityProofsCode/certified_cycle_ladder.py`.

  * **A certificate makes a pruned graph exact.**  Build only the edges below a per-node
    threshold W_u, solve, take the shortest-path potential p of w - mu', and raise W_u
    wherever W_u < mu' - p(u).  When no node fails, p is feasible on the FULL graph, so
    the subgraph's mu is the full graph's.  Pruning inside a row is sound because
    partial weight only grows (the l1 norm of the linear carry vector; the at-most-
    doubling of the differential path count).  ~3-25 edges per node against ~2^n/3, so
    the LINEAR axis goes from n = 11 to n = 20 and the differential from 17 to 20.
    Exact to 1e-9 against both exhaustive builders; a negative control (fixed W = 1,
    loop off) over-states mu on 13 of 18 keys and the test flags all 13.
  * **v9.5.24's "the fall slows near 0.93" is withdrawn.**  At 8 keys n = 17 is 0.90,
    then 0.81 at n = 19 and 0.75 at n = 20.  The linear axis crosses between 13 and 14
    and falls about half as fast, to 0.82 at n = 20.  No constant-factor correction to
    §11.38's 48.44 / 22.40 exists, so they lose their basis entirely.
  * **What IS flat is the exact slope.**  Median exact mu/n stays at 0.14-0.16
    (differential) and 0.07-0.08 (linear) from n = 13 to 20, while the model's lambda*/n
    climbs to ~0.2 / ~0.09.  Within a width, exact mu rises only ~0.6 per unit of
    lambda* at n = 17: the keys the model rates strongest are over-stated most, which
    fits §11.40.3's run-structure cap.  Read as a slope, n = 256 lands near 36 and 18,
    ~27x both criteria -- a reading of eight widths, not a bound, replacing the
    model-based 36x/34x.
  * **Tried and not finished:** n = 22 (4M nodes) passed 2.3 GB on its first key
    within an hour on an 8-core SBC already running seven other keys, and was stopped
    for memory; it is not claimed.

**What is left**, re-aimed: (1'') a quenched argument whose target is the EXACT slope
(flat at 0.14-0.16 over eight widths), not the annealed model's error, which is not
converging; and (2) the linear hull, unchanged.

**Fifth pass (v9.5.26) — the exact slope with enough keys: not flat, still growing.**
See SecurityProofs-9.md §11.42 and `SecurityProofsCode/exact_slope_ladder.py`.

  * **The same certified solver in C** (`certified_cycle_mean.c`), fed the automaton
    tables from the Python sources and checked against the Python solver on mu, edges
    kept AND certificate rounds.  ~40x faster with in-place edge compaction, so 32-96
    keys per width to n = 20, 8 at n = 22 and 3 at n = 23 (~5 and ~8 GB per key).
  * **The fourth pass's "flat at 0.14-0.16" is withdrawn, and so are its ~36 / ~18
    (27x).**  Exact mu rises with the number of runs in delta (~0.13 per run
    differential, ~0.074 linear) and the n = 20 sample was run-heavy (0.60 n runs).  At a
    typical run count the differential per-bit median is ~0.15 at n = 13-14 and ~0.13 at
    n = 19-23; keys already near n/2 runs show the same step without a regression.
    Levelling or still falling: not resolved.  Linear: no trend beyond scatter.
  * **Exact mu grows at every width step to n = 23** (run-adjusted 1.96 -> 2.95 and
    0.95 -> 1.63), ending at 2.2x / 2.4x the criteria.  That is §11.37's monotonicity
    residue with ten widths behind it.
  * **The model's error is a scale error**: it ranks keys right (corr 0.98) but credits
    each run of delta ~0.21 where exact mu gains ~0.12, so the slope of exact on lambda*
    across keys falls from 1.0 to 0.1-0.6 by n = 20-23, and the keys converge (IQR/median
    0.3 -> ~0.03-0.1).
  * **No single n = 256 figure is supported.**  A power law reads ~13 / ~11 (10x / 17x);
    a levelled per-bit median ~33 / ~17 (25x).  The data do not choose.
  * **Tried and dropped:** the optimal cycles at n = 13-17 are long (5-37 edges) and
    pass through dense differences, so there is no small structural family to search
    for at n = 256 as an upper bound.
  * **Part 9 is at 726 of ~750 KaTeX spans**: the next section of this item belongs in
    a new Part 10.

**What is left**, re-aimed again: (1''') an argument that exact mu is NON-DECREASING in n
(the criterion then holds at n = 256 by the measured margin at n = 23), which cannot come
from comparing graphs since there is no embedding between widths; and (2) the linear
hull, unchanged.

**Sixth pass (v9.5.27) — the local certificate: a route that would have been a proof
at n = 256, built and measured, and why it does not get there.**  See
SecurityProofs-10.md §11.43 (the new Part 10; Part 9 was at 726 spans) and
`SecurityProofsCode/local_potential_certificate.py`.

  * **The certificate.**  For ANY phi, mu >= min over edges of w(a,b) + phi(a) - phi(b),
    and with phi unrestricted that IS mu.  With phi a sum of w-bit WINDOW functions,
    the minimum is a bit-position DP (the §11.38.1 carry-pair automaton plus window
    bits), linear in n and so evaluable at n = 256; the best phi per window is an LP
    (HiGHS).  The DP must keep the carry SLOT and merge by componentwise max -- sound,
    and close to the LP at the optimal phi; dropping the slot gives mu = 0 on every key
    (the negative control).
  * **The window it needs grows with n.**  Median w* (first window at which the bound
    equals mu) is n-1, n-2, n-3 at n = 7, 8, 10 -- about 0.7n.
  * **At a fixed window it does not grow.**  w = 5 certifies a FALLING share of mu
    (median 0.94, 0.87, 0.81, 0.71, 0.70 at n = 8, 10, 11, 13, 14), and the bound itself
    is lower at n = 13-14 (1.27, 1.32) than at n = 10-11 (1.43, 1.50) while exact mu is
    not (1.79, 1.87 against 1.63, 1.83).
  * **Why.**  The LP dual is a distribution over edges with locally balanced window
    statistics, not a cycle, and it sits on LIGHT differences (dual-weighted popcount
    ~0.42n -> 0.34n over n = 8..11) where the optimal cycles are dense (0.6-0.86n).  It
    never sees M grow the support, so the bound is set by the cheapest local
    neighbourhoods of delta while mu is global.  The DP costs ~4^w per bit, so a window
    that grows with n is not available at 256.

**What is left**, unchanged in substance and narrowed in method: (1''') monotonicity of
exact mu in n, by an argument that carries NON-LOCAL information -- support growth under
M being the obvious candidate, since that is exactly what the local certificate cannot
see; and (2) the linear hull.

**Seventh pass (v9.5.28) — the local certificate SOLVED at n = 256: positive, and below
4/3.**  See SecurityProofs-10.md §11.44 and `SecurityProofsCode/local_certificate_n256.py`
(with `local_certificate_dp.c` and the pinned `local_certificate_n256.json`).

  * **Non-local information at small n does not change the trend.**  A global statistic
    (popcount, run count) alone certifies ~0.3 of mu; added to w = 5 windows it buys
    0.03-0.04; two-round paths buy 0.05-0.07.  The share still falls from n = 8 to 11
    in every row.
  * **The LP solved without listing the graph.**  Constraint generation from exact edge
    weights, separated by the sound DP's traces AND an exact single-carry-path Viterbi
    (the Viterbi alone overstates the LP and its potential certifies ~0.1 against an
    optimum ~1 -- the negative control), with the potential's box grown in stages.  One
    SHARED table F[a-window][delta window] costs 2-7% against a table per position and
    keeps the LP one size at every width.  The DP is renormalised per bit position; the
    sixth pass's overflows a double at n = 256.
  * **Solved per width, the bound does not grow.**  Median certified bound 0.81 / 1.50 /
    1.36 / 0.98 / 1.03 at n = 16 / 20 / 24 / 32 / 48 (LP), 0.72 / 0.76 / 0.67 / 0.77 /
    0.66 at n = 64 / 96 / 128 / 192 / 256 (supergradient ascent; the LP takes ~30 min a
    key at n = 64 and its rows grow faster than n).  Exact mu grows ~0.14 per bit, so the
    certified share falls roughly as 1/n -- §11.43's extrapolation, now measured.
  * **At n = 256 four keys get mu >= 0.54 / 0.58 / 0.74 / 0.90**, re-verified from the
    pinned tables by the pure-Python DP: the first NONZERO lower bound at the deployed
    width (the trivial one is 0), and every one BELOW the 4/3 criterion.  The 192-round
    corollary is weak (phi spans 77-98 bits, so 13-95 bits certified against 256).
  * **No shortcut**: a table solved jointly over six keys at n = 24 is NEGATIVE on every
    unseen n = 256 key.  The certificate must be solved per key, at the width.

**What is left**, sharpened: (1''') monotonicity of exact mu in n.  What a window misses
is neither density nor a few rounds of support growth; it is that a LIGHT difference
cannot stay light around a whole cycle (the LP dual stitches sparse, locally balanced
edges; real cheap cycles are dense).  The next route has to bound, globally, the weight
a sparse difference sheds under M per round.  (2) The linear hull, unchanged.

**Eighth pass (v9.5.29) — the linear hull, MEASURED: a proportional correction that
grows slowly with width, and about one round.**  See SecurityProofs-10.md §11.45 and `SecurityProofsCode/hull_exact.py` (with
`hull_exact.c`).  Item (2) had been carried forward unchanged by all seven passes.

  * **The object is the cipher, not a model.**  For a fixed key the r-round map of the
    SHIPPED round -- with #245's round constants, which only flip signs on a trail and
    so were invisible to every trail measurement -- is built as a table, and its whole
    correlation and difference tables are scanned for the largest nontrivial entry.  No
    trail, no independence, no key averaging.  Beside it: the best r-round trail on
    each axis, and the same scan over uniformly random permutations (the floor).  The
    helper matches the shipped `nl_fscx_revolve_v2` on all 65536 inputs at n = 16, and
    a pure-Python brute force at n = 7.  NEGATIVE CONTROL: the round with "+" replaced
    by "^" (affine) reads 0 bits at every round.
  * **Clustering is real, and it is a SHARE that FALLS.**  Before the hull saturates
    it runs below the best trail.  At the last round before saturation it keeps a
    median 0.91 / 0.86 / 0.89 / 0.87 / 0.82 of the trail's weight on the linear axis and
    0.97 / 0.95 / 0.95 / 0.90 / 0.90 on the differential at n = 10 / 11 / 13 / 14 / 16,
    about -0.011 per bit on both axes; no key keeps less than 0.71.  A draft read
    n = 10-14 alone as "no downward trend" and called it a fixed factor; the n = 16
    run (--full) withdrew that before it shipped.
  * **In rounds it costs about one, at every width.**  The hull reaches the ideal
    floor 0-2 rounds after the best trail (median 1), outside #253's tz(delta) >= 4
    class, which is slow on the trail already.
  * **Seven cells are LATE, not stuck.**  Their trail clears the floor by r = 3n/4
    and their hull does not (six at n <= 11, one at n = 16), but each reaches it within
    two more rounds, and an ideal cipher would put ~3.4 of the n <= 13 cells below the
    threshold anyway.  It is the one-round lag crossing 3n/4.
  * **NOT carried to n = 256.**  Exact mu at n = 23 is 2.4x / 2.2x the criteria
    (§11.42); the hull eats that margin only below a share of 0.42 / 0.45.  No key at
    n <= 16 comes close (worst 0.71), but a straight line through the medians reaches
    it near n = 50 -- recorded as a question, not an answer, since #257 has withdrawn
    four extrapolations of that kind.

**What is left**: (1''') monotonicity of exact mu in n, unchanged from the seventh pass.
(2') how the hull's share of the trail weight behaves above n = 16 -- it falls slowly
over n = 10-16, and no exact method reaches further (an exact hull costs n * 4^n per
round).  Item (2) is no longer "unreached"; it now has the same shape as item (1).

**Ninth pass (v9.5.30) — where the optimal cycles pay, and the local-potential route
closed with a control.**  See SecurityProofs-10.md §11.46 and
`SecurityProofsCode/live_region_certificate.py`.  It took the seventh pass's instruction
literally -- give the certificate non-local information about how a difference moves --
and found a true fact that does not help.

  * **A live-region lemma, exhaustive.**  Addition with a constant keeps a difference's
    LOWEST active bit (below it the two carries agree), and M moves it down by one bit
    per round, or resets it to 0 when the MSB is set.  The linear axis is the mirror: a
    nonzero correlation needs equal HIGHEST mask bits.  So every cycle must reset, and
    every step of every optimal cycle measured obeys it.
  * **Where mu is paid.**  Each optimal-cycle edge split bit by bit along the carry
    automaton (exact; it sums to the solver's weight).  The cost sits at delta's RUN
    BOUNDARIES -- 0.88-0.93 of the differential weight on or one above a boundary,
    against ~0.62 of the positions, a position above a boundary costing 3-4x an
    ordinary one -- because the carry is near-deterministic inside a run and a fresh
    bit just after one.  delta's trailing ZEROS are never paid for, which is #253's
    tz(delta) weak class from the cycle side.  This is the mechanism under the fifth
    pass's "mu rises with the run count", which was a regression until now.
  * **Not pinned at the wrap.**  Rounds whose extreme bit has left the bottom grow
    from 0.25 to 0.64 of a cycle over n = 13-17, so cycles are not a finite problem at
    the wrap boundary either.
  * **Not a figure for n = 256.**  mu per boundary is ~0.31 / ~0.15 over n = 13-17, but
    it FALLS as boundaries crowd (correlation -0.5 to -0.6 with boundary density), and
    single rounds with many boundaries live can cost ~0, so no per-round bound of that
    shape exists: any argument must amortise.
  * **The certificate, told.**  The window LP plus a table on the live region's
    position, its boundary count, both extreme bits, or windows anchored at the extreme
    bit: every one leaves the share FALLING from n = 8 to 10.  The CONTROL -- a random
    labelling with the same number of classes -- ties the n-class features and beats
    every richer one, so the gains are class count, not content (an anchored feature hit
    1.000 at n = 8 with 4096 classes for 256 nodes).  At n = 256 a random labelling has
    no structure for the DP, so this was the bar a usable feature had to clear.

**What is left**, unchanged in substance: (1''') monotonicity of exact mu in n -- now
with the LOCAL-POTENTIAL ROUTE CLOSED after three passes (windows; global statistics and
two-round paths; the live region), so a bound at n = 256 needs an argument about CYCLES
rather than edge-local potentials; the cost-at-boundaries picture is what such an
argument would have to account for.  (2') the hull share above n = 16, unchanged.

**Tenth pass (v9.5.33) — two routes without a potential, both closed.**  See
SecurityProofs-10.md §11.47 and `SecurityProofsCode/width_lift_closure.py`.  The ninth pass
asked for an argument about CYCLES; two cycle-level routes need no certificate at all.

  * **An upper bound by construction.**  The only bound that could REFUTE one of §11.42's
    two n = 256 readings (~13, ~33).  The cheapest-edge map (best-first over the carry
    automaton, exact against the certified solver's rows) must close a cycle, and the
    cycle's mean bounds mu from above.  It does, soundly -- and it closes like a random
    mapping: log2 rho grows 0.48 bits per bit over n = 14..26 (0.34 over 14..22 alone),
    so closure at n = 256 lies past 2^80 steps.  Breadth-first exploration found no
    cycle in 20 000 nodes at n = 32 or 64.  Where it closes it is 1.27-2.03x exact mu
    (median 1.47), so even a closed walk could only confirm a low value.
  * **The lift between widths.**  §11.37's "no embedding" is true of the GRAPHS, not of
    the KEYS: stretching a run of delta by one bit is a natural map n -> n + 1 keeping the
    boundary sequence.  Exact mu is NOT monotone along it -- it falls on 23-30% of all
    (key, run) lifts, on both axes, at n = 13 and 16, by up to 0.25 -- and the fixed-width
    boundary insertion (flip an interior bit) is not monotone either, though it raises mu
    on nearly every key.
  * **What sets the sign is the run length.**  Stretching a length-1 run adds 0.17-0.19
    (differential) / 0.06-0.08 (linear); a run of length >= 3 moves mu by -0.012..+0.030.
    Width without a boundary adds no cost: exact mu grows with n through delta's
    boundary count, which is §11.46.2 stated about n.  "Stretching the lowest zero run
    lowers mu most often" was true at n = 13 and false at n = 16, withdrawn before it
    shipped -- it moves mu by ~0, those bits being free.

**What is left**, re-stated: (1''') monotonicity of exact mu -- now necessarily a
DISTRIBUTIONAL statement about typical keys as boundaries are added at density 1/2, since
no pointwise chain of the two natural local operations is monotone, and no upper bound at
n = 256 is available to test it against; (2') the hull share above n = 16, unchanged.

**Eleventh pass (v9.5.34) — the coupled ladder.**  See SecurityProofs-10.md §11.48 and
`SecurityProofsCode/coupled_width_increment.py`.  The tenth pass re-stated (1''') as a
DISTRIBUTIONAL statement; this pass measures it with an exact coupling instead of
independent samples.

  * **The coupling is exact.**  A uniform bit inserted at a uniform position of a uniform
    delta is uniform one width up (checked exhaustively), so E[mu_{n+1}] - E[mu_n] is a
    mean of PAIRED differences.  Pairing cuts the standard error a median 4.2x against
    an unpaired comparison of the same numbers.  Deployed keys (delta over odd B) are a
    pseudo-random half of delta-space whose run-count law is within 1% of uniform's.
  * **E[mu] rises at every step from n = 4 to 17, on both axes** (smallest lower 3-sigma
    bound +0.04), while single pairs fall on up to 49% / 36% of draws.  Monotone in
    expectation, not pointwise -- the tenth pass's finding from the other side.
  * **Single steps are not stationary; periods of three widths are.**  Neighbouring
    steps disagree by up to 5.9 / 4.6 standard errors (a period-3 term: M's singular
    widths), but summed over a period the increment is FLAT from n = 10 to 16 --
    0.364 / 0.370 differential, 0.206 / 0.209 linear, i.e. 0.122 / 0.069 per bit, within
    5% of the fifth pass's levelled per-bit medians by an independent method.
  * **It does not decide §11.42's two n = 256 readings.**  A power law predicts the last
    period at 0.92x / 0.96x the one before; measured 1.02 +- 0.09 / 1.01 +- 0.08 (1.2 / 0.6 sigma).  Carried
    flat the series reads ~32 / ~18 at n = 256 -- a reading, not a bound.
  * **A hang fixed in the certified solver.**  SPFA ran on w - mu' with Howard's mu'
    rounded as a cycle's sum / length; on n = 17, delta = 0x1f6ef the two roundings
    disagree by < 1e-11, the optimal cycle is a negative cycle to SPFA, and it never
    terminated.  No fixed seed had met such a key; uniform sampling did.  Both solvers
    (C and Python) now run SPFA at mu' - 1e-9 with a relaxation budget; the five earlier
    gates that use them reproduce unchanged.

**What is left**, narrowed: (1''') monotonicity of E[mu] is now MEASURED at every step to
n = 17; what is owed is either a reason the per-period increment stays bounded away from
zero, or enough further periods to separate §11.42's readings (each costs exact mu at
n = 19-20+ per pair); (2') the hull share above n = 16, unchanged.

**Twelfth pass (v9.5.35) — the period exponent, and two eleventh-pass claims withdrawn.**
See SecurityProofs-10.md §11.49 and `SecurityProofsCode/period_exponent.py`.

  * **The eleventh pass's errors were understated.**  It drew several insertions per
    base delta and divided by sqrt(pairs); the insertions share mu(delta), so clustered
    by key every error is 1.4-1.6x larger.  `coupled_width_increment.py` is corrected
    and prints both.  Monotonicity survives (every step still rises at 3 sigma; the
    weakest, differential 16 -> 17, by +0.009); its linear "single steps are not
    stationary" does not (~3 sigma clustered, and an independent 3000-pair run per step
    resolves no such term) and is WITHDRAWN.
  * **A better estimator.**  The coupling is exact for any k, so a whole PERIOD is one
    three-bit insertion -- one solver call, checked exhaustively -- and the change in
    run count is a control variate with an EXACT mean (k/2, corrected for the two
    excluded degenerate deltas, checked against brute force).
  * **The per-period increment FALLS on both axes.**  ~8000 pairs per period on
    independent seeds: P = 0.451 / 0.382 / 0.362 (differential) and 0.227 / 0.207 /
    0.199 (linear) at n = 7 / 10 / 13.  Local exponent over 10 -> 13: -0.23 +- 0.06
    and -0.18 +- 0.05, 4.0 and 3.5 sigma below a levelled rate (the gate's smaller
    sample: 5.3 and 1.9 sigma, so it scores the differential one).  The eleventh pass's
    "flat from n = 10" -- and the ~32 / ~18 it read for n = 256 -- are WITHDRAWN.
  * **Neither of §11.42's readings describes it.**  The levelled one (~33 / ~17) loses
    its premise; the power law (~13 / ~11) is not confirmed, because the differential
    exponent drifts from -0.55 to -0.23 across two adjacent intervals (~3.6 sigma, the
    shared P(10) included; the replication's, not resolved at the gate's seeds), so
    the decline is itself slowing.  The n = 256 value sits between them.

**What is left**, narrowed again: (1''') a reason the per-period increment stays
bounded away from zero as it declines -- monotonicity is measured at every step to
n = 17 and the decline is slowing, but nothing bounds it; (2') the hull share above
n = 16, unchanged.

**Thirteenth pass (v9.5.42) — one period further, to n = 19: the fall STEEPENS.**  See
SecurityProofs-10.md §11.50 and `SecurityProofsCode/period_series_n19.py` (with the pinned
`period_series_n19.json`).

  * **The sample.**  P(n) at every start the singular widths allow -- 7, 10, 13, 16 and
    8, 11, 14 (a period cannot start at 3 | n, where mu is identically 0) -- one
    three-bit insertion per key, 11 700 pairs per axis, 500 of them solved exactly at
    n = 19 (~30 s each).  P(13) reproduces the twelfth pass's replication (0.9 / 0.1
    sigma) and E[mu_16] agrees between two independent samples.
  * **E[mu] still rises over every period, to n = 19**, by 24 standard errors or more.
    E[mu_19] = 2.61 differential, 1.31 linear: 1.95x and 1.96x the criteria.
  * **But the fall steepens, and "the decline is slowing" is WITHDRAWN.**  In the
    n = 1 (mod 3) series the twelfth pass used, P = 0.447 / 0.384 / 0.357 / 0.244
    (differential) and 0.225 / 0.210 / 0.199 / 0.157 (linear) at n = 7 / 10 / 13 / 16;
    the local exponent moves from -0.32 to -2.02 (6.2 sigma) and -0.23 to -1.26 (4.5
    sigma).  The n = 2 (mod 3) series also falls at every step (0.505 / 0.365 / 0.308
    and 0.211 / 0.206 / 0.176); it steepens on the linear axis and not on the
    differential one, so that is printed, not scored.
  * **Both n = 256 readings lose their premise.**  Neither a fixed exponent (~13 / ~11)
    nor a levelled rate (~33 / ~17) describes a decline that is accelerating.  At the
    last period the increment is 0.081 / 0.052 per bit; if it reaches zero within a few
    more periods E[mu] levels at about twice the criteria, and if it goes negative
    nothing here says where it stops.
  * **A Howard non-termination, fixed in all four solvers** (`certified_cycle_mean.c`,
    `quenched_exact_ladder.py`, `diff_cycle_mean.py`, `width_residue.py`).  On
    n = 14, delta = 0x1500, linear, policy iteration never stopped: every node held
    the optimal mean, but h was rooted wherever the scan entered a cycle, and two
    cycles of EQUAL mean then have incomparable h.  h is now rooted at each cycle's
    smallest node.  mu and the certificate do not depend on the root; 744 random keys
    at n = 7..16 give identical mu, edges and rounds, and the gate's negative control
    shows the old root not terminating in certificate round 2.

**What is left**, re-aimed: (1'''') whether E[mu] stays above the criteria at all --
monotonicity is measured to n = 19, but the per-period increment is now falling FASTER,
so the question is no longer which growth curve holds, and the margin at the widest
measured width is ~2x, not ~10x.  The next period, P(17) to n = 20, costs ~60-100 s per
solve; (2') the hull share above n = 16, unchanged.

**Fourteenth pass (v9.5.43) — P(17) to n = 20: the n = 2 series falls by the same
factor.**  See SecurityProofs-10.md §11.51 and `SecurityProofsCode/period_series_n20.py`
(with the pinned `period_series_n20.json`).

  * **The sample.**  500 pairs per axis from the thirteenth pass's own draws() at
    start n = 17, one exact n = 20 solve each (1-2 min, up to 4.1 GB differential,
    against 0.83 GB at n = 19); ~26 CPU hours, so pinned.  E[mu_17] agrees between
    two independent samples (0.3 / 1.1 sigma).
  * **E[mu] still rises, to n = 20**: P(17) = 0.210 differential, 0.147 linear, 27 /
    33 standard errors above zero.  E[mu_20] = 2.67 / 1.35: 2.00x and 2.03x the
    criteria -- the same margin as at n = 19.
  * **P falls again** from P(14) (9.6 / 5.2 sigma), **by the same factor as the n = 1
    series**: P(16)/P(13) and P(17)/P(14) are 0.684 / 0.682 differential and
    0.789 / 0.835 linear (0.1 / 1.1 sigma apart).  The n = 2 series' differential
    exponent now steepens too, -0.80 to -2.17 (4.4 sigma).
  * **A constant ratio, printed not scored**, would level E[mu] near 3.12 / 1.98
    (2.3x / 3.0x the criteria).  It is the optimistic end: the n = 1 series' ratio
    already fell once, 0.93 to 0.68.

**What is left (1''''')**: whether the per-period ratio holds or keeps falling -- that is
now the whole question, since a held ratio levels E[mu] comfortably above the criteria
and a falling one leaves it near 2x or below.  The next period, P(19), needs n = 22
solves; peak memory grew ~5x per bit from n = 19 to n = 20, so it needs a lower-memory
solver or a larger host, or an argument that bounds the ratio below; (2') the hull
share above n = 16, unchanged; (3) **NL-FSCX v3's linear slope at realistic width**,
against v3's own bar s_lin >= 0.8 (TODO #342, SecurityProofs-10.md §11.52).  v3's
differential axis is closed at every width by §11.34.3's round-level floor; its linear
axis has only the layer-wise 1-bit floor, and the round-level floor is 0.1926.  At n = 10
the exact slope clears 0.8 for all 1024 keys, least 1.178 (1.47x).  **v9.5.46
(§11.53, nl_fscx_v3_linear_width.py):** certified exact slopes at n = 14 (rows 7/7,
2048 keys, least 1.607) and n = 17 (rows 5/5/7, 24 keys, least 1.415), every key
clearing 0.8.  And a proven CEILING: the LSB row gets no carry in, so its LAT entries
depend on delta(B) mod 2^L only, at every width n >= L + 2; its least cycle mean
(1.4150 for a 5-row, at delta = 5 mod 8, one key in eight at n = 256) bounds the
worst key's slope from ABOVE at n = 256 -- the linear margin is at most 1.77x.  What
is left is the FLOOR: whether a cycle through carry-receiving rows undercuts the LSB
row's value as n grows.  On the 5-row-LSB widths the least rose (1.178 at n = 10 to
1.415 at n = 17) and 67% of n = 17 keys sit exactly on their LSB-row value, but that
is one exhaustive and one sampled width.

**Methodology correction (TODO #343, v9.5.47, SecurityProofs-10.md §11.54).**  Every
E[mu] above was sampled over uniform delta, which overstates the key average by a few
percent, and held to mu * 3n/4 >= n, which drops a transient of about -0.3n
(differential) / -0.15n (linear) at the deployed round count.  Read the margins against
the corrected bars, about 1.71 and 0.87: n = 20 sits near 1.5x, not 2x.  The fixes to
the sampler and the solver were tracked in #343 (closed v9.5.65).  **v9.5.50 (§11.57):** the transient
deepens with width, so at n = 19 the bars are 1.89 / 0.94 and the key average sits about
1.3x above them.  **v9.5.51 (§11.57.4):** at n = 20, 1.91 / 0.97 and 1.34x / 1.36x; the
deepening has not slowed.

**Split out: the n/4-round v1 criterion (from #254) became TODO #346, closed in v9.5.67 with an adverse finding; its follow-up is TODO #347.**

**Ratings now rest on this item (TODO #345, v9.5.66).**  HSKE-NL-A2, `twk`, HSKE-NL-A3 and `twk --v3` are production-track under conjectures this item measures: v2's key-averaged per-round cost at n = 256 >= 1.71 / 0.865, and v3's linear slope >= 0.8.  A v2 measurement past n = 23 below the bar, the linear share failing in the unfavourable direction, or a v3 key below 0.8 outside a negligible class reopens all four.

**From TODO #343, closed in v9.5.65.**  #343 re-measured everything above on key samples
with the deployed criterion, to n = 23 (SecurityProofs-10.md §11.54-§11.67).  At n = 23
(50 keys) E[mu] is 2.813 / 1.482, 1.65x / 1.71x the share-held bars 1.710 / 0.865, with
lambda = 0.171 / 0.158 and 1.7% / 2.6% of keys below the bar.  Its open refinements are
now this item's:

  * **Whether E[mu] levels.**  Class increments alternate rather than shrink (n = 2 mod 3:
    +0.37 +0.38 +0.16 +0.22).  n = 25 is TIMED (v9.5.63): 17-26 h per key, peaks 5.3-6.1 GB
    linear, so a 12-15 key sample is ~11-14 days serial on a 16 GB host; two n = 25 keys
    clear the criterion (mu 2.97 / 1.60 and 3.01 / 1.58).
  * **The linear share check is near its edge.**  `v2_series_n23.py` holds lambda(23)
    within 0.015 of the pooled value; it passes by 0.001 (0.003 on 150 keys, v12.0.6), drifting in the FAVOURABLE
    direction.  If a later width fails it that way, restate the check, do not loosen it.
  * **A larger n = 22 sample** -- done in the twelfth pass below (v12.0.4).
  * **The gap-bit cost** past n = 20 (§11.66.2: flat from 20 to 23 within its error).

**Twelfth pass (v12.0.4, SecurityProofs-10.md §11.78, `v2_fail_n22.py`): the n = 22 fail
share with an honest error.**  The 1.9% +/- 0.8% above used the plain stratified SE, which
gives a stratum with no failure no variance; strata t = 0..3 (84% of keys) had none in 36
keys.  With Jeffreys-smoothed strata the SE was 3.3%.  80 more keys, Neyman-allocated for
that SE (14 h 50 min at JOBS = 7), put the share at 3.1% +/- 1.1% (Jeffreys 1.5%) on both
axes.  Two corrections follow.  The differential fall from n = 19 is 1.7 SE, not
established at 2; the linear one survives at 2.5.  And a key in t = 1 fails with an arc of
19 of 22 bits, so a short arc is the strongest predictor of a weak key, not the whole
class (arcs <= 12 fail 6 of 13, longer ones 3 of 143).  n = 23's 1.7% / 2.6% have the same
understatement (Jeffreys SE about 3.75%; fall from n = 19 1.4 / 1.9 SE), not yet
re-drawn.  E[mu] = 2.726 / 1.413, under one SE from the 76-key value and 1.59x / 1.63x the
bars; lambda within 0.015 of pooled.  No rating moves: the conjecture is on E[mu].
SECURITY.md's A2 row said the short arc is "what makes a key weak" and that the n = 23
failures all have short windows; both were slightly too strong, and v12.0.5 restated them
there (strongest predictor, not the whole class; "in this 50-key sample") and added the
corrected n = 22 share.

**Thirteenth pass (v12.0.6, SecurityProofs-10.md §11.79, `v2_fail_n23.py`): the fall of
the fail share, with honest errors at both ends.**  Re-drawing n = 23 alone could not settle
the fall: n = 19's Jeffreys SE (2.7% / 3.0% on 113 keys) capped it near 2.4 SE.  Neyman draws
took n = 19 to 450 keys (about 2.2 min each) and n = 23 to 150 (median 165 min; the run was
about 2 days 9 h at JOBS = 6).  The share is 8.4% / 10.3% at n = 19 and 1.6% / 3.1% at
n = 23 (Jeffreys SE 1.2% and 1.3% / 1.5%); the fall from 19 to 23 is 4.0 / 3.7 SE, and the
twelfth pass's "not established" differential fall to n = 22 is 2.7 SE with the larger n = 19
sample.  From n = 22 to 23 the share does not fall (0.8 / 0.0 SE).  An n = 23 key in t = 1
fails linear with a 17-bit arc, as at n = 22.  E[mu] at n = 23 is 2.794 / 1.464 (1.63x /
1.69x the bars); the linear lambda's margin to the 0.015 tolerance widened from 0.001 to
0.003.  No rating moves.

**Fourteenth pass (v12.0.7, SecurityProofs-10.md §11.80, `v2_fail_n20.py`): the fail
share at n = 20, and the fall within each residue class.**  The thirteenth pass's flat step
from n = 22 to 23 crosses residue classes of n mod 3.  A Neyman draw took n = 20, n = 23's
class, from 107 to 450 keys (about 6 h 15 min at JOBS = 7).  Its share is 6.4% / 7.7%
(Jeffreys SE 1.0% / 1.1%), not §11.57's 3.8% / 5.2%: the old point was low, by 2.2 / 1.8
plain SEs.  Within each class the share falls: n = 20 -> 23 by 3.1 / 2.5 SE, n = 19 -> 22
by 2.7 / 3.6.  So the flat 22 -> 23 step is a one-bit step too small to resolve, and §11.57.4's n = 19 -> 20 fall is
1.3 / 1.5 SE, not established.  Long arcs fail at n = 20 too (up to 16 / 18 of 20 bits).
E[mu] at n = 20 is unchanged within one SE.  No rating moves.

**Fifteenth pass (v20.0.0, SecurityProofs-10.md §11.82, `nl_fscx_v3_worst_class_n17.py`):
v3's worst LSB class at n = 17, item (3).**  §11.53 proved the LSB-row ceiling, 1.4150 at
delta(B) = 5 mod 8, but its n = 17 evidence was 24 uniform keys, few of them in that class.
96 keys drawn from the class itself (seed 2570317, disjoint from §11.53's, about 4.5 h at
8 threads) all solve, certified, to exactly 1.4150374993 on a length-1 cycle: 96 on the
ceiling, 0 above, 0 below (share below under 3.1% at 95%).  So floor = ceiling on the
worst class at n = 17, in sample, and the worst-key linear margin there is 1.77x.  A
control shows the below/above counts fire.  Item (3) stays open past n = 17, where
carry-receiving rows multiply.  (v2's n = 0 mod 3 class does not exist: M is singular
there, so the v2 class question has no third class to sample.)  No rating moves.

**Sixteenth pass (v20.0.1, SecurityProofs-10.md §11.85, `nl_fscx_v3_row_windows.py`): v3's
linear cycles by row window, item (3).**  §11.53's lemma holds for EVERY row and every
contiguous window of rows: masks inside the window see the rest of the word only through
the carry into it, whose law is four numbers (32 for the wrap window) that a carry
recursion over delta gives exactly, and every LAT entry is affine in them.  So (a) the
largest |corr| over EVERY carry law is closed-form per edge, which gives floors at every
width, key and row position: a cycle confined to one row (exactly 1.0), to two adjacent
rows (5+5, 5+7) or to the wrap window costs at least 1 bit per round, above the 0.8 bar,
though the round's 0.875 correlation lives inside those windows; (b) the bottom two rows
(no carry) bottom out at 1.4150 again, so the ceiling stands; (c) at n = 256 every row's
cycle is exact: on 2000 real keys none of 100,000 is below 1.4150, and the wrap window
undercuts no key's least single-row cycle; (d) exact mu against the least single-row
cycle: undercut at n = 10 / 14 (766 / 1024, 134 / 2048), where the ring has only two rows,
each the other's wrap neighbour; at n = 17 equal for all 120 keys (§11.53's 24, §11.82's
96).  Item (3) narrows to cycles spanning THREE OR MORE rows, or the 7+7 pair, whose
proven floor is still §11.34.2's 0.1926.  The window floors are double precision against
1 - 1e-6, not exact arithmetic; n = 20 (rows 5,5,5,5) is the next width for (d).  No
rating moves.

**Seventeenth pass (v20.0.2, SecurityProofs-10.md §11.86, `nl_fscx_v3_wide_windows.py`): the
7+7 pair and the 5+5+5 window, item (3).**  A new helper, `v3_window_cert.c`, never holds
the window graph: it keeps the cheap edges, runs Bellman-Ford on them, and certifies the
potential against EVERY edge in a streamed pass (v3_round_mmc.c's method), so each run
ends with a cycle below lambda or a proof that none exists; under the box every |corr| is
an exact integer count.  It agrees with v3_row_window.c on 5+5 and wrap windows.  (a)
Under every carry law: 64 random 7+7 window-deltas (of 16 384) and 16 random 5+5+5 ones
(of 32 768), no cycle below 1 - 1e-6, and at 1 + 1e-6 a cycle of mean exactly 1 -- the
floor every shape §11.85 proved.  (b) At n = 256 with exact carry laws: the 7+7 pair
(rows 47-48) on 200 keys and a 5+5+5 window on 32 keys undercut no key's least
single-row cycle.  These are SAMPLES of classes (the full sweeps are ~45 h and ~15 days
here), so they are evidence, not a floor at every width.  Still unchecked: the 5+5+7,
5+7+7 and three-row wrap windows (17 bits and more) and windows of four or more rows;
their proven floor is still §11.34.2's 0.1926.  No rating moves.

**Eighteenth pass (v20.0.4, SecurityProofs-10.md §11.87, `nl_fscx_v3_n20.py`): the exact
slope at n = 20, item (3).**  n = 20 (rows 5,5,5,5) is the first width whose ring has two
middle rows, so its whole-round slope covers every multi-row shape at once, including
the three-row windows §11.86 could not reach and four-row cycles.  v3_round_mmc.c ran
over four hours on one pass there without finishing.  A new helper, `v3_ring_cert.c`,
factors each LAT entry (one 2x2 carry matrix per bit, folded into each chi row, so an
entry is a product of four 2x2 matrices) and keeps §11.86's streamed certificate; its
entries equal the Walsh transform's at n = 10, 13 and 14 (a control at n = 12, where M is
singular, misses), it reproduces §11.85's pinned mu at n = 14 and 17 from both sides,
and a pass at n = 20 takes about 10 minutes.  On 24 seeded keys (12 uniform, 12 with
delta(B) = 5 mod 8; about 8.2 h at 8 threads) no cycle of the round undercuts the key's
least single-row cycle: mu equals it for all 24, and the 12 worst-class keys sit exactly
on 1.4150, as at n = 17.  A sample at one width; at n = 256 a cycle can span up to fifty
rows, and the proven floor for three or more is still §11.34.2's 0.1926.  No rating
moves.

**Nineteenth pass (v20.0.6, SecurityProofs-10.md §11.89, `nl_fscx_v3_wider.py`): the
exact slope at n = 22 and 25, item (3).**  `v3_ring_cert.c` now skips whole blocks of LAT
entries (one output mask, one right-half mask) whose bound mL (|r0| + |r1|) cannot reach
the pass's threshold; exact, since the gate shows pruned and unpruned runs print
identical lines at n = 14 and 17 (a deliberately unsound threshold, PRUNE_X=8, certifies
OK over a real cycle, so a dropped edge would show).  An n = 20 key falls from 17-33 min
to 13 s (all 24 of §11.87's re-certified), n = 22 takes 2-5 min, n = 25 about 1.9 h.  On
24 seeded n = 22 keys (rows 5,5,5,7; 12 uniform, 12 worst-class) and one worst-class n =
25 key (rows 5,5,5,5,5) no cycle of the round undercuts the least single-row cycle; the
worst class sits on 1.4150 at both.  Still samples, not a floor at n = 256, where the
proven floor for three or more rows is §11.34.2's 0.1926.  No rating moves.

**Twentieth pass (v20.0.7, SecurityProofs-10.md §11.90, `nl_fscx_v3_top_row.py`): a
floor at n = 256 for every key, item (3).**  In input-mask coordinates every LAT entry is
a chain of 8x8 row matrices (state: carry and the two x bits adjacent rows share), exact
at every n.  Charging each move to its topmost active row gives a structure lemma -- the
highest non-zero row of the mask stays, falls one row from the row's lowest bit (or wraps
down from the top row) and rises only to the top row -- and a bound per move;
`v3_top_row.c` holds every non-zero LAT entry at n = 10-15 (and 7.8e9 at n = 17) to
both, and a carry-in-0 bound is caught (control).  A cycle is then a stay in one row or
a chain of loops through the top row, which gives a lower bound on mu per key, or for
every key with each row's delta adversarial: **mu >= 0.5406 for every key at n = 256**,
against §11.34.2's 0.1926.  Coupling the top row with row 0 through the wrap bits
certifies mu >= 0.8 for 303 of 400 seeded uniform keys (65 of 100 worst-class); the rest
sit at 0.747-0.8 because the bound charges a jump back to the top row from deep rows only
to the top row (forbidding such jumps lifts 79 of 80 keys, an upper limit, not a result).
No rating moves: the 0.8 conjecture is now proved for most sampled keys, not for all.

**Twenty-first pass (v20.0.8, SecurityProofs-10.md §11.91, `nl_fscx_v3_top_row.py` §6):
a sharper per-key floor, item (3).**  Two refinements of the twentieth pass's bound, each
applied as max(old, new).  A rise from row h now pays for the rows it crosses: the top
row's vector is split into mean / carry-even / carry-odd parts and carried down by exact
3 x 3 block-norm matrices (a v = 0 row kills the carry-even part, a v != 0 row the mean),
so the floor becomes a negative-cycle check on the top row's entry masks.  And the top
row's stays are coupled with the row just below it, over every (u', v') there -- this, not
the jump, was what bound the 0.7473 keys.  Both hold on every non-zero LAT entry at
n = 10-15 (rows of 3 too, so a rise crosses three rows), both controls are caught, and the
floor stays under every pinned exact mu (n = 14, 17, 20, 22).  Certified mu >= 0.8 rises
to **383 of 400 uniform keys (from 303) and 94 of 100 worst-class (from 65)**; every key
rose, the rest sit at 0.774-0.8.  The every-key floor stays 0.5406 (the coupling depends
on two rows' deltas, about half a minute per key, so it was not run adversarially).  No
rating moves.  What is left: either the same coupling for every pair of deltas (16 384
pairs for the 7-bit rows at n = 256) to lift the every-key floor, or a further tightening
for the last 23 sampled keys.

**Twenty-second pass (v20.0.9, SecurityProofs-10.md §11.92, `nl_fscx_v3_top_row.py` §7):
the every-key floor, coupled, item (3).**  The coupling of the top row with row 0 depends
only on their two deltas, so it was run for all 128 x 32 = 4096 (d_top, d_0) pairs with
the other 48 rows' deltas adversarial (pinned in `nl_fscx_v3_top_row_pairs.json`, about
2.4 h at 8 threads).  **The every-key floor at n = 256 rises from 0.5406 to 0.7331**; the
pairs span 0.7331-0.7472, and every sampled key's per-key floor sits above its pair's.  What
binds is the 5-bit rows' descent chain (land, walk to the lowest bit, descend), whose least
mean is 0.7309 at delta 2 (7-bit rows: 0.9019); coupling each row with the one below, or
the rise refinement run adversarially, does not move it.  It is the bound's slack, not the
round's: with delta 2 in every row, `v3_ring_cert.c` certifies exact mu >= 1.4 at n = 10
and 20, where the refined floor is 0.869 / 0.777.  No rating moves.  What is left: a bound
that charges a descent for the rows after it (the chain caps this family near 0.731), or
the last 23 sampled keys.

**Twenty-third pass (v20.0.9, SecurityProofs-10.md §11.93, `nl_fscx_v3_top_row.py` §8): pair
rows, item (3).**  The 0.7309 chain lived because the bound let the row below the active one
pick a fresh mask at every step (pinning it to (0, 0) lifts the chain to 1.0).  A pair row
tracks that mask: nodes (a, b), a stay charged to its row and the row below with their
actual masks, a descent to the two rows it lands on (`v3_top_row.c`, `PAIR=1`).  Sound on
every non-zero LAT entry at n = 15 (rows of 5 and of 3), a control is caught, and the floor
stays under every pinned exact mu (36 keys, n = 17-22).  The chain now costs 1.470 with
delta 2 in every row and **0.911 with every edge's deltas adversarial**, so it no longer
binds for any key.  `pairsweep` takes all 4096 (top, row 0) pairs at once (below the top
everything reduces to two numbers per d0; 44 min): **the every-key floor rises from 0.7331
to 0.7473**.  What binds now: the top row's own stay cycle, coupled with row 0, for top
deltas 16, 17, 80 and 81 (every other top delta is at 0.89 or more).  Coupling it with the
row below lifts top delta 81 to at most 0.9536 (8 of 128 row-48 deltas, ~6 CPU-min each, so
~7 h for the four), and the loop into the 7-bit row 48 then caps the floor near 0.772
(pair (40, 7)).  No rating moves.  What is left: the top row coupled with row 48 for those
four deltas, then a bound for the 7-bit rows' loops (a 7-bit pair graph has 16 256 nodes
per row, too many for the current method).

**Twenty-fourth pass done in v20.0.10 -- the every-key floor clears the 0.8 bar: mu >= 0.8099
at n = 256 for EVERY key** (SecurityProofs-10.md §11.94, `v3_top_row.c` with `RISE=1`, gate
§9).  Both limits §11.93 left are lifted by coupling the top row with row 48, the row just
below it.  A rise from row 48 was charged as if row 48 were idle; coupled with row 48's own
mask (the end of its walk, every v' and every row-48 delta taken), the loop that bound (40, 7)
goes from 0.7723 to 0.8082, and the cycle check becomes a graph on the top's entry masks.  The
top's stays cheaper than 1.6 bits are coupled with row 48 too (§11.91.2's coupling, its delta
adversarial), lazily for the top deltas that need it: (81, 31) goes from 0.7473 to 0.9128.
Sound on every non-zero LAT entry at n = 14 and 15 (about 1.4 x 10^9 entries; control: one
ring state of four counted puts 577 465 below); never above mu on 52 pinned keys (least gap
0.415).  `pairsweep` with `RISE=1`: **0.8098849815**, binding at (104, 25), reproduced by a
direct run; 74 min at 8 threads.  **What this settles, and what it does not:** the v3 half of
the conjecture in "Ratings now rest on this item" (v3's linear slope >= 0.8) now has a proof
at n = 256, to double precision (margin 0.0099).  The v2 conjectures and item (1) are
untouched, so HSKE-NL-A2 and `twk` stay as they are.  **Rating (maintainer's decision,
v20.0.10):** HSKE-NL-A3 and `twk --v3` drop "(conjectured)" and read "Production-track",
naming this proof (`v2_v3_rating_review.py` holds SECURITY.md to it, with a control that
fires on a v3 row still marked conjectured).  Still not proven for v3: a PRF/SPRP reduction
(`twk --v3`'s STPRP question stands) and hulls rather than trails.  A flaw found in this
pass's bound would put "(conjectured)" back.

**Split in v20.0.11: v2's linear axis.**  Two routes for the v2 half were split out:
TODO #433 (the window certificate of the seventh pass, on the linear axis, solved at n = 256)
and TODO #434 (a cycle-level bound from the sweep of the highest mask bit).  #434 closed in
v20.0.11 (SecurityProofs-10.md §11.95): sound and positive at n = 256, 0.04-0.31, far below
0.865, because a cycle can keep its highest bit at the top and never sweep.  #433 closed in
v20.0.11 too (§11.96): the window certificate, made exact with signed hulls, gives 0.07-0.45
at n = 256 on four keys.  Both routes are sound and both are far below the bar.

**Twenty-fifth pass (v20.0.12, SecurityProofs-10.md §11.97, `period_series_n22.py`): the period
to n = 22.**  P(19), the next period in n = 256's class, solved at §11.50's size (500 pairs per
axis, 36 h at JOBS = 7 with the implicit solver at n = 22, pinned).  E[mu] still rises (P(19) =
0.191 / 0.137, 25 / 34 SE above zero), P still falls from P(16) (4.2 / 3.1 SE), and **the ratio
does not fall further**: P(19)/P(16) = 0.78 / 0.87 against P(16)/P(13) = 0.68 / 0.79 (+1.8 SE
each, a control lowering every mu_22 by about one period's fall fires).  E[mu_22] = 2.774 /
1.452 over uniform deltas.  Held at either measured ratio, E[mu] would level 1.9x-2.8x the bars
(printed, not scored).  This answers item (1)'s question for one more period, favourably; it is
still a measurement, so no rating moves.  What is left: the same question one period on (P(22)
needs n = 25, ~17-26 h per key), or a bound.

**Reach (restated in v12.0.1; the earlier text predated #345 and #351).**  Four
production-track rows rest on this item: HSKE-NL-A2, `twk`, HSKE-NL-A3 and `twk --v3`,
each under the conjecture named in the "Ratings now rest on this item" block above (v3's
proven at n = 256 since v20.0.10, so its two rows rest on that proof), and
a measurement failing one of those conjectures reopens all four
(`SecurityProofsCode/v2_v3_rating_review.py` holds SECURITY.md to that verdict).  No other row does.  The v1
rows fall outside it, each for its own reason.  HSKE-NL-A1's attacked input is v1's round
CONSTANT (`K xor ctr`), which enters every round at once, so there is no trail to bound
(§11.36.8); its 3n/4 criterion was #346/#347's.  HFSCX-256 has carried the message in v1's
first input since its Matyas-Meyer-Oseas compression (#351, v11.0.0), so a trail does exist
there, but it is bounded directly at n = 256 (§11.75.4: at least 336 over 192 rounds), not
by extrapolating a width series.  The rows inheriting the hash (HPKS-WOTS, HPKS-XMSS,
ZKP-RNL and, since v12.0.0, the HPKS-NL challenge and the Stern hash) inherit that bound.
This item can therefore DEMOTE those four rows but cannot promote anything: the two v2
rows (HSKE-NL-A2, `twk`) are production-track (conjectured), and no measurement short of a
bound at n = 256 would remove the conjecture; the two v3 rows dropped "(conjectured)" in
v20.0.10 on the proven every-key floor, and a flaw found in that proof would restore it.

**Split from the literature review after v20.0.12:** TODO #436 (proven per-key floors
from exact r-round trail search at n = 256; closed adverse in v20.0.13, SecurityProofs-10.md
§11.98) and TODO #437 (the annealed model made rigorous by Markov's inequality over delta).

Status: **OPEN**

---

### #437: v2, the annealed model made rigorous by Markov's inequality over delta (split from #257)

Split from TODO #257.  SecurityProofs-9.md §11.37's annealed model treats the round
graph's edges as independent; §11.38 computes its moments exactly.  Instead, compute
EXACTLY the expected number, over delta, of closed trails of length <= L whose mean
weight is <= lambda: stack L rounds and sweep bit columns with a transfer matrix
(M couples neighbouring columns; delta's bit is shared down each column, which is
where the Markov-cipher assumption fails for v2 and here is handled), weighted by
delta's exact preimage counts (SecurityProofs-10.md, the δ preimage section).
Markov's inequality then bounds the share of keys with a cheap cycle of length <= L, at
n = 256, at a cost linear in n and exponential in L.

**Known limit:** it says nothing about cycles longer than L, and the measured optimal
cycles are 10-22 long at n = 7..11; open trails do not escape this, because counting
them brings back a 2^n factor for the starting node.  So it is a partial result unless
paired with an argument for long cycles.  First step: at n <= 17, compare the bound for
L = 4..8 with the exact per-key mu and the lengths of the optimal cycles.

**First step (v20.0.13, prototype in the scratchpad, not gated).**  Dense per-delta
matrices at n = 7, 8 and 10 (n = 9 was also run, but 9 is divisible by 3, so M is
singular and every mu is 0).  P is the xdp+ transfer matrix on nonzero differences
(P[a,b] = DDT[Ma][b] / 2^n), A the linear one (A[u,u'] = |corr(u, M u')| of
x -> x + delta); traces of (P^t)^l for l <= L = 8 give the bound
P[mu_L <= lambda] <= sum_l min_t 2^(t lambda l) E_delta[tr((P^t)^l)] / l.  The matrices
match certified_cycle_mean.c exactly (16/16 keys at n = 7).  n = 10 (556 delta classes)
took 6.4 h on 7 cores.

- **Over all keys the bound is useless** (above 1 at every lambda): cheap cycles cluster
  in the affine-delta keys and the keys with many trailing zeros in delta, and Markov's
  inequality pays for the cluster's size, not its probability.  Dropping the affine
  deltas alone takes the differential bound at lambda = 0.5 from 4.93 to 0.087 at n = 7.
- **Per class of tz(delta)** (lambda = 0.6 x the non-affine E[mu]; diff / lin):

  | class | n = 7 | n = 8 | n = 10 | truth at n = 10 |
  |---|---|---|---|---|
  | tz = 0 (about half the keys) | 0.0059 / 0.0171 | 0.159 / 0.090 | 0.0047 / 0.0182 | 0 / 0 |
  | tz = 1 | 0.094 / 0.121 | 2.65 / 1.8 | 3.31 / 2.39 | 0.084 / 0.167 |
  | tz >= 2 | 0.15 - 25 | 5.4 - 26 | 2.0 - 28 | 0.07 - 0.84 |

- **Reading.**  For tz = 0 the bound is small at n = 7 and 10 and loose only at n = 8,
  the power-of-two width (where the true share is also nonzero, 1-2%), so it does NOT
  loosen steadily with n -- the n = 7 -> 8 reading in the first draft of this note was
  the n = 8 outlier.  For every tz >= 1 class the bound is above 1 at n = 8 and 10, and
  those classes hold about half the keys.  So as it stands the route bounds at most the
  tz = 0 half, and only for cycles of length <= 8.
- **Next, if pursued:** (1) a cluster-aware count for the tz >= 1 classes (count each
  cheap cycle once per delta, or condition on the low tz(delta) bits of delta, which
  the cheap cycles live on); (2) the absolute bar (lambda = 1.71 / 0.865) instead of a
  fraction of E[mu]; (3) the long-cycle argument the Known limit asks for.  n = 11 (1110
  classes, about 8x the cost per class) is out of reach of the dense prototype; a
  transfer-matrix (column-sweep) count, as first planned, is needed to go wider.

**Cluster-aware count (v20.0.15, scratchpad prototype, not gated).**  Same keys, same
lambda = 0.6 x the non-affine E[mu], L = 8.

- **The tz >= 1 excess is multiplicity, not false alarms.**  Splitting the trace bound
  by whether the key truly has a cycle of mean <= lambda: in every tz >= 1 class,
  95-100% of the sum comes from those keys (5-55 each); the others add at most 0.44 to
  any class.
- **The exact count.**  Enumerating, per key, the closed walks of length <= L with
  mean <= lambda (an indicator, not the Chernoff weight 2^(t(lambda l - w))) and keeping
  only primitive walks (no shorter cycle repeated) counts each cheap cycle once; the
  bound becomes E_delta[# distinct cheap primitive cycles].  At L = 8 every such walk
  was a simple cycle (measured, not proved).  Checks: every key with a cheap cycle
  scores >= 1 under each count used; the primitive count equals the Moebius inversion
  of the walk counts on every key.  Diff / lin:

  | class (share of keys) | truth n = 10 | trace bound n = 8 | **exact n = 8** | trace bound n = 10 | **exact n = 10** |
  |---|---|---|---|---|---|
  | tz = 0 (49%) | 0 / 0 | 0.159 / 0.090 | 0.036 / 0.009 | 0.0047 / 0.018 | 0 / 0 |
  | tz = 1 (26%) | 0.084 / 0.167 | 2.65 / 1.8 | **0.49 / 0.34** | 3.31 / 2.39 | **0.73 / 0.74** |
  | tz = 2 (7%) | 0.074 / 0.074 | 5.4 / 3.0 | 1.24 / **0.53** | 2.92 / 1.98 | **0.65 / 0.54** |
  | tz >= 3 (18%) | 0.511 / 0.415 | 14.5 / 10.4 | 2.93 / 1.46 | 16.9 / 14.0 | 4.97 / 3.65 |

- **Where the excess went.**  The Chernoff weighting was a 3-5x inflation; counting
  repetitions of a cycle added only 5-60% more.  tz = 1 and tz = 2 drop below 1 at both
  n = 8 and 10 (except tz = 2 differential at n = 8).  tz >= 3 stays above 1: those keys
  have 3-7 distinct cheap cycles each, and the excess grows from n = 8 to 10.  Keys
  whose deltas share their low bits share the same cheap cycles.  Over all non-affine
  keys the bound is still about 1.1 (differential, n = 10) against a true 0.12.
- **Rejected:** summing only l in (L/2, L] (each cycle then appears once, as its
  repetition) is NOT a bound: a cycle of length p counted at length kp contributes p/kp,
  which can total under 1.  The control fires on 15 keys at n = 8 (linear; minimum 0.5).
- **Caveat for n = 256.**  The exact count is not a column-sweep quantity: a walk's
  weight -log2 xdp+ is not a sum over bit columns.  The Chernoff form is, at integer t
  (tensor powers of the per-bit carry matrices).  So the table shows how tight a bound
  could be, not one that scales yet.
- **Next, if pursued:** (1) put the primitive (Moebius) correction into the
  integer-t Chernoff trace bound, which recovers only the repetition share; (2) a
  minimum-cycles-per-key argument (or a separate treatment) for the tz >= 3 class;
  then items (2)-(4) of the first step's list.

**Moebius correction of the Chernoff bound (v20.0.16, scratchpad prototype, not
gated).**  A cycle repeated k times sits in the trace at exponent t k, so with
Z_d(s) = tr((P^(o s))^d) (entrywise power s), the primitive part is
Q_l(t) = (1/l) sum_{d | l} mu(l/d) Z_d(t l/d): the Chernoff sum over primitive cycles of
length l, each once.  With integer t it needs only integer-exponent traces, so a column
sweep can compute it.  Checks: at n = 7, Q_l(t) matches a brute-force sum over
primitive closed walks (l <= 4, 240 cells) to 1.4e-13, and the uncorrected Z_l(t) / l
disagrees on 180 of them (the control fires); every key with a cheap cycle scores >= 1
and >= its exact primitive count.  n = 10, diff / lin:

  | class (share of keys) | truth | trace bound | Moebius | integer t | one t per class | exact |
  |---|---|---|---|---|---|---|
  | tz = 0 (49%) | 0 / 0 | 0.0047 / 0.018 | 0.0035 / 0.018 | 0.0035 / 0.018 | 0.0035 / 0.018 | 0 / 0 |
  | tz = 1 (26%) | 0.084 / 0.167 | 3.31 / 2.39 | 3.01 / 2.16 | 3.05 / 2.16 | 8.34 / 2.33 | 0.73 / 0.74 |
  | tz = 2 (7%) | 0.074 / 0.074 | 2.92 / 1.98 | 2.51 / 1.79 | 2.52 / 1.79 | 6.42 / 2.08 | 0.65 / 0.54 |
  | tz >= 3 (18%) | 0.511 / 0.415 | 16.9 / 14.0 | 15.5 / 12.8 | 18.9 / 12.9 | 30.9 / 15.9 | 4.97 / 3.65 |

- **The correction is small at n = 10** (about 10%).  At n = 8 it about halves the
  bound (tz = 1: 2.65 / 1.8 -> 1.11 / 1.01), which does not carry to n = 10.  The
  Chernoff form stays 3-4x above the exact count: the excess is the exponential weight
  on very cheap cycles, not repetition.
- **Integer t is nearly free; one t per class is not.**  A column sweep computes
  E_delta at a fixed t, so t cannot follow the key; at n = 10 that costs 2.6-2.8x on the
  differential axis (10-15% on the linear one).  Keys whose deltas share their low bits
  share their cheap cycles, so splitting each class by delta's next low bits, with a t
  per part, should recover most of it.
- **Reading.**  As it stands, no scalable form of the bound goes below 1 for any
  tz >= 1 class.  Beating the Chernoff excess needs a sharper tail than Chernoff, e.g.
  weight-bucketed counts per low-bit pattern, not yet checked to be column-sweep
  computable.
- **Next, if pursued:** (1) the low-bit split of each class with a t per part;
  (2) a sharper-than-Chernoff tail that a column sweep can compute; then the earlier
  lists' remaining items (tz >= 3 multiplicity, the absolute bars, the column sweep past
  n = 10, long cycles).

**The low-bit split, step (1) above (v20.0.16, scratchpad prototype, not gated):
closed adverse.**  Each tz class is split by the b bits of delta just above its lowest
set bit, with an integer t per part and per cycle length (valid: the class probability
is the weighted sum of the parts', each bounded by Markov at its own t).  b = 0 is the
"one t per class" column above; the per-key integer-t value is its limit.  n = 10,
differential axis, Moebius-corrected bound (parts in brackets):

  | class | b = 0 | b = 2 | b = 4 | b = 5 | per key |
  |---|---|---|---|---|---|
  | tz = 1 | 8.34 (1) | 7.04 (4) | 4.60 (16) | 4.51 (31) | 3.05 |
  | tz = 2 | 6.42 (1) | 6.37 (4) | 3.98 (16) | 2.84 (32) | 2.52 |
  | tz >= 3 | 30.9 (1) | 28.3 (4) | 24.8 (16) | 24.1 (28) | 18.9 |

The linear axis moves less (tz = 1: 2.33 -> 2.21, per key 2.16); n = 8 behaves alike.
- **The split recovers 50-70% of the gap at b = 4, but the low bits are not why.**
  Control: splitting the same class into the same number of parts by delta's HIGH bits,
  or at random (20 seeds), does as well.  At n = 10 differential, b = 4, tz = 1: low
  4.60, high 4.71, random median 4.28 (best 3.90).  Over all 36 cells (n = 8, 10; both
  axes; tz = 1, 2, >= 3; b = 2, 3, 4) the low bits beat the random median in 11, mostly
  on the differential axis at tz = 2 (n = 10, b = 4: 3.98 vs 4.73) and tz >= 3 at
  n = 10 (b = 3: 25.4 vs 28.1); they never win on the linear axis at n = 10.  So the gain comes from the part count,
  letting t follow smaller groups of keys, not from deltas with the same low bits sharing
  cheap cycles.  The premise of step (1) is refuted at these widths.
- **It could not have closed the item anyway.**  Its limit, an integer t per key, is
  still >= 1 for every tz >= 1 class (3.05 / 2.52 / 18.9 differential, 2.16 / 1.79 /
  12.9 linear at n = 10).  What is left is the Chernoff excess, so step (2), a
  sharper-than-Chernoff tail that a column sweep can compute, is the only remaining route
  to a bound below 1.  A candidate: round each edge weight DOWN to a 1/q grid (this
  over-counts cheap walks, so stays an upper bound), count closed walks per weight bucket
  with a polynomial-valued transfer matrix, Moebius-correct per length, and apply Markov
  to the count of buckets <= lambda l.  Its exact limit (q -> infinity) is the "exact"
  column above (0.73 / 0.65 at tz = 1 / 2, n = 10 differential, and 4.97 at tz >= 3,
  which is above 1, so tz >= 3 needs more than a better tail).  Cost and column-sweep
  computability are not yet checked.
- **Next, if pursued:** (2) as just described; then tz >= 3 multiplicity, the absolute
  bars, the column sweep past n = 10, long cycles.

**Step (2), sharper-than-Chernoff tails (v20.0.16, scratchpad prototype, not gated).**
Two tails were tested at n = 7, 8 and 10 on every non-affine key.

- **Weight buckets: tight, but not a column-sweep quantity.**  Round each edge weight
  down to a 1/q grid and count, per key, the primitive closed walks of length <= L whose
  rounded cost is <= q lambda l (rounding down over-counts, so the count is >= the exact
  count >= the indicator).  Counted by a C depth-first search pruned by exact
  k-step return costs.  Checks: run unrounded, it reproduces the exact count on all
  554 keys at n = 10; rounded down it is never below it; every key with a cheap cycle
  scores >= 1.  Control: rounding UP scores < 1 on hot keys (diff / lin: n = 8 1 / 14,
  n = 10 0 / 11).  n = 10, diff / lin:

  | class | per-key Chernoff | q = 2 | q = 4 | q = 8 | exact |
  |---|---|---|---|---|---|
  | tz = 1 | 3.05 / 2.16 | 0.91 / 2.74 | 0.83 / 1.59 | 0.74 / 0.98 | 0.73 / 0.74 |
  | tz = 2 | 2.52 / 1.79 | 0.91 / 2.18 | 0.75 / 1.13 | 0.68 / 0.71 | 0.65 / 0.54 |
  | tz >= 3 | 18.9 / 12.9 | 5.98 / 12.1 | 5.30 / 6.38 | 4.97 / 4.28 | 4.97 / 3.65 |

  It reaches the exact count by q = 8 (differential) to q = 16 (linear).  But the bucket
  of an edge, floor(q (-log2 p)), is not a product over bit columns, so like the exact
  count it is not a column-sweep quantity (this entry's earlier caveat applies).  It
  marks how tight a bound can get, not one that scales.
- **A polynomial of moments: column-sweep computable, and it is what moves.**  Replace
  Chernoff's (p / theta)^t (theta = 2^(-lambda l)) by any f(u) = sum_t d_t u^t, u = p /
  theta, with f >= 1 on [1, 1/theta] and f >= 0 on [0, 1]; coefficients may be negative.
  Then E_delta sum over primitive cycles of f(u) = sum_t d_t theta^(-t) E_delta[Q_l(t)]
  bounds the class share, and needs only the integer-t Moebius moments a column sweep
  computes.  The best f per (class, l) is a linear program; validity is made exact
  (derivative-root minima, then f += c u and a rescale), not left to the solver's
  tolerance.  One polynomial per class, the only form a column sweep gives, with
  t in {1, 2, 3, 4, 6}:

  | class | one t per class (Chernoff) | **polynomial, one per class** | ratio |
  |---|---|---|---|
  | n = 8 tz = 1 | 1.45 / 1.09 | **0.69** / 0.97 | 0.47 / 0.89 |
  | n = 8 tz = 2 | 3.59 / 1.95 | 2.12 / 1.72 | 0.59 / 0.88 |
  | n = 10 tz = 0 | 0.0035 / 0.018 | 0.0026 / 0.014 | 0.74 / 0.81 |
  | n = 10 tz = 1 | 8.34 / 2.33 | 1.75 / 2.21 | 0.21 / 0.95 |
  | n = 10 tz = 2 | 6.42 / 2.08 | 1.63 / 1.93 | 0.25 / 0.92 |
  | n = 10 tz >= 3 | 30.9 / 15.9 | 15.4 / 12.3 | 0.50 / 0.78 |

  Checks, per key with its class's polynomial: every hot key scores >= 1 (minimum 1.38)
  and no key scores < 0, at n = 7, 8 and 10.  Controls: dropping f >= 0 on [0, 1] (f >=
  -1 there) scores hot keys < 1 at every width (n = 10: 22 / 11) and 58-507 keys < 0;
  requiring f >= 1 only on [1, sqrt(1/theta)] fires on one hot key (n = 10 linear).
- **Reading.**  On the differential axis the polynomial beats even a Chernoff t chosen
  per key (n = 10 tz = 1: 1.75 vs 3.05), because mixing moments undoes the one-t-per-class
  loss.  It is the first column-sweep form below 1 for a tz >= 1 class (n = 8 tz = 1
  differential, 0.69).  At n = 10 it is still above 1 for every tz >= 1 class, and the
  linear axis gains only 5-20%.  The gap to the exact count (0.73 at tz = 1) is what
  more moments could close: only t in {1, 2, 3, 4, 6} were available.
- **Next, if pursued:** (superseded by step (2a) below.)

**Step (2a), 2026-12-09: more integer moments.**  The Moebius moments E[Q_l(t)] were
extended to t in {1, ..., 10, 12, 14, 16} at n = 7, 8 and 10.  The new k = 1 traces come
from matrix powers rather than eigenvalues; at t = 2, 3 they agree with the old values to
4e-14 on every cell.
- **One LP over all thirteen moments is ill-conditioned.**  On a sampled grid HiGHS calls
  it unbounded; with a coefficient box the coefficients pin at the box and some cells come
  out WORSE than Chernoff, which is itself feasible.  So for each (class, l) cell the bound
  is the minimum over 15 better-conditioned subsets of t ({1, ..., k} for k = 3-10, the
  old {1, 2, 3, 4, 6}, {1, 2, 4, 8, 16}, ...), each LP repaired to exact validity.  A
  minimum of valid bounds is valid.  The LP is posed in v = p (f >= 1 on [theta, 1],
  f >= 0 on [0, theta]), which conditions better than u = p / theta.
- **Result, one polynomial per tz class and l** (differential / linear):

  | class | Chernoff, one t | old set {1,2,3,4,6} | **best subset, t <= 16** | true share |
  |---|---|---|---|---|
  | n = 8 tz = 1 | 1.41 / 0.95 | 0.67 / 0.88 | **0.56 / 0.38** | 0.16 / 0.34 |
  | n = 8 tz = 2 | 3.46 / 1.61 | 2.00 / 1.53 | 1.49 / **0.81** | 0.35 / 0.35 |
  | n = 8 tz >= 3 | 9.98 / 6.52 | 4.90 / 5.62 | 3.76 / 2.07 | 0.59 / 0.59 |
  | n = 10 tz = 1 | 8.28 / 2.25 | 1.79 / 2.15 | 1.35 / 1.19 | 0.08 / 0.17 |
  | n = 10 tz = 2 | 6.38 / 2.04 | 1.75 / 1.89 | 1.34 / **0.97** | 0.07 / 0.07 |
  | n = 10 tz >= 3 | 30.8 / 15.7 | 15.8 / 12.2 | 10.1 / 6.98 | 0.51 / 0.42 |

  (Chernoff here takes the best t over the larger set, so it moves slightly from the
  table above.)
- **Checks**, per key with its class's polynomials: every hot key scores >= 1 (minimum
  1.01, n = 8 linear tz = 1) and no key scores < 0, at n = 7, 8 and 10.  **Control:**
  relaxing f >= 0 to f >= -1 below theta, without the repair, FIRES in every cell at
  n = 8 and 10: every class bound goes negative, below its true share, and 11-277 keys
  per cell score < 0.
- **Reading.**  More moments mostly help the linear axis, where the old set gained only
  5-20%: it now gains about 2x (n = 10 tz = 2: 1.89 -> 0.97, the first bound below 1 for a
  tz >= 1 class at n = 10).  The differential axis gains a further 20-25% (n = 10 tz = 1:
  1.79 -> 1.35).  Every other tz >= 1 cell at n = 10 is still above 1, and the gap to the
  exact count stays about 2x (tz = 1: 1.35 / 1.19 against 0.73 / 0.74).  tz >= 3 is far
  off on both axes (10.1 / 6.98).
- **Caveat on scaling.**  An integer-t moment is a column-sweep quantity only in
  principle: the sweep carries t copies of the walk, so its state grows exponentially in
  t (and in l).  Whether t up to 16 at l up to 8 is affordable past n = 10 has not been
  checked, and it decides whether this route scales at all.
- **Next, if pursued:** (a) cost the column sweep for the moments the winning subsets
  actually use (which t, which l), before adding more; (b) a polynomial per low-bit part
  if (a) is cheap enough to multiply; then tz >= 3 multiplicity, the absolute bars, the
  column sweep past n = 10, long cycles.  Scripts: scratchpad mob3.py, poly2.py,
  poly3.py (not kept in the repo, like the earlier passes).  (Item (a) is done below.)

**Step (3a), 2026-12-09 (v20.0.17): what the column sweep costs.  Closed adverse for L = 8.**
- **A real sweep, checked.**  For a fixed delta it computes Z_d(s) = tr((X^(o s))^d)
  column by column.  The state holds, for each of the d nodes, the bits at columns j-1
  and j, and for each of the d*s edge copies its carry pair (differential: the carries of
  x + delta and (x ^ a) + delta, with c ^ c' forced to a_j ^ b_j at column j) or its carry
  (linear, signed).  Columns n-1 and 0 of every node are guessed in an outer loop, because
  M wraps around.  At n = 7, for 3 deltas, d <= 3, s <= 4 and d*s <= 6, it matches the
  dense trace (+1 for node 0's self-loop) to 1e-9 in every differential case and every
  linear case with even s.  On the linear axis it computes C^s, and that equals
  |C|^s = A^(o s) only for even s.  **Control:** odd s on the linear axis must disagree,
  and it FIRES for the two nontrivial deltas (4.375 vs 1, 18.18 vs 3, ...); the third
  delta is trivial (every trace is 1).  The linear live-state count is exactly
  2^(2d) * 2^(ds) per column, which is the state model below.
- **Consequences for the bound.**  (i) The linear axis can only use even t, since |corr|
  is not a column product.  Rerun with even t only, the bound barely moves (n = 10
  tz = 2: 0.97 -> 1.11; n = 8 tz = 1: 0.385 -> 0.388).  (ii) The key weights mult[delta]
  are not a column quantity.  The even-B branch is a function of (tz, the 2 bits above
  the lowest set bit) at n = 8..16, but the odd-B branch (0 or 1 key) is not.  A per-delta
  score is >= 0 because f >= 0 on [0, 1], so mult' = even + 1 still gives a bound.  It
  costs at most 10% (n = 8 tz = 1: 0.563 -> 0.619; n = 10 tz >= 3: 10.1 -> 10.7).
- **The cost.**  With copies of one edge symmetrised (multisets over 4 carry states
  differential, 2 linear), the work per column is about 2^(5d) * carries^d: 2^(2d) wrap
  guesses, 2^(2d) node-bit states and 2^d new node bits.  Q_l(t) needs Z_d(t l/d) for every
  d | l, and d = l dominates.  The cheapest moment for each cycle length, as log2 work per
  column (differential t = 1 / linear t = 2):

  | l | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
  |---|---|---|---|---|---|---|---|---|
  | log2 work | 7.0 / 6.6 | 14 / 13.2 | 21 / 19.8 | 28 / 26.3 | 35 / 32.9 | 42 / 39.5 | 49 / 46.1 | 56 / 52.7 |

  Under a cap of 2^36 per column, the moments for l = 6, 7, 8 are not affordable even at
  t = 1, so the L = 8 bound cannot be computed at n = 256.  Caps of 2^30 and 2^24 lose
  l >= 5 and l >= 4.  The winning subsets of step (2a) sit at 2^17 to 2^49 per column for
  l = 3..8, so t up to 16 was never the binding cost; the node bits (2^(5l)) are.
- **Reading.**  As designed, the column sweep reaches cycles up to length 5 at 2^35 per
  column (times n = 256 columns and the class/weight automaton).  The measured optimal
  cycles are 10-22 long at n = 7..11.  So this route reaches only short cycles, where
  this entry's known limit already said it was partial, and it cannot even cover the
  L = 8 prototype.  It does not demote anything; #257's ratings stand.
- **Next, if pursued:** shrink the node-bit factor (cyclic symmetry of the walk is only a
  factor l; a sweep that does not guess the wrap columns needs a different treatment of
  M's rotation); otherwise #437 stays a small-width study.  Scripts: scratchpad sweep.py,
  poly4.py, mult2.py, mult3.py.  (Tried in step (3b) below.)

**Step (3b), 2026-12-10 (v20.0.18): can the node-bit cost be cut?  No, beyond a factor 2^l.**
- **The delta-averaged sweep, checked.**  delta's bits are uniform and independent within
  a class, apart from the low-bit class and weight conditions, so each column sums its
  delta bit with weight 1/2.  The sweep contracts one edge copy at a time and keeps only
  live (nonzero) states.  At n = 6, with the full loop over wrap guesses, it reproduces
  mean_delta Z_d(s) from the dense matrices in all 11 valid cases (d <= 3, s <= 3).
  **Control:** linear at odd s disagrees in all 5 cases, so it FIRES.
- **Side finding: a linear moment at t = 2 equals a differential one at t = 1.**  For
  each delta tested (n = 6 averaged and n = 7 per delta, d = 1..3), tr((A^(o 2))^d) =
  tr(P^d) exactly.  This is the Walsh-Hadamard relation between squared correlations and
  the DDT, with M symmetric.  So the linear axis's cheapest affordable moment carries no
  information that the differential t = 1 moment lacks.
- **Live states: no sparsity to exploit.**  Per wrap guess, the peak number of live states
  inside a column, over a 12-column sweep:

  | d | 1 | 2 | 3 | 4 |
  |---|---|---|---|---|
  | differential t = 1, random wrap guess | 2^6.0 | 2^11.0 | 2^15.9 | 2^20.8 |
  | linear t = 2, random wrap guess | 2^6 | 2^11 | 2^16 | 2^21 |

  That is the explicit worst case (2^(3d) node bits in flight, d*s carries per edge copy,
  1 delta bit), to within 0.2 bits for the differential axis and exactly for the linear
  one.  So the step (3a) model was not pessimistic.  Only the all-zero wrap guess is
  sparse (2^(2d+1)): its b_0 = a_0 constraint forces the walk into the zero sector.
- **Why it cannot go much lower.**  The sum is a contraction over a d x n torus: the walk's
  cycle times the column ring that M's rotation closes.  A column order must cut the ring
  twice: once at the wrap (2d node bits; carries do not cross, because carry-in at column
  0 is 0) and once at the moving front (2d node bits plus the d*s carries).  Adding the
  new column's node bits one node at a time instead of all at once saves the 2^d
  branching, giving about 2^(4d) * carries^d per column.  Ordering by nodes instead costs
  2^n.  With that saving, differential t = 1 is about 2^33 per column at l = 5, 2^40 at
  l = 6 and 2^52 at l = 8 (from 2^35 / 2^42 / 2^56).  Under a 2^36 cap the reach is still
  cycles up to length 5; at most one more length per 2^6-2^7 of budget.
- **Reading.**  Step (3a)'s conclusion stands, now as a structural limit and not an
  artefact of the model: no exact column sweep computes the L = 8 Markov bound at n = 256,
  and the reachable cycle lengths (<= 5-6) are far below the measured optimal cycles
  (10-22).  So the route of #437 (an exact expectation over delta at n = 256) cannot
  supply #257's width argument for the cycles that matter.  Nothing is demoted.  What is
  left of #437 is small-width bookkeeping (tz >= 3 multiplicity, the absolute bars); a
  different route to #257 would have to avoid exact walk enumeration altogether.
  Scripts: scratchpad sweepavg.py.

Status: **OPEN**

---
