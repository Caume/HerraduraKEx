# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #494: HCRED-KKW's seed tree: check it against 2026's MPC-in-the-head key recoveries (audit)

**Problem.**  Three 2026 results recover MPC-in-the-head signing keys from one or a few
signatures through seed handling rather than the proof system: MQOM v2 from an unsalted
root expansion (ePrint 2026/1542), MQOM v2.1 from a correlated seed tree whose hidden leaf
follows from the opened sibling path (arXiv 2608.09699), and SDitH v2 across signatures
(ePrint 2026/1808).  HCRED-KKW opens all but one party through a binary seed tree
(`_hcred_kkw_tree` / `_tree_open` / `_tree_recover` in Python, `hcred_kkw_tree` in C,
`hcredKkwTree` in Go, `kkwTree` in Java).

What the Python code shows (not yet checked in the other three ports):
- each proof's root is fresh, `os.urandom(32)`, so the deterministic-root case of
  2026/1542 does not apply as written;
- a child is `HFSCX-256(tag ‖ parent)`, with no salt, no proof or execution index and no
  node position.  Children depend only on their parent, so the hidden leaf does not follow
  from its siblings (2608.09699's case), but an unsalted, position-free expansion is the
  multi-target exposure that SDitH and FAEST salt their trees against.

**Reproduce before acting.**  The three papers are preprints, and their claims are the
authors'.  Before any change rests on one, reproduce its mechanism on a toy instance (for
2608.09699: compute a hidden leaf from an opened path in a tree built their way), or record
that it did not reproduce.  Either way our tree is judged by our own test (item 1), not by
analogy.

**Fix.**
1. Confirm, in all four ports, that the root is fresh per proof and per repetition, that
   no tree, tape or commitment input is reused across proofs, and that the opened path
   determines nothing about the hidden leaf.
2. Bind the expansion to a per-proof salt and the node position (salt ‖ level ‖ index ‖
   parent), and state the multi-target bound it gives in SecurityProofs-7.md.  This
   changes every proof (KAT/hcred_kkw.json is pinned): MAJOR, with a `MIGRATING.md` entry,
   unless item 1 finds a reason to keep it.
3. Do the same review for the ZKBoo tapes (`_zkp_nl_h(seed, b'tape')`).

**Tests:** a cross-port check that two proofs of one statement share no root, node or
tape; after item 2, re-captured KKW vectors verify in all four ports, and a tree built
with another salt or position is refused.

**Version:** PATCH if item 1 only; MAJOR with item 2.

Status: **OPEN**

### #495: Power-analysis register: single-trace attacks on Fisher–Yates and fixed-weight samplers (documentation)

**Problem.**  SecurityProofs-7.md §11.13 is the physical side-channel risk register.  Two
2026 lines of work reach samplers the suite uses:
- **Fisher–Yates, one trace** (ePrint 2026/2658): a practical single-trace recovery of a
  software Fisher–Yates permutation.  Stern draws its per-round permutation that way
  (`herradura.h`, the Fisher–Yates over the NL-FSCX PRNG and its Lemire successor).  A
  round with challenge `b = 0` reveals `Π(r)` and `Π(y)`; knowing `π` gives `r` and `y`,
  and `e = r ⊕ y` is the private key.  So one leaked permutation in one such round is a
  key recovery, for HPKS-Stern-F, the long form and HPKS-Ring.
- **Fixed-weight sampling** (ePrint 2026/1462, power; 2026/1491, load/store of sparse
  vectors; 2026/2591, a masked sampler): HQC's sampler, the same class as Stern's weight-t
  sampler and the QC-MDPC error sampler.

The embedded targets (Arduino, ARM Thumb-2) are where a power trace is realistic.

**Test what can be tested; cite the rest as reported.**  The papers measured their own
targets (an ML-DSA shuffler, HQC on a Cortex-M4); nothing here shows our code leaks the
same way, and without a power setup that cannot be tested.  So:
- the CONSEQUENCE is ours to prove: a script that takes one real `b = 0` round of a shipped
  signature, is given its `π`, and recovers `e`, verified against the key (short form, long
  form, HPKS-Ring); and a control where a wrong `π` gives no key;
- the LEAK is stated as the papers' reported result on their devices, with "not measured
  on our targets" beside it.

**Fix.**  Add both to §11.13 and SECURITY.md's Side-Channel Posture, per target: what
leaks (as reported), what it gives (demonstrated, above), and what would close it
(shuffling or masking, as 2026/1462 and 2026/2591 report).  No change to shipped code.

**Tests:** the key-from-`π` script as a findings gate; `spec/check_docs_consistency.py`, `check_security_md.py`, `validate_katex.js` on
any math added.

**Version:** PATCH; documentation only.

Status: **OPEN**

### #496: Grinding for the Fiat–Shamir challenges of Stern-F and ZKBoo (improvement)

**Problem.**  HPKS-Stern-F (both forms), HPKS-Ring and ZKBoo/ZKB++ need 219 rounds for a
`(2/3)^R < 2^-128` soundness error, and the signature size is linear in R.  ePrint
2026/1625 adds a proof of work to the challenge ("grinding"): a signer searches a counter
until `w` bits of a hash are zero, which costs a forger `2^w` extra per attempt.  Then
`R = ceil((128 − w) / log2(3/2))`: w = 16 gives 192 rounds, 27 fewer (12% smaller), for
about 2^16 extra hashes per signature.

**Verify the claim before relying on it.**  That grinding adds `w` bits against a forger
is the paper's argument.  Reproduce it at a size where forging is feasible: a cheating
prover against a toy Stern or ZKBoo instance at small R, with and without `w` bits of
grinding, and check that its measured success falls by about `2^w` (SecurityProofs-7.md
already runs a challenge-grinding cheat, §2.4b).  If it does not, stop here.

**Fix.**
1. Measure: signing time and size at w = 0, 8, 16, 24 in C, and a forger's cost model,
   in a SecurityProofs section.
2. If adopted: the counter goes in the signature, the verifier checks the `w` zero bits
   before anything else, `--min-rounds` becomes a minimum on `R` with `w` accounted, and
   the round count in the PEM stays authoritative (TODO #236, #364).  New signature format:
   MAJOR, with a `MIGRATING.md` entry and new KAT rows.
3. Keep the grinding hash domain-separated from the challenge hash (HFSCX-256-DS).

**Tests:** a signature whose counter does not give `w` zero bits is refused (with an
accept-control first); the soundness rate tables in `spec/` follow `w` as an expression.

**Version:** PATCH for item 1; MAJOR if adopted.

Status: **OPEN**

### #497: ZKP-NL: prove a relation that is hard to invert (security, design)

**Problem.**  TODO #493 showed the one-step relation `y = F_1(A, B)` falls to z3 in under a
second at every width, so every `hpks-zkp-nl` key can be forged.  The proof systems
(ZKBoo, ZKB++) are not at fault; the statement is.

**Decide first, then build.**
1. **Which relation.**  Candidates: `F_1^r` (v1) with `r` steps, the v2 or v3 round, or a
   relation the suite already rests a production-track claim on.  For each, run
   `zkp_nl_key_recovery.py`'s solver against it, and record the largest `r` it still
   inverts, as a solver bound, not a security level.  Pick `r` from an argument
   (SecurityProofs-4.md, -8.md), with the solver bound as a sanity check only.
2. **What it costs.**  AND gates scale with `r` (255 a step at n = 256), and the proof with
   them; ZKP-NL is already 920 KB at n = 256 and 219 rounds (§11.10.3).  If the cost is
   out of reach, the alternative is to keep one step and state that `nl-zkboo` demonstrates
   the proof system only, with no key security at all.
3. **Build** (if chosen): new keys and proofs in all four ports, KAT rows, MIGRATING.md;
   the gate's §3/§4 then expect the solver to FAIL on the new keys.

**Tests:** the gate inverted: the new relation's keys are not recovered in the budget, with
the one-step relation kept as its positive control.

**Version:** MAJOR if the relation changes (every key and proof); PATCH if only documented.

Status: **OPEN**
