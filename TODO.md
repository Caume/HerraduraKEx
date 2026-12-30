# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #493: The ZKP-NL private key falls to a SAT solver from the public key (security)

**Problem.**  An `nl-zkboo` / `nl-zkbpp` / `hpks-zkp-nl` key is `A` private, `(B, y)`
public, with `y = F_1(A, B)`: ONE step of NL-FSCX v1 (`zkp_nl_keygen`, SecurityProofs-7.md
§11.10.3).  On 2026-12-30, z3 solved `F_1(a, B) = y` for an `a` that `zkp_nl_f1` accepts in
12 of 12 trials at n = 32, 64, 128 and 256, in at most 0.11 s.  With that `a`, anyone signs
under any honestly generated key, at any round count: a universal forgery that has nothing
to do with soundness.  The test was prompted by ePrint 2026/2235 (null-branch witness
attacks on in-the-head signatures: an easy-to-find witness for an honest public key).

SECURITY.md's ZKBoo / ZKB++ and HPKS-ZKP-NL rows say only that the round count and "the
hardness of the underlying preimage problem are independent axes".  Neither says the
preimage problem is easy.  The rating (demo-only) does not change.

**Scope of the result.**  The same solver returned `unknown` at 20 s for 2, 3, 4 and 6
steps, at n = 64 and 256.  The production-track rows run 64 or 192 steps, and this test
says nothing about them either way: a solver timing out is no security argument.

**Fix.**
1. **Document now:** both SECURITY.md rows and §11.10.3 state that the key is recoverable
   from the public key at every width, with the measurement and a script.
2. **Gate it:** add the solver run as a findings gate in `SecurityProofsCode/` (z3 is an
   optional package there already), failing if the one-step inversion stops reproducing
   at n = 256.  Measure, in the same script, the step count where the solver stops
   finishing, and report it as a solver bound, not a security level.
3. **Decide the relation:** either prove `F_1^r` (or v2/v3) for an `r` with an argument
   behind it, which multiplies the AND gates and the proof size by `r` (§11.10.3: 255 AND
   gates a step at n = 256), or keep one step and say the scheme demonstrates the proof
   system only.  Changing the relation changes every key and proof, so it is a MAJOR bump
   with a `MIGRATING.md` entry.

**Tests:** the gate fires on the shipped keygen and passes on a relation it cannot solve
in its budget; a negative control shows a wrong `y` is not "solved".

**Version:** PATCH for items 1–2; item 3 per its choice.

Status: **OPEN**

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

**Fix.**  Add both to §11.13 and SECURITY.md's Side-Channel Posture, per target: what
leaks, what it gives (the key, in the Stern case above), and what would close it
(shuffling or masking, as 2026/1462 and 2026/2591 report).  No code change in this item.

**Tests:** `spec/check_docs_consistency.py`, `check_security_md.py`, `validate_katex.js` on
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
