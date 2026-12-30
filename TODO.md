# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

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
