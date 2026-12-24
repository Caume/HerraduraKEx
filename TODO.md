# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #475: Run the findings gates as six CI shards again, not seven

TODO #451 (v21.0.1) raised the findings job from six shards to seven.  Two new gates
had no measured time yet and were costed at the 120 s default, which put the busiest of
six shards at 1216 s, over the 1200 s `SHARD_BUDGET`.  `ci.yml`'s comment on
`analysis-findings-shard` says that once a CI run had measured them,
`--record-durations` "may well let this go back to six".

TODO #474 (v25.0.1) did that measuring: `gate_durations.json` now holds all 138 gates,
totalling 5189 s.  With that table:

| Shards | Busiest shard's estimate | Headroom under 1200 s |
|---|---|---|
| 7 (today) | 742 s | 458 s |
| 6 | 865 s | 335 s |

The longest single gate is `qcmdpc_bgf_variants.py` at 409 s, so no shard is one gate's
worth from the budget.  Six shards frees one runner per push (two per PR, which runs CI
for both the push and the PR).  The cost is about two minutes more wall clock for the
slowest shard; the findings job is not CI's longest path, so the run's total should not
change.  Each shard also spends its own setup time (checkout, the `highspy` install, the
BIKE fetch), which one fewer shard saves once.

**Fix, all in `.github/workflows/ci.yml` unless noted:**
1. `analysis-findings-shard`: the job name's `/7`, the matrix `shard: [1, 2, 3, 4, 5, 6,
   7]`, and `--shard ${{ matrix.shard }}/7` in the run step become six.
2. `analysis-findings`: `--verify-shards 7` becomes `--verify-shards 6`.
3. Rewrite the "SIX UNTIL TODO #451" comment to say the job is back at six since this
   TODO, and why it can be; the summary job's comment ("one figure for all six shards")
   becomes true again.
4. `CLAUDE.md`'s SecurityProofsCode commands: `--shard 2/7` and `--verify-shards 7`
   become `/6` and `6`.
5. `master` has no branch protection or ruleset today (checked 2026-12-24: the API
   answers "Branch not protected", and no rules apply), so no required check names the
   seventh shard.  If one is added before this lands, a check named `... (shard 7/7)`
   must be dropped from it, or a PR would wait on a job that no longer exists.

**Tests:** `run_findings_gates.py --verify-shards 6` must print `*** OK ***` with no
gate listed as unmeasured.  `tools/check_fast.sh` must pass, and its `--verify-ci` must
still match `ci.yml`.  The PR's own CI run is the real test: six findings shards, each
green and each under about 15 min of gate time.  No gate, test vector or shipped code
changes.

**Version:** PATCH (CI configuration only).

Status: **OPEN**

---

---
