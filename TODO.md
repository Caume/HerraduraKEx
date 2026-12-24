# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #474: Refresh `gate_durations.json`; six findings gates have no measured time

`SecurityProofsCode/gate_durations.json` balances the seven CI findings shards
(`run_findings_gates.py --shard`, TODO #391).  It was last recorded from CI run
45006696446 and has not been refreshed since.  Six gates added after it are missing, and
`--verify-shards 7` costs each at the 120 s default (`_DEFAULT_COST`):

- `hpkst_ros_attack.py` (#466; took about 105 s in CI)
- `hqc_evaluation.py`
- `qcmdpc_bike_differential.py`
- `rnl_kem_lwr.py`
- `rnl_key_reuse.py`
- `rnl_uniform_differential.py`

The figures of the gates already in the table may also have drifted: #472 moved the
suites and CLIs they load, and several gates changed since that run.

A stale table only unbalances the shards; it never decides whether a gate runs, so this
is not a correctness bug.  But the busiest shard is already estimated at 1115 s against
the 1200 s `SHARD_BUDGET`, so six guesses can hide a shard that runs over in practice.

**Fix:**
1. Download the logs of all seven `findings` shard jobs from the latest green CI run on
   `master` (`gh run view <run> --job <job> --log`, or the jobs API).
2. Run `python3 SecurityProofsCode/run_findings_gates.py --record-durations <logs...>`.
   It keeps only entries naming a current gate and rewrites the table sorted.
3. Update the `_note` in the JSON with the new run id and commit.
4. Check `--verify-shards 7` prints no `NOTE: ... not in gate_durations.json` line, still
   prints `*** OK ***`, and that no shard is over budget.  If one is, add an eighth shard
   in `ci.yml` and in `--verify-shards` there.

**Tests:** `--verify-shards 7` must pass (CI runs it in its own step; `tools/check_fast.sh`
does not), and `check_durations` must report no stale entry.  No gate, test vector or shipped code
changes.

**Version:** PATCH (CI tooling data only).

Status: **OPEN**

---

---
