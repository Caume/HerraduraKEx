# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

### #459: give hske, hske-nla2 and hske-nla3 ciphertexts distinct format tags

`hske`, `hske-nla2` and `hske-nla3` (without `--aead`) all write the same symmetric
ciphertext, `HERRADURA CIPHERTEXT` `SEQUENCE(0, E, n)`, format tag 0.  Nothing in the
artifact says which of them produced it, and none of the three has an integrity
check, so `dec --algo hske` given an `hske-nla2` ciphertext (or any other pairing)
writes garbage and exits 0.  The CLIs do warn that these modes have no integrity
check (TODO #414), but the wrong-algorithm case is a format defect, not an attack:
the reader could know, and does not.

Found while building `hske-otp` (TODO #444, v22.2.0), which got its own format tag
(5) and is refused under every other `--algo`, and refuses every other layout.  The
same treatment for the other three would turn this silent garbage into a refusal.
Note also that the Python and C readers still read any tag they do not
recognise as tag 0 (tag 5 aside), while Java refuses an unknown tag; Go's reader was
not checked.

Decide:

- give `hske-nla2` and `hske-nla3` their own tags (keeping tag 0 for `hske`, so
  existing `hske` ciphertexts stay readable), and make every reader refuse a tag
  that is not its own and any tag it does not know;
- or keep tag 0 shared and record why in `SECURITY.md` / `SPEC.md`.

**This is MAJOR** if adopted: existing `hske-nla2` and `hske-nla3` ciphertexts
change format (they would either need a migration path that still accepts tag 0
under those `--algo` values, or become unreadable), so it needs a `MIGRATING.md`
entry.  Scope: all four CLIs, `spec/generate_spec.py`'s `PEM_DER_FIELD_CAPS` rows,
`KAT/pem` artifacts, the DER/canonical/wrong-secret matrices, and `SPEC.md`.

Status: **OPEN**

---

### #460: the Fuzz smoke test can fail at its time limit with no crash

On PR #431 (v22.1.1) the `fuzz-smoke` job failed once: `FuzzPemUnwrap` ran its full
30-second budget (about 2.57 million inputs) and `go test` then exited with
`context deadline exceeded`.  It saved no crashing input and logged no panic, the
PR touched no Go code, the same commit's other run passed, and a re-run of only
that job passed.  So it was not a finding, but it was a red required check.

`Fuzz/run_fuzz.sh` runs each Go target as
`go test ./herradura/ -run=xxx -fuzz=<target> -fuzztime=30s`.  The likely cause is
a known behaviour of Go's fuzzer, where a worker still executing an input when the
wall-clock budget expires is reported as a failure; this is a hypothesis to confirm,
not something measured here.  Options:

- run the Go targets for a fixed number of inputs (`-fuzztime=Nx`) instead of a
  wall-clock budget, sized to fit the job's time;
- or treat `context deadline exceeded` with no saved crasher as a pass in
  `run_fuzz.sh`, while still failing on a corpus entry under `testdata/fuzz/`;
- or leave it, and re-run on recurrence (the current practice).

Never `continue-on-error` (CLAUDE.md).  Whichever fix, show it still fails on a
real crash: seed a target with an input that panics and confirm the job goes red.
A PATCH bump.  Low priority unless it recurs.

Status: **OPEN**

---

