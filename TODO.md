# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

---

### #466: HPKS-T is open to the concurrent-session ROS attack

`threshold-commit` sends `R_j` in the clear and `threshold-respond` answers in the next
round, so HPKS-T is two-round Schnorr with plain commitments.  Since #462 a signer
recomputes `e = H(R, message)` itself, so a non-member coordinator can no longer choose
`e`.  A malicious CO-SIGNER still can: it sees the honest signer's `R_j` in many
concurrent sessions before choosing its own, and a ROS solution (Benhamouda, Lepoint,
Loss, Orrù, Raykova 2021: polynomial time once the number of sessions exceeds the
security parameter) turns those sessions' partials into one more group signature than
the honest signer made (Drijvers et al. 2019).  SECURITY.md's HPKS-T row says
concurrent sessions with untrusted co-signers are not safe.

**Decide, then build (MAJOR either way: the commitment or the round structure changes):**
- MuSig2-style: each signer commits to TWO nonces `(R_j1, R_j2)`, and the effective
  nonce is `R_j1 · R_j2^b` with `b = H(C_agg, R_1, R_2, msg)`.  Still two rounds;
  new commitment and nonce PEM layouts.
- Three-round MuSig: commit to `H(R_j)` first, reveal `R_j` only after every hash is in.
  Keeps the arithmetic; adds a round and a PEM.

**Tests.**  A constructed ROS-style instance (small ℓ, a toy width if the CLI allows)
that forges against the current flow and fails against the fix; the 4x4 interop matrix
for the new artifacts.

Status: **OPEN**
