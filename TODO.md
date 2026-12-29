# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #490: Java verifies only the n256 set of the KKW vectors

`src/java/herradurakex/KatVerify.java:618-626` reads only `sets.n256` of
`KAT/hcred_kkw.json` and says "Java is compiled for n=256 only and cannot consume the
n32 set".  That stopped being true at TODO #384 (v16.0.0): `Hcred.java` is
width-generic (`rowsFor(n)`, `rowBitsFor(n)`, `wMaxFor(n)`).  Go's consumer
(`tests/kat/verify_kat_go.go:1301`) checks both `n256` and `n32`; C checks `n256` only,
from the pinned `hcred_kkw_vector.h`.

**Fix.**  Java verifies every set the file holds, with the same accept and tamper cases
Go runs per set, and the message goes.  A missing set stays a FAIL.  Then decide C:
extend `--emit-kkw-header` to an n32 vector if `herradura.h`'s KKW verifier runs at
n = 32, or record why it does not.  Run the new Java path with a tampered n32 field to
show the rejection fires.  Verify-side only: the pinned transcript does not change.
PATCH.

Status: **OPEN**

---

---
