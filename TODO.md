# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #470: Port the interactive shell and one-shot secret prompts to the Java CLI

As #468, for `herradurakex.HerraduraCli`, through `System.console()`:
- This closes Java's prompting gap: `pake-register` refuses today with "interactive
  prompting is not supported by this Java CLI".
- The bare exit status becomes 2 off a terminal; Java exits 1 today.
- Choices come from `CliFlagTable.java` and `KeyLabelTable.java`.

Status: **OPEN**

---

---

