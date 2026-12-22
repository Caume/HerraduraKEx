# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #468: Port the interactive shell and one-shot secret prompts to the C CLI

TODO #467 shipped them in the Python CLI (`HerraduraCli/herradura_shell.py`, v24.1.0).
Bring the same behaviour to `herradura_cli.c`:
- `shell`, `-i`, and a bare launch when stdin AND stdout are terminals.
- The bare exit status becomes 2 off a terminal, to match Python; C exits 0 today.
- Secret flags given without a value prompt with echo off (termios; no GNU readline).
- The same slash commands, guided mode, `↳` echo, history rules, theme and logo.

Choices come from the generated tables (`cli_flag_table.h`, `key_label_table.h`).
Drop `shell` from `CLI_SUBCOMMAND_PARITY` once all four CLIs have it, and extend
`CliTest/test_shell.sh` to run its checks against this CLI.

Status: **OPEN**

### #469: Port the interactive shell and one-shot secret prompts to the Go CLI

As #468, for `herradura_cli_go`:
- No `golang.org/x/term`: use `syscall` termios, or plain line mode with echo
  switched off for secrets.
- The bare exit status becomes 2 off a terminal; Go exits 1 today.
- Choices come from the generated flag table region of `herradura_cli.go`.

Status: **OPEN**

### #470: Port the interactive shell and one-shot secret prompts to the Java CLI

As #468, for `herradurakex.HerraduraCli`, through `System.console()`:
- This closes Java's prompting gap: `pake-register` refuses today with "interactive
  prompting is not supported by this Java CLI".
- The bare exit status becomes 2 off a terminal; Java exits 1 today.
- Choices come from `CliFlagTable.java` and `KeyLabelTable.java`.

Status: **OPEN**

---

---

