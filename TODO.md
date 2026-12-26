# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #480: SIGTERM leaves the terminal in raw mode, or with echo off, in three CLIs

**Found by #477.**  Tested on a pseudo-terminal (2026-12-26): each CLI's shell was sent
SIGTERM while waiting at its prompt, and again while the CLI's own passphrase prompt
(echo off) was up.

| CLI | line editor (raw mode) | passphrase prompt (echo off) |
|---|---|---|
| Python | left raw, no echo | left with echo off |
| C | left raw, no echo | left with echo off |
| Go | left raw, no echo | restored (`withEchoOff` traps SIGINT/SIGTERM) |
| Java | restored (shutdown hook) | restored |

A terminal left so shows nothing the user types afterwards, the next thing they type may
be a password, and they must know to type `reset` or `stty sane` blind.  SIGTERM is what
`kill`, a closing tmux pane, a CI timeout or a session manager sends.

**Fix.**  Do what Go's `withEchoOff` already does, everywhere the terminal is changed:
while raw mode or echo-off is in effect, trap SIGTERM (and SIGHUP, SIGQUIT), restore the
saved terminal state, then re-raise the signal with its default action so the exit
status is unchanged.  Python: `signal.signal` around `read_line` and `_prompt_secret`;
C: `sigaction` with a handler that calls `tcsetattr` (async-signal-safe) then
`signal(sig, SIG_DFL); raise(sig)`; Go: the same trap in `rawMode`.  Java needs nothing.
The shells save no history on such a signal today (except Java's hook), and this TODO
does not change that.

**Test:** a pty harness in `tests/cli/` (Python's `pty` module; needs no new
dependency) runs the eight cases above and asserts ECHO and ICANON are back after the
signal and the exit is by SIGTERM; a control shows it fails on today's Python, C and Go.

**Version:** PATCH.

Status: **OPEN**

### #481: The shell's history file: narrowing order, symlinks, and HOME unset

**Found by #477.**  Low severity: the history never holds a secret value (all four
shells drop such a line, checked), so this is about file handling, not a leak.
1. **Python narrows late.**  C, Go and Java narrow an existing history file wider than
   0600 when the shell STARTS, before reading or writing it.  Python never does on
   load, and on save writes the new history into the wide file first and narrows it
   after (`hist_save`), so for a moment the new lines sit in a file others can read.
   Narrow on load, as the other three do.
2. **The narrowing follows a symlink; the writer refuses one.**  All four narrow with
   `stat` + `chmod` (Java `Files.setPosixFilePermissions`), which act on a link's
   target, while the one output writer refuses to write through a link (TODO #417).
   So a symlinked history file has its TARGET narrowed to 0600 at every start, and the
   history is silently never saved.  Use `lstat`, skip a link, and say once why
   history is not being saved.
3. **`HOME` unset** puts the file in the current directory, which may be a shared
   directory or a git checkout.  Keep no history file then (in-memory history only),
   unless `HERRADURA_HISTORY` names one.

**Test:** `tests/cli/test_shell.sh`, per CLI: a 0644 history file is 0600 before the
first save; a symlinked one leaves its target's mode alone and is reported; with HOME
unset no file is created in the working directory.  Each with a control showing it
fires on today's code where today's code differs.

**Version:** PATCH.

Status: **OPEN**

---

---
