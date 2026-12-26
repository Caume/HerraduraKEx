# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #477: Review the interactive shell for how it handles secrets, in all four CLIs

**Problem.** The shell (#467, #471; v24.1.0) is the largest new surface since the
#461–#466 audit: new code in Python, C, Go and Java that reads typed lines that may hold
secrets, keeps a history file, and puts the terminal in raw mode (Java through
`/bin/stty`).  `src/python/herradura_shell.py`'s header states the intended rules: the
shell never prompts for a secret itself; a line carrying a secret VALUE is kept out of
history; the history file is written 0600 through the CLI's one output writer; the echo
shows `--FLAG-file -` in place of a typed secret; no process is started.  Nothing has
checked those claims adversarially, in each port, since the redesign.

**Review, then report.**  Like the #461 audit: read all four shells and their shared
`SHELL_SPEC` (spec/generate_spec.py), report each finding as its own TODO, and change no
shipped code until the user picks.  Questions to answer, per port:
1. **Can a secret reach anything that persists or is shown?**  History (in memory, the
   file, `/history`), the echo of the line, the transcript, an error message, a
   traceback / panic / Java stack trace, the spinner or status line.  Include a secret
   given in an unusual spelling: `--flag=VALUE`, an abbreviation the parser accepts, a
   quoted value, a value on a continued line, a secret flag the table may not list.
2. **The history file:** its path (`$HOME` or `.` when `HOME` is unset — is `.` right?),
   its env override, and whether it is created 0600 atomically.  The Python
   `hist_save` opens through `_open_out` and narrows a wider file with `chmod` AFTER
   writing; check whether there is a window where a file another user can read holds
   the new history, and whether each port does the same.  A symlink or a file owned by
   someone else at that path.
3. **The terminal is always restored:** on Ctrl-C, Ctrl-Z, SIGTERM, a crash, EOF, and a
   failing command, in each port; for Java, also when `/bin/stty` fails part way.
4. **Escape sequences:** a file name, PEM label or error string holding terminal control
   characters, echoed by `/keys`, `/explain` or an error, must not reach the terminal raw.
5. **Memory:** where a port CAN wipe a secret buffer (C, Go byte slices, Java char[]),
   does it?  Python cannot, and SECURITY.md says so.

**Tests:** none in this TODO; each finding's own TODO states its test, including a
control that shows the test fires.

**Version:** none for the review itself.

Status: **OPEN**

### #478: Document how to install highspy where the system Python refuses pip

**Problem.** `SecurityProofsCode/CLAUDE.md` and the gates' own messages say
`pip install highspy numpy`.  On Debian/Ubuntu the system Python is marked
externally managed (PEP 668), so that command is refused, and apt's `python3-highspy` is
older than CI's: 1.12.0 here, against 1.16.1 in CI.  With 1.12.0, `local_certificate_n256.py`
and `local_potential_certificate.py` abort inside HiGHS (`HighsPostsolveStack.cpp:650`),
which reads like a gate failure.  Run with a virtualenv holding `highspy` 1.15.1, both
pass, every finding reproduced (2026-12-25, this aarch64 board).

**Fix.**
1. `SecurityProofsCode/CLAUDE.md`'s `highspy` row: say the system Python may refuse pip,
   give the venv route (`python3 -m venv ~/.venvs/herradura-milp`, then its `pip install
   highspy numpy pulp`, then run the gate with that venv's `python`), and name the
   version CI installs and the oldest one known to work (1.15.1); 1.12.0 aborts in the
   two gates above.
2. Optionally, the two gates print the installed `highspy` version in their banner, so a
   crash inside the solver shows which version it was.  Never refuse an old version:
   the gate's verdict stays the solver's.

**Tests:** `spec/check_docs_consistency.py`; `tools/check_fast.sh --skip-kat`.

**Version:** PATCH; documentation (plus a banner line, if item 2 is done).

Status: **OPEN**

---

---
