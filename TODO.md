# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #471: One interactive-shell architecture for all four CLIs

#467–#469 added the shell to Python, C and Go one CLI at a time, and it drifted.  Each
port carried its own copy of the colour roles, logo, confirmation texts, prompt texts
and slash-command help.  The Go port re-ran its own binary for every action, so a
typed secret had to be smuggled past `ps` on fd 3, and a binary replaced mid-session
would run.  Java (#470) had not started.  This item replaces that with one design,
built for all four CLIs in one change, so the four shells cannot diverge.

**1. One contract: `run(argv) → exit code`, which never ends the process.**
- **Python:** `main(argv)` already is this; the shell catches `SystemExit`.
- **Java:** `run(args)` already throws `CliError`; convert its 14 direct `System.exit`
  calls so that only `main` exits.
- **Go:** route all `os.Exit` calls (238) through one `exit(code)` hook and every
  `flag.NewFlagSet` (25, `ExitOnError`) through one helper using `ContinueOnError`
  with today's messages and codes.  In one-shot use the hook calls `os.Exit`; in the
  shell it raises a typed panic that the dispatcher recovers.  Any other panic is a
  bug and still crashes.
- **C:** keep fork-without-exec (`hkx_oneshot` in a forked child).  C's errors end in
  `exit()` throughout, and its secrets sit in static buffers (`secret_arg`,
  `prompt_secret`, `g_enc_passphrase`); a forked child's memory is discarded after each
  action, which in-process execution could not give C.  No exec, so no argv exposure
  and no binary swap.
- **One-shot `main`** in every CLI becomes `exit(run(argv))`, with no change in
  behaviour.

**2. The shell runs actions in-process (C: forked), never by re-running a binary.**
- **Output:** the action's stdout and stderr are redirected to a pipe for its
  duration, so the spinner stands aside on the first byte and verdict lines take their
  colour.  stdin stays the terminal, for the CLI's own secret prompts.
- **Secrets:** a typed secret is an ordinary in-memory argument; it never reaches an
  argv, a history line or the `↳` echo (which shows `--FLAG-file -`).  Go's fd-3
  hand-over and its re-run are removed.  Prompt and secret buffers are wiped after use
  where the language allows (C `explicit_bzero`/volatile memset, Java's `char[]` from
  `readPassword`); Go and Python strings cannot be wiped, and SECURITY.md says so.
- **State between actions:** each action starts from the same state as a one-shot run.
  Any package-level mutable state an action touches is reset per action, and a test
  holds that two actions in one session give the same bytes as two one-shot runs.

**3. Every shell string and table generated from one source.**
- `spec/generate_spec.py` emits one shell model, from the Python `build_parser()`, the
  spec and a new `SHELL_SPEC` table, into all four CLIs:
  - subcommands, their flags, value-taking flags, required flags with hints, and the
    `--algo` tags each CLI dispatches;
  - the secret flags, which of them ask twice, and the prompt and refusal texts;
  - the confirmation rules (threshold nonce, WOTS/XMSS state, overwriting an `*out`
    file, a private key to the terminal) and their texts;
  - slash commands and their help, the colour roles in all three tiers, the gradient
    and the wordmark;
  - the protocol rows for `/explain`.
- The emitted forms are a marked region of `herradura_shell.py`, the C header, a marked
  region of `herradura_shell.go`, and a generated `ShellTable.java`.
- The Python shell reads the generated table too, instead of its own copies.
  `--check` fails a stale copy.

**4. One line editor, one keymap.**
- **Design:** a raw-mode editor: Tab completion (single → replace plus space; several
  → common prefix, else list), Up/Down history, Backspace, Ctrl-U/W, Ctrl-C (cancel the
  line) and Ctrl-D (exit on an empty line), with confirmation questions printed on their
  own line.
- **Python:** drops `readline` for this editor over the stdlib `termios`/`tty`.  That
  ends the `TERM`-unset horizontal-scroll bug.
- **C, Go:** keep their termios editors, made to the same keymap.
- **Java:** switches the terminal to raw mode by running `/bin/stty` by absolute path,
  never through `PATH`, and restores it in a `finally` and a shutdown hook.  Where
  `/bin/stty` is missing, it falls back to `System.console().readLine()` (no
  completion) and says so once.
- **Secret prompts:** all four use echo-off reads (termios; Java `readPassword`) and
  restore the terminal on interrupt.

**5. Entry and exit, as #467 settled them, in all four:**
- `shell`, `-i`, or a bare call with stdin AND stdout terminals starts the shell.
- A bare call off a terminal prints usage on stderr and exits 2 (Java exits 1 today).
- `shell` off a terminal is refused by name.
- A `--passphrase` / `--password` without a value prompts on a terminal (twice where
  set) and is refused by name off one.  For Java this closes the `pake-register`
  prompting gap.

**Tests:**
- **Conformance:** `CliTest/test_shell.sh` drives one scripted session against each of
  the four CLIs.
  - The transcripts must match after normalising only the CLI's name and the platform
    error text for a missing file.
  - Every file the sessions write must be byte-identical to the one-shot command's
    output, or verify under it.
  - Java is skipped only when there is no JDK, as `lib_build.sh` decides; a missing
    build fails the run.
- **Isolation:** two actions in one session produce the same results as two one-shot
  runs.  A secret from the first action is not visible to the second (it is
  re-prompted, not reused).  No action's arguments ever contain a typed secret: assert
  on `/proc/<pid>/cmdline` of every process the shell starts, which for Python, Go
  and Java must be none.
- **Mutations:** the history filter, echo redaction, echo-off and `NO_COLOR` must each
  be shown to fire in every CLI.  Add one for the exit hook: an action that fails
  returns to the prompt.
- **Generated table:** `--check` fails when any CLI's copy is stale.
- **Spec censuses:** `CLI_SUBCOMMAND_PARITY["shell"]` is dropped once all four have it.
- **Unchanged one-shot behaviour, held by the existing scripts:** the four-CLI scripts
  (`test_arg_hygiene`, `test_unknown_flags`, `test_secret_files`, `test_empty_secrets`,
  `test_numeric_flags`, `test_file_modes`, `test_passphrase_envelope`), every
  `test_<lang>_*.sh`, the cross-language matrices and `Mcp/test_server.py` must pass
  unchanged.
- C under ASan/UBSan, `go vet`, and the Java compile with `-Xlint`.

**Version and PR:** lands in PR #443 (v24.1.0, MINOR), which stays unmerged until this is
done, so `master` only ever gets the final design.  Rewrite the 24.1.0 CHANGELOG entry to
describe the final design rather than the interim ports.  Add notes to #467–#469 in
`TODO_DONE.md` that #471 reworks them.  Update MIGRATING.md section 67 for all four CLIs.

Status: **OPEN**

---

---

