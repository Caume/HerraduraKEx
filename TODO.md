# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #467: An interactive shell for the CLIs, in the style of Claude Code / Codex / opencode

Today the CLIs are one-shot, OpenSSL-style programs: `herradura <subcommand> [flags]`
does one thing and exits.  Run bare, each prints its usage, and they disagree on the
exit status: Python exits 2, Go and Java 1, C 0.  The only interactive input is the
Python CLI's `pake-register` password prompt (`getpass`).  The Java CLI refuses even
that ("interactive prompting is not supported").  A user exploring the suite's 24
subcommands and their dozens of `--algo` tags has to learn the flags up front.

**Goal.**  Add a full-screen-feeling interactive shell, modelled on the agentic coding
CLIs (Claude Code, Codex CLI, opencode): a banner and status line, a prompt that shows
context, slash commands, completion, guided input, and live feedback for long
operations.  It must sit ON TOP of the existing CLI, not replace it.  Every action the
shell takes is exactly one ordinary invocation of the same `main()`, so the
OpenSSL-like surface, file formats, exit codes and scripted use are untouched.

**Proposed UX.**
- **Entry:** `herradura shell` (also `-i`), or a bare `herradura` on a terminal
  (decision 2).
- **Banner and status:** version, build target (py/c/go/java), cwd, and the session
  context: the current algorithm, default key and default peer key.
- **Two kinds of input:**
  - Plain lines are subcommands, exactly as on the command line (`sign --algo hpks
    --key a.pem --in m.txt --out m.sig`).
  - Slash commands manage the session: `/help [topic]`, `/algo <tag>`,
    `/use key|pubkey <file>`, `/keys` (PEMs in cwd with their labels),
    `/history`, `/clear`, `/exit`.  `/explain <algo>` shows the SPEC.md /
    SECURITY.md row for an algorithm, including its demo-only status.
- **Guided mode:** a subcommand with required flags missing asks for each one in turn,
  offering choices from the generated tables (algo tags valid for that subcommand,
  key files whose PEM label fits).
- **Completion:** of subcommands, flags, `--algo` values and paths, from the GENERATED
  tables in `spec/generate_spec.py`, never from a hand-kept list.
- **Show the equivalent command:** after every guided or context-filled action, print
  the exact one-shot command it ran, so the shell teaches the scriptable form.
- **Feedback:** a spinner or elapsed-time line for slow operations, such as Stern-F
  signing at 219 rounds, QC-MDPC keygen and the PBKDF2 key unlock.  Results come as
  a coloured verdict line ("Signature OK", refusals in red, with the CLI's own text
  unchanged).
- **One-time state:** before an action consumes it (WOTS/XMSS `.idx`, the threshold
  nonce file), say so and ask for confirmation.  Likewise before overwriting an
  existing file.

**Constraints (each from a standing rule).**
- **No third-party dependency** in any shipped CLI.  Python: stdlib `readline` (absent
  on Windows: fall back to plain input), `getpass`, ANSI.  C: no GNU readline; a
  termios line editor or plain `fgets`.  Go: no `golang.org/x/term`; `syscall`
  termios or plain line mode.  Java: `System.console()`.
- **Secrets:**
  - Passphrases and passwords are read with echo off.
  - They are never written to history, and never shown in the equivalent command,
    which prints `--passphrase-file -` instead.
  - The history file is created mode 0600.  Lines carrying `--passphrase`/`--password`
    values are not recorded.
  - Decrypted plaintext and private keys are never printed to the terminal unless
    `--out -` was asked for.
- **One output writer:** every file still goes through `hkx_fopen_out` / `writeOutFile`
  / `_open_out`.  The shell adds no output path of its own.
- **Non-TTY:** if stdin or stdout is not a terminal, `shell` refuses by name and exits
  non-zero.  It never reads a pipe as a session, so the MCP server (stdin DEVNULL,
  #463) and every CliTest script are unaffected.
- **Colour:** honour `NO_COLOR` and `TERM=dumb`; no colour when not a TTY.
- **Failure handling:** a failing subcommand reports its error and exit status and
  returns to the prompt.  Ctrl-C cancels the current input or operation; Ctrl-D exits.

**Decided (2026-12-21).**
1. **Scope: Python first.**  The Python CLI is the reference implementation.
   `check_language_parity.py` gets an exemption row for `shell`, with a reason: one
   CLI only, until the ports land.  When this ships, file one follow-up TODO per port
   (C, Go, Java) to bring the shell, the one-shot prompting and the bare-launch
   behaviour to it.  The Java TODO also closes its `pake-register` prompting gap.
2. **A bare launch starts the shell, on a terminal only.**  `herradura` with no
   arguments starts the shell when stdin AND stdout are both terminals.  Otherwise
   (a pipe, a redirect, the MCP server, CI) it keeps printing usage and exiting 2,
   exactly as today.  The four CLIs' differing bare exit statuses (Python 2, Go and
   Java 1, C 0) are made to agree in the port TODOs, not here.  MIGRATING.md gets a
   note on the bare-TTY change, though it is not MAJOR: nothing scripted can reach it.
3. **One-shot commands prompt for missing secrets.**  `--passphrase`, `--password`
   and their siblings, given WITHOUT a value, prompt with echo off.  Off a terminal
   they are refused by name, never read from a pipe.  `--passphrase-file -` stays the
   way to pipe a secret in.  The prompt confirms by asking twice wherever a secret is
   being SET (genpkey, pkey re-encryption, pake-register), and once where it is used.

**Look.**
- **Colours favour blue.**  The theme has a single owner (one table in the Python
  CLI) and three tiers, chosen from the terminal:
  - truecolor when `COLORTERM` is `truecolor`/`24bit`;
  - 256 colours when `TERM` says so;
  - otherwise the 16-colour blue/cyan.

  | role | truecolor | 256 | 16 |
  |---|---|---|---|
  | logo gradient | `#1E3A8A` to `#2563EB` to `#38BDF8` | 18, 27, 39 | blue, bright blue, bright cyan |
  | prompt and accent | `#3B82F6` | 33 | bright blue |
  | headings and slash commands | `#60A5FA` | 75 | bright blue |
  | hints, equivalent command | `#64748B` | 67 | dim |
  | success verdict | `#22D3EE` | 51 | bright cyan |
  | warning (one-time state, overwrite) | `#FBBF24` | 214 | yellow |
  | refusal / error | `#F87171` | 203 | red |

  Errors and warnings stay red and amber, outside the blue family, so a refusal is
  never mistaken for success.  The colour is never the only signal: every verdict
  keeps the CLI's own text.  `NO_COLOR`, `TERM=dumb` or a non-terminal turns all
  colour off.
- **Logo: the block-letter wordmark** (chosen 2026-12-21 from four drafts).  A small
  horseshoe ("herradura") mark sits beside HERRADURA in a two-row block font, with
  the version line under it:

  ```
    ▄▀▀▀▄   █ █ █▀▀ █▀█ █▀█ ▄▀█ █▀▄ █ █ █▀█ ▄▀█
    █   █   █▀█ ██▄ █▀▄ █▀▄ █▀█ █▄▀ █▄█ █▀▄ █▀█
    ▀   ▀
            v24.0.0 · python · /help for commands
  ```

  The gradient runs left to right across the letters (`#1E3A8A` to `#38BDF8`, one
  step per letter).  The mark takes the darkest stop, and the version line the hint
  colour.  The art is 4 lines and 45 columns; the version and target in the last
  line are filled in at run time.  It is printed once at shell start, and only on a
  terminal at least 45 columns wide.  On a narrower terminal, or with
  `NO_COLOR`, a one-line `Herradura vX.Y.Z` banner replaces it.  The banner never
  appears in one-shot output.

**Tests.**  A pty-driven script (`CliTest/test_shell.sh`, Python's stdlib `pty`):
- **Equivalence:** a scripted session (genpkey, sign, verify, enc/dec) produces files
  byte-identical to the same one-shot commands, with a passing control first.
- **Completion and guided prompts:** offer only tags valid for the subcommand, and
  only key files whose label fits.
- **Secrets:** a passphrase entered in the shell appears in neither the history
  file, the terminal echo, nor the equivalent-command line.  A negative control
  that records it must be shown to fire.
- **Refusals and modes:** non-TTY `shell` is refused, `NO_COLOR` produces no escape
  codes, and a failing subcommand returns to the prompt.
- **Bare launch:** a bare `herradura` under a pty starts the shell.  With stdin a
  pipe, or stdout redirected, it prints usage and exits 2, byte-identical to v24.0.0.
- **One-shot prompts:** `--passphrase` with no value prompts under a pty.  When
  setting a secret, two entries that differ are refused.  Off a terminal the same
  call is refused by name and reads nothing from stdin, with `--passphrase-file -`
  as the passing control.
- **Look:** each colour tier emits only its own escape forms; the logo falls back
  to the one-line banner below its width; no banner bytes appear in one-shot output.
- **One-time state:** the confirmation appears and declining it leaves the `.idx` or
  nonce file untouched.
- **Censuses:** `test_unknown_flags`, the `--help` generator and the parity checker
  each get the new subcommand row they ask for.

**Docs:** README usage section, `docs/TUTORIAL.md` (a short shell walkthrough),
`llms.txt`'s CLI section, and `HerraduraCli/CLAUDE.md` (the rule that the shell only
ever calls `main()`).

**Version:** MINOR: a new subcommand, plus prompting for flags given without a value.
The bare-TTY launch changes no scripted behaviour; it gets a MIGRATING.md note.

Status: **OPEN**

---

---

