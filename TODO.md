# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #472: One naming scheme and one directory layout for every language target

The source tree grew one language at a time and has no common rule.

**Naming.** The four CLIs are `HerraduraCli/herradura.py`, `herradura_cli.c` (built as
`herradura_cli`), `herradura_cli.go` (built as `herradura_cli_go`) and Java's
`herradurakex.HerraduraCli`.  Only Go's binary says its language; the Python CLI is known
by its extension and the C binary by having no suffix.  The suites are
`Herradura cryptographic suite.{c,go,py}`, with spaces that every Python consumer has to
work around with `importlib` (43 SecurityProofsCode scripts load the suite that way); the tests are
`CryptosuiteTests/Herradura_tests.*`; the demos `demos/<target>/<name>`.

**Layout.**
- Sources, build outputs and tests sit side by side.  `build_c.sh` writes
  `Herradura cryptographic suite_c` into the repo root and `herradura_cli` next to its
  source, so `.gitignore` lists binaries one by one.
- Eleven build and run scripts sit loose in the root beside 30 Markdown files.
- `/build/` is already taken by Python packaging (`pyproject.toml`), so it cannot simply
  become the binary directory.

**Decided** (user, 2026-12-23):
- **Layout: by language first.**  The split below the language folder is left to the
  implementer, under the rules in this entry.
- **Names: the short form.**  The CLI is `herradura_<lang>`; the suite and the tests keep
  their component word (`herradura_suite_<lang>`, `herradura_tests_<lang>`).
- **Compatibility: a clean break.**  The old paths stop working in the release that
  moves them; MIGRATING.md maps each old path to its new one.
- **One PR.**  The commits inside it stay split: moves only, then path fixes.

**Proposal:**

1. **One name per (component, language)**: `<component>_<lang>`, the language always a
   suffix, the source keeping its extension as well.  For example:

   | component | C | Go | Python | Java | ARM | i386 | Arduino |
   |---|---|---|---|---|---|---|---|
   | suite | `herradura_suite.c` → `herradura_suite_c` | `herradura_suite.go` → `herradura_suite_go` | `herradura_suite.py` | `herradurakex.*` | — | — | — |
   | CLI | `herradura_cli.c` → `herradura_c` | → `herradura_go` | `herradura_cli.py` → `herradura_py` | `HerraduraCli` → `herradura_java` | — | — | — |
   | tests | → `herradura_tests_c` | → `herradura_tests_go` | `herradura_tests.py` | `SelfTest` | → `herradura_tests_arm` | → `herradura_tests_i386` | → `herradura_tests_avr.elf` |

   The spaces leave the suite names, so a Python consumer can `import herradura_suite`.
2. **A directory layout by language**, sources, tests and tooling apart:
   `src/{c,go,python,java,arm,i386,arduino}/`, each holding that language's suite, CLI
   and library.  Also:
   - tests go under `tests/` (`CryptosuiteTests`, `CliTest`, `Fuzz`, and the KAT
     consumers `verify_kat*`, `verify_bitarray*`);
   - the build and run scripts go under `scripts/`, with `tools/` keeping the
     consistency checkers;
   - `KAT/`, `spec/`, `SecurityProofsCode/`, `benchmarks/`, `docs/` and `Mcp/` stay
     where they are.
3. **One output directory, `bin/`** (gitignored as a whole, so `.gitignore` no longer
   lists binaries one by one).
   - Every build script writes its binaries there and nowhere else.
   - The interpreted CLIs get small launchers: `bin/herradura_py` runs the
     Python source in place (a `#!/bin/sh` wrapper resolving the repo from its own
     path, so the source is never copied), and `bin/herradura_java` runs
     `java -cp ... herradurakex.HerraduraCli`, building the classes first when they
     are older than the sources.
   - `bin/` then holds all four CLIs under one naming rule.
   - Java's `.class` files move out of the source tree as well, to a gitignored
     output directory (the build currently writes them next to the sources).
4. **Program names follow the binaries.**  The usage text, the shell's `↳` echo and the
   MCP server's CLI path use the new names.  The C, Go and Java usage headers, which
   differ today (`Herradura Cryptographic Suite CLI`, `Usage: herradura_cli_go`,
   `usage: herradurakex`), become one form.

**What a move must keep working.**  Paths are hard-coded far and wide: the suite name
appears in 113 files (519 times), `HerraduraCli/` in 160, `CliTest/` in 176.
- **Generators and checkers.**  `spec/generate_spec.py`'s `CLI_*` and `SHELL_*`
  constants; `spec/check_language_parity.py`'s file lists (`JAVA_NON_SUITE`, the
  censuses); `check_docs_consistency.py`, whose counts would go silently unchecked
  if a path stopped matching; `CryptosuiteTests/check_suite_parity.py`;
  `run_findings_gates.py`, and the 52 SecurityProofsCode scripts that name the suite
  file.
- **Builds.**  The three `go.mod` files and the root module's `herradura/` package;
  the Arduino library (`arduino/libraries/`); `pyproject.toml`'s package data and the
  `herradurakex/_vendor/` symlinks.
- **CI and the image.**  `ci.yml`'s jobs, including the native-interop coverage guard
  that maps every CliTest script to one job and the DFR guard; the Dockerfile and
  `docker-entrypoint.sh`, held by `tools/check_docker_mirror.py`.
- **Tests and docs.**  `lib_build.sh`; `Mcp/`; every README, `llms.txt`, `CLAUDE.md`
  and `SECURITY.md` path.

**How to do it.**
- Move with `git mv`, in commits that only move or rename (no content edits), so
  `git log --follow` and blame stay intact; the path fixes go in separate commits.
- Add a check that fails a build script writing outside `bin/`, and a source file
  that breaks the naming rule (a tools/ checker, gated like the rest).
- Wire formats, PEM files, KAT bytes and test numbering do not change.  The full
  suite, the KAT checks and `tools/check_fast.sh` must pass after each phase.

**Version.**  Users and scripts call these CLI paths (`HerraduraCli/herradura.py`,
`herradura_cli`, `herradura_cli_go`), so moving or renaming them is a breaking change to
the documented CLI surface: MAJOR, with a `MIGRATING.md` section mapping every old path
to its new one.  With a clean break in one PR, the whole change is that one MAJOR bump.

Status: **OPEN**

### #473: The pip-installed CLI crashes on a secret prompt and on a bare launch

`pip install herradurakex` ships the Python CLI through `herradurakex/_vendor/`, which
holds symlinks to the CLI's modules: `codec.py`, `herradura.py`, `primitives.py`.
TODO #467 added `herradura_shell.py`, which `herradura.py` imports for its shell AND
for the shared secret-prompt texts (`_shell_msg`), but no symlink was added.  So the
installed `herradurakex` command dies with `ModuleNotFoundError: No module named
'herradura_shell'`:
- on any secret flag given without a value (`genpkey --passphrase`);
- on `shell` and `-i`;
- on a bare launch from a terminal.

Reproduced from the checkout through `herradurakex.cli.main()`.  Nothing caught it,
because no CI job imports or runs the package.

**Fix:**
- Add the `herradurakex/_vendor/HerraduraCli/herradura_shell.py` symlink.  Check that
  `pyproject.toml`'s package-data glob (`_vendor/HerraduraCli/*.py`) picks it up.
- Add a check that fails when the vendored set differs from the set of modules the CLI
  imports from its own directory, so the next new module cannot be forgotten the
  same way.
- Add a CI smoke test that builds and installs the wheel in a clean virtualenv.  It
  should run `herradurakex --help`, and a one-shot genpkey/pkey/sign/verify
  round-trip, which must agree byte for byte with the checkout's CLI.  It should also
  check that `genpkey --passphrase` without a value is refused by name off a
  terminal, rather than crashing.

Each check needs a control first: the smoke test must fail on today's tree.

**Version.** PATCH: a packaging fix, with no change to the CLI or any format.  Do it
before #472, which moves every one of these paths.

Status: **OPEN**

---

---
