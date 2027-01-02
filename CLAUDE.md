# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

It is a working guide, not a history.  The reasoning behind every rule below lives in
`CHANGELOG.md` and `TODO_DONE.md` under the TODO number cited; read the entry before
reversing a decision.  Coverage counts the checkers print about themselves are in
`spec/COVERAGE_COUNTS.md` (held to the tools by `spec/check_docs_consistency.py` check E).

## Project Overview

HerraduraKEx is a cryptographic suite implementing four protocols — HKEX-GF (key exchange), HSKE (symmetric encryption), HPKS (Schnorr signature), and HPKE (El Gamal encryption) — built on the FSCX (Full Surroundings Cyclic XOR) primitive and Diffie-Hellman arithmetic over GF(2^n)*, plus NL-FSCX, Ring-LWR (HKEX-RNL), code-based (Stern-F, QC-MDPC KEM), ZKP, credential, OPRF and PAKE extensions. Implementations exist in C, Go, Python, Java, ARM Thumb-2 assembly, NASM i386 assembly, and Arduino.

## Repository Structure

```
src/<lang>/                — every language target, one directory each (TODO #472;
                             tools/check_layout.py holds the layout and the names):
  c/                       — herradura.h (the header-only library), herradura_suite.c,
                             herradura_cli.c (+ its codec, shell and generated table headers)
  go/                      — go.mod (module herradurakex), herradura/ (the package),
                             herradura_suite.go, cli/ (the Go CLI, package herradurakex/cli)
  python/                  — herradura_suite.py, herradura_cli.py, codec.py, primitives.py,
                             herradura_shell.py, herradurakex/ (pip package; _vendor/ links)
  java/                    — complete pure-Java port incl. herradurakex.HerraduraCli (all
                             --algo tags).  Entry points: SelfTest ([1]–[35], [37], [38]), Demo
                             (walkthrough), KatVerify / VerifyBitArray (vector consumers),
                             Bench ([36], the QC-MDPC KEM benchmark)
  arm/, i386/, arduino/    — the 32-bit targets' demos, ONE PROGRAM PER ALGORITHM (TODO #425;
                             src/README.md lists them): arm/<name>.s and i386/<name>.asm
                             include a shared core.s / core.asm; arduino/<name>/<name>.ino
                             includes the Herradura32 library (arduino/libraries/).  A
                             gate that reads a 32-bit suite reads core + programs
  CLAUDE.md                — the CLIs' working rules (all four)
bin/                       — EVERY build output and nothing else (gitignored), named
                             <component>_<lang>: herradura_{c,go} (CLIs), herradura_suite_*,
                             herradura_tests_*, demos/, java/ (classes), fuzz/.  Tracked
                             launchers bin/herradura_py and bin/herradura_java run the two
                             interpreted CLIs, so all four are bin/herradura_<lang>
scripts/                   — build_*.sh, run_*.sh, build_java.sh, docker-entrypoint.sh
tests/suite/               — herradura_tests.{c,go,py,s,asm,ino} (the harnesses), its go.mod,
                             check_suite_parity.py
tests/fuzz/, tests/kat/    — the fuzzers; the KAT consumers (verify_kat_{c.c,go.go},
                             verify_bitarray_{c.c,go.go,py.py}), each Go one with its go.mod
tests/cli/                 — CLI integration + cross-language interop scripts.  ci.yml's
                             native-interop coverage guard is the real index: every script
                             must be claimed by exactly one native-* job.  Shared libs:
  lib_dfr.sh               — QC-MDPC DFR retry policy; every script that decapsulates
                             hpke-stern-kem must source it (ci.yml DFR guard).  Implicit
                             rejection means `dec` always exits 0, so compare BYTES
  lib_build.sh             — "is the CLI built?"; run ./scripts/build_c.sh and
                             ./scripts/build_go.sh first (compiled CLIs are not in git); Java
                             needs a JDK.  A run asserting nothing exits 2
                             (`hkx_require_built`, TODO #370)
  lib_malformed.sh         — malformed-PEM case table (test_weak_key_rejection.sh,
                             test_malformed_pem_matrix.sh)
KAT/                       — Known-Answer-Test vectors (consumers: tests/kat/):
  classical_quartet.json, hkex_rnl.json, nl_fscx_v3.json — regenerable by generate_kat.py
                             (--check verifies currency)
  hcred_kkw.json (+ hcred_kkw_vector.h) — PINNED, verify-side only (KKW proofs are random);
                             --capture-kkw re-captures, --emit-kkw-header rebuilds the .h
  pem/                     — byte-exact CLI wire artifacts every CLI must consume and
                             reproduce (generate_pem_kat.py).  test_kat_pem.sh is EXEMPT from
                             the DFR guard: a pinned key/ciphertext has nothing to retry
  bitarray.json (+ bitarray_vector.h) — BITARRAY.md conformance; all four ports consume it
                             (verify_bitarray_{c.c,go.go,py.py}, Java VerifyBitArray).
                             generate_bitarray_kat.py holds the reference implementation.
                             Two cases exceed 2^53: decode JSON integers exactly
  sampler_replay.json / operation_replay.json — fixed-stream replays pinning randomised
                             samplers and whole operations across all four ports
SecurityProofsCode/        — standalone proof/analysis scripts backing SecurityProofs-*.md.
                             `run_findings_gates.py --list` is the index: every script is
                             either a findings gate (exits non-zero if its finding stops
                             reproducing) or declared in NON_GATING with a reason.  Each
                             script's own header documents its findings and caveats.  Also:
  validate_katex.js, check_part_index.py, KATEX_RULES.md — math-rendering tooling
  certified_cycle_mean.c, local_certificate_dp.c, hull_exact.c — standalone C helpers
                             (no herradura.h) driven by their .py scripts;
                             qcmdpc_bike_differential.c is built by its .py against
                             BIKE's decoder and against a COPY of herradura.h
SecurityProofs.md          — split index (redirects to Parts 1–10)
SecurityProofs-1.md        — §1: Algebraic Foundations (300 math expressions)
SecurityProofs-2.md        — §2–§8: Protocol, security and quantum analysis · summary tables (409 math expressions)
SecurityProofs-3.md        — §9–§10: Non-Linear Proposals · v1.4.0 Migration (409 math expressions)
SecurityProofs-4.md        — §11–§11.8.2: NL-FSCX v1/v2 · HKEX-RNL (683 math expressions)
SecurityProofs-5.md        — §11.8.3–§11.8.14: PQ signature options · HPKE-Stern-KEM (693 math expressions)
SecurityProofs-6.md        — §11.9: HFSCX-256-DM (131 math expressions)
SecurityProofs-7.md        — §11.10–§11.13, §11.15–§11.33: ZKP extensions · research reviews (701 math expressions)
SecurityProofs-8.md        — §11.34–§11.36: NL-FSCX v3 · asymptotic slopes (436 math expressions)
SecurityProofs-9.md        — §11.37–§11.42: width residue · annealed / quenched / exact ladders (726 math expressions)
SecurityProofs-10.md       — §11.43–§11.100: local certificate … HQC, evaluated; full list in SecurityProofs.md (255 math expressions)
spec/                      — machine-readable protocol spec (generate_spec.py; --check gates
                             it) and the cross-document / cross-language checkers; see
                             spec/README.md.  measure_sampled_rates.py is NOT run in CI
benchmarks/                — cost measurements (host-specific; figures do not belong in CI,
                             but CI checks they still build/run).  rnl_deployed_ring_cost.*
                             is the deployed HKEX-RNL ring (benchmark [40] uses retired rings)
Mcp/                       — MCP server exposing the CLI as agent tools; see Mcp/README.md
                             for the trust model.  Validates arguments against input_schema
BITARRAY.md                — NORMATIVE BitArray spec, implemented by all four ports.  Read §3
                             before touching width-taking code: binary ops REQUIRE equal
                             widths (E_MIXED_WIDTH, never coerced); truncation takes the HIGH
                             bits (§4.4).  Assembly/Arduino stay fixed-width
```

## Changelog, README, and TODO Policy

All notable changes are documented in `CHANGELOG.md` only.  Do **not** add version notes, release blurbs, or change summaries to `README.md`.  The README describes the current state of the project; the CHANGELOG tracks its history.  When a feature or fix is completed, add a new versioned entry to `CHANGELOG.md` and update the version number in the `README.md` title line — nothing else.

Work items are tracked as numbered entries (#1–#N) with a `Status:` line, split across two files (TODO #154): **`TODO.md`** holds only currently-`OPEN` entries; **`TODO_DONE.md`** archives everything else (`DONE`/`DEPRECATED`/`ACKNOWLEDGED`), in original numeric/chronological order. Numbering is global and never reused across the two files — an item keeps its `#N` forever, whichever file it currently lives in. When completing a TODO, update its `Status:` line to `**DONE vX.Y.Z**` with the release version, move the whole entry from `TODO.md` to the end of `TODO_DONE.md`, then add the corresponding `CHANGELOG.md` entry. Version numbers follow `MAJOR.MINOR.PATCH`; each TODO completion is typically one PATCH bump. When creating a new item, add it to `TODO.md` with `Status: **OPEN**`.

**Which component to bump:** PATCH by default.  The MINOR and MAJOR rules, and the
`MIGRATING.md` entry a MAJOR bump requires (`spec/check_docs_consistency.py` A4), are in
the `todo-status` skill.

The `Status:` line format for `TODO.md` / `TODO_DONE.md` sections, and the list of
grandfathered pre-#154 entries, live in the `todo-status` skill
(`.claude/skills/todo-status/SKILL.md`) — load it when opening or closing a TODO.

## Third-party dependencies

The shipped primitives and CLIs have **none**, in any language — `./scripts/build_c.sh`,
`./scripts/build_go.sh` and every CLI entry point run against a bare toolchain.  Never
add one to a shipped primitive.  The four optional analysis/tooling packages (`jsonschema`,
`z3-solver`, `pulp`, `highspy`) and the pinned BIKE reference checkout that
`qcmdpc_bike_differential.py` compares against (TODO #449), which gates FAIL without them
and how to install each, are in `SecurityProofsCode/CLAUDE.md`.

## Build Commands

Use the build scripts when building everything; they apply the correct flags, output names, and dependency checks.

`./configure && make` (TODO #482) wraps them: `make <lang>` runs that language's script
(the ONE definition of its build: its gate checks live there), passing the tool
`./configure` found (`CC`, `GO`, `JAVAC`, `NASM`/`I386_LD`, `ARM_CC`, `AVR_CC`, ...; each
script defaults to its old tool).  `make lib`, `install` and `uninstall` are new logic:
`scripts/install.sh` holds the ONE list of installed files both read, and installs only
what was built.  `tools/check_layout.py` (g)/(h) hold the Makefile and `configure` to
writing under `bin/`, and `install.sh` to `$DESTDIR`; `tests/build/test_make.sh` is the
round trip (CI job `make-build`: Ubuntu with GNU make and `bmake`, Debian, Fedora; and
`make-build-macos`, TODO #483).  On macOS: keep the Makefile to what make 3.81 takes;
the library is `libherradura_ffi.V.dylib`, whose install_name `install.sh` sets to the
installed path (then re-signs it); `herradura.h` maps `explicit_bzero`, which macOS
lacks, to a volatile-pointer memset.  A new C wipe uses `explicit_bzero` as before.
Windows (TODO #484): `make windows` runs `scripts/build_windows.sh`, which cross-builds
with mingw-w64 from Linux only into `bin/windows/` (CI job `windows-cross` runs the
`.exe` under wine via `tests/build/test_windows.sh`).  Open C entropy with
`hkx_urandom_open()`, never `fopen("/dev/urandom")`: on Windows it is a pipe fed from
`rand_s`.  On Windows the writers create a new file with an owner-only DACL and refuse
a reparse point (link or junction) as the last component, and the strict readers judge
the opened handle (TODO #486): C in `herradura_codec.h`'s `_WIN32` branch, Go in
`src/go/cli/herradura_file_windows.go`, Python in `_win_open`, Java through NIO's ACL
view.  CI job `windows-native` checks them on a real Windows host
(`tests/build/test_windows_acl.sh`; wine enforces no ACLs).

```bash
./scripts/build_c.sh          # compiles suite, tests, bin/herradura_c and the codec
                      # self-test bin/codec_selftest_c (TODO #401)
./scripts/build_go.sh         # compiles suite, tests, and bin/herradura_go
./scripts/build_arm.sh        # ARM Thumb-2 suite + tests (requires arm-linux-gnueabi-gcc)
./scripts/build_asm_i386.sh   # NASM i386 suite + tests (auto-detects elf_i386-capable linker)
./scripts/build_arduino.sh    # Arduino/AVR suite + tests; scripts/run_arduino.sh runs them under simulation
./scripts/build_c_sanitize.sh # C suite/tests/CLI under ASan+UBSan (requires clang); see Testing
```

### Docker

`docker build -t herradurakex .` builds a quickstart image (TODO #139) covering five
language targets — C/Go/Python/ARM Thumb-2/NASM i386.  Arduino is excluded (needs
`arduino-cli` and a board target) and Java is excluded (the image installs no JDK); both
exclusions are checked by `tools/check_docker_mirror.py` (TODO #326).
`scripts/docker-entrypoint.sh` builds every included target and runs a smoke test on container
start — **~75–90 min on an ARM SBC**; `HERRADURA_SMOKE_ROUNDS` / `HERRADURA_SMOKE_TIME`
cap it.  The `docker` CI job builds the image and runs the entrypoint at reduced caps.

### C

Use `scripts/build_c.sh`. Manual equivalent: `gcc -O2 -o bin/<name>_c <source.c>` per target
(suite, tests, CLI).  **Every build output goes under `bin/`** (TODO #472): a build that
writes anywhere else fails `tools/check_layout.py`, statically and, in CI, `--after-build`.

> **Build collision hazard:** `go build file.go` (without `-o`) names its output
> after the source filename stem, in the current directory, outside `bin/`.  The
> language suffix keeps every binary distinct: `_c`, `_go`, `_arm`, `_i386`, `_avr.elf`. Always use `scripts/build_go.sh` or pass `-o name_go` explicitly
> when invoking `go build` directly. Never run bare `go build file.go`.

### Go and Python

Use `scripts/build_go.sh`.  The Go module is `src/go/` (module `herradurakex`); a Go
program outside it (tests/suite, tests/kat, tests/fuzz, docs/examples/go, benchmarks,
bindings/ffi/go) has a `go.mod` of its own whose `replace` points at `src/go`, so build
it from its own directory.  The Python targets need no build step, and neither language
target has external dependencies.  Never run bare `go build file.go` — see the
build-collision hazard above.

### Assembly

Use `scripts/build_arm.sh` / `scripts/build_asm_i386.sh`; `scripts/run_arm.sh suite` / `scripts/run_asm_i386.sh suite` run every
demo (one per algorithm, `bin/demos/<name>_arm`, `bin/demos/<name>_i386`; name some to run
only those), and each demo must exit 0 AND print the OK line.  A new demo is a new
`src/<target>/<name>` program; the build and run scripts pick it up by glob.

> **i386 linker portability:** `x86_64-linux-gnu-ld -m elf_i386` fails on ARM64 hosts
> (e.g. Raspberry Pi 5 / Ubuntu) with "unrecognized emulation mode: elf_i386" because the
> native `ld` (aarch64) has no i386 emulation.  `scripts/build_asm_i386.sh` auto-detects the first
> available linker with `elf_i386` support.  If none is found, install one:
> - `sudo apt-get install -y binutils-x86-64-linux-gnu`  (provides `x86_64-linux-gnu-ld`)
> - `sudo apt-get install -y binutils-i686-linux-gnu`    (provides `i686-linux-gnu-ld`)

## Testing

No unit-test framework — tests are pass/fail assertions printed by the suite/CLI binaries
themselves, and **any `[FAIL]` fails the build**.

### How a run is gated

- **C/Go/Python (TODO #233):** each harness aggregates the `[FAIL]` markers in its own
  output (`#define printf hprintf` in C, a `print` shadow in Python, an `os.Stdout` scanning
  pipe in Go) and exits non-zero, closing with `*** OK: ... ***` or `*** FAILED: n ... ***`.
  There is no allow-list and nothing to register: a new test is gated by printing `[FAIL]`.
- **ARM / NASM i386 (TODO #234, #350):** harness AND every demo route output through
  `bl hprintf` / `call print_str`.  `scripts/build_arm.sh` and `scripts/build_asm_i386.sh` fail the build on
  a call site in the harness, the core or any demo that bypasses the wrapper without a
  `GATE-EXEMPT` marker.
- **Arduino:** the harness's verdicts go through one `verdict(bool)` helper (the marker is
  split across two `Serial` calls, so output scanning cannot work), each demo's through
  `check(ok, pass, fail)` and `demo_finish()`.  The firmware never exits, so `scripts/run_arduino.sh`
  (both modes) fails on a `*** FAILED:` line **or on the OK line never arriving**; it stops
  each demo at its first verdict (TODO #425).  Put every string literal in
  flash with `F()`: `scripts/build_arduino.sh` fails a firmware leaving under 2 KB of SRAM for the
  stack, which is what hung the suite in HKEX-RNL until #350.
- **Java:** `SelfTest` asserts; `Demo` is `[FAIL]`-gated like the C/Go/Python demos.
- **Findings gates (TODO #289, #291):** `SecurityProofsCode/run_findings_gates.py`
  DISCOVERS every script whose exit status is its verdict; there is no list to add to.
  Every `.py` there is a gate or is in `NON_GATING` with a reason; skipping a gate needs a
  reason in `EXCLUDED`.  Both tables fail on stale entries.

### Rules for writing tests (each learned from a real defect)

- **A probabilistic subject gets a threshold that follows its statistic**, never a fixed
  one against a fresh sample (#233, #299).  Prefer making the verdict exact: separate the
  ambiguous branch from the failure branch (`[18]`), or CONSTRUCT the bad input instead of
  sampling until one appears (`[53]`, #310).  Retrying until a sample passes, or
  conditioning the assertion on the sample, is a vacuous pass.
- **Count every term of a sampled test's rate** — two can hide each other (#310).
- **Stern rejection tests need their own round count.**  The assembly harnesses run Stern-F
  at `rounds=4`, i.e. a `(2/3)^4` = 19.75% soundness error per trial.
- **Every rejection test needs an accept-control first**, or a broken implementation that
  refuses everything passes (#234, #313).
- **Every negative control must be shown to FIRE**, and a hiding test's control must keep
  the true witness inside the candidate set (#298, #301).
- **A section that did not run is never scored as a pass** — report it as `n/a` (#291).
- **Cross-port checks cannot see a property all four ports get wrong**; that needs an
  assertion about ONE implementation (#298).  Where the property can be a VERIFIER
  invariant, enforce it there instead of in a test.
- **Run new code at a second width / parameter** — #313's divergence sat under a green
  518-assertion matrix because everything ran at 256 bits.
- **Adding a test, constant, randomness consumer or primitive trips the `spec/`
  censuses** (`check_language_parity.py`): numbered-test contiguity, the primitive
  manifest, `PARAMETERS`, parameter-use, the randomness/replay censuses, `_TEST_DRAWS`,
  verdict fingerprints and sampled-test rates.  That is intended — file the row it asks for
  rather than working around it.  Rates in `_SAMPLED_TEST_RATES` are EXPRESSIONS over
  constants read from source; do not hand-compute them.
- **The Python harness re-implements the suite; hold every copy to what ships**
  (`tests/suite/check_suite_parity.py`, TODO #416).  `tests/suite/herradura_tests.py`
  is standalone by design, so its `[FAIL]`-gated tests hold the COPY to its own
  expectations — C/Go/Java call the shipped code, Python does not.  #409 is the cost: the
  harness's ZKBoo copy carried the shipped bug and passed.  So a new harness function whose
  NAME shadows a suite function must be classified in that checker (PARITY / RANDOMIZED /
  HELPER), a deterministic copy is compared to the suite on shared inputs, and a verifier
  is cross-verified BOTH WAYS with wrong-statement/tamper rejection asserted against the
  SHIPPED verifier — never only against the copy.  A pure agreement check is not enough: a
  bug both copies share passes it, which is exactly #409.
- **Never pipe into `grep -q`** (#491): under `pipefail` the writer can die of SIGPIPE, so
  a match reads as a failure and a negated check passes.  Use `grep -q X <<<"$out"` or
  `grep -q X < <(cmd)`; `tools/check_grep_pipe.py` fails the pipe form.
- **If a gate flakes, fix that gate's threshold** (replicate per #299) — never add
  `continue-on-error` to make a red run pass.
- When a TODO adds or removes a test number or CLI subcommand, re-check this section and
  `llms.txt`'s CLI section for drift (TODO #145).

### CI

`.github/workflows/ci.yml` runs every job on every push/PR, and **all are required**
(the job list is in the file).  The matrix jobs (TODO #391, #392) keep a push near 20 min of
wall clock; the Python suite's shards come from its own `_SHARD_COST` table, and a
findings shard is balanced from `SecurityProofsCode/gate_durations.json`, which
`--record-durations <log>` refreshes and which may go stale without dropping a gate.  The two QC-MDPC gates also run in `native-python-cli`
on purpose (defense in depth, TODO #336).  `.github/workflows/codeql.yml` is a separate,
non-blocking CodeQL matrix (TODO #189).  Every step that installs packages (apt-get, npm,
pip) carries `timeout-minutes: 20`, so a stalled mirror fails in minutes instead of the
360-minute job default, and every apt-get call passes the workflow's `$APT_RETRY` (pip and
npm their retry flags), so a stalled connection is retried after 60 s instead of spending
the whole 20 (TODO #476); `tools/check_ci_install_bounds.py` fails an install step
without either (TODO #353).  A mirror that is slow but never silent trips no timeout, so on
the hosted Ubuntu runner install only through `.github/actions/apt-install` (TODO #492): it
caches the packages, drops the first mirror after 5 minutes, and takes the JDK from the
runner image (`jdk: '25'`), never from apt.  Go stays on apt, because the image's patch
release differs.  Every remote `uses:` is pinned to a 40-hex commit SHA with its
release in a `# vX.Y.Z` comment, one pin per action across both workflows;
`tools/check_action_pinning.py` fails a tag pin (TODO #418).

### Commands

**Before pushing a doc, spec or KAT change, run `bash tools/check_fast.sh`** (about 5 min;
`--skip-kat` drops the ~4 min KAT regeneration).  It runs every consistency checker CI runs,
does not stop at the first failure, and lists the failures at the end.  CI holds its list to
`ci.yml` in both directions (`--verify-ci`).

Test numbering (C/Go/Python share one): security tests `[1]–[31]`, benchmarks
`[32]–[43]`, security tests `[44]–[53]` appended after the benchmarks, benchmark `[54]`
(the QC-MDPC KEM, with a correctness control), security tests `[55]` (HPKE-RNL-KEM) and `[56]` (HSKE-OTP).  `[19]`
runs out of sequence.  Java: `SelfTest` `[1]–[35]`, `[37]` and `[38]`, `Bench` `[36]`.  ARM/NASM/Arduino: `[1]–[18]`.

```bash
./bin/herradura_tests_c
./bin/herradura_tests_c -r 500        # cap each test at 500 iterations
./bin/herradura_tests_c -t 2.0        # cap wall-clock per test/bench at 2 s
HTEST_ROUNDS=200 HTEST_TIME=1.5 ./bin/herradura_tests_c  # env-var equivalents

cd tests/suite && go run herradura_tests.go -r 500 -t 2.0
python3 tests/suite/herradura_tests.py -r 500 -t 2.0
python3 tests/suite/herradura_tests.py -t 2.0 --shard 1/2   # one CI shard (TODO #392)

java -cp bin/java herradurakex.SelfTest
java -cp bin/java herradurakex.Bench [-r N] [-t S]

# Assembly — build first (see Build Commands):
qemu-arm -L /usr/arm-linux-gnueabi ./bin/herradura_tests_arm
qemu-i386 ./bin/herradura_tests_i386
./scripts/run_arduino.sh tests    # simavr; TIMEOUT env var, default 90s

# C sanitizers:
./scripts/build_c_sanitize.sh
./bin/herradura_tests_c_asan -t 2.0
./bin/herradura_c_asan --help

# Valgrind (plain debug build; ASan and valgrind conflict):
gcc -O0 -g -o /tmp/herr_tests_valgrind tests/suite/herradura_tests.c
valgrind --leak-check=full --show-leak-kinds=definite,indirect \
  /tmp/herr_tests_valgrind -r 3 -t 0.2

# C run-time width poisoning over every C translation unit:
bash tools/poison_build.sh
```

`-r`/`--rounds` caps iterations per security test; `-t`/`--time` caps wall-clock for tests
and benchmarks; CLI flags override `HTEST_ROUNDS`/`HTEST_TIME`.  In the Python harness,
`_trange` polls the time cap every 64 iterations, or after every iteration for a site
requesting fewer (TODO #340; C/Go apply the same rule at each site's own stride via
`cap_poll` / `capPoll`); each run prints a closing `--- Time cap: ... ---` summary.  `[14]`
exercises `RNL_SIZES` (retired rings), not the deployed `RNLN = 1024`.

### CLI integration tests (tests/cli/)

```bash
# Python CLI — no build needed
bash tests/cli/test_keygen.sh
bash tests/cli/test_vectors.sh   # Alice+Bob derive the same secret
bash tests/cli/test_sign.sh
bash tests/cli/test_encrypt.sh
bash tests/cli/test_aead.sh      # 4x4 cross-CLI (needs C+Go built)

# C / Go CLIs — run ./scripts/build_c.sh / ./scripts/build_go.sh first
bash tests/cli/test_c_interop.sh
bash tests/cli/test_go_interop.sh
bash tests/cli/test_cross_lang_matrix.sh   # all four CLIs
```

### SecurityProofsCode scripts

Each script is standalone and needs no build; a few need the optional packages listed
under Third-party dependencies.  About 20 load the shipped suite via `importlib` on
purpose, so they test what ships.

```bash
python3 SecurityProofsCode/hkex_gf_test.py
python3 SecurityProofsCode/qcmdpc_bgf_variants.py --quick   # ~11 min; --full ~72 min
python3 SecurityProofsCode/run_findings_gates.py --list     # the set, incl. NON_GATING
python3 SecurityProofsCode/run_findings_gates.py            # all gates, --quick; ~120 min on an aarch64 SBC
python3 SecurityProofsCode/run_findings_gates.py --shard 2/6  # one CI shard (TODO #391)
python3 SecurityProofsCode/run_findings_gates.py --verify-shards 6  # the partition CI uses
```

## Core Cryptographic Architecture

### Primitives

**FSCX(A, B):**
```
C = A ⊕ B ⊕ ROL(A) ⊕ ROL(B) ⊕ ROR(A) ⊕ ROR(B)
```
Linear map M = I ⊕ ROL ⊕ ROR; order of M is n/2 when n is a power of two (elsewhere M^(n/2−1) is not M⁻¹, and at n divisible by 3 M is singular; TODO #356). Iterating FSCX creates periodic orbits of length P or P/2 (P = bit size).

**FSCX_REVOLVE(A, B, n):** Iterates FSCX n times, keeping B constant.

**GF(2^n) arithmetic:** `gf_mul` (carryless multiply mod irreducible polynomial), `gf_pow` (square-and-multiply). Generator g = 3.

### Protocol Stack

The classical (HKEX-GF / HSKE / HPKS / HPKE) and NL/PQC (HSKE-NL-A1/A2, HKEX-RNL,
HPKS-NL, HPKE-NL) constructions are specified in `SPEC.md`.

**Code-Based PQC (v1.5.18):**
```
Stern identification protocol (ZKP for syndrome decoding)
├── HPKS-Stern-F — Fiat-Shamir signature (C/Go/Python: N=n=256, t=16; the suite
│                  library's SDF_ROUNDS is a 32-round demo value, the CLIs sign at
│                  206 for 128-bit Fiat-Shamir soundness, with 8 bits of
│                  grinding, TODO #500; SPEC.md §11).  The round count and the
│                  grinding counter travel in the PEM (TODO #236); every CLI
│                  verifier refuses fewer than 206 unless given `--min-rounds N`
│                  (TODO #364; 219 for nl-zkboo/nl-zkbpp, which do not grind), so
│                  tests/cli scripts that sign at reduced rounds pass it.
│                  assembly/Arduino: N=32, t=2, rounds=4)
│                  commit: c0=hash(π,H·r^T), c1=hash(σ(r)), c2=hash(σ(y))
│                  hash = HFSCX-256-DS(0x31, ds ‖ items) (#348); challenge b∈{0,1,2}
│                  via that hash of msg+commitments
│                  response reveals permuted r, y=e⊕r, or permutation π
│                  Long form, N=2304 (`--level 128`, TODO #382; SPEC.md §11.1): a
│                  SEPARATE code path in every port (stern_l_* / SternL* /
│                  SternL.java), vectors as N/8-byte strings, 256-bit commitments
│                  and message; KAT/operation_replay.json's stern_l rows pin it
├── HPKS-Ring    — ONE Stern proof over diag([H_i | s_i]) for k hpks-stern keys
│                  (TODO #415; SPEC.md §11.2): witness (0..e_j..0 ; unit(j)) in
│                  S = {one block of weight t, its indicator set}, hidden by a
│                  block shuffle tau and per-block pi_i; one challenge per round,
│                  salted c1/c2, D = H(hdr, msg, sorted ring, commits) over
│                  HFSCX-256-DS(0x32, ...); both widths in one code path;
│                  assembly/Arduino: the same proof at N=32, k=2, rounds=4 over
│                  HFSCX-32 (TODO #424), one pinned vector in each [13]
└── HPKE-Stern-F — Niederreiter KEM: ct=H·e'^T; K=hash(seed,e')
                   (`hpke-stern`: suite demo, decap uses known e'; its CLI enc/dec were
                   removed by TODO #413, the key tag remains a Stern key; `hpke-stern-kem`:
                   real BGF QC-MDPC decoder, qcmdpc_keygen/encap/decap_bgf in C/Go/Python)
```

Parameters: i = n/4, r = 3n/4. GF arithmetic uses 32-bit operands in assembly/Arduino; 256-bit in C/Go/Python suite. HSKE and FSCX tests always use 256-bit.

### The CLIs — OpenSSL-style, `bin/herradura_<lang>`

Four CLIs (Python, C, Go, Java) share one PEM wire format and subcommand interface; their full working rules are in `src/CLAUDE.md` — read it before touching any CLI, `spec/generate_spec.py`'s CLI tables, or a `tests/cli/` matrix.  Two rules hold everywhere: the `--help` synopses and key-label tables are GENERATED by `spec/generate_spec.py` (never hand-edit them), and every file a CLI writes goes through its ONE output writer (`hkx_fopen_out` / `writeOutFile` / `_open_out`) — never open an output any other way.

## KaTeX Rendering Rules for Markdown Files

GitHub renders math in `README.md`, `SecurityProofs.md`, and similar files via KaTeX, and the rendering pipeline (markdown/CommonMark first, then KaTeX) has ~11 sharp edges around `_`, `$`, `*`, spacing commands, and a ~750-expression per-page limit that silently breaks math past that threshold.

Before editing any `$...$`/`$$...$$` math span in this repo, read `SecurityProofsCode/KATEX_RULES.md` in full — it documents every rule, the correct-pattern table, and the local validation script (`SecurityProofsCode/validate_katex.js`). Do not guess at KaTeX-safe syntax from general LaTeX knowledge; GitHub's pipeline rejects several constructs that are valid in standalone KaTeX.
