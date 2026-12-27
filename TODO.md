# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #482: A portable Makefile, with configure, install and uninstall (Linux and compatible Unix)

**Today** every target has its own script (`scripts/build_{c,go,java,arm,asm_i386,arduino}.sh`,
`bindings/ffi/build.sh`), each hard-wiring its compiler (`gcc`, `go`, `javac`,
`arm-linux-gnueabi-gcc`, `nasm`, `avr-gcc`) and each failing on a missing one.  Nothing builds
"whatever this machine can build", nothing installs, and the libraries (the C headers,
`libherradura_ffi.so`, a Java jar, the Python wheel, the Arduino library) have no common
build step.  `bin/herradura_py` and `bin/herradura_java` already run the interpreted CLIs from
the checkout (TODO #472).

**Goal.**  `./configure && make && sudo make install` on Ubuntu, Debian and RHEL/Fedora (and
any POSIX system with the same tools), with every output still under `bin/` and nothing else
in the tree touched.

**Targets** (each language target builds that language's CLI, suite, tests and demos, as its
script does today):
- `make c`, `make go`, `make py`, `make java`, `make asm` (NASM i386; alias `make i386`),
  `make s` (ARM Thumb-2; alias `make arm`), `make arduino`.
- `make all` (the default): every language `configure` found a toolchain for.  A target it
  did not find is skipped with one line naming the missing tool, never a silent pass.  An
  explicit `make go` with no Go fails with the same message and the install command.
- `make lib`, per language too (`make lib-c`, `lib-java`, ...):
  - C: `libherradura_ffi.so.X.Y.Z` (+ `.so.X` and `.so` links), the header set and a
    `herradurakex.pc` pkg-config file;
  - Java: `bin/java/herradurakex.jar` (Main-Class `herradurakex.HerraduraCli`);
  - Python: the wheel in `bin/python/`, only where `setuptools` is present (`pip install`
    remains the way to install it);
  - Arduino: `bin/arduino/Herradura32.zip`, the format `arduino-cli lib install --zip-path`
    takes;
  - Go: a compile and `go vet` of the module.  Go consumers take the module by path, so there
    is nothing to install; the TODO says so instead of inventing a layout.  The assembly
    targets ship no library.
- `make install` / `make uninstall` with GNU conventions: `PREFIX` (default `/usr/local`),
  `BINDIR`, `LIBDIR`, `INCLUDEDIR`, `DATADIR`, and `DESTDIR` for staging and packaging.  It
  installs the four CLIs as `herradura_{c,go,py,java}`, the Python sources under
  `$(LIBDIR)/herradurakex/python`, the jar under `$(DATADIR)/java`, the C headers under
  `$(INCLUDEDIR)/herradurakex/` and the C library and `.pc` under `$(LIBDIR)`.  The two
  launchers are installed rewritten to the installed paths (never back into the checkout).
  `uninstall` removes exactly the files `install` wrote, from the same lists, and no
  directory it did not create.  Neither ever runs as part of `all`.
- `make check` (the quick harness runs), `make clean` (empties `bin/` but the two tracked
  launchers), `make distclean` (also `config.mk`).

**Finding dependencies: the proposal.**  The standard, least-surprising way is the GNU one
without autoconf: a short hand-written POSIX-sh `./configure` that probes and writes
`config.mk`, which the Makefile includes.
- It probes with `command -v` only, honouring the usual overrides: `CC` (else `cc`, `gcc`,
  `clang`), `GO`, `JAVAC`/`JAR`, `PYTHON` (else `python3`), `NASM` plus an `elf_i386`-capable
  `ld` (the search `build_asm_i386.sh` does today), `ARM_CC` plus `qemu-arm`, `AVR_CC` plus
  `simavr`.  It checks the versions the code needs: Go at least `go.mod`'s `go 1.20`, Python
  at least `pyproject.toml`'s 3.8, a JDK whose `javac` builds the sources.
- `--prefix=`, `--bindir=`... , `--disable-<lang>`, `--enable-<lang>` (fail if missing).
- It ends with a summary: each language, the tool it will use or why it is off.  For a
  missing tool it prints the install command for the distribution read from
  `/etc/os-release` (`ID`, `ID_LIKE`): `apt-get` names for Debian/Ubuntu, `dnf` names for
  RHEL/Fedora (e.g. `golang-go` vs `golang`, `default-jdk-headless` vs
  `java-17-openjdk-devel`, `gcc-avr` vs `avr-gcc`).  Where RHEL packages no cross
  toolchain (ARM, i386 `ld`) it says that target needs `ARM_CC=...`.  It never installs.
- The Makefile still works without `./configure`: defaults `CC=cc` and friends, overridable
  on the command line.  pkg-config is not needed to build (there are no third-party
  dependencies, CLAUDE.md); it is only produced, for consumers of the C library.
- Not autoconf/automake, CMake or Meson: each would be a new build dependency for a project
  whose code has none, and would generate files far larger than the build itself.

**Portability rules.**  POSIX make plus the `-include` and `?=` that GNU make, BSD make and
POSIX.1-2024 all take: no `$(shell)`, `$(wildcard)`, `ifeq` or pattern rules beyond suffix
rules.  CI builds with both GNU make and `bmake`.  No compile flag beyond what the scripts
use today, so a build's output is unchanged.

**One build definition, not two.**  The scripts carry checks the build must keep: the ARM
and i386 `hprintf` / `print_str` gate (TODO #234, #350), Arduino's SRAM floor, the Java
staleness stamp.  So the Makefile's language targets run the existing scripts, and each
script learns to take its compiler from the environment (`CC=${CC:-gcc}` and so on).  Two
copies of the compile commands would drift; rewriting the checks into make is a separate
TODO if ever wanted.  New logic (configure, `lib`, install) lives in the Makefile.

**Holding it.**
- `tools/check_layout.py` also reads the Makefile: every output under `bin/`, and an
  install path only under `$(DESTDIR)`.
- A new `tests/build/test_make.sh`, run in CI on Ubuntu and in Debian and Fedora (or
  Rocky) containers:
  - `./configure && make all && make lib`, then each built CLI's `--version`;
  - `make DESTDIR=$tmp install`, then a sign/verify round trip with the INSTALLED CLIs run
    from outside the checkout, so the rewritten launchers are what runs;
  - `make DESTDIR=$tmp uninstall` leaves `$tmp` empty;
  - with Go hidden from `PATH`, `make all` skips Go and says so, and `make go` fails naming
    it;
  - controls: `make c CC=false` fails; an install path left out of `uninstall` is caught.
- Docs: README's build section, CLAUDE.md's Build Commands, `llms.txt`.

**Version:** MINOR: a new build and install surface; no CLI, PEM or wire-format change.

Status: **OPEN**

### #483: The Makefile on macOS (plan)

Follows #482; plans the changes, does none of them yet.
- **Make:** macOS ships GNU make 3.81 (2006) and `bmake`-compatible BSD tools.  #482's
  POSIX-only rules must hold on 3.81; CI builds with the system make.
- **Toolchain:** `cc` is Apple clang.  Go, a JDK and Python come from Homebrew, under
  `/opt/homebrew` (Apple silicon) or `/usr/local` (Intel); configure looks there and uses
  `/usr/libexec/java_home` for the JDK.
- **Library:** `libherradura_ffi.dylib` (`bindings/ffi/build.sh` already switches on
  Darwin) with an `install_name` of `$(LIBDIR)/libherradura_ffi.X.dylib`, so a consumer
  finds it without `DYLD_LIBRARY_PATH`.
- **Targets that cannot run:** the i386 demos make Linux system calls, and macOS has run no
  32-bit code since 10.15.  The ARM demos need `qemu-arm` user mode, which macOS lacks.
  Both are off in configure, with the reason.  Arduino works through Homebrew's `avr-gcc`
  and `simavr`, if present.
- **Tests and tools:** `tests/cli` uses GNU `stat -c`, `sed -i` and `mktemp` forms that BSD
  tools reject.  List each script that needs a portable form, or GNU coreutils as a
  documented test dependency.  Decide which is less churn.
- **CI:** one `macos-latest` job: `./configure && make all lib check`, plus the install
  round trip from #482.

**Version:** MINOR, when done.

Status: **OPEN**

### #484: Windows, through a Linux VM only (plan)

Follows #482; plans the changes, does none of them yet.  **Scope:** building on Windows
happens only inside a Linux VM: WSL2 (Ubuntu or Debian), or any Linux guest.  There, #482's
`./configure && make` runs unchanged with Linux tools.  No native Windows toolchain
(MSVC, MSYS2, Cygwin) and no second build definition.  The VM may also produce Windows
executables, by cross-compiling with Linux tools:
- **Target:** `./configure --host=x86_64-w64-mingw32` (the GNU cross-compile convention) or
  `make windows` builds into `bin/windows/`, so the Linux outputs in `bin/` are untouched.
  configure probes for the cross tools as #482 probes for the native ones, and prints
  `apt-get install gcc-mingw-w64-x86-64` (Debian/Ubuntu) or the `dnf` name
  `mingw64-gcc`.
- **C:** `x86_64-w64-mingw32-gcc` builds `herradura_c.exe`, the suite and the tests.
  `herradura_cli.c` already has `_WIN32` branches; the work is finding what else fails to
  build.  The FFI library becomes `herradura_ffi.dll` plus its import library.
- **Go:** `GOOS=windows GOARCH=amd64` builds `herradura_go.exe`, with no extra tools.
- **Java:** the jar from #482 is the same file on Windows, plus a `herradura_java.cmd`
  launcher.
- **Python:** the sources, plus a `herradura_py.cmd` launcher that runs `py -3`.
- **Not built for Windows:** the i386 and ARM demos are Linux system-call programs, and
  Arduino firmware is the same file for either host.  The interactive shell is off on
  Windows: it already says "not available on this platform".
- **Shipping:** `make dist-windows` zips `bin/windows/` with the launchers, for copying to
  the Windows side.  `make install` inside the VM installs the Linux build, as on any Linux.
- **Testing in the VM:** where `wine` is present, the cross-built `.exe` CLIs run a
  sign/verify round trip with the native Linux CLIs, both ways.  Where it isn't, the test
  says n/a rather than passing.  CI: one Ubuntu job with mingw-w64 and wine.
- **Security, to settle before the Windows executables are called supported:** on Linux
  every CLI writes keys and secrets 0600 and refuses to write through a link (#395, #417).
  On NTFS, which a `.exe` writes to natively, there are ACLs instead of modes, and links
  and junctions behave differently.  The plan must say:
  - how each writer restricts a new file to its owner (an explicit ACL);
  - what "refuse a link" means for symlinks and junctions;
  - how the `--FLAG-file` and `.idx` rules (#396, #461) carry over.

  Until then, the `.exe` builds are marked experimental in README and in their own
  `--version`.

**Version:** MINOR, when done.

Status: **OPEN**

---

---
