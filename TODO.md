# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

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
