# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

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
