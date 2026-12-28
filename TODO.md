# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #486: Owner-only files and link refusal on Windows (the Windows builds' security)

#484 cross-builds Windows executables and marks them experimental, because two
file rules every CLI keeps on Linux do not hold on NTFS (SECURITY.md, "Windows
builds"):
- **owner-only:** every writer (`hkx_fopen_out` / `writeOutFile` / `_open_out`)
  creates a key or secret 0600 (#395).  On Windows the file takes the ACL its
  directory passes down;
- **no write through a link** as the last path component (#417): on Windows a
  symbolic link or a junction in its place is followed, and the strict readers of
  the one-time state (`.idx`, the threshold nonce; #419, #461) and of
  `--FLAG-file` check a regular file with a `stat` that follows it.

**The design, one rule in all four CLIs:**
1. **Creation:** a NEW file gets a protected DACL with one entry, full access for
   the current user's SID (SDDL `D:P(A;;FA;;;<user SID>)`), set at creation, so
   no other account can read it at any moment.  An existing file keeps its ACL,
   as an existing file keeps its mode on Linux.
2. **The last component:** opened with `FILE_FLAG_OPEN_REPARSE_POINT`; if the
   opened handle carries `FILE_ATTRIBUTE_REPARSE_POINT` (a symbolic link or a
   junction) it is refused with the Linux message ("is a symbolic link; refusing
   to write through it").  Parent components are followed, as on Linux.
3. **Readers:** judge the OPENED handle (`GetFileInformationByHandle`): a disk
   file (`GetFileType`), no directory, no reparse point, so nothing can be swapped
   between the check and the read.
4. **Typed secrets in C and Go:** an echo-off console prompt (`GetConsoleMode` /
   `SetConsoleMode` without `ENABLE_ECHO_INPUT`, restored on every exit), so
   `--passphrase` without a value works as it does on Linux.

**Per language, no third-party dependency:**
- **C:** the Win32 calls in a Windows-only part of the CLI (`herradura_codec.h`'s
  `_WIN32` branch, never the header-only library), linked against advapi32.
- **Go:** the standard library's `syscall` (`CreateFile`, `SECURITY_ATTRIBUTES`),
  with advapi32's `ConvertStringSecurityDescriptorToSecurityDescriptorW` through
  `syscall.NewLazyDLL`: not `golang.org/x/sys`.
- **Java:** `AclFileAttributeView` at creation, `LinkOption.NOFOLLOW_LINKS` (it
  already refuses a symbolic link; check that it refuses a junction).
- **Python:** `ctypes` to the same Win32 calls.

**Tests:** wine does not enforce ACLs, so these need a real Windows runner: a CI
job on `windows-latest` that RUNS the `.exe` files `make windows` cross-built on
Linux (the build stays Linux-only, as #484 decided), plus the Python and Java
CLIs.  It checks that `icacls` shows exactly one entry for the user on a new key;
that a symbolic link and a junction in an output's place are refused, with the
target untouched; and that a `.idx`, nonce or secret file behind a link is
refused.  Accept-controls first: a plain path writes and reads.

When this lands, drop "experimental" from the `--help` note, SECURITY.md and
README.

**Version:** PATCH (the CLIs' behaviour on an experimental platform).

Status: **OPEN**

---

---
