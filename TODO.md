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

### #485: Move the four Node 20 action pins to their Node 24 releases

GitHub has deprecated Node.js 20 for actions and now forces Node 20 actions onto
Node 24, printing a warning on every job ("Node.js 20 is deprecated ... being forced to
run on Node.js 24").  Four pins still declare `runs.using: node20`; each has a release
that declares `node24`:

| Action | Pinned now | Node 24 release |
|---|---|---|
| `actions/checkout` (19 uses) | v4.4.0 | v7.0.1 (`3d3c42e5aac5ba805825da76410c181273ba90b1`) |
| `actions/setup-node` (1, the KaTeX job) | v4.4.0 | v7.2.0 (`8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce`) |
| `arduino/setup-arduino-cli` (1) | v2.0.0 | v2.1.0 (`b3cda96fddef6af6c56b4c5efb5c47e2357935db`) |
| `github/codeql-action/{init,analyze}` (codeql.yml) | v3.39.5 | v4.39.7 (`536ab0cf61cdc964bbc218ac93b5274e7c297b2c`) |

Read from each action's `action.yml` at those commits; re-read the latest releases
when doing this, and pin by SHA with the `# vX.Y.Z` comment `tools/check_action_pinning.py`
requires (one pin per action across both workflows).

**What the major versions change, for how this repo calls them** (from their release
notes):
- **checkout v5–v7:** Node 24 (needs runner v2.327.1+, which GitHub-hosted runners
  have); v6 keeps the persisted credential in a separate file; v7 refuses to check out a
  fork's PR under `pull_request_target`/`workflow_run`, neither of which this repo uses.
  No job passes checkout any input, so nothing else applies.
- **setup-node v5–v7:** Node 24; v5/v6 changed automatic caching, which only applies
  with a `cache:` input or a `packageManager` field, and this repo has neither.  The job
  passes only `node-version`.
- **setup-arduino-cli v2.1.0:** only the Node 24 runtime.
- **codeql-action v4:** the Node 24 runtime; `init`/`analyze` keep the inputs used here
  (`languages`, `build-mode`, `category`).

**Also consider:** the KaTeX job's `node-version: '20'` is the Node that runs
`validate_katex.js`, a separate question from the action's runtime.  Node 20 reached
end of life in April 2026; moving it to `'24'` is a one-line change, checked by running
`node SecurityProofsCode/validate_katex.js` under Node 24 locally first (this machine
has v24.24.0).

**Tests:** `tools/check_action_pinning.py` passes; a CI run on the PR shows every job
green with no Node 20 deprecation notice in any job's annotations; codeql.yml's matrix
still uploads results.

**Version:** PATCH (CI configuration only).

Status: **OPEN**

---

---
