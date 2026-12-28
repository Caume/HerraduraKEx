# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #487: `pkey --encrypt`: put a passphrase on a key you already have, in all four CLIs

**The gap:** `genpkey --passphrase` is the only way to get a passphrase-encrypted
private key, and it makes a NEW key.  A key generated in the clear (or recovered with
`pkey --decrypt`) cannot be encrypted again by any CLI: `pkey` has only `--decrypt`, and
refuses `--passphrase` without it ("--passphrase is only meaningful with --decrypt").
`encfile` is no substitute: it writes a binary `.hkx`, which no subcommand loads as a
key, so using it means a `decfile` back to a cleartext key file on disk.

**Why it is small:** the envelope (TODO #166, #268) seals the cleartext PEM's exact bytes:
`genpkey --passphrase` builds the same PEM it would write without one, then wraps it
(`_encrypt_pem` in Python; the matching writers in C, Go and Java) as
`ENCRYPTED PRIVATE KEY`: PBKDF2-HFSCX256 over the passphrase, HSKE-NL-AEAD over the
PEM.  So `pkey --encrypt` on a cleartext key yields exactly what `genpkey --passphrase`
would have written for that key, up to the fresh salt and nonce every encryption draws,
and `pkey --decrypt` returns the input byte for byte.

**The change, identical in all four CLIs:**
1. `pkey --encrypt --in KEY.pem --out ENC.pem` with the passphrase read exactly as
   `genpkey` reads it: `--passphrase VALUE`, `--passphrase` alone (prompt, echo off,
   confirmed twice as `genpkey`'s is), or `--passphrase-file FILE|-`.  `--kdf-iterations N`
   as in `genpkey`, with the same default (20000, TODO #464) and the same floor.
2. Refusals, in the same words in every CLI:
   - `--encrypt` with `--decrypt`, `--pubout` or `--text`;
   - no passphrase given, or an empty one (as `genpkey` refuses it, TODO #376);
   - a PUBLIC KEY input (the #386 rule);
   - an input that is already `ENCRYPTED PRIVATE KEY` (no double wrapping);
   - an input that is not a private key PEM this CLI can parse, so a corrupt key is
     never sealed: parse it with the same decoder `pkey --pubout` uses first.
3. The output goes through the ONE writer (`hkx_fopen_out` / `writeOutFile` /
   `_open_out`), so it is written owner-only (0600) and through no link, like every key.
   `--out` naming the same file as `--in` is refused before anything is written (a NEW
   check: no writer has a same-file rule today; compare device and inode, as Go's
   `os.SameFile`, so a second path or hard link to the key is caught too), so a failed
   write can never destroy the only copy of the key.  The test covers both spellings.
4. The secret buffers (the passphrase, the cleartext PEM, the derived key) are wiped as
   `genpkey --passphrase` wipes them, where the language can (SECURITY.md).
5. GENERATED surfaces, never hand-edited: `spec/generate_spec.py`'s CLI tables (the
   `--help` synopses and the flag table, and the line at 1173 that lists the passphrase
   flags), then regenerate.  That also updates the shell's tables
   (`herradura_shell_table.h` etc.: `--encrypt` takes a secret, so `/history` and the
   echo mask it by the existing rule) and the MCP server's schema.  The MCP server must
   NOT expose `--encrypt` (it exposes no passphrase path); its allow-list says so.
6. Docs: `src/CLAUDE.md`, `llms.txt`'s CLI section, `docs/TUTORIAL.md` where it covers
   passphrases, SECURITY.md's key-storage paragraph.

**Tests** (`tests/cli/test_passphrase_envelope.sh` extended, or a new
`test_pkey_encrypt.sh` claimed by a native-* job):
- **Round trip, 4x4:** a cleartext key from each CLI, `pkey --encrypt` by each CLI,
  `pkey --decrypt` by each CLI: the result equals the original BYTES, for every
  `genpkey` algo tag.
- **Equivalence with genpkey:** an envelope from `pkey --encrypt` and one from
  `genpkey --passphrase` have the same structure (label, DER fields, iteration count), and
  the encrypted key is usable by `sign`/`dec` after decrypting, as genpkey's is.
- **Fresh randomness:** encrypting one key twice gives two different envelopes.
- **Every refusal in step 2 fires**, each after an accept-control on the same input.
- **Wrong passphrase** on the result is refused by `pkey --decrypt` in every CLI.
- **File mode:** the output is 0600, and `--out` through a symlink is refused.
- **KAT:** none new: the envelope is randomised; the existing pinned envelope in
  `KAT/pem/` already holds every reader to the format.

**Version:** MINOR (a new CLI flag, nothing existing changes).

Status: **OPEN**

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
