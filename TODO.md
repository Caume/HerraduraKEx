# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #488: The Stern-F warning names the wrong width (bug)

Python, C and Go print one fixed sentence for every `hpks-stern` / `hpke-stern` key:
"WARNING: Stern-F at N=256 provides only ~24-38 bits of security (demo parameters); the
128-bit set is N=2304 (genpkey --level 128). Do not use for production."  Measured on
v25.4.1:

- `genpkey --algo hpks-stern --level 128` (N = 2304) prints it, and so does `sign` with
  that key: the CLI tells the user to pass the option they just passed.
- `genpkey --bits 32/64/128` prints it next to the width warning, naming N = 256 for a
  key that is weaker still.
- Java prints a different sentence ("warning: HPKS-Stern-F/HPKE-Stern-F are
  demo-strength illustrations ..."), where the CLIs keep their messages in the same words.

Sites: `src/python/herradura_cli.py` (`_STERN_DEMO_WARNING`, line 2202), `src/c/herradura_cli.c` (five `fprintf`s: genpkey, sign, verify and the ring
paths), `src/go/cli/herradura_cli.go` (four `Fprintln`s),
`src/java/herradurakex/HerraduraCli.java` (two `println`s).

**Fix.**  One message, worded the same in all four CLIs, built from the key's N:
- N < 2304: "Stern-F at N=<N> is a demonstration parameter set (... bits); the 128-bit
  set is N=2304 (genpkey --level 128)."  The bit estimate comes from the table the
  `--bits` width warning already uses, not a new constant.
- N = 2304: no "use --level 128"; a warning stays, because SECURITY.md keeps the
  implementations demo-only there (the weight-t sampler is not constant-time in any
  port, and the Python and Java permutations branch on secret bits).

Checks: no test matches the current text (`grep -rn "N=256 provides only" tests/` is
empty), so add one: `tests/cli/` asserts the N=2304 key's genpkey/sign stderr does not
say "--level 128" and the N=256 one does, in all four CLIs (accept-control: the warning
is printed at all).  No output byte, PEM or KAT changes; stderr only.  PATCH.

Status: **OPEN**

### #489: Stale statements in the docs

Found by a consistency pass after v25.4.1; `spec/check_docs_consistency.py` passes, so
none is caught today.

- `llms.txt:197-199` says GF and Stern keys run "at 256 only in Java, which refuses any
  other declared width".  False since TODO #384 (v16.0.0): Java generates and reads
  32/64/128-bit keys.
- `llms.txt:417` says "Python alone may prompt for it, twice, on a terminal" for
  `pake-register --password`.  Since TODO #467/#471 all four CLIs prompt twice
  (`prompt_secret` / `promptSecret` with confirm).
- "SecurityProofs-1.md through -7.md": there are ten parts.  In `SECURITY.md:266`,
  `docs/CRYPTOGRAPHY_BASICS.md:32` and `:371-372`, `docs/INTRODUCTION.md:17` and
  `:1425-1426`.  Add a check to `spec/check_docs_consistency.py` that a "-1 ... through
  -N" range names the last part `SecurityProofs.md` indexes, so it cannot drift again
  (show it FIRES on the old text).
- `SECURITY.md:270`: the "language implementation(s)" list omits Java.
- `README.md` "Known Limitations":
  - the closing pointer says MIGRATING.md covers versions "predating v1.9.36 — three
    breaking changes"; it has 68 sections.  Point at it without a count.
  - "No test is FAIL-by-design" and "Arduino/AVR CI is a required, blocking job" are
    history, not limitations ("This bullet used to say the opposite", "74 runs as of
    this review"), against the README policy.  Drop them, or keep one present-tense
    line each.
  - "The QC-MDPC BGF decoder and Ligero-lite IOP prototypes are research code, not wired
    into any CLI" reads as if `hpke-stern-kem`'s decoder were unused; it means the
    Python prototype scripts.  Name the scripts as the subject.

Optional, left as is unless decided otherwise: `SecurityProofs-7.md:421` "pending TODO
#126's production decoder" sits in a dated audit batch whose next batch records the fix.

Checks: `bash tools/check_fast.sh`.  No code changes.  PATCH.

Status: **OPEN**

### #490: Java verifies only the n256 set of the KKW vectors

`src/java/herradurakex/KatVerify.java:618-626` reads only `sets.n256` of
`KAT/hcred_kkw.json` and says "Java is compiled for n=256 only and cannot consume the
n32 set".  That stopped being true at TODO #384 (v16.0.0): `Hcred.java` is
width-generic (`rowsFor(n)`, `rowBitsFor(n)`, `wMaxFor(n)`).  Go's consumer
(`tests/kat/verify_kat_go.go:1301`) checks both `n256` and `n32`; C checks `n256` only,
from the pinned `hcred_kkw_vector.h`.

**Fix.**  Java verifies every set the file holds, with the same accept and tamper cases
Go runs per set, and the message goes.  A missing set stays a FAIL.  Then decide C:
extend `--emit-kkw-header` to an n32 vector if `herradura.h`'s KKW verifier runs at
n = 32, or record why it does not.  Run the new Java path with a tampered n32 field to
show the rejection fires.  Verify-side only: the pinned transcript does not change.
PATCH.

Status: **OPEN**

---

---
