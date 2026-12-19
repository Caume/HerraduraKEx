# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

### #444: adopt the odd step count for HSKE/HPKE, or record why not

`SecurityProofs-1.md` §1.3.2 (TODO #211) shows that at `n = 256` the deployed step
split `(i, r) = (64, 192)` leaks co-rank bits of the key map (Theorem 4.1, TODO #210),
while `(65, 191)` makes the map invertible: perfect secrecy for a one-time key, at the
same 256 total steps.  It was documented, not shipped, because the ciphertext PEM
records no step count: an old ciphertext would decrypt to silent garbage under a new
build.  `SecurityProofs-7.md` §11.22.2 adds that a different linear box removes the
co-rank factor, and says this "would need its own item, with wire-format and
`MIGRATING.md` analysis, before anything shipped".  It was never filed.

Decide:

- adopt `(65, 191)` behind a new format tag, keeping the old tag decryptable;
- or leave it, and record the decision in `SECURITY.md`'s HSKE/HPKE rows.

If adopted, it is MAJOR: all four ports, the assembly and Arduino targets' own step
counts, the KATs and a `MIGRATING.md` entry.  Ratings stay where they are unless the
maintainer decides otherwise.

Status: **OPEN**

---

### #454: evaluate HQC as a second code-based KEM

HPKE-Stern-KEM is demo-only for two reasons (SECURITY.md row, SecurityProofs-5.md
§11.8.11).  #447 fixes the first, the sender-chosen error.  The second stays: its 2^-128
decoding-failure rate is inherited from BIKE's simulations, while the suite runs its
own reimplementation of BIKE's decoder.

HQC is the code-based KEM NIST selected in March 2025 as the backup to ML-KEM.  Its
decoding-failure rate has an analytic upper bound rather than only a simulated one,
which would remove that second reason.  It is built from quasi-cyclic arithmetic over
GF(2) and a concatenated Reed–Muller / Reed–Solomon code.  At the 128-bit level the
public key is about 2.2 KB and the ciphertext about 4.4 KB, roughly 3× BIKE's
ciphertext.

Before deciding, answer in a short analysis (a new SecurityProofs section):

- **Which HQC.**  Pin the parameter set and the specification version: NIST's draft
  standard and the round 4 submission differ, and the suite should follow the standard.
- **The failure bound.**  Does HQC's bound hold for a reimplementation drawing from the
  suite's own randomness and hashes?  Which assumptions does it make about the error
  distribution, and does a sender-chosen error break them the way it does BIKE's
  (#445)?  HQC derives its randomness from `m` through its own FO transform; #450's
  tags `0x13`–`0x15` show how to bind that to HFSCX-256-DS, but HQC needs its own tags.
- **The hardness claim.**  Recompute the quasi-cyclic syndrome-decoding cost the way
  §11.8.9 did for BIKE, so the two KEMs are compared on the same model.
- **Constant time.**  Reed–Solomon decoding is the usual timing hazard.  Say what the C
  port must do and what the other three ports cannot promise, as #448 did.
- **Testing.**  Like #449, a bit-for-bit comparison against HQC's reference
  implementation, as an analysis-only dependency.
- **Cost.**  New `--algo` tag in all four ports, PEM labels, KATs and spec rows.  It is
  a MINOR bump as a second KEM, or MAJOR if it replaces `hpke-stern-kem`.

**This is a maintainer decision** once the analysis exists: add HQC, replace
HPKE-Stern-KEM with it, or keep BIKE only.  Do #447 first either way: its FO work
carries over.

**The analysis exists as of v22.1.1** -- SecurityProofs-10.md §11.100, gated by
`SecurityProofsCode/hqc_evaluation.py`.  In brief:

- **Which HQC.**  Specification v5.1 (2026-11-09), provisionally: FIPS 207 has no draft
  yet, and v5.0 and v5.1 each changed every KAT.
- **Failure bound.**  Analytic only GIVEN a model.  Under Model 1, HQC-1 is 2^-117.4,
  short of 2^-128.  Model 2 gives the published 2^-127.9, also just short.  v5.0 cleared
  the bar under Model 1, and v5.1 gave that up.  A sender-chosen error cannot reach the
  model, because the FO transform re-encrypts.
- **Hardness.**  2^129.8 against BIKE-128's 2^128.3, on §11.8.9's calibrated model.
- **Constant time.**  Table-free RS decoding, branch-free RM arg-max, masked samplers
  and masked selection in C; the other three ports cannot promise it.
- **Testing and hashes.**  A reference differential needs bit-for-bit HQC, which needs
  FIPS 202 (absent from every port).  The HFSCX-256-DS route (0x1A-0x1F free) can be
  checked only at the code layer.
- **Cost.**  MINOR to add, MAJOR to replace; about 3x HPKE-Stern-KEM's ciphertext.

What is left is the decision.

Status: **OPEN**

---
