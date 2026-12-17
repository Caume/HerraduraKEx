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

Status: **OPEN**

---

### #455: evaluate a KEM built on HKEX-RNL's ring

HKEX-RNL is a two-round key exchange, not a KEM.  The suite already analyses its ring
(n = 1024, q = 65537, p = 4096; about 206 Core-SVP bits, SecurityProofs-4.md), and it
is rated production-track (conjectured PQ-resistant).  A KEM on the same ring, in the
style of Saber (a Module-LWR KEM that was a NIST round 3 finalist), would reuse that
analysis instead of adding a new problem family.

#446 measured the ring against ML-KEM: 3.3–7.5× slower and 2.7–5.3× the bytes.  A KEM
needs a different message shape, so the evaluation should state its own sizes.  A
seed-expanded public element and 12-bit packing of the rounded values would apply here
too; TODO #453 analysed both for HKEX-RNL's own wire and was cancelled without
shipping, so they are available as design input, not as existing machinery to reuse.

Answer in a short analysis before any code:

- **Construction.**  An LWR public-key encryption (public key `(seed, b = round(a·s))`,
  ciphertext `(round(a·s'), round(b·s') + encode(m))`) under an FO transform with
  implicit rejection.  Define the message encoding and the rounding moduli.
- **Failure rate.**  An LWR KEM's decryption-failure rate can be bounded analytically.
  Compute it for the chosen moduli; the FO proof needs it well below 2^-128.  Saber's
  analysis is the model.
- **Hardness.**  The KEM's public key is a single LWR sample like HKEX-RNL's, but the
  ciphertext adds a second one under a fresh secret.  Say whether the existing Core-SVP
  estimate still applies or must be redone.
- **Hashes.**  The FO transform needs `H`, `G` and `K`.  Bind them to HFSCX-256-DS
  under new tags, following #450 (SecurityProofs-5.md §11.8.12).
- **Relation to the hybrid.**  If HYBRID-RNL-STERN pairs this KEM with a code-based one,
  its two halves still rest on different problems.  Using it for both halves would not.
  Say how it affects #451.
- **Cost.**  New `--algo` tag in all four ports, PEM labels, KATs and spec rows.  A
  MINOR bump.

**This is a maintainer decision** once the analysis exists.

**The analysis exists as of v22.0.1** -- SecurityProofs-10.md §11.99, gated by
`SecurityProofsCode/rnl_kem_lwr.py`.  Every question above is answered; what is left is
the decision.  In brief:

- **Construction and moduli.** Saber's shape, one message bit per coefficient at scale
  (q+1)/2, with (p, T) = (1024, 8).
- **Failure rate.** Bounded below 2^-307 per ciphertext against the FO proof's 2^-128
  bar, by Chernoff over laws enumerated across all 65537 residues (an upper bound, which
  is the direction the proof needs).  p = 512 clears nothing at any T, so p = 1024 is the
  smallest power of two that works.  The finding behind it: HKEX-RNL needs p = 4096 for
  RECONCILIATION, not for the ring -- a KEM's error budget is q/4 rather than q/8.
- **Hardness.** The existing Core-SVP estimate transfers: beta is unchanged at m = 2n, so
  the ciphertext's second sample does not help the binding attack.  The lower modulus
  raises the estimate to ~241 classical / ~219 quantum bits.  It also inherits that
  estimate's caveats, being the same in-repo estimator.
- **Hashes.** Tags 0x16-0x19 are free for G, H, K and the expander.  An expander is
  REQUIRED here (FO re-encrypts, so s' must be a function of m), which is what #453's
  cancelled seed expansion would have been; `_HcredTape` already has the shape.
- **The hybrid.** Answered as a prohibition: this KEM must NOT become HYBRID-RNL-STERN's
  second half, because both halves would then rest on the same ring at the same q.  #451's
  resolution is untouched.
- **Sizes.** pk 1312 B, ct 1376 B bit-packed -- both under ML-KEM-1024's 1568.

So the decision is: build it as a new `--algo` (MINOR, four ports, PEM labels, KATs, spec
rows, plus the tagged expander), or record that the ring will not carry a KEM and close
this.  Nothing ships until that is made.

Status: **OPEN**
