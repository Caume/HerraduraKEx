# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

### #497: ZKP-NL: prove a relation that is hard to invert (security, design)

**Problem.**  TODO #493 showed the one-step relation `y = F_1(A, B)` falls to z3 in under a
second at every width, so every `hpks-zkp-nl` key can be forged.  The proof systems
(ZKBoo, ZKB++) are not at fault; the statement is.

**Decide first, then build.**
1. **Which relation.**  Candidates: `F_1^r` (v1) with `r` steps, the v2 or v3 round, or a
   relation the suite already rests a production-track claim on.  For each, run
   `zkp_nl_key_recovery.py`'s solver against it, and record the largest `r` it still
   inverts, as a solver bound, not a security level.  Pick `r` from an argument
   (SecurityProofs-4.md, -8.md), with the solver bound as a sanity check only.
2. **What it costs.**  AND gates scale with `r` (255 a step at n = 256), and the proof with
   them; ZKP-NL is already 920 KB at n = 256 and 219 rounds (§11.10.3).  If the cost is
   out of reach, the alternative is to keep one step and state that `nl-zkboo` demonstrates
   the proof system only, with no key security at all.
3. **Build** (if chosen): new keys and proofs in all four ports, KAT rows, MIGRATING.md;
   the gate's §3/§4 then expect the solver to FAIL on the new keys.

**Tests:** the gate inverted: the new relation's keys are not recovered in the budget, with
the one-step relation kept as its positive control.

**Version:** MAJOR if the relation changes (every key and proof); PATCH if only documented.

Status: **OPEN**

### #499: Mask Stern's shuffle, its PRNG and the key against power analysis (security, design)

**Problem.**  TODO #495 showed that one leaked permutation gives the Stern key.  TODO #498's
leakage model (SecurityProofs-7.md §11.13.2) showed that software noise in parallel with
the shuffle does not stop it: the swap index j and the NL-FSCX PRNG that produces it stay
exposed, and the long-term key e is averaged out of every signature.

**Decide first.**  Pick one, for C and the embedded targets (Arduino, ARM Thumb-2, i386):
1. **Masking:** Boolean shares through `nl_fscx_v1` (the PRNG), the Lemire map `j = (v ·
   range) >> 32`, the swap, and `stern_apply_perm`/the syndrome on `e` and `y`.  This is
   the principled fix.  It is costly: NL-FSCX's non-linear step needs a masked gadget, and
   the Lemire multiply needs an arithmetic-to-Boolean conversion.
   Polymorphic variants that each use a fresh random encoding of j are a form of this;
   variants that only change the instruction sequence are not (§11.13.2, item 5).
   **Masks defined by polymorphic code** (§11.13.2, item 6) are a candidate here: each
   variant XORs with its own constant, identical code otherwise, chosen at random.  They
   avoid a mask held as a data share, but rest on the constants and the code address never
   leaking, and they still need masked gadgets for the multiply and the PRNG.
2. **Hardware noise or a secure element** on the boards that need it: document it as a
   deployment requirement and change no code.
3. **Both**, with masking behind a build option.

**Prototype before the suite** (the project's rule for shipped-code changes):
- Build the masked shuffle in the scratchpad.
- Extend `sca_hiding_model.py` with a masked variant.  It must pass a first-order
  fixed-vs-random t-test that the unprotected copy fails, and its single-trace work must
  be stated.
- Measure cycles, code size and SRAM on AVR (under 2 KB of stack margin).
- Outputs must stay byte-identical: KATs, `KAT/operation_replay.json` and the four-language
  interop.  The masks come from a separate random stream, so the replayed streams are not
  consumed.
- Report, then wait for a go-ahead before editing `herradura.h` or the assembly.

**Version:** PATCH for the prototype and the model; MINOR if masking ships behind an option
with identical outputs.

Status: **OPEN**

### #500: Adopt grinding for Stern-F, HPKS-Ring and ZKBoo, or not (improvement, design)

**Background.**  TODO #496 showed, with a forger against the shipped verifier and in the
random-oracle model, that grinding w bits raises a forger's cost by 2^w, but only if the
counter goes into the hash the challenges are derived from (SecurityProofs-5.md §11.8.8,
`SecurityProofsCode/stern_grinding_model.py`).  On the reference host one HFSCX-256-DS
call is 14.8 µs in C, so w = 16 saves 12.3% of a signature (219 → 192 rounds) and makes
signing about 7.5x slower (0.97 s on 0.13 s); w = 8 saves 5.9% (206 rounds) for 3.8 ms.

**Decision needed:** adopt w = 8, w = 16, or neither.  Neither is a fine answer: the
saving is small and HFSCX-256 makes the work expensive.

**If adopted:**
1. The counter goes in the signature and into the challenge hash,
   g = HFSCX-256-DS(new tag, seed ‖ ctr), challenges derived from g; a new tag, not 0x31.
2. Every verifier checks the w zero bits before anything else; the round count in the PEM
   stays authoritative (TODO #236), and `--min-rounds` counts R · log2(3/2) + w.
3. All four ports, the long form, HPKS-Ring and ZKBoo/ZKB++; new KAT rows; a MAJOR version
   with a `MIGRATING.md` entry.
4. Tests: a counter without the w zero bits is refused, after an accept-control; a
   signature whose counter is outside the challenge hash is impossible by construction,
   and the gate's flawed-design control keeps that lesson.

Prototype first and measure in all four ports before editing shipped code.

**Version:** MAJOR if adopted; PATCH to record a decision not to.

Status: **OPEN**
