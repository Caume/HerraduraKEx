# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

### #443: decide what `fpe` should be

`fpe` is still not format-preserving encryption in the SP 800-38G sense: there is no
radix and no domain, and it maps 32 bytes to 32 raw bytes (`MIGRATING.md` ~570,
`SecurityProofs-7.md` §11.24, `SECURITY.md`'s `fpe` row, "broken as named").  TODO #242
fixed its collision with `twk` and its subkey derivation, but scoped the naming out on
purpose.  The options:

1. Rename it to what it is (a tweakable block permutation), keeping `fpe` as a
   refused alias with a pointer.
2. Deprecate and remove it, since `twk` already covers the shape.
3. Implement a real FF1/FF3-1 domain (radix, length) over the suite's primitives.

Each changes the CLI surface 2.0.0 froze, so each is MAJOR with a `MIGRATING.md`
entry.  Needs the maintainer's choice before any code.

Status: **OPEN**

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

### #446: benchmark HKEX-RNL against Kyber

`docs/BENCHMARKS.md` ("HKEX-RNL vs. Kyber") says the comparison was never run because
liboqs was unavailable in the TODO #138 pass.  It is still not installed here
(`import oqs` fails).  Write `benchmarks/compare_hkex_rnl_kyber.py` on the pattern of
`compare_stern_f_dilithium.py`, reusing its `try_load_liboqs()`.  It must skip cleanly
with a stated reason when liboqs is absent, so CI can keep running it.  Record keygen,
encaps/decaps (or the RNL equivalents) and wire sizes for ML-KEM-512/768/1024 against
the deployed `RNLN = 1024` ring, on a host that has liboqs.  The figures are
host-specific: they go in `docs/BENCHMARKS.md`, not CI.

Status: **OPEN**

---

### #447: adopt BIKE's `e = H(m)` transform for HPKE-Stern-KEM

TODO #445 (SecurityProofs-5.md §11.8.11) found that HPKE-Stern-KEM is a deterministic
Niederreiter KEM in which the sender chooses the error.  BIKE's average-case DFR
therefore does not supply the worst-case correctness term the FO proof needs, and that
worst case is 1 for every key (`SecurityProofsCode/qcmdpc_chosen_error.py`).  No
IND-CCA2 proof covers what ships.

Adopt BIKE's transform:

- encapsulation draws a fresh `m`, derives `(e0, e1) = H(m)`, and sends
  `(e0 + e1·h_pub, m XOR L(e0, e1))`, with `K = K(m, c)`;
- decapsulation decodes `e'`, recovers `m' = c1 XOR L(e')`, and accepts only if
  `H(m') = e'`, falling back to the implicit-rejection key otherwise.

This needs `H`, `L` and `K` hashes with domain separation; picking them is #450's
question.  It is a wire-format break for every `hpke-stern-kem` and `hybrid-rnl-stern`
key exchange: the ciphertext grows by 32 bytes and the session key changes.  So the
version bump is MAJOR, with a `MIGRATING.md` entry.

All four ports, the PEM KATs and `KAT/operation_replay.json` move together.
`qcmdpc_chosen_error.py` §2 stops reproducing once this lands, on purpose.  It then
has to be rewritten to assert that a chosen `e` no longer yields a valid ciphertext,
and §11.8.11 and SECURITY.md's row have to be updated.

Status: **OPEN**

---

### #448: make the QC-MDPC BGF decoder fixed-iteration

TODO #330 measured that `qcmdpc_bgf_decode` leaks decode success against failure
through its iteration count: the early exit when `s = 0` is secret-dependent.  #330
deferred the fix, because running every decode to `QCMDPC_NB_ITER` changes the
decoder's trajectory, and with it the failure behaviour #285 and #250 measure.  #445
lists it as a promotion prerequisite.  Under #447's transform the leak still matters:
a failing ciphertext is still timed.

Remove the early exit, so every decode runs all 5 iterations, in all four ports.
Before and after the change:

- re-run `qcmdpc_dfr_weak_keys.py` §3 and §5 and `qcmdpc_bgf_variants.py` at the
  reachable substitute instance, and record any change in the waterfall;
- re-run `dudect_timing_audit.c` Batch 10, whose iteration-count axis should go flat.

Decoding output should be unchanged: once `s = 0`, no counter can reach a threshold of
at least 36.  Assert that across ports rather than assume it.  SECURITY.md's timing
paragraph moves only if the audit says so.

Status: **OPEN**

---

### #449: differential test of the shipped BGF decoder against BIKE's reference

#445 checked the shipped decoder against BIKE's BGF line by line, and it matches as an
algorithm:

- threshold `max(floor(0.0069722·|s| + 13.530), 36)`;
- `τ = 3` and `NbIter = 5`;
- the two masked passes in iteration 1 at threshold 37.

What it cannot see is a divergence on some inputs.  Test it against the analysed object
itself: run BIKE's reference decoder (the additional/reference implementation) and the
shipped decoder on identical `(h0, h1, s)` inputs, and compare `e'` bit for bit.  The
inputs must include the waterfall, at a reduced `r` as in `qcmdpc_dfr_weak_keys.py` §3,
so failure trajectories are compared, not only successes.  A decoder that agrees on
every success and diverges on some failures would invalidate the inherited DFR, and
success-only testing cannot show that.

The BIKE code is an analysis-only dependency.  Follow `SecurityProofsCode/CLAUDE.md`'s
rule: the gate fails if the reference is missing, since it is the whole gate.  CI
installs it, or the test is declared non-gating with a reason.  Watch the transposition
convention: BIKE indexes counters by columns of `H`, and the shipped decoder uses the
private supports.

Status: **OPEN**

---

### #450: the hash under HPKE-Stern-KEM's FO transform

Once #447 lands, `H` (the error sampler), `L` and `K` are used unkeyed, on inputs the
adversary chooses, and the FO proof models them as random oracles.  Today the sampler is
the counter-mode XOF
`block_i = nl_fscx_revolve_v1(ROL(seed XOR i, n/8), seed XOR i, n/4)`, which is NL-FSCX
v1 at `n/4 = 64` rounds.  TODO #347 found that round count insufficient for HSKE-NL-A1's
keystream and raised it to `3n/4`.  The KEM's key derivation uses HFSCX-256-DS, which
has been demo-only since TODO #346.

Decide what `H`, `L` and `K` are, and state the conjecture a rating would rest on, in
the form the production-track rows use (a named conjecture, cryptanalysis at the
criterion, no known attack).  Candidates:

- v1 at `3n/4` rounds, as for A1 after #347;
- an NL-FSCX v3 construction;
- HFSCX-256-DS, with the "no attacker-set chaining difference" argument HKEX-RNL's row
  uses, made afresh for an FO hash over attacker-chosen `m`.

Do this before #447 fixes the wire format.  If the sampler changes, the weak-key
screen's transfer argument (§11.8.9 check iii) needs repeating.

Status: **OPEN**

---

### #451: decide HYBRID-RNL-STERN's rating

#445 (§11.8.11) found that the hybrid need not follow the KEM.  Its session key is
`HFSCX-256-DS(0x05, K1 ‖ K2 ‖ transcript ‖ tag)`, and with a combiner that is a PRF in
either key, every HPKE-Stern-KEM finding reaches only `K2`:

- the sender-chosen-error mismatch;
- the GJS reaction search;
- the decode timing leak.

So the hybrid can be rated on its HKEX-RNL half, which is "Production-track
(conjectured PQ-resistant)".  SECURITY.md currently says "demo-only for the KEM half's
reasons", which is the conservative reading.

**This is a maintainer decision.**  The choice is between:

- keeping demo-only until #447–#450 land;
- re-rating it to match HKEX-RNL, with the row saying the KEM half contributes **no**
  claim.

Before a re-rating, two things need settling:

- write the combiner argument down: the secret `K1 ‖ K2` blocks come first, so no
  attacker-set chaining difference reaches HFSCX-256's semi-free-start characteristic;
- analyse the reuse of a long-lived RNL key across hybrid sessions, which no document
  covers yet (reconciliation-based RLWE has a signal-leakage literature on key reuse).

The reconciliation hint stays unauthenticated either way.  `spec/check_security_md.py`
holds the row and `spec/` together, so both move at once.

Status: **OPEN**

---
