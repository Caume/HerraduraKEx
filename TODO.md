# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

### #442: `--kdf sp800227` runs in Python and Java only

TODO #165 added HKEX-RNL's opt-in SP 800-227 context-binding KDF (`kex --algo
hkex-rnl --kdf sp800227`) to the Python CLI, and Java has it too
(`HerraduraCli.java` ~3082).  C (`herradura_cli.c` ~2917) and Go (`herradura_cli.go`
~2387) refuse it by name.  `SecurityProofs-7.md` (~1086) lists the port as an open
follow-up.  Port it to C and Go, byte-identical with Python, and widen
`CliTest/test_rnl_sp800227_kdf.sh` into a four-CLI cross matrix (both parties on
different CLIs, plus a mismatched-`--kdf` control showing the keys differ).  Update
the generated `--help` tables via `spec/generate_spec.py`.  New surface in two CLIs:
MINOR.

Status: **OPEN**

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

### #445: review whether HPKE-Stern-KEM can be promoted

When TODO #276 moved HPKE-Stern-KEM to BIKE-128's parameters and decoder, it kept the
row demo-only.  The stated reason is that the DFR is not measurable at those
parameters, so the 2^-128 figure is inherited from BIKE's analysis.  What ships is a
reimplementation of BIKE's decoder over a suite-specific FSCX-based PRF, and its
equivalence to BIKE's decoder rests on tests, not proof.  `TODO_DONE.md` (#276's
entry) says "Promotion is a separate question and is not filed here."

Review it:

- what evidence would carry the inherited DFR claim over (a decoder-equivalence
  argument, or a PRF-indistinguishability assumption stated as a named conjecture
  like the other production-track rows);
- whether HYBRID-RNL-STERN follows.

Produce a recommendation only.  The rating moves only if the maintainer decides.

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
