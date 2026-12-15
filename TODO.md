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

The hashes are fixed by #450 (SecurityProofs-5.md §11.8.12): `H` is the shipped sampler
fed by `HFSCX-256-DS(0x13, m || i_be32)`, `L = HFSCX-256-DS(0x14, e0 || e1)`, and
`K = HFSCX-256-DS(0x15, x || c0 || c1)` with `x = m'` or `z`.  Accept only when the
decoder succeeds AND `H(m') = e'`.  Re-point `qcmdpc_fo_hash.py` §4 at the shipped code.  It is a wire-format break for every `hpke-stern-kem` and `hybrid-rnl-stern`
key exchange: the ciphertext grows by 32 bytes and the session key changes.  So the
version bump is MAJOR, with a `MIGRATING.md` entry.

All four ports, the PEM KATs and `KAT/operation_replay.json` move together.
`qcmdpc_chosen_error.py` §2 stops reproducing once this lands, on purpose.  It then
has to be rewritten to assert that a chosen `e` no longer yields a valid ciphertext,
and §11.8.11 and SECURITY.md's row have to be updated.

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

### #453: send HKEX-RNL's `m_blind` as a seed, not in full (low priority)

**Priority: low.**  A wire-size improvement with no security finding behind it; do it
only alongside another HKEX-RNL wire-format change, or when message size matters to a
deployment.

TODO #446's benchmark (`docs/BENCHMARKS.md`, "HKEX-RNL vs. ML-KEM") found that most of
HKEX-RNL's byte gap against ML-KEM is `m_blind`.  The initiator's PUBLIC KEY carries it in
full: 1024 coefficients at 4 bytes each, 4096 of its 6176 bytes.  ML-KEM sends a 32-byte
seed and expands its public matrix from it.  Doing the same here would cut the initiator's
message to about 2100 bytes (C at 2048, the seed, the nonce).  The total for an exchange
would drop from 8384 to about 4300 bytes, still above ML-KEM-1024's 3136.

What it involves:
- Sample `a_rand` from a 32-byte seed through an expander instead of `rnl_rand_poly`'s
  direct `/dev/urandom` reads, in all four ports.  The expander should be the suite's own
  HFSCX-256-DS in counter mode under a new domain tag, with rejection sampling to
  `[0, q)` as today.  Pin it in `KAT/sampler_replay.json`.
- `m_blind`'s uniformity then rests on that expander as well as the initiator's RNG
  (today only the RNG, TODO #89).  Write that down in SECURITY.md's HKEX-RNL row and
  SecurityProofs-4.md, without changing the rating unless the argument requires it.
- The PUBLIC KEY layout changes (`PEM_DER_ITEMS`, `PEM_DER_FIELD_CAPS`, the value rules,
  `KAT/pem/`, `CliTest/` fixtures), and HYBRID-RNL-STERN's public key with it.  The
  responder recomputes `m_blind` from the seed.
- This breaks every stored HKEX-RNL public key, so it is **MAJOR**, with a `MIGRATING.md`
  entry.
- Optionally bit-pack C (12 bits a coefficient, 1536 bytes instead of 2048) in the same
  break, which would bring the exchange to about 3300 bytes.

Status: **OPEN**

---
