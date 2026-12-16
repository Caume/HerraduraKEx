# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

### #443: rename `fpe` to `twk --context`

`fpe` is still not format-preserving encryption in the SP 800-38G sense: there is no
radix and no domain, and it maps 32 bytes to 32 raw bytes (`MIGRATING.md` ~570,
`SecurityProofs-7.md` §11.24, `SECURITY.md`'s `fpe` row, "broken as named").  TODO #242
fixed its collision with `twk` and its subkey derivation, but scoped the naming out on
purpose.  The construction is the same 192-step permutation as `twk` under its own tag
(`0x20`; `0x22` for `--v3`), so only the name is wrong.

**Options compared.**  Each changes the CLI surface 2.0.0 froze, so each is MAJOR with a
`MIGRATING.md` entry.

1. **Rename (recommended).**  Keeps every stored ciphertext readable if the tags stay.
2. **Remove.**  This item used to say `twk` already covers the shape; that is only partly
   true.  `fpe` takes a context of any length and `twk` only `(sector, bidx)`, and their
   tags differ, so `twk` cannot decrypt `fpe` output.  Removal strands stored ciphertexts
   and loses the arbitrary-length tweak.
3. **Implement a real radix/length domain.**  FF1 is specified over AES, so one over this
   suite's primitives would be "FF1-style", not FF1, and small domains need their own
   analysis.  If it is ever wanted, file it separately under its own name.  Check the
   status of FF3-1 in NIST's current SP 800-38G revision first.

**Work for option 1.**

- `twk --context STR` in all four CLIs, byte-identical to today's `fpe --context STR`
  with and without `--v3`: the tags `0x20` / `0x22` and the derivation do not change.
  It is refused together with `--sector` or `--bidx`.
- `fpe` becomes a refused alias: non-zero exit, with the replacement command in the
  message.  An `fpe` call with no context maps to `twk --context ""`, since plain `twk`
  already means sector 0, block 0.
- Decide whether the library functions (`fpe_encrypt`, `FpeEncrypt`, `FpeTwk.java`) and
  the three 32-bit `fpe` demos are renamed in the same release.
- Pin ciphertexts made by the old `fpe`, v2 and v3, and require `twk --context` to
  reproduce and decrypt them in all four CLIs (`CliTest/test_fpe_twk.sh`,
  `CliTest/test_v3_family.sh`).  Keep the `fpe`/`twk` non-collision test from #242.
- Merge `SECURITY.md`'s FPE and FPE-V3 rows into the `twk` rows.  First confirm that
  `twk`'s STPRP argument carries over to an arbitrary-length context; the
  length-prefixed key makes `key || ctx` unambiguous, which is what it should need.
- The `MIGRATING.md` entry changes commands only: no data needs re-encrypting.
- Correct the `fpe` notes in `spec/generate_spec.py`, then regenerate.  They still say
  `fpe` is "the SAME FUNCTION as twk" for a 12-byte context, which v4.0.0 fixed.  This
  is wrong today, whichever option is taken.

Implementation waits for the maintainer's go-ahead.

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
needs a different message shape, so the evaluation should state its own sizes.  #453's
seed-expanded `m_blind` and 12-bit packing would apply here too.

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

Status: **OPEN**

---

### #456: a reused long-lived HKEX-RNL key is recovered from the reconciliation hint

Found while settling TODO #451's second prerequisite, and verified end-to-end:
`SecurityProofsCode/rnl_key_reuse.py` recovers **every coefficient** of a long-lived
HKEX-RNL private key in TWO handshakes, through the C, Go and Python CLIs on the real PEM
wire, at `n = 256` and at the deployed `n = 1024`, for `--algo hkex-rnl` and (in C) for
`--algo hybrid-rnl-stern`.  One handshake recovers exactly half.  The analysis is
SecurityProofs-5.md §11.8.13 item 2; the mechanism:

- the responder publishes `hint[i] = floor((8*K_poly[i] + q/4) / q) mod 4` for `n/2`
  coefficients of `K_poly = s_B * lift(C_A)`, and `C_A` is PEER-SUPPLIED;
- a `C_A` with one coefficient at `3p/8` — an odd eighth of `q`, so `+1` and `-1` land in
  buckets differing mod 4 — and ones elsewhere turns each hint value into a direct readout
  of one secret coefficient (`0 -> 0`, `3 -> +1`, `1 -> -1`), the fillers perturbing the
  product by a few hundred against a bucket width of `q/8 = 8192`;
- a second query moves the large coefficient to `x^(n/2)` and reads the rest through the
  negacyclic wrap;
- `rnl_validate_pub` and `rnl_validate_m_blind` both ACCEPT it: they bound non-sparseness
  and range, which this `C_A` clears.

**This is not a weakness in Ring-LWR and an ephemeral responder key is untouched.**  It is
a protocol fact about publishing a reconciliation signal computed with a long-lived secret
on attacker-chosen input, and the shipped usage is the vulnerable one: `genpkey --algo
hkex-rnl` writes a key FILE, `kex` consumes it with `--our`, and no document requires it to
be single-use.  SECURITY.md's HKEX-RNL row names the unauthenticated hint and `m_blind`'s
dependence on the initiator's RNG, and says nothing about key lifetime.

**This is a maintainer decision, and the rating hangs on it.**  TODO #451 left the HKEX-RNL
row's "Production-track (conjectured PQ-resistant)" rating untouched on purpose, because
the options are protocol changes rather than wording:

- **document ephemerality only** — state that an HKEX-RNL private key is single-use and
  that reuse is out of model.  Cheapest, and leaves a footgun the CLI does not prevent;
- **enforce it** — make the responder refuse a key it has already answered with, or drop
  long-lived RNL keys from `kex` entirely.  MAJOR: it removes a shipped usage;
- **narrow the hint** — publish only the `key_bits/2 = 128` coefficients reconciliation
  actually consumes instead of `n/2 = 512`.  Reduces the margin by 4x and is a wire-format
  change (MAJOR), but does NOT fix the attack: 128 coefficients per query still recover the
  key in eight.
- **screen `C_A` for structure** — strengthen `rnl_validate_pub` beyond non-sparseness and
  range.  Unproven: this `C_A` is easy to spot, but nothing bounds a stealthier one, and a
  guard that must distinguish honest from adversarial ring elements is the hard shape.

One thing is unresolved and should be settled before choosing, since it decides whether
the first option is tenable:

- whether an honest-looking UNIFORM `C_A` leaks recoverably over many sessions.  Each
  session hands the attacker `1024` bits about `s_B` at the deployed `n` against a secret
  of about `1536` bits of entropy, so the information is there; turning it into a recovery
  needs lattice/belief-propagation work nobody has done here.  If it does, ephemerality is
  not merely advisable but mandatory, and passive observation suffices.

SETTLED (v21.0.2):

- The second question — which callers reuse a key — is answered: ONLY `kex --our <key
  file>` does, in all four CLIs and therefore through the MCP server.  `hpake_login_demo`
  and the suite's `kex` demo both draw a fresh RNL keypair per call (`_rnl_keygen` on a
  freshly sampled `m_blind`), so the inline reconciliation users are ephemeral and
  untouched.  The exposure is exactly the long-lived key FILE.
- The failure rate was re-derived exactly, replacing TODO #451's Hoeffding bound (loose by
  17 orders of magnitude).  A read fails only if the filler sum `T` reaches `+-128`; `T` is
  exactly `CBD(n/4)`, giving **0 at `n = 256`**, `2^-258` at `n = 512`, `2^-101.7` at the
  deployed `n = 1024`.  `rnl_key_reuse.py` now computes it (`misread_probability`), attacks
  the deployed `n = 1024` under `--quick` (CI never did), and adds a §8 per-read model
  check with a stressed-filler case and a sign-dropped control.  Gate rate corrected to
  5.1e-28.  None of this changes the remediation decision, which stays open below.

Status: **OPEN**
