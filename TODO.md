# HerraduraKEx — Open TODO Items

> **Completed, deprecated, and acknowledged items have moved to [`TODO_DONE.md`](TODO_DONE.md) (TODO #154).** This file holds only entries with `Status: **OPEN**`. Item numbers are global and preserved across both files — when an item here is completed, move its whole entry to the end of `TODO_DONE.md` and update its Status line, per CLAUDE.md's TODO policy.

---

## Open items

New items go here with `Status: **OPEN**`; see CLAUDE.md.

---

### #462: `threshold-respond` signs an unauthenticated challenge, without seeing the message

**Severity: High (signer authorizes nothing it can see).**  `threshold-respond` takes no
`--in`.  It reads `e` straight from the aggregate PEM, which the coordinator wrote, and
signs it.  It never recomputes `R = Π R_j` from the commitments it was given, checks
that its own `R_j = g^k_j` is among them, recomputes `e = HFSCX-256-DS(0x30, R ‖ msg)`,
or compares the aggregate's `C_agg` with the one its own `--commits` list gives (C reads
it into `C_agg_unused`).  So:
1. a co-signer cannot tell what it is signing, and a coordinator can get a valid group
   signature on any message, not the one the signers were shown;
2. the coordinator picks `e` freely, including values unrelated to any `R`.  That is the
   precondition for the concurrent-session ROS / Wagner forgery against two-round
   Schnorr multi-signatures whose commitments are sent in the clear
   (Drijvers et al. 2019; Benhamouda et al. 2021).  It is also what turns #461 into a
   key recovery under the coordinator's control even without honest re-runs.

**Fix (MAJOR: a new required flag on an existing subcommand; needs a `MIGRATING.md`
entry):**
- `threshold-respond` takes `--in` and `--digest` (same semantics as
  `threshold-aggregate`).  It recomputes `R` from `--commits`, `e` from `(R, msg)` and
  `C_agg` from the member keys.  It refuses unless all three equal the aggregate's
  fields AND `g^k_j` is its own commitment's `R_j`.  Each refusal is a distinct
  message, matching across all four CLIs.
- ROS: either move to a MuSig2-style two-nonce round, or add a hash-commitment round
  (`H(R_j)` before any `R_j` is revealed, as in three-round MuSig).  That is a separate
  protocol decision.  Until it is made, add a sentence to SECURITY.md's HPKS-T row
  saying concurrent sessions are not safe.

**Tests.**  All four CLIs: an honest flow still verifies (accept-control).  Each of
these must refuse: a forged `e`, a substituted message, an `R` missing the signer's
`R_j`, and an aggregate `C_agg` for another member list.  Each refusal is constructed,
not sampled.  Cross-language matrix: an aggregate written by each CLI is accepted by
every `respond`.  SPEC.md's HPKS-T section and `llms.txt`'s CLI section need updating.

Status: **OPEN**

### #463: MCP server — child CLI inherits the JSON-RPC stdin; `"-"` paths swallow later requests

`Mcp/herradura_mcp_server.py`'s `run_cli` calls `subprocess.run(...,
capture_output=True)` without setting `stdin`, so the CLI inherits the server's stdin:
the JSON-RPC stream itself.  The input-path arguments (`in`, `key`, `pubkey`, `our`,
`their`, `sig`) are passed through unchecked.  `"-"` means stdin to every CLI, so a tool
call with `in: "-"` makes the child read the agent's NEXT requests as its input, until
EOF or the 30 s timeout.

Reproduced (v22.2.3): `herradura_dgst {"in": "-"}` followed one second later by two
`ping`s.  The pings never got a response, and the dgst result was the digest of the two
ping lines.  With `enc` the swallowed requests, which may carry other tools' arguments
and paths, end up encrypted into the `--out` file.  With `dec` (`out: "-"`) they come back
in the tool response.  Each case breaks trust-model note 1 (the server acts only on what
a call supplies) and the transport itself.  Feeding everything at once does NOT
reproduce it, because Python's line iterator has already buffered the pipe; the test
must send with a delay.

**Fix (PATCH, no wire change):**
- `run_cli` passes `stdin=subprocess.DEVNULL`.
- `validate_arguments` refuses `"-"` (and any value starting with `-`) for every
  input-path argument, with a message naming it.  Output `"-"` stays allowed: it is
  the documented, tested way to return a digest (#287).

**Tests.**  `Mcp/test_server.py`: send `in: "-"`, then a delayed `ping`.  The ping must
get its response, and the tool call must be refused.  Show the control fires: with the
fix reverted, the ping goes unanswered.

Status: **OPEN**

### #464: passphrase-envelope PBKDF2 default is 1,000 iterations, and SECURITY.md does not say so

`genpkey --passphrase` writes `HERRADURA ENCRYPTED PRIVATE KEY` with
PBKDF2-HMAC-HFSCX-256 at `PBKDF2_ITER_DEMO = 1000` unless `--kdf-iterations` is given.
That is the same default in all four CLIs, chosen in #166/#268 because pure-Python
HFSCX-256 is slow.  SP 800-132 asks for far more.  Measured on this aarch64 SBC:
C ~23,000 iterations/s, Go ~19,000/s, Python ~600/s, so an attacker running the C code
tests about 23 passphrases per second per core.  An offline guesser with ordinary
hardware gets orders of magnitude more.  The choice is documented only in a C comment;
neither SECURITY.md nor the help text says the default is a demo value.

**Fix (PATCH: the count travels in the PEM, so every reader already honours any value
up to `PBKDF2_ITER_MAX`; no stored file changes):**
- Add a SECURITY.md row (or a line in an existing one) stating the default, its
  offline-guessing cost, and the `--kdf-iterations` floor recommended for real keys.
- Raise the default in the compiled CLIs (C, Go, Java) to a value that costs about 1 s
  on the reference SBC (~20,000).  Python can keep a lower default with a stderr warning
  when it is used.  Different defaults are interoperable because the count is in the
  envelope.
- Check `KAT/pem/enc_priv*.pem` and `generate_pem_kat.py` pass the iteration count
  explicitly, so a default change leaves the pinned bytes alone.  Add the count to
  `spec/`'s `PARAMETERS` if the per-CLI default becomes a parameter.

Status: **OPEN**

### #465: `kex --algo hkex-gf` defaults to `--kdf none` — the session key is the raw `g^ab`

`kex --algo hkex-gf` without `--kdf` writes the raw shared field element `g^ab` as the
SESSION KEY, and `enc`/`encfile` use that directly as a symmetric key.  A DH group
element is not a uniform key (it is never 0, it lives in a structured set), and nothing
binds it to the transcript.  HKEX-RNL is not affected: it always applies #89's
contributory KDF.  HKEX-GF is demo-only for its group size, so this is Low.  It is still
the kind of default that outlives a protocol's rating.

**Fix: decide, then record the decision.** Changing the default to `hfscx-256` is
**MAJOR**.  It changes what an existing `--algo` produces, and at n = 256 an old peer
and a new peer would derive DIFFERENT keys without any error, because the session-key
label carries n = 256 in both cases (#389).  Two options:
- make `--kdf` REQUIRED for `hkex-gf` (refuse its absence with a message naming
  `hfscx-256`).  A mismatch then fails loudly, never silently; needs a `MIGRATING.md`
  entry;
- or keep `none` and add the reason to SECURITY.md's HKEX-GF row.

Status: **OPEN**

---

