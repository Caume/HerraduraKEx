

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

**Resolution.**  C, Go and Java default to 20000 iterations (`PBKDF2_ITER_DEFAULT` /
`pbkdf2IterDefault`), about 1 s on the reference SBC.  Python keeps 1000 and warns on
stderr when it uses it, naming 20000.  SECURITY.md gains a "Passphrase-encrypted private
keys" section with both defaults, their cost to a guesser, and the advice to pass
`--kdf-iterations` explicitly.  The KAT envelopes already pin their count
(`ENC_ITERATIONS = 1000`) and are unchanged.  No `PARAMETERS` row: the default is a CLI
choice, not a suite parameter, and nothing in `spec/` read the old constant.
`CliTest/test_passphrase_envelope.sh` section 10 checks each CLI's default count from the
envelope's DER, the warning, and that all four read a 20000-count envelope; reverting
C's default or Python's warning fails it.

Status: **DONE v22.2.6** — C, Go and Java encrypt keys at 20000 PBKDF2 iterations by default; Python keeps 1000 with a warning; SECURITY.md documents both.
