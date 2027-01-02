"""Interactive shell for the Herradura Python CLI (TODO #467, #471).

`herradura shell`, `herradura -i`, or a bare `herradura` with stdin and stdout
both terminals.  The shell is a layer ON TOP of the one-shot CLI, never beside
it: every action is exactly one call of herradura.main(argv), the same function
a one-shot invocation runs, so files, formats, refusals and exit statuses are
the CLI's own.  The shell only decides WHICH argv to run:

  - a plain line is a subcommand, as on the command line;
  - the session context (/algo, /use) fills --algo and key flags the line left
    out, only where the generated key-label table (_KEY_SITES) accepts the key;
  - a required flag still missing is asked for (guided mode);
  - whenever the argv differs from what was typed, the equivalent one-shot
    command is printed, so the shell teaches the scriptable form.

TODO #471: the four CLIs' shells share one design.  Every string this shell
prints and every table it reads is the GENERATED region below, emitted from
SHELL_SPEC in spec/generate_spec.py into all four; the C, Go and Java shells
carry the same rows.  The line editor is the same small raw-mode editor as
theirs (termios), so keys, completion and history behave alike everywhere.

Secrets: the shell never asks for a secret itself -- a passphrase flag given
without a value is prompted for by the CLI (echo off, herradura._prompt_secret).
A line carrying a secret VALUE is kept out of history, the history file is
written 0600 through the CLI's one output writer (_open_out), and the echo
shows `--FLAG-file -` in place of a typed secret.  A typed secret reaches the
action as an in-memory argument; this shell starts no process.  Python strings
cannot be wiped, so a secret may stay in this process's memory until it ends
(SECURITY.md).

No third-party dependency: termios, from the standard library.
"""

import glob
import errno
import os
import re
import shlex
import shutil
import stat
import sys
import signal
import textwrap
import threading
import time
import traceback

try:
    import termios
except ImportError:                # Windows: no shell; the one-shot CLI is unaffected
    termios = None

# BEGIN GENERATED shell tables (spec/generate_spec.py, TODO #471) -- DO NOT EDIT.
MSG = {
    'banner_line': "Herradura v%s · %s · /help for commands",
    'banner_tail': "v%s · %s · /help for commands",
    'status': "  cwd %s · algo %s · key %s · pubkey %s",
    'prompt': "herradura %s› ",
    'prompt_ctx': "[%s] ",
    'echo': "  ↳ %s",
    'help_intro': "Type a subcommand as on the command line; a required flag left out is asked for.",
    'help_subcommands': "Subcommands",
    'help_shell': "Shell commands",
    'help_title': "%s — %s",
    'help_flags': "  flags: %s",
    'help_required': "  required: %s",
    'help_algos': "  --algo: %s",
    'help_unknown': "/help: no subcommand '%s'",
    'algo_show': "algo: %s",
    'algo_unknown': "/algo: unknown tag '%s'; tab completes the tags",
    'use_usage': "/use: give `key FILE`, `pubkey FILE`, or FILE '-' to clear",
    'use_missing': "/use: %s: no such file",
    'keys_none': "  no .pem / .pub / .key / .sig files here",
    'keys_not_pem': "(not a PEM)",
    'keys_mark_key': "  ← key",
    'keys_mark_pubkey': "  ← pubkey",
    'explain_usage': "/explain: give an --algo tag or a subcommand",
    'explain_none': "/explain: no protocol entry for '%s'",
    'explain_status': "  status: %s · quantum-resistant: %s",
    'explain_classical': " · classical: %s",
    'cd_error': "/cd: %s: no such directory",
    'slash_unknown': "%s: unknown command; /help lists them",
    'cancelled': "  cancelled; nothing ran",
    'guide_heading': "  %s",
    'guide_hint': " — %s",
    'guide_fits': " (fits: %s)",
    'guide_choice': "%3s) %s",
    'guide_algo_prompt': "  --algo (number or name, empty cancels): ",
    'guide_prompt': "  %s (empty cancels): ",
    'guide_bad_choice': "  '%s' is not one of the choices",
    'out_heading': "  --out — this writes a private key; give a file, or - to print it here",
    'out_prompt': "  --out (empty cancels): ",
    'confirm_prompt': "  Continue? [y/N] ",
    'confirm_nonce': "  threshold-respond consumes %s: it answers this one session and can never be used again.",
    'confirm_one_time': "  this uses one-time signing state for %s (%s.idx); a used leaf is never reused.",
    'confirm_overwrite': "  %s %s exists and will be overwritten.",
    'exit_status': "✗ exit %s",
    'elapsed': "✓ %ss",
    'interrupted': "interrupted",
    'parse_error': "cannot parse the line: %s",
    'already_in_shell': "already in the shell",
    'not_subcommand': "%s: not a subcommand; /help lists them",
    'needs_terminal': "shell: stdin and stdout must both be terminals; for scripts, run the subcommands directly",
    'unsupported': "shell: not available on this platform",
    'line_mode': "  /bin/stty is missing: plain line input (no Tab completion or history keys)",
    'history_link': "  %s is a symbolic link: history is kept for this session only",
    'secret_prompt': "%s %s: ",
    'secret_again': "%s %s (again): ",
    'secret_no_tty': "%s: %s was given without a value and stdin is not a terminal to prompt on; give %s-file FILE (- = stdin)",
    'secret_differ': "%s: the two %s entries differ",
    'secret_none': "%s: no %s entered",
    'secret_too_long': "%s: %s is longer than %s bytes",
    'secret_nul': "%s: %s holds a NUL byte",
    'secret_utf8': "%s: %s is not valid UTF-8",
    'secret_required': "%s: %s required (stdin is not a terminal to prompt on)",
}
LOGO_WIDTH = 45
SPINNER_DELAY_MS = 400
HISTORY_MAX = 1000
FITS_MAX = 6
HISTORY_FILE = '.herradura_history'
HISTORY_ENV = 'HERRADURA_HISTORY'
FRAMES = ('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏')
SECRET_FLAGS = ('--passphrase', '--password')
CONFIRM_SECRET = ('genpkey', 'pake-register')
PRIVATE_SLOTS = ('--key', '--our')
PUBLIC_SLOTS = ('--pubkey', '--their')
ONE_TIME_ALGOS = ('hpks-wots', 'hpks-xmss')
ARTIFACT_SUFFIXES = ('.pem', '.pub', '.key', '.sig')
PATH_FLAGS = ('--aggregate', '--commit', '--commit-out', '--commits', '--cred', '--eval', '--in', '--issuer', '--key', '--nonce', '--nonce-out', '--our', '--our-kem', '--out', '--partial', '--partials', '--passphrase-file', '--password-file', '--proof', '--pubkey', '--reseed', '--ring', '--seed', '--sig', '--state', '--their', '--their-kem')
LOGO_MARK = ('▄▀▀▀▄', '█   █', '▀   ▀')
GRADIENT = ('1E3A8A', '2563EB', '38BDF8')
GRADIENT_16 = ('34', '34', '34', '94', '94', '94', '36', '96', '96')
GRADIENT_256 = (18, 19, 20, 26, 27, 33, 32, 38, 39)
LOGO_LETTERS = (('█ █', '█▀▀', '█▀█', '█▀█', '▄▀█', '█▀▄', '█ █', '█▀█', '▄▀█'), ('█▀█', '██▄', '█▀▄', '█▀▄', '█▀█', '█▄▀', '█▄█', '█▀▄', '█▀█'))
ROLES = {'prompt': ('3B82F6', 33, '94'), 'heading': ('60A5FA', 75, '94'), 'hint': ('64748B', 67, '2'), 'ok': ('22D3EE', 51, '96'), 'warn': ('FBBF24', 214, '33'), 'error': ('F87171', 203, '31')}
SLASH = (('/help', "[subcommand]   commands, or one subcommand's flags"), ('/algo', '[tag | -]      set (or clear) the default --algo'), ('/use', 'key|pubkey FILE | -   set (or clear) the default key'), ('/keys', '               PEM files here, with their labels'), ('/explain', "TAG|SUBCOMMAND the algorithm's status and security notes"), ('/cd', 'DIR            change directory'), ('/history', '               recent lines'), ('/clear', '               clear the screen'), ('/exit', '               leave the shell (also /quit, Ctrl-D)'))
# subcommand -> (help, flags, value-taking flags, ((required, hint), ...), --algo tags)
CMDS = {
    'cred-issue': ('HCRED: issue a credential (Stern-F sig over user public key) (TODO #128 Batch 5)', ('--in', '--our', '--out', '--rounds'), ('--in', '--our', '--out', '--rounds'), (('--our', 'Issuer hpks-stern PRIVATE KEY PEM'), ('--in', 'User HCRED PUBLIC KEY (or PRIVATE KEY) PEM')), ()),
    'cred-prove': ('HCRED: generate a presentation proof (ZKBoo MPCitH) (TODO #128 Batch 5)', ('--in', '--msg', '--out', '--rounds'), ('--in', '--msg', '--out', '--rounds'), (('--in', 'User HCRED PRIVATE KEY PEM'),), ()),
    'cred-verify': ('HCRED: verify a presentation proof (and optional credential) (TODO #128 Batch 5)', ('--cred', '--issuer', '--min-rounds', '--msg', '--proof', '--pubkey'), ('--cred', '--issuer', '--min-rounds', '--msg', '--proof', '--pubkey'), (('--proof', 'HCRED PROOF PEM'), ('--pubkey', 'User HCRED PUBLIC KEY (or PRIVATE KEY) PEM')), ()),
    'dec': ('Decrypt', ('--ad', '--algo', '--in', '--key', '--out'), ('--ad', '--algo', '--in', '--key', '--out'), (('--algo', ''), ('--in', ''), ('--out', '')), ('hske', 'hske-otp', 'hske-nla1', 'hske-nla2', 'hske-nla3', 'hske-duplex', 'hske-duplex3', 'hpke', 'hpke-nl', 'hpke-nl3', 'hpke-stern-kem', 'hpke-rnl-kem')),
    'decfile': ('Decrypt and authenticate a .hkx file', ('--algo', '--in', '--key', '--out'), ('--algo', '--in', '--key', '--out'), (('--key', 'Session key PEM (from kex) or hex key file'), ('--in', 'Encrypted .hkx file'), ('--out', 'Output plaintext file')), ('hske-nla1',)),
    'dgst': ('Compute a digest (default: HFSCX-256, hex to stdout)', ('--algo', '--in', '--out'), ('--algo', '--in', '--out'), (('--in', 'Input file (use - for stdin)'),), ('hfscx-256', 'hfscx-256-ds')),
    'enc': ('Encrypt', ('--ad', '--aead', '--algo', '--in', '--key', '--out', '--pubkey'), ('--ad', '--algo', '--in', '--key', '--out', '--pubkey'), (('--algo', ''), ('--in', ''), ('--out', '')), ('hske', 'hske-otp', 'hske-nla1', 'hske-nla2', 'hske-nla3', 'hske-duplex', 'hske-duplex3', 'hpke', 'hpke-nl', 'hpke-nl3', 'hpke-stern-kem', 'hpke-rnl-kem')),
    'encfile': ('Encrypt a file of any size (AEAD, binary .hkx output)', ('--algo', '--in', '--key', '--out'), ('--algo', '--in', '--key', '--out'), (('--key', 'Session key PEM (from kex) or hex key file'), ('--in', 'Plaintext file to encrypt'), ('--out', 'Output .hkx file')), ('hske-nla1',)),
    'genpkey': ('Generate a private key', ('--algo', '--bits', '--kdf-iterations', '--level', '--out', '--passphrase', '--passphrase-file', '--xmss-height'), ('--algo', '--bits', '--kdf-iterations', '--level', '--out', '--passphrase', '--passphrase-file', '--xmss-height'), (('--algo', ''),), ('hcred', 'hkex-gf', 'hkex-rnl', 'hpke', 'hpke-nl', 'hpke-nl3', 'hpke-rnl-kem', 'hpke-stern', 'hpke-stern-kem', 'hpks', 'hpks-nl', 'hpks-stern', 'hpks-wots', 'hpks-xmss', 'hpks-zkp-nl', 'oprf')),
    'kex': ('Key exchange', ('--algo', '--kdf', '--our', '--our-kem', '--out', '--their', '--their-kem'), ('--algo', '--kdf', '--our', '--our-kem', '--out', '--their', '--their-kem'), (('--algo', ''), ('--their', ''), ('--out', '')), ('hkex-gf', 'hkex-rnl', 'hybrid-rnl-stern')),
    'oprf-blind': ('OPRF client step 1: hash input and blind (TODO #80)', ('--bits', '--in', '--out'), ('--bits', '--in', '--out'), (('--in', 'Input bytes to blind (file or - for stdin)'),), ()),
    'oprf-eval': ('OPRF server step: evaluate blinded input with OPRF key (TODO #80)', ('--in', '--key', '--out'), ('--in', '--key', '--out'), (('--key', 'OPRF PRIVATE KEY PEM (server key)'), ('--in', 'OPRF CLIENT STATE PEM (from oprf-blind)')), ()),
    'oprf-unblind': ('OPRF client step 2: unblind server response to get PRF output (TODO #80)', ('--eval', '--out', '--state'), ('--eval', '--out', '--state'), (('--state', 'OPRF CLIENT STATE PEM (from oprf-blind)'), ('--eval', 'OPRF EVALUATION PEM (from oprf-eval)')), ()),
    'pake-demo': ('aPAKE: run full register+login demo (both sides) (TODO #80 Batch 4)', ('--key', '--password', '--password-file', '--username'), ('--key', '--password', '--password-file', '--username'), (('--key', 'OPRF PRIVATE KEY PEM'),), ()),
    'pake-register': ('aPAKE: register user and output server record PEM (TODO #80 Batch 4)', ('--key', '--out', '--password', '--password-file', '--username'), ('--key', '--out', '--password', '--password-file', '--username'), (('--key', 'OPRF PRIVATE KEY PEM (server OPRF key)'),), ()),
    'pkey': ('Display or extract a key', ('--decrypt', '--encrypt', '--in', '--kdf-iterations', '--out', '--passphrase', '--passphrase-file', '--pubout', '--text'), ('--in', '--kdf-iterations', '--out', '--passphrase', '--passphrase-file'), (('--in', ''),), ()),
    'rand': ('Generate deterministic bytes from an HDRBG seed/state', ('--bytes', '--hex', '--out', '--personalization', '--reseed', '--seed', '--state'), ('--bytes', '--out', '--personalization', '--reseed', '--seed', '--state'), (), ()),
    'sign': ('Sign a message or generate a ZKP', ('--algo', '--digest', '--in', '--key', '--out', '--ring', '--rounds'), ('--algo', '--digest', '--in', '--key', '--out', '--ring', '--rounds'), (('--algo', ''), ('--key', ''), ('--in', ''), ('--out', '')), ('hpks', 'hpks-nl', 'hpks-stern', 'rnl-sigma', 'nl-zkboo', 'nl-zkbpp', 'hpks-xmss', 'hpks-wots', 'hpks-ring')),
    'threshold-aggregate': ('HPKS-T phase 2 (coordinator): build aggregate PEM from commitments', ('--commit', '--commits', '--digest', '--in', '--out'), ('--commit', '--commits', '--digest', '--in', '--out'), (('--in', 'Message file to sign'), ('--out', 'Output aggregate PEM (broadcast to all signers)')), ()),
    'threshold-combine': ('HPKS-T phase 4 (coordinator): combine partial sigs into final sig', ('--aggregate', '--out', '--partial', '--partials'), ('--aggregate', '--out', '--partial', '--partials'), (('--aggregate', 'Aggregate PEM from threshold-aggregate'), ('--out', 'Output HPKST SIGNATURE PEM')), ()),
    'threshold-commit': ('HPKS-T phase 1: generate nonce and commitment PEMs', ('--commit-out', '--key', '--nonce-out'), ('--commit-out', '--key', '--nonce-out'), (('--key', 'hpks or hpks-nl private key PEM'), ('--commit-out', 'Output commitment PEM (share with coordinator)'), ('--nonce-out', 'Output nonce PEM (keep secret')), ()),
    'threshold-respond': ('HPKS-T phase 3: produce partial signature PEM', ('--aggregate', '--commit', '--commits', '--digest', '--in', '--key', '--nonce', '--out'), ('--aggregate', '--commit', '--commits', '--digest', '--in', '--key', '--nonce', '--out'), (('--key', 'hpks or hpks-nl private key PEM'), ('--aggregate', 'Aggregate PEM from coordinator'), ('--nonce', 'Nonce PEM from threshold-commit'), ('--out', 'Output partial signature PEM'), ('--in', 'The message being signed: respond recomputes e = H(R, message) and re...')), ()),
    'twk': ('Tweakable wide-block encrypt/decrypt a 256-bit block (78.B)', ('--bidx', '--context', '--decrypt', '--encrypt', '--in', '--key', '--out', '--sector', '--v3'), ('--bidx', '--context', '--in', '--key', '--out', '--sector'), (('--key', '256-bit session key: a SESSION KEY PEM or a 0x hex file'), ('--in', 'Input file (exactly 32 bytes)')), ()),
    'verify': ('Verify a signature or ZKP proof', ('--algo', '--digest', '--in', '--min-rounds', '--pubkey', '--ring', '--sig'), ('--algo', '--digest', '--in', '--min-rounds', '--pubkey', '--ring', '--sig'), (('--algo', ''), ('--in', ''), ('--sig', '')), ('hpks', 'hpks-nl', 'hpks-stern', 'rnl-sigma', 'nl-zkboo', 'nl-zkbpp', 'hpks-xmss', 'hpks-wots', 'hpks-ring', 'hpks-t')),
}
# (id, name, algo tag, subcommands, status, quantum-resistant, classical bits, notes)
PROTOCOLS = (
    ('apake', 'aPAKE (asymmetric password-authenticated key exchange)', '', 'pake-demo pake-register', 'pedagogical', 'False', '~36.5 (n=256), inherited from the OPRF', "Asymmetric PAKE: the server record stores F(oprf_key, password) so that a stolen database cannot be attacked offline. That property is exactly what the oprf row breaks -- oprf_key is recoverable in ~2^36.5 group operations from one observed transcript, so a compromised database IS offline-guessable at the deployed n, which voids the construction's entire purpose. Independently, the shipped ZKBoo parameters are demo-grade (_HPAKE_ZKP_N = 32, _HPAKE_ROUNDS = 16, soundness error ~0.15%; production needs 219 rounds). Reached through the pake-register/pake-demo subcommands rather than an --algo tag, which is why it had no entry here at all before TODO #238."),
    ('fpe', 'fpe', '', '', 'production', 'conjectured', '', "The arbitrary-length CONTEXT tweak, reached as `twk --context STR` rather than an --algo tag; it was its own `fpe` subcommand until TODO #443 (v22.0.0) renamed it and left `fpe` refused by name in all four CLIs. The construction and its tag (0x20) did not change, so `twk --context` reproduces and decrypts every ciphertext `fpe` wrote. BROKEN AS NAMED is what the old name claimed: this is not format-preserving encryption in the SP 800-38G (FF1/FF3-1) sense. It has no radix, no length and no domain -- it maps exactly 32 bytes to 32 bytes (any other length is refused since v16.0.0, TODO #377) and returns raw binary, so a 16-digit card number comes back as 32 bytes of binary; that is why the rename was the fix rather than a radix. It is NOT the same function as the (sector, bidx) tweak at any context length: TODO #242 (v4.0.0) separated them with tag 0x20 against twk's 0x21 and length-encoded the key/tweak boundary, so `twk --sector/--bidx --decrypt` does not undo `twk --context --encrypt` -- which is why the two tweak forms are refused together on one command line. (Before v4.0.0 both derived their subkey as the unseparated HFSCX-256(key || tweak) and a 12-byte context DID collide; that is history, not behaviour.) As a construction it is HSKE-NL-A2's nl_fscx_revolve_v2. Do not use where the output format must survive. v4.0.0 also rejection-samples the derived subkey away from the degenerate affine class, and runs it at R_VALUE=192 rather than I_VALUE=64. Implementing a real FF1/FF3-1 domain is still open and belongs under its own name (TODO #443 option 3). Wire-format breaking in v4.0.0 -- every earlier fpe ciphertext is undecryptable, silently, since the output is an unauthenticated permutation; see MIGRATING.md section 8. The v22.0.0 rename breaks no ciphertext: only the command name."),
    ('fpe-v3', 'FPE-V3 (`twk --context --v3`, NL-FSCX v3 block permutation)', '', '', 'production', 'conjectured', '', "Reached as `twk --context STR --v3` (as `fpe --v3` until TODO #443 renamed it in v22.0.0; the tag 0x22 and the construction did not change), a flag on an existing subcommand rather than a new subcommand or an --algo tag (TODO #255 recorded the choice explicitly: fpe and twk are already filed by cli_binding rather than by tag, the flag keeps every other option identical between the two variants, and a new subcommand would have doubled a surface that TODO #241 found confusing enough already). STILL BROKEN AS NAMED, and the v3 round does not touch that: it is still not format-preserving encryption in the SP 800-38G sense -- no radix, no length, no domain, 32 bytes in and 32 raw bytes out. The v3 variant does inherit TODO #242's fixes (domain separation, length-encoded key/tweak boundary) with its own tag 0x22, so it is separated from twk --v3 (0x23) and from both v2 variants; the same (key, ctx) never yields the same subkey across the four. Its subkey derivation is a single hash with NO rejection loop, unlike v2's: a loop would reject ~2^-129 of subkeys for a degeneracy v3 does not have, while implying the rest had been screened for one that it does. The NL-FSCX v3 round is the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). It is ADDED alongside v2, not a replacement: no stored artifact changes and the v2 tag keeps working. Its margin is wider than v2's and for the first time in this family it rests in part on a PROOF -- chi gives the round an unconditional per-round DIFFERENTIAL floor of 4 - log2(5) = 1.6781 bits, a bound on the round's own DDT entry, which clears v3's own bar of 1.6 (256 bits over 160 rounds) at every width, so v3 has a proven differential trail bound at n = 256 (at 1.05x) where v2 provably has none (its linear-then-add-constant round hands every key a probability-1 one-round differential). The 1-bit LINEAR floor is layer-wise only: the round's own proven linear floor is 0.1926 bits, below the 0.8 bar (TODO #342, SecurityProofs-10.md 11.52). There is deliberately NO key check: both v2 weak classes dissolve under chi and there is no chi-specific class to screen, proven exhaustively rather than sampled (SecurityProofs-8.md 11.34.4). IT ARRIVES DEMO-ONLY ANYWAY, and that is the point of the rating: v3 still has no PRP/SPRP reduction, and no LINEAR trail bound at realistic width -- its exact asymptotic linear slope clears 0.8 for every key at n = 10 (least 1.47x) and every sampled key at n = 14 and 17 (TODO #257 item 3), but those are small widths, not a bound; the margin has a proven ceiling, since the LSB row receives no carry and its cycles cost the same at every width, capping the worst key's linear slope at 1.415, at most 1.77x the bar at n = 256 (SecurityProofs-10.md §11.53) -- and differential hulls are not covered. A wider margin is not a promotion."),
    ('hcred', 'HCRED (hybrid credential)', 'hcred', '', 'research', 'conjectured', '', 'Hybrid Ring-LWR + Stern-F credential over a unified ZKBoo-(2,3) MPC-in-the-head circuit. All four CLIs dispatch cred-issue/cred-prove/cred-verify -- the "Python and C CLI only, not in Go" note this row used to carry was stale, and nothing checked it (TODO #238).'),
    ('hdrbg', 'hdrbg', '', 'rand', 'demo-only', 'conjectured', '', "Fast-key-erasure deterministic bit generator over HFSCX-256 and NL-FSCX v1 (TODO #96), reached through the `rand` subcommand rather than an --algo tag. NOT an SP 800-90A DRBG and does not claim to be: no health tests, no prediction-resistance request path, no entropy-source assessment, and no reseed counter beyond the output-block bound -- absent by design, not broken. DRBG_MAX_BLOCKS = 2^20 is derived rather than arbitrary: it holds the state-walk collision probability at 2^-179.8 against a 2^-128 requirement (nl_fscx_v1_ratchet_collision.py section 5). Effective state entropy is ~2^218.8 rather than 2^256, because the non-bijective walk's image contracts. Sound as a deterministic expander for seed material that is already full-entropy, under the block bound; not a drop-in RNG. Backtracking resistance is best-effort in Python (immutable ints cannot be erased); the C port erases. Classified in TODO #241."),
    ('hfscx-256', 'HFSCX-256 (Merkle-Damgard hash)', 'hfscx-256', '', 'production', 'conjectured', '256-bit digest; 128-bit collision resistance in the ideal-random-function model; >= 336-bit differential trail floor on the 192-round Matyas-Meyer-Oseas compression function (TODO #347, #351)', "COMPRESSION MOVED TO MATYAS-MEYER-OSEAS by TODO #351 (v11.0.0): v10.0.0-v10.0.4's Davies-Meyer step let a message block choose v1's B, and for B in {0, 2^255} the round is affine-nilpotent, so at 192 rounds a zero block was the identity and H(b || 0^32) = H(0^32 || b) for every 32-byte b. The chaining value is now B; the new DeltaB = 0 shape costs >= 336 bits in the trail-weight model (SecurityProofsCode/hfscx_mmo_compression.py, SecurityProofs-10.md 11.75). RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). Earlier: DEMOTED to demo-only by TODO #346 (v9.5.67): NL-FSCX v1 has a key- and width-independent iterative differential (beta = 2^254 + 1, alpha = 2^255 + 2^254 + 1) holding with probability exactly 1/4 per round, so the compression function has a semi-free-start collision characteristic (Delta h = alpha, Delta m = beta) at 2^-128 over its 64 rounds -- exactly the birthday bound, zero margin, and a ceiling since other paths only add probability. It is not a collision of the hash, which needs Delta h = 0 (no entry into or exit from the core of weight <= 22 within 3 rounds was found). 256-bit Merkle-Damgard hash on NL-FSCX v1 with Davies-Meyer feed-forward, re-derived in the ideal-random-function model under TODO #215. The generic Merkle-Damgard weaknesses apply and are not defects of this construction: Joux multicollisions and Kelsey-Schneier expandable-message second preimages both work against it as against any MD hash without a wide pipe. The compression function's own differential profile rests on the NL-FSCX v1 PRF conjecture, so treat the classification as conditional on that."),
    ('hfscx-256-ds', 'HFSCX-256-DS (domain-separated variant)', 'hfscx-256-ds', '', 'production', 'conjectured', '', 'hfscx-256 with an explicit domain-separation parameter; same construction, same caveats, distinct digests per tag. Demoted with hfscx-256 by TODO #346, restored with it by TODO #347 (v10.0.0).'),
    ('hkex-gf', 'HKEX-GF (Diffie-Hellman over GF(2^n)*)', 'hkex-gf', '', 'pedagogical', 'False', '~36.5 (n=256)', 'GF(2^n)* Diffie-Hellman. The binding classical attack is Pohlig-Hellman: the group order 2^256-1 has a 73-bit largest prime factor, so a discrete log costs about 2^36.5 group operations in constant memory (TODO #212, SecurityProofs-3.md 9.2.4) -- days on a single core, not the ~80-90 bits the function field sieve would suggest. NIST SP 800-57 Rev.5 (2020) and ENISA (2022) also deprecate GF(2^n)* groups for new designs; not suitable for production use at any deployed n.'),
    ('hkex-rnl', 'HKEX-RNL (Ring-LWR key exchange)', 'hkex-rnl', '', 'production', 'conjectured', '~206 Core-SVP at n=1024/p=4096 (~187 quantum); the pre-v2.7.19 n=256 ring was worth only ~32/~29', "Ring-LWR key exchange at ring dimension 1024 (TODO #223). Keys generated before v2.7.19 used n=256 and are insecure — regenerate them, see MIGRATING.md section 4. The ring dimension is separate from the derived session key width, which stays 256 bits. Protocol caveats unrelated to the parameters still apply: the reconciliation hint is unauthenticated, and m_blind's uniformity rests on the initiator's RNG (TODO #89)."),
    ('hpke', 'HPKE (El Gamal encryption over GF(2^n)*)', 'hpke', '', 'pedagogical', 'False', '~36.5 (n=256)', 'El Gamal encryption over GF(2^n)*; same group-choice caveat as hkex-gf, and the same ~2^36.5 Pohlig-Hellman recovery of the decryption key. Independently, the FSCX encryption layer leaks 126 of 256 linear functionals of the plaintext from the ciphertext alone (TODO #210, SecurityProofs-1.md 1.3.1).'),
    ('hpke-nl', 'HPKE-NL (NL-FSCX-hardened El Gamal, classical only)', 'hpke-nl', '', 'pedagogical', 'False', '~36.5 (n=256)', 'NL-FSCX-hardened El Gamal over the same GF(2^n)* group as hpke, with the same ~2^36.5 Pohlig-Hellman recovery of the decryption key. Same `deprecated` -> `pedagogical` correction as hpks-nl (TODO #238).'),
    ('hpke-nl3', 'HPKE-NL3 (NL-FSCX v3-hardened El Gamal, classical only)', 'hpke-nl3', '', 'pedagogical', 'False', '~36.5 (n=256)', "hpke-nl's shape over the v3 round, with its own PEM labels. PEDAGOGICAL FOR THE SAME REASON hpke-nl IS, AND THE v3 ROUND DOES NOT HELP: the break is Pohlig-Hellman against the GF(2^n)* group, which recovers the decryption key in ~2^36.5 work without touching the symmetric layer at all. Hardening that layer changes nothing. Shipped for parity with the rest of the v3 family and to keep the cross-language matrix symmetric, not because it is usable. The NL-FSCX v3 round is the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). It is ADDED alongside v2, not a replacement: no stored artifact changes and the v2 tag keeps working. Its margin is wider than v2's and for the first time in this family it rests in part on a PROOF -- chi gives the round an unconditional per-round DIFFERENTIAL floor of 4 - log2(5) = 1.6781 bits, a bound on the round's own DDT entry, which clears v3's own bar of 1.6 (256 bits over 160 rounds) at every width, so v3 has a proven differential trail bound at n = 256 (at 1.05x) where v2 provably has none (its linear-then-add-constant round hands every key a probability-1 one-round differential). The 1-bit LINEAR floor is layer-wise only: the round's own proven linear floor is 0.1926 bits, below the 0.8 bar (TODO #342, SecurityProofs-10.md 11.52). There is deliberately NO key check: both v2 weak classes dissolve under chi and there is no chi-specific class to screen, proven exhaustively rather than sampled (SecurityProofs-8.md 11.34.4). IT ARRIVES DEMO-ONLY ANYWAY, and that is the point of the rating: v3 still has no PRP/SPRP reduction, and no LINEAR trail bound at realistic width -- its exact asymptotic linear slope clears 0.8 for every key at n = 10 (least 1.47x) and every sampled key at n = 14 and 17 (TODO #257 item 3), but those are small widths, not a bound; the margin has a proven ceiling, since the LSB row receives no carry and its cycles cost the same at every width, capping the worst key's linear slope at 1.415, at most 1.77x the bar at n = 256 (SecurityProofs-10.md §11.53) -- and differential hulls are not covered. A wider margin is not a promotion. Unlike hpke-nl, encryption does NOT resample the ephemeral scalar: there is no affine-degenerate key class to sample past."),
    ('hpke-rnl-kem', "HPKE-RNL-KEM (Saber-style LWR KEM on HKEX-RNL's ring)", 'hpke-rnl-kem', '', 'research', 'conjectured', '~241 Core-SVP at n=1024/p=1024 (~219 quantum), on the same in-repo estimator as hkex-rnl', "Saber-style LWR KEM on HKEX-RNL's ring (TODO #455, v22.1.0): n=1024, q=65537, CBD(1) secrets, b and u rounded to p=1024, v to T=8, one message bit per coefficient for 256 bits. FO transform with implicit rejection: (Kbar, r) = G(m, H(pk)), s' expanded from r, decapsulation re-encrypts and returns KDF(z, H(ct)) on any mismatch, never an error. G, H, KDF and the expander are HFSCX-256-DS under tags 0x16-0x19 (TODO #450's rule). Decryption failure is bounded below 2^-307 per ciphertext by Chernoff over the exact rounding-error laws (an upper bound), and Core-SVP is ~241 classical / ~219 quantum bits (SecurityProofs-10.md 11.99, gated by rnl_kem_lwr.py). The private key is the 64-byte seed pair (d, z); the public key (1312 B) is re-derived from d. RESEARCH, not production: the construction and its four ports are new, the hardness figure comes from the same unreviewed in-repo estimator as hkex-rnl, and the FO proof models HFSCX-256 as a random oracle. It must NOT be paired with hkex-rnl as a hybrid: both halves would rest on the same ring at the same q (11.99.5). Promotion is a separate decision."),
    ('hpke-stern', 'HPKE-Stern-F (Niederreiter KEM)', 'hpke-stern', '', 'demo-only', 'conjectured', '', "Niederreiter KEM (Stern-based). Demo uses a known error vector e'. NO CONFIDENTIALITY: the CLI ciphertext carried e', and K = hash(seed, e') needs only the PUBLIC seed, so anyone holding the ciphertext and the public key decrypted it (found by TODO #410). TODO #413 (v20.0.0) removed enc/dec --algo hpke-stern from every CLI; hpke-stern-kem decodes with the private key. The tag remains a genpkey key type, a Stern signing key (the same error vector + seed as hpks-stern), and the suites keep the library functions as a demonstration."),
    ('hpke-stern-kem', 'HPKE-Stern-KEM (Niederreiter KEM, alternate encoding)', 'hpke-stern-kem', '', 'demo-only', 'conjectured', '', "Niederreiter/QC-MDPC KEM with a real Black-Gray-Flip (BGF) syndrome decoder (qcmdpc_keygen/encap/decap_bgf) -- unlike hpke-stern, decap does not need the plaintext error vector. BIKE-128 parameters (r=12323, d=71, t=134), adopted verbatim in TODO #276 together with BIKE's decoder -- its syndrome-adaptive threshold rule (a FUNCTION of the syndrome weight, not a constant in d) and NbIter=5. These replaced the toy set r=523, d=15, t=18 that shipped through v6.7.3, whose measured DFR was 0.264% per encapsulation (2^-8.6, n=120000, TODO #218) against the 2^-128 IND-CCA2 needs, and whose underlying QC syndrome-decoding instance was worth about 2^21 classical operations (TODO #276: Dumer with the quasi-cyclic speedups, calibrated against BIKE's three published levels; SecurityProofs-5.md 11.8.9) -- the binding constraint, and below even the Stern-F signature at a quarter the length, because ISD tracks the relative distance t/N. Reclassified demo-only in TODO #218, which listed four blockers; TODO #235 closed the two that were missing constructions rather than parameter choices, and TODO #276 closed the parameter one. Keygen screens weak keys (distance-spectrum multiplicity capped at QCMDPC_MAX_MULT=6 at these parameters -- a retry-budget choice stated in advance rather than the measured cliff the old bound of 5 was, though TODO #285 has since measured the cliff too and puts it at multiplicity 31-32, leaving the bound conservative by about 5x: what is unmeasurable at these parameters is a DFR DIFFERENCE among ORDINARY keys, and a weak key fails near 100% of the time). Since TODO #447 (v21.0.0) it uses BIKE's Fujisaki-Okamoto transform with implicit rejection: the sender draws m, derives e = H(m), and sends (c0, c1) = (e0 + e1*h_pub, m XOR L(e)) with K = K(m, c0, c1); decapsulation accepts only if the decoder succeeds AND H(m') = e', and otherwise returns K(z, c0, c1) instead of reporting a failure, so the GJS reaction attack has no oracle. H, L and K are HFSCX-256-DS under tags 0x13, 0x14 and 0x15 (TODO #450, SecurityProofs-5.md 11.8.12). Before #447 the sender chose e and only wt(e)=t was checked, so a sender could pick an error that fails to decode for every key (TODO #445). STILL DEMO-ONLY, and the reason has changed rather than gone: the DFR at these parameters is not measurable here -- that is precisely what the change bought -- so 2^-128 is INHERITED from BIKE's published analysis of BIKE's decoder, and this is a reimplementation of that decoder whose equivalence is checked by testing rather than proven, over a suite-specific FSCX-based PRF rather than BIKE's. Promotion is a separate decision from the parameter change and is not made here. tests/cli scripts that decapsulate still source tests/cli/lib_dfr.sh (TODO #221); at these parameters its retries are expected never to fire, which is the desired end state rather than evidence the policy is unneeded. Two consequences for callers: a decoding failure is silent (it surfaces as a shared secret the peer disagrees with, never an error), and the ciphertext and session key changed at TODO #447 -- the ciphertext gained the 32-byte c1 and the key is HFSCX-256-DS(0x15, m || c0 || c1) -- so pre-v21 builds do not interoperate; see MIGRATING.md. An imported private key is still unscreened."),
    ('hpks', 'HPKS (Schnorr signature over GF(2^n)*)', 'hpks', '', 'pedagogical', 'False', '~36.5 (n=256)', 'Schnorr signature over GF(2^n)*; same group-choice caveat as hkex-gf, and the same ~2^36.5 Pohlig-Hellman key recovery, which yields arbitrary forgery. The challenge omits the public key, so about half of all signatures (those with gcd(e, 2^n - 1) > 1) also verify under a publicly computable second key C*z with z^e = 1: key substitution, not forgery; accepted (TODO #415).'),
    ('hpks-nl', 'HPKS-NL (NL-FSCX-hardened Schnorr, classical only)', 'hpks-nl', '', 'pedagogical', 'False', '~36.5 (n=256)', "NL-FSCX-hardened Schnorr over the same GF(2^n)* group as hpks, so the same ~2^36.5 Pohlig-Hellman key recovery applies unchanged -- the NL-FSCX challenge hardens the hash, not the group. NOT quantum-resistant despite the 'NL' naming suggesting a PQC upgrade; that claim is withdrawn and no lattice-based replacement is planned. This row said `deprecated` until TODO #238, which conflated the withdrawn PQC *claim* with the algo being superseded: it is neither superseded nor removed -- it still ships in all four implementations and is covered by the cross-language matrix. `pedagogical` is what SECURITY.md has always said, and matches hpks. Since v12.0.0 (TODO #348) the challenge is HFSCX-256-DS(0x30, R || msg) truncated to n bits, not nl_fscx_revolve_v1(R, msg, n/4), which put the signer's msg in v1's B. That challenge omits the public key, so hpks's key substitution applies (about half of all signatures also verify under a publicly computable second key); accepted (TODO #415)."),
    ('hpks-ring', 'HPKS-Ring (anonymous ring signature)', 'hpks-ring', '', 'demo-only', 'conjectured', '', "Redesigned in v20.0.0 (TODO #415): ONE Stern proof over the ring's block-diagonal statement diag([H_i | s_i]), proving that the signer knows one member's weight-t error under a block and position shuffle that hides which. Three valid openings of one round give a member's key, so a forger answers at most two challenges in three: (2/3)^206 * 2^-8 < 2^-128 at the CLI's 206 rounds, each challenge vector costing 2^8 grinding hashes (TODO #500). The challenge binds the message, the canonical (sorted) ring and every commitment; salted commitments keep the signer hidden even from someone holding every member's key. The OR-composition it replaces (signatures labelled HERRADURA HPKS-RING SIGNATURE) was forgeable with no member's key and is refused by every CLI. Demo-only like hpks-stern: N = 256 is a ~24-38-bit instance; the 128-bit instance is the long form, N = 2304. Assembly/Arduino run the same construction as a 32-bit demo, N = 32, k = 2, 4 rounds (TODO #424)."),
    ('hpks-stern', 'HPKS-Stern-F (Fiat-Shamir signature from Stern ZKID)', 'hpks-stern', '', 'demo-only', 'conjectured', '~56-60 at shipped SDF_ROUNDS=32 (production requires SDF_PRODUCTION_ROUNDS=206, with 8 bits of grinding, for 128-bit soundness)', 'Fiat-Shamir signature from the Stern identification protocol (syndrome decoding). Shipped SDF_ROUNDS=32 is a demo parameter; herradura.h emits a #pragma message warning at compile time when SDF_ROUNDS < SDF_PRODUCTION_ROUNDS. The round count is a per-signature wire field (item[1] of the DER SEQUENCE), not a compile-time constant: all four CLIs accept `sign --rounds` and any reader accepts any count in [1, SDF_MAX_ROUNDS] regardless of its own SDF_ROUNDS, which is only the signing default (TODO #236). Before that the C reader rejected any count != SDF_ROUNDS, so two C builds were mutually unreadable and cross-language HCRED interop ran only at 32 rounds. Round count and instance hardness are independent axes -- 206 rounds over the deployed N=256 is still ~24-38 bits and still demo-only. The 128-bit instance is the long form, N=2304 (genpkey --level 128, TODO #382; SPEC.md 11.1): 256-bit commitments, ~2^133 classical by depth-3 BJMM (TODO #429).'),
    ('hpks-t', 'HPKS-T (threshold Schnorr signature)', 'hpks-t', '', 'pedagogical', 'False', '~36.5 (n=256)', "Threshold / aggregate Schnorr over GF(2^n)* (herradura.h 4074), with signing split across the commit/aggregate/respond/combine subcommands and only verification behind the --algo tag. It is the same group as hpks, so it carries the same ~2^36.5 Pohlig-Hellman recovery of a signer's share, which yields arbitrary forgery -- thresholding distributes trust in the signing protocol, it does not raise the hardness of the underlying group. This row said `production` until TODO #238: hpks was reclassified pedagogical under TODO #212 and nothing propagated that to the threshold variant, which is the same class of drift TODO #237 found three of."),
    ('hpks-wots', 'HPKS-WOTS (Winternitz one-time signature)', 'hpks-wots', '', 'production', 'conjectured', '', "RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). The chain step is 192 rounds too. Winternitz one-time signature (hash-based). Strictly one-time -- reuse of a WOTS key is refused by the CLI. Demoted with hfscx-256 by TODO #346 (v9.5.67): its security is that hash's, whose compression function has zero proven margin against semi-free-start collisions; see hfscx-256."),
    ('hpks-xmss', 'HPKS-XMSS (stateful hash-based signature)', 'hpks-xmss', '', 'production', 'conjectured', '', "RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). Earlier: demoted with hfscx-256 and hpks-wots by TODO #346 (v9.5.67); see hfscx-256. Stateful hash-based signature (XMSS over the WOTS chains of hpks-wots), with the next-unused leaf index kept in a <keyfile>.idx sidecar. Security rests on HFSCX-256's collision resistance and on that state being preserved: reusing a leaf index breaks the one-time property of the WOTS key at that leaf, so a restored-from-backup key must not be signed with again. Reclassified in TODO #238: this row said `pedagogical` because it was a Python-only prototype, which stopped being true at TODO #201/#208 -- all four implementations (C, Go, Python, Java) ship it and interoperate, proven per-release by tests/cli/test_cross_lang_matrix.sh. Nothing checked the claim, which is what this item was filed about."),
    ('hpks-zkp-nl', 'HPKS-ZKP-NL (keygen for ZKBoo/ZKB++)', 'hpks-zkp-nl', '', 'demo-only', 'conjectured', '', 'Key-generation entry point for the ZKB[oo/++] proof-of-knowledge protocols. It produces nothing but a keypair, so it has no soundness of its own -- its status is whatever the proofs consuming it are worth, and both nl-zkboo and nl-zkbpp ship at ZKP_NL_DEMO_ROUNDS=4 against the ZKP_NL_PROD_ROUNDS=219 needed for 128-bit soundness. Aligned with them in TODO #238; `production` for a keygen whose only consumers are demo-only was a classification with nothing behind it.'),
    ('hske', 'HSKE (classical symmetric encryption)', 'hske', '', 'pedagogical', 'False', '', 'Classical symmetric encryption via FSCX_REVOLVE; not quantum-resistant by design (a symmetric primitive, not a PQC construction). Reclassified from production under TODO #210: the key enters fscx_revolve only through the singular map M*S_i, whose co-rank is 126 of 256 at the deployed i = n/4, so the ciphertext alone discloses 126 linear functionals of the plaintext for every key (SecurityProofs-1.md 1.3.1, W9). Use hske-nla1/hske-nla2 instead.'),
    ('hske-duplex', 'HSKE-Duplex (single-pass AEAD)', 'hske-duplex', '', 'research', 'conjectured', '', 'Arbitrary-length single-pass AEAD: a MonkeyDuplex-style sponge using nl_fscx_revolve_v2 as the permutation (TODO #95 Option 2). Reclassified from production under TODO #237 to match both the proofs and the implementation\'s own banner: SecurityProofs-6.md 11.9 calls the single-pass sponge "open research" requiring the differential/linear characterisation of the v2 permutation tracked in TODO #99, and herradura.h marks it "RESEARCH CONSTRUCTION -- not for production use without further cryptanalysis". Bijectivity of v2 is proven; its standalone sponge profile is not. Use hske-nla1 --aead, whose encrypt-then-MAC tag rests on the studied "v1 is a PRF" assumption instead. Its tweak (the v2 permutation\'s B, HFSCX-256 of the key and nonce) is NOT screened by nl_v2_key_is_valid (TODO #359): about 2^-96 of tweaks fall below the screen\'s cut and 2^-121 in the short-arc class measured weak, and only a chosen-nonce decrypt querier can search for one, blind, at about 2^121 queries a hit (SecurityProofs-10.md 11.81.2, 11.81.4). Recorded rather than fixed, since a rehash would change this research row\'s wire format.'),
    ('hske-duplex3', 'HSKE-Duplex-V3 (single-pass AEAD over NL-FSCX v3)', 'hske-duplex3', '', 'research', 'conjectured', '', "hske-duplex's MonkeyDuplex sponge over the v3 permutation, with its own domain-separation strings and its own format tag (4, against v2's 3), so a v2 artifact is rejected by the parser rather than surfacing as an opaque tag mismatch. The NL-FSCX v3 round is the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). It is ADDED alongside v2, not a replacement: no stored artifact changes and the v2 tag keeps working. Its margin is wider than v2's and for the first time in this family it rests in part on a PROOF -- chi gives the round an unconditional per-round DIFFERENTIAL floor of 4 - log2(5) = 1.6781 bits, a bound on the round's own DDT entry, which clears v3's own bar of 1.6 (256 bits over 160 rounds) at every width, so v3 has a proven differential trail bound at n = 256 (at 1.05x) where v2 provably has none (its linear-then-add-constant round hands every key a probability-1 one-round differential). The 1-bit LINEAR floor is layer-wise only: the round's own proven linear floor is 0.1926 bits, below the 0.8 bar (TODO #342, SecurityProofs-10.md 11.52). There is deliberately NO key check: both v2 weak classes dissolve under chi and there is no chi-specific class to screen, proven exhaustively rather than sampled (SecurityProofs-8.md 11.34.4). IT ARRIVES DEMO-ONLY ANYWAY, and that is the point of the rating: v3 still has no PRP/SPRP reduction, and no LINEAR trail bound at realistic width -- its exact asymptotic linear slope clears 0.8 for every key at n = 10 (least 1.47x) and every sampled key at n = 14 and 17 (TODO #257 item 3), but those are small widths, not a bound; the margin has a proven ceiling, since the LSB row receives no carry and its cycles cost the same at every width, capping the worst key's linear slope at 1.415, at most 1.77x the bar at n = 256 (SecurityProofs-10.md §11.53) -- and differential hulls are not covered. A wider margin is not a promotion. The sponge round count is I3_VALUE = 5n/16 = 80, and it is the FIRST duplex round count in this suite that is derived rather than inherited: the capacity is 128 bits, so 128 bits is the target, and the per-round floors put the requirement at r >= 77 differential (proven) and r >= 64 linear (layer-wise only; the same 0.8 bar as R3 once the round-level floor is used, TODO #342). hske-duplex's I_VALUE = 64 would have left the differential axis at 107 bits. That does not lift the rating: what keeps the v2 duplex at `research` is that the standalone sponge profile of the permutation has never been characterised (TODO #99), and a per-round trail floor is not that characterisation. Prefer hske-nla1 --aead for anything real."),
    ('hske-nla1', 'HSKE-NL-A1 (NL-FSCX counter-mode AEAD)', 'hske-nla1', '', 'production', 'conjectured', '', "TODO #347 (v10.0.0) runs the keystream generator and MAC key at 3n/4 = 192 rounds: every differential characteristic costs >= 384 bits in the trail-weight model, 1.5x the full-codebook bar of 256, and every linear trail >= 191, so the PER-KEY DATA LIMIT OF 2^64 BLOCKS set by TODO #346 IS LIFTED. CONJECTURE: v1 at 3n/4 rounds is a PRF. The record before v10.0.0 follows. NL-FSCX v1 counter-mode; supports --aead authenticated encryption. Unlike classical hske, a known-plaintext pair does NOT break this construction: it yields that one block's keystream and nothing else, which is inherent to counter mode rather than a weakness. The classical 1-pair attack works by solving E = M^i.P XOR T_i.K for T_i.K and reusing it on other ciphertexts; the v1 carry non-linearity makes the keystream non-affine in base, so that step has no analogue here (TODO #210, #237). Security rests on the conjecture that NL-FSCX v1 is a PRF (SecurityProofs-4.md 11.3.1) -- an assumption, not a proof. TODO #346 (v9.5.67) bounds it: v1's per-round differential cost is at most 2 bits at every width (an exact 1/4-per-round iterative characteristic), so over the n/4 = 64 rounds the full-codebook bar of 256 bits hske-nla2 is held to cannot be met. The rating holds only under a PER-KEY DATA LIMIT OF 2^64 BLOCKS: rekey before encrypting more under one key. CONJECTURE (TODO #346): no differential or linear distinguisher on the 64-round keystream generator has probability or squared correlation above 2^-64; the cheapest characteristic known costs 128 bits in its core alone (2x that bar), with no entry from a nonce difference of weight <= 22 within 3 rounds -- the best found, not a proven least. The --aead tag is keyed hfscx-256, demo-only since #346; the finding behind that needs a chaining difference an attacker cannot set under an unknown key, so it does not break the tag, but the tag inherits no production rating from this row. SUPERSEDED (TODO #452): TODO #347 restored hfscx-256 to production-track (conjectured), and since TODO #351 the tag rests on that row's conjecture directly rather than on the chaining-difference argument."),
    ('hske-nla2', 'HSKE-NL-A2 (NL-FSCX revolve-mode encryption)', 'hske-nla2', '', 'production', 'conjectured', '', "NL-FSCX v2 revolve-mode symmetric encryption -- a keyed bijection, not a stream cipher. CONJECTURE (TODO #345): the key-averaged per-round trail cost of NL-FSCX v2 at n = 256 stays at or above 1.71 differential and 0.865 linear (the share-held bars, about 60% of its value at n = 23). Promoted from demo-only by TODO #345 (v9.5.66), with twk, hske-nla3 and twk-v3, on the standard the other production-track rows use: a named conjecture, cryptanalysis at the criterion and no known attack. TODO #343 measured both trail axes exactly over real keys to n = 23 with its methodology corrected: the key average is 1.65x / 1.71x the bar there and rose at every width, 1.7% / 2.6% of keys sit below it, and on the linear axis this is better covered than hske-nla1. It is NOT a bound: n = 23 to 256 is an 11x extrapolation, each width step adds less than the one before, trails are not hulls, and v2 provably has no per-round differential floor (a probability-1 one-round differential for every key). For security-critical use prefer hske-nla3. Usage constraints: (1) DETERMINISTIC -- the same (P, K) gives the same E, so embed a nonce or prefer hske-nla1 when several messages share a key (SecurityProofs-4.md 11.3.2). (2) Keys with delta(K) in {0, 2^(n-1)} collapse the permutation to GF(2)-affine; about 2^-129 of the key space, refused by all four CLIs via nl_v2_key_is_valid. Since v14.0.0 (TODO #354) that check refuses every key with arc(delta(K)) <= n/4, the short-arc weak class (about 2^-121 of keys at n = 256 with arcs of 12 bits or fewer) and the affine class inside it; about 2^-96 of uniform keys, so it acts against hand-chosen keys (SecurityProofs-10.md 11.81.4). The self-similarity TODO #244 downgraded the row for was removed by TODO #245's round constants (v5.0.0)."),
    ('hske-nla3', 'HSKE-NL-A3 (NL-FSCX v3 revolve-mode encryption)', 'hske-nla3', '', 'production', 'conjectured', '', "NL-FSCX v3 revolve-mode symmetric encryption -- hske-nla2's shape over the v3 round: the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). Added alongside v2, not a replacement. CONJECTURE (TODO #345), PROVEN by TODO #257 (v20.0.10): the per-round linear trail slope of NL-FSCX v3 at n = 256 is at least 0.8099 for every key, above its bar of 0.8 (a trail bound, not a hull bound; no PRF/SPRP reduction); the differential floor 4 - log2(5) = 1.6781 >= 1.6 is PROVEN. Promoted from demo-only by TODO #345 (v9.5.66), with hske-nla2, twk and twk-v3. Every key measured clears 0.8 (least 1.47x at n = 10, exhaustive; 2.01x and 1.77x in sample at n = 14 and 17) and the median key at n = 17 is above v2's key average at n = 23, so the evidence is at least as strong as v2's on both axes; promoting v2 alone would have recommended a demo-only variant over a production-track one. Better-founded, not proven: the round's own linear floor is 0.1926 bits, below 0.8 (TODO #342), and a proven LSB-row ceiling caps the worst key's linear margin at 1.77x (SecurityProofs-10.md 11.53). The variant to prefer when security is critical. Without --aead it is DETERMINISTIC and has no tag (embed a nonce or use --aead when messages share a key); there is deliberately NO key check, since both v2 weak classes dissolve under chi (SecurityProofs-8.md 11.34.4). --aead (TODO #430) is HSKE-NL-A3-AEAD: encrypt-then-MAC over a counter keystream ks_i = v3(nonce ^ i, K_enc, 160), tag HMAC-HFSCX-256(K_mac, ...), K_enc and K_mac = HFSCX-256-DS(0x33, 0x01/0x02 || K); ciphertext format tag 2, the layout hske-nla1 --aead uses, kept apart from it by the tag (SPEC.md 9.2)."),
    ('hske-otp', 'HSKE-OTP (HSKE at the odd step split, one-time key)', 'hske-otp', '', 'pedagogical', 'False', '', "HSKE at the odd step split (n/4 + 1, 3n/4 - 1) = (65, 191) at n = 256 (TODO #444, v22.2.0). The key map T_i has full rank there, so the 126 plaintext functionals hske leaks from the ciphertext alone are gone, and ONE-TIME use is Shannon-perfect: I(P; E) = 0 for a uniform 256-bit key (SecurityProofs-1.md 1.3.2, Corollary 4.3). Same 256 steps as hske. DEMO-ONLY, for the same reasons as hske's known-plaintext row: the map is affine in the key, so one known plaintext recovers T_i*K and every other message under it, and two ciphertexts under one key give away P1 XOR P2 with no key material. No nonce and no integrity check. Its ciphertext is format tag 5, SEQ(5, steps, E, n), which records the step count."),
    ('hybrid-rnl-stern', 'hybrid-rnl-stern', 'hybrid-rnl-stern', '', 'demo-only', 'conjectured', '~206 Core-SVP on the Ring-LWR half at n=1024; the QC-MDPC half is capped by its 2^-8.6 DFR, not by a work factor', "Hybrid key exchange combining HKEX-RNL with HPKE-Stern-KEM. Shipped as a `kex --algo` value by C, Go and Python since TODO #167 and by Java since TODO #261, but it had no entry in this spec at all until TODO #238 added the check that caught it: build_protocols keyed off _PRIV_ALGOS | SECURITY and hybrid-rnl-stern is in neither, being kex-only. It inherits the hpke-stern-kem row's properties on its KEM half -- `kex --algo hybrid-rnl-stern` used to report decapsulation failure with its own distinct message, the same GJS oracle, and since TODO #235 it does not report at all: the completion always succeeds and a KEM-half failure shows up as a session key the peer disagrees with. The hybrid stays demo-only for the KEM half's remaining reasons even though the Ring-LWR half is unaffected. Keys generated before v2.7.19 carry the ~32-bit n=256 ring and must be regenerated."),
    ('nl-zkboo', 'ZKBoo (NL-FSCX preimage proof)', 'nl-zkboo', '', 'demo-only', 'conjectured', '', 'ZKBoo MPC-in-the-head proof of NL-FSCX preimage knowledge. Shipped default rounds is a demo parameter (ZKP_NL_DEMO_ROUNDS=4); production requires ZKP_NL_PROD_ROUNDS=219 for (2/3)^R soundness at 128 bits.'),
    ('nl-zkbpp', 'ZKB++ (NL-FSCX preimage proof)', 'nl-zkbpp', '', 'demo-only', 'conjectured', '', 'ZKB++ variant of the same construction; same demo-rounds caveat as nl-zkboo.'),
    ('oprf', 'OPRF (2HashDH oblivious PRF over GF(2^n)*)', 'oprf', '', 'pedagogical', 'False', '~36.5 (n=256)', "2HashDH OPRF over GF(2^n)*. oprf_eval is gf_pow(alpha, k), the same exponentiation as hkex-gf/hpks/hpke, so the same Pohlig-Hellman recovery applies to the server key k: one observed (alpha, beta) transcript pair costs about 2^36.5 group operations at n=256 (TODO #212, #237). The base here is the client's blinded alpha rather than the fixed g=3, and alpha is primitive with density phi(2^n-1)/(2^n-1) = 0.4992; when it is not, k comes back modulo ord(alpha) instead. That is not a mitigation -- ord(alpha) is publicly computable, so an attacker watching a stream of transcripts attacks one of the ~50% whose alpha is primitive and recovers k in full. Obliviousness (the server not learning the client's input) is unaffected; what breaks is k's secrecy, and with it the only property that stops anyone who has seen one transcript from evaluating F(k, .) offline on inputs of their choosing. That is exactly the offline-dictionary-attack resistance the aPAKE built on this OPRF claims, so treat the aPAKE server record as offline-guessable at the deployed n."),
    ('rnl-sigma', 'ZKP-RNL Sigma-protocol', 'rnl-sigma', '', 'production', 'conjectured', '', 'Sigma-protocol proof of knowledge of an HKEX-RNL private key. At the pre-v2.7.19 n=256 ring the witness was recoverable in ~2^32 work, so a proof evidenced nothing; TODO #223 moved the ring to 1024 and restored that property. Proofs about pre-v2.7.19 keys remain meaningless.'),
    ('twk', 'twk', '', 'twk', 'production', 'conjectured', '', 'Per-(sector, block-index) tweaked 256-bit permutation, reached through the `twk` subcommand rather than an --algo tag; per-tweak determinism is the expected XTS-style property. Since TODO #443 (v22.0.0) the same subcommand also carries the arbitrary-length context tweak as `twk --context STR` (the former `fpe`, filed as the `fpe` row): a SEPARATE construction under tag 0x20, refused on the same command line as --sector/--bidx. Domain-separated from it with tag 0x21, length-encoded key||tweak, nl_fscx_revolve_v2 at R_VALUE=192 (TODO #242). In the random-oracle model twk is an STPRP exactly if nl_fscx_revolve_v2 is an SPRP under a uniform key, so it moves with hske-nla2: promoted from demo-only by TODO #345 (v9.5.66) under the same CONJECTURE (TODO #345): the key-averaged per-round trail cost of NL-FSCX v2 at n = 256 stays at or above 1.71 differential and 0.865 linear (the share-held bars, about 60% of its value at n = 23). It is not a bound; see hske-nla2. Its subkey is a hash output, so key recovery is confined to one block and the affine class is unreachable. Prefer twk-v3 when security is critical. Wire-format breaking in v4.0.0; see MIGRATING.md section 8.'),
    ('twk-v3', 'TWK-V3 (`twk --v3`, NL-FSCX v3 tweakable block cipher)', '', '', 'production', 'conjectured', '', "Reached as `twk --v3`; see fpe-v3 for why a flag rather than a subcommand. twk's shape over the v3 round, domain-separated with tag 0x23, at R3_VALUE = 160 rounds (TODO #255). It moves with twk (the STPRP question is the permutation's) and with hske-nla3 (the same round): promoted from demo-only by TODO #345 (v9.5.66) under the same CONJECTURE (TODO #345), PROVEN by TODO #257 (v20.0.10): the per-round linear trail slope of NL-FSCX v3 at n = 256 is at least 0.8099 for every key; the differential floor 4 - log2(5) = 1.6781 >= 1.6 is PROVEN. The STPRP question (no SPRP result for the permutation) is unchanged; see hske-nla3. It keeps twk's advantages from a hashed subkey: key recovery confined to one block, no caller-supplied key reaches the permutation."),
)
# END GENERATED shell tables

# Held to the current release by spec/check_docs_consistency.py A5 (TODO #363).
VERSION_BANNER = "Herradura Suite CLI v26.0.0"
VERSION = VERSION_BANNER.rsplit(" v", 1)[1]
TARGET = "python"
PROG = "herradura_py"
RESET = "\033[0m"


# ---------------------------------------------------------------------------
# Theme: blue-favouring, three tiers (TODO #467 "Look")
# ---------------------------------------------------------------------------

def color_tier(env, is_tty):
    """None (no colour), '16', '256' or 'true'.  NO_COLOR (any non-empty
    value), TERM=dumb, or a non-terminal turns colour off."""
    if not is_tty or env.get("NO_COLOR") or env.get("TERM", "") == "dumb":
        return None
    if env.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return "true"
    if "256" in env.get("TERM", ""):
        return "256"
    return "16"


def _rgb(h):
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _half_up(x):
    """Rounding as C's (int)(x + 0.5), so every shell paints the same colours."""
    return int(x + 0.5)


class Theme:
    def __init__(self, tier):
        self.tier = tier

    def sgr(self, role):
        hexv, c256, c16 = ROLES[role]
        if self.tier == "true":
            return "\033[38;2;%d;%d;%dm" % _rgb(hexv)
        if self.tier == "256":
            return "\033[38;5;%dm" % c256
        return "\033[%sm" % c16

    def paint(self, role, text):
        if not self.tier or not role or not text:
            return text
        return self.sgr(role) + text + RESET

    def stop(self, i, n, text):
        """*text* in gradient stop i of n."""
        if not self.tier:
            return text
        den = max(n - 1, 1)
        if self.tier == "true":
            x = i * (len(GRADIENT) - 1) / den
            seg = min(int(x), len(GRADIENT) - 2)
            u = x - seg
            a, b = _rgb(GRADIENT[seg]), _rgb(GRADIENT[seg + 1])
            c = [_half_up(a[k] + (b[k] - a[k]) * u) for k in range(3)]
            return "\033[38;2;%d;%d;%dm%s%s" % (c[0], c[1], c[2], text, RESET)
        k = _half_up(i * (len(GRADIENT_256) - 1) / den)
        if self.tier == "256":
            return "\033[38;5;%dm%s%s" % (GRADIENT_256[k], text, RESET)
        return "\033[%sm%s%s" % (GRADIENT_16[k], text, RESET)


def term_cols():
    return shutil.get_terminal_size((80, 24)).columns


# ---------------------------------------------------------------------------
# Tokens, and the CLI as the generated table describes it
# ---------------------------------------------------------------------------

_SAFE = re.compile(r"^[A-Za-z0-9@%+=:,./_-]+$")


def quote(s):
    """shlex.quote's form over the ASCII safe set every shell uses."""
    return s if _SAFE.match(s) else "'" + s.replace("'", "'\"'\"'") + "'"


def split_line(line):
    try:
        return shlex.split(line), None
    except ValueError as e:
        return None, str(e)


def cmd_flags(cmd):
    r = CMDS.get(cmd)
    return r[1] if r else ()


def cmd_valued(cmd):
    r = CMDS.get(cmd)
    return r[2] if r else ()


def cmd_algos(cmd):
    r = CMDS.get(cmd)
    return r[4] if r else ()


def all_algos():
    tags = set()
    for r in CMDS.values():
        tags.update(r[4])
    return sorted(tags)


def tok_value(t, flag):
    for i in range(1, len(t)):
        if t[i] == flag and i + 1 < len(t) and not t[i + 1].startswith("--"):
            return t[i + 1]
        if t[i].startswith(flag + "="):
            return t[i][len(flag) + 1:]
    return None


def tok_present(t, flag):
    return any(a == flag or a.startswith(flag + "=") for a in t[1:])


def secret_at(t, i):
    """Token i is a secret flag given WITH a value: `--FLAG=v`, or `--FLAG v`
    where v is not a flag this subcommand has -- every CLI's rule for a
    missing value, so a line is judged the same in all four shells."""
    a = t[i]
    if any(a.startswith(f + "=") for f in SECRET_FLAGS):
        return True
    return a in SECRET_FLAGS and i + 1 < len(t) and t[i + 1] not in cmd_flags(t[0])


def carries_secret(t):
    return any(secret_at(t, i) for i in range(1, len(t)))


def redact(t):
    """The arguments as shown: a typed secret becomes `--FLAG-file -`."""
    out, i = [], 0
    while i < len(t):
        if i > 0 and secret_at(t, i):
            out += [t[i].split("=", 1)[0] + "-file", "-"]
            i += 1 if "=" in t[i] else 2
            continue
        out.append(t[i])
        i += 1
    return out


def shown(name):
    """A file name as the shell prints it (TODO #479): each byte of a control
    character (C0, DEL, C1) or of an undecodable byte becomes `\\xNN`, so a
    name another user chose cannot drive the terminal.  The same rule in all
    four shells."""
    out = []
    for ch in name:
        o = ord(ch)
        if 0xDC80 <= o <= 0xDCFF:                 # an undecodable byte (surrogateescape)
            out.append("\\x%02x" % (o - 0xDC00))
        elif o < 0x20 or 0x7F <= o <= 0x9F:
            out.append("".join("\\x%02x" % b for b in ch.encode("utf-8")))
        else:
            out.append(ch)
    return "".join(out)


def needs_escape(name):
    return shown(name) != name


def artifact_names():
    names = set()
    for suf in ARTIFACT_SUFFIXES:
        names.update(p for p in glob.glob("*" + suf) if os.path.isfile(p))
    return sorted(names)


_OK_RE = re.compile(r"^[A-Z][A-Za-z0-9_ -]* OK$")


def verdict_role(line):
    """A complete short ASCII line keeps its text and takes a colour when it is
    a verdict: the one rule every shell applies to an action's output."""
    if not line or len(line) > 120 or any(not (32 <= ord(ch) <= 126) for ch in line):
        return None
    if _OK_RE.match(line):
        return "ok"
    if "FAILED" in line:
        return "error"
    if line.startswith("WARNING"):
        return "warn"
    return None


# ---------------------------------------------------------------------------
# The shell
# ---------------------------------------------------------------------------

class restore_on_signal:
    """TODO #480: while the terminal is changed (raw mode, echo off), a signal
    that ends the program (SIGTERM, SIGHUP, SIGQUIT) first puts the terminal
    back to the state saved on entry, then the program dies of that signal, so
    its exit status is the one it would have had.  On leaving, the previous
    handlers come back.  A no-op off a terminal or outside the main thread."""
    SIGNALS = ("SIGTERM", "SIGHUP", "SIGQUIT")

    def __init__(self, fd):
        self.fd, self.saved, self.old = fd, None, {}

    def _die(self, sig, _frame):
        try:
            termios.tcsetattr(self.fd, termios.TCSANOW, self.saved)
        except (OSError, termios.error):
            pass
        signal.signal(sig, signal.SIG_DFL)
        os.kill(os.getpid(), sig)

    def __enter__(self):
        if termios is None or threading.current_thread() is not threading.main_thread():
            return self
        try:
            self.saved = termios.tcgetattr(self.fd)
        except (OSError, termios.error):
            return self
        for name in self.SIGNALS:
            sig = getattr(signal, name, None)
            if sig is not None:
                self.old[sig] = signal.signal(sig, self._die)
        return self

    def __exit__(self, *exc):
        for sig, h in self.old.items():
            signal.signal(sig, h)
        self.old = {}
        return False


class Shell:
    def __init__(self, H):
        self.H = H
        self.theme = Theme(color_tier(os.environ, sys.stdout.isatty()))
        self.algo = self.key = self.pubkey = ""
        self.hist = []
        self.fd = sys.stdin.fileno()
        self.cooked = termios.tcgetattr(self.fd)
        # TODO #481: with HOME unset there is no history FILE (the line
        # history still works for the session): the working directory may be
        # shared or a checkout.  HERRADURA_HISTORY still names one.
        home = os.environ.get("HOME")
        self.hist_path = os.environ.get(HISTORY_ENV) or (
            os.path.join(home, HISTORY_FILE) if home else None)
        self.hist_link = False

    # ── output ─────────────────────────────────────────────────────────
    def say(self, text, role=None):
        sys.stdout.write(self.theme.paint(role, text) + "\n")
        sys.stdout.flush()

    def err(self, text):
        sys.stderr.write(self.theme.paint("error", text) + "\n")
        sys.stderr.flush()

    # ── history ────────────────────────────────────────────────────────
    def hist_add(self, line):
        if line:
            self.hist.append(line)
            del self.hist[:-HISTORY_MAX]

    def hist_load(self):
        """TODO #481, the same rule in all four shells: a history file that is
        a symbolic link is neither read, narrowed nor saved (the one output
        writer refuses it), and that is said once; an existing file wider than
        0600 is narrowed BEFORE anything is written to it, on the file that was
        opened (fchmod), never on a link's target."""
        if not self.hist_path:
            return
        try:
            if stat.S_ISLNK(os.lstat(self.hist_path).st_mode):
                self.hist_link = True
                return
            fd = os.open(self.hist_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.EMLINK):   # swapped for a link
                self.hist_link = True
            return
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return
            if st.st_mode & 0o077:
                os.fchmod(fd, 0o600)
            text = f.read().decode("utf-8", "replace")
        for line in text.split("\n"):
            line = line.rstrip("\r")
            if line and not line.startswith("_HiStOrY_V2_"):
                self.hist_add(line)

    def hist_save(self):
        """Through the CLI's one output writer: created 0600, never through a
        link (hist_load narrowed an existing file before this)."""
        if not self.hist_path or self.hist_link:
            return
        try:
            with self.H._open_out(self.hist_path, "w") as f:
                for line in self.hist:
                    f.write(line + "\n")
        except (OSError, SystemExit):
            pass

    def remember(self, line):
        """Record a line unless it carries a secret value (or cannot be split)."""
        t, _ = split_line(line)
        if t is None or (t and carries_secret(t)):
            return
        self.hist_add(line)

    # ── line editor (the same keymap in every shell) ───────────────────
    def candidates(self, before, text):
        w, _ = split_line(before)
        w = w or []
        c = []

        def add(pool):
            for s in pool:
                if s.startswith(text) and s not in c:
                    c.append(s)

        def files(only_dirs=False):
            k = text.rfind("/")
            d, base, prefix = (text[:k] or "/", text[k + 1:], text[:k + 1]) if k >= 0 else (".", text, "")
            try:
                names = os.listdir(d)
            except OSError:
                return
            for n in names:
                if not n.startswith(base) or (n.startswith(".") and not base.startswith(".")):
                    continue
                if needs_escape(n):               # TODO #479: never typed into the line
                    continue
                is_dir = os.path.isdir(os.path.join(d, n))
                if only_dirs and not is_dir:
                    continue
                s = prefix + n + ("/" if is_dir else "")
                if s not in c:
                    c.append(s)

        if not w:
            add(sorted(CMDS))
            add([s for s, _ in SLASH] + ["/quit"])
        elif w[0].startswith("/"):
            head = w[0]
            if head == "/algo":
                add(all_algos())
            elif head == "/use":
                if len(w) == 1:
                    add(["key", "pubkey"])
                else:
                    files()
            elif head == "/help":
                add(sorted(CMDS))
            elif head == "/explain":
                add(sorted(CMDS))
                add(all_algos())
            elif head == "/cd":
                files(True)
        elif w[0] in CMDS:
            head, prev = w[0], w[-1]
            if prev == "--algo":
                add(cmd_algos(head))
            elif text.startswith("-"):
                add(cmd_flags(head))
            elif prev.startswith("--") and prev in cmd_valued(head):
                files()
            else:
                add(cmd_flags(head))
                if not c:
                    files()
        return sorted(c)

    def complete(self, prompt, buf, st):
        ws = len(buf)
        while ws > 0 and buf[ws - 1] not in " \t=":
            ws -= 1
        before, text = buf[:ws], buf[ws:]
        c = self.candidates(before, text)
        if len(c) == 1:
            buf = before + c[0] + ("" if c[0].endswith("/") else " ")
        elif len(c) > 1:
            common = os.path.commonprefix(c)
            if len(common) > len(text):
                buf = before + common
            elif not st["listed"]:
                sys.stdout.write("\r\n" + "  ".join(c) + "\r\n")
                st["listed"] = True
        else:
            sys.stdout.write("\a")
        self.redraw(prompt, buf)
        return buf

    @staticmethod
    def redraw(prompt, buf):
        sys.stdout.write("\r" + prompt + buf + "\033[K")
        sys.stdout.flush()

    def read_line(self, prompt, use_hist=True):
        """(line, 1); ("", 0) at EOF or Ctrl-D on an empty line; ("", -1) on Ctrl-C."""
        raw = termios.tcgetattr(self.fd)
        raw[0] &= ~(termios.IXON | termios.ICRNL)
        raw[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG | termios.IEXTEN)
        raw[6][termios.VMIN] = 1
        raw[6][termios.VTIME] = 0
        guard = restore_on_signal(self.fd).__enter__()   # TODO #480
        termios.tcsetattr(self.fd, termios.TCSADRAIN, raw)
        buf, pending = "", b""
        hi, saved = len(self.hist), ""
        st = {"listed": False}
        sys.stdout.write(prompt)
        sys.stdout.flush()

        def byte():
            b = os.read(self.fd, 1)
            return b[0] if b else None
        try:
            while True:
                ch = byte()
                if ch is None:
                    sys.stdout.write("\r\n")
                    return "", 0
                if ch != 9:
                    st["listed"] = False
                if ch in (13, 10):
                    sys.stdout.write("\r\n")
                    return buf, 1
                if ch == 3:
                    sys.stdout.write("^C\r\n")
                    return "", -1
                if ch == 4:
                    if not buf:
                        sys.stdout.write("\r\n")
                        return "", 0
                elif ch in (127, 8):
                    buf = buf[:-1]
                    self.redraw(prompt, buf)
                elif ch == 21:
                    buf = ""
                    self.redraw(prompt, buf)
                elif ch == 23:
                    buf = buf.rstrip(" ")
                    buf = buf[:buf.rfind(" ") + 1]
                    self.redraw(prompt, buf)
                elif ch == 9:
                    buf = self.complete(prompt, buf, st)
                elif ch == 27:
                    b1 = byte()
                    if b1 not in (ord("["), ord("O")):
                        continue
                    b2 = byte()
                    while b2 is not None and 48 <= b2 <= 57:
                        b2 = byte()
                    if not use_hist or b2 not in (ord("A"), ord("B")):
                        continue
                    if b2 == ord("A") and hi > 0:
                        if hi == len(self.hist):
                            saved = buf
                        hi -= 1
                        buf = self.hist[hi]
                    elif b2 == ord("B") and hi < len(self.hist):
                        hi += 1
                        buf = saved if hi == len(self.hist) else self.hist[hi]
                    self.redraw(prompt, buf)
                elif ch >= 32:
                    pending += bytes([ch])
                    try:
                        s = pending.decode("utf-8")
                    except UnicodeDecodeError:
                        if len(pending) < 4:
                            continue
                        s = pending.decode("utf-8", "replace")
                    pending = b""
                    buf += s
                    sys.stdout.write(s)
                    sys.stdout.flush()
        finally:
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self.cooked)
            guard.__exit__(None, None, None)

    def ask(self, prompt):
        s, r = self.read_line(prompt, use_hist=False)
        return s.strip() if r == 1 else None

    def confirm(self, text):
        """The question on its own line, then a short prompt (TODO #467)."""
        self.say(text, "warn")
        a = self.ask(MSG['confirm_prompt'])
        return a is not None and a.lower() in ("y", "yes")

    # ── banner, status, prompt ─────────────────────────────────────────
    def banner(self):
        if not self.theme.tier or term_cols() < LOGO_WIDTH:
            self.say(MSG['banner_line'] % (VERSION, TARGET))
            return
        n = len(LOGO_LETTERS[0]) + 1
        for row in range(len(LOGO_MARK)):
            line = "  " + self.theme.stop(0, n, LOGO_MARK[row])
            if row < len(LOGO_LETTERS):
                line += "   " + " ".join(self.theme.stop(i + 1, n, l)
                                         for i, l in enumerate(LOGO_LETTERS[row]))
            self.say(line)
        self.say("          " + self.theme.paint("hint", MSG['banner_tail'] % (VERSION, TARGET)))

    def status(self):
        cwd = os.getcwd()
        home = os.environ.get("HOME", "")
        if home and (cwd == home or cwd.startswith(home + "/")):
            cwd = "~" + cwd[len(home):]
        self.say(MSG['status'] % (cwd, self.algo or "-", self.key or "-", self.pubkey or "-"),
                 "hint")

    def prompt(self):
        ctx = MSG['prompt_ctx'] % self.algo if self.algo else ""
        return self.theme.paint("prompt", MSG['prompt'] % ctx)

    # ── slash commands ─────────────────────────────────────────────────
    def help(self, t):
        if len(t) > 1:
            r = CMDS.get(t[1])
            if r is None:
                self.err(MSG['help_unknown'] % t[1])
                return
            self.say(MSG['help_title'] % (t[1], r[0]), "heading")
            self.say(MSG['help_flags'] % " ".join(r[1]))
            if r[3]:
                self.say(MSG['help_required'] % " ".join(f for f, _ in r[3]))
            if r[4]:
                self.say(MSG['help_algos'] % " ".join(r[4]))
            return
        self.say(MSG['help_intro'], "hint")
        self.say(MSG['help_subcommands'], "heading")
        w = max(len(c) for c in CMDS)
        for c in sorted(CMDS):
            self.say("  %-*s  %s" % (w, c, CMDS[c][0]))
        self.say(MSG['help_shell'], "heading")
        for c, h in SLASH:
            self.say("  %-9s %s" % (c, h))

    def explain(self, t):
        if len(t) < 2:
            self.err(MSG['explain_usage'])
            return
        what, hits = t[1], 0
        width = min(term_cols(), 100) - 4
        for pid, name, tag, subs, status, qr, bits, notes in PROTOCOLS:
            if pid != what and tag != what and what not in subs.split():
                continue
            hits += 1
            self.say(name, "heading")
            role = "ok" if status == "production" else "warn"
            line = MSG['explain_status'] % (self.theme.paint(role, status), qr)
            if bits:
                line += MSG['explain_classical'] % bits
            self.say(line)
            for l in textwrap.wrap(notes, width, break_long_words=True, break_on_hyphens=False):
                self.say("  " + l)
        if not hits:
            self.err(MSG['explain_none'] % what)

    def keys(self):
        names = artifact_names()
        if not names:
            self.say(MSG['keys_none'], "hint")
            return
        w = max(len(shown(n)) for n in names)

        def same(a, b):
            return bool(a) and os.path.realpath(a) == os.path.realpath(b)
        for n in names:
            label = self.H._pem_file_label(n) or MSG['keys_not_pem']
            mark = (MSG['keys_mark_key'] if same(self.key, n) else
                    MSG['keys_mark_pubkey'] if same(self.pubkey, n) else "")
            self.say("  %-*s  %s" % (w, shown(n), label) + self.theme.paint("prompt", mark))

    def slash(self, t):
        c = t[0]
        if c in ("/exit", "/quit"):
            return False
        if c == "/help":
            self.help(t)
        elif c == "/algo":
            if len(t) < 2:
                self.say(MSG['algo_show'] % (self.algo or "-"))
            elif t[1] == "-":
                self.algo = ""
            elif t[1] in all_algos():
                self.algo = t[1]
            else:
                self.err(MSG['algo_unknown'] % t[1])
        elif c == "/use":
            if len(t) != 3 or t[1] not in ("key", "pubkey"):
                self.err(MSG['use_usage'])
            elif t[2] != "-" and not os.path.isfile(t[2]):
                self.err(MSG['use_missing'] % t[2])
            else:
                setattr(self, t[1], "" if t[2] == "-" else t[2])
                self.status()
        elif c == "/keys":
            self.keys()
        elif c == "/explain":
            self.explain(t)
        elif c == "/cd":
            d = t[1] if len(t) > 1 else os.environ.get("HOME", ".")
            try:
                os.chdir(d)
                self.status()
            except OSError:
                self.err(MSG['cd_error'] % d)
        elif c == "/history":
            for line in self.hist[-20:]:
                self.say("  " + line)
        elif c == "/clear":
            sys.stdout.write("\033[2J\033[H")
            self.status()
        else:
            self.err(MSG['slash_unknown'] % c)
        return True

    # ── preparing and running a subcommand ─────────────────────────────
    def accepts_key(self, cmd, algo, slot, path):
        row = self.H._KEY_SITES.get((cmd, algo or "", slot))
        return row is not None and self.H._pem_file_label(path) in row[1]

    def cancelled(self):
        self.say(MSG['cancelled'], "hint")
        return None

    def guide(self, cmd, flag, hint, algo):
        algos = cmd_algos(cmd)
        if flag == "--algo" and algos:
            self.say(MSG['guide_heading'] % ("--algo" + (MSG['guide_hint'] % hint if hint else "")),
                     "heading")
            w = max(len(a) for a in algos) + 6
            per = max(1, (term_cols() - 2) // w)
            for k in range(0, len(algos), per):
                self.say("  " + "".join(MSG['guide_choice'] % (str(j + 1), "%-*s" % (w - 5, algos[j]))
                                        for j in range(k, min(k + per, len(algos)))).rstrip())
            a = self.ask(MSG['guide_algo_prompt'])
            if not a:
                return None
            if a.isdigit() and 1 <= int(a) <= len(algos):
                return algos[int(a) - 1]
            if a not in algos:
                self.err(MSG['guide_bad_choice'] % a)
                return None
            return a
        fits = [n for n in artifact_names() if self.accepts_key(cmd, algo, flag, n)][:FITS_MAX]
        line = flag + (MSG['guide_hint'] % hint if hint else "")
        if fits:
            line += MSG['guide_fits'] % ", ".join(shown(n) for n in fits)
        self.say(MSG['guide_heading'] % line, "heading")
        return self.ask(MSG['guide_prompt'] % flag) or None

    def prepare(self, t):
        """The argv to run: context filled, required flags asked for, one-time
        state and overwrites confirmed.  None cancels."""
        cmd = t[0]
        _help, flags, valued, req, algos = CMDS[cmd]
        if not tok_present(t, "--algo") and self.algo in algos:
            t += ["--algo", self.algo]
        algo = tok_value(t, "--algo")
        for ctx, slots in ((self.key, PRIVATE_SLOTS), (self.pubkey, PUBLIC_SLOTS)):
            if not ctx:
                continue
            for slot in slots:
                if tok_present(t, slot) or slot not in flags:
                    continue
                if self.accepts_key(cmd, algo, slot, ctx):
                    t += [slot, ctx]
                    break
        if "--help" in t[1:] or "-h" in t[1:]:
            return t
        # A flag the subcommand does not have goes straight to the CLI, whose
        # refusal names it; guiding first would ask about a line that cannot run.
        for i in range(1, len(t)):
            a = t[i]
            if a.startswith("--") and a.split("=", 1)[0] not in flags and t[i - 1] not in valued:
                return t
        for flag, hint in req:          # --algo first: it decides which keys fit
            if tok_present(t, flag):
                continue
            a = self.guide(cmd, flag, hint, tok_value(t, "--algo"))
            if not a:
                return self.cancelled()
            t += [flag, a]
        secret_out = cmd == "genpkey" or (cmd == "pkey" and not tok_present(t, "--pubout")
                                          and not tok_present(t, "--text"))
        if secret_out and "--out" in flags and not tok_present(t, "--out"):
            self.say(MSG['out_heading'], "heading")
            a = self.ask(MSG['out_prompt'])
            if not a:
                return self.cancelled()
            t += ["--out", a]
        if cmd == "threshold-respond":
            n = tok_value(t, "--nonce")
            if n and not self.confirm(MSG['confirm_nonce'] % n):
                return self.cancelled()
        if cmd == "sign" and tok_value(t, "--algo") in ONE_TIME_ALGOS:
            k = tok_value(t, "--key") or "?"
            if not self.confirm(MSG['confirm_one_time'] % (k, k)):
                return self.cancelled()
        for flag in valued:
            if flag.endswith("out"):
                p = tok_value(t, flag)
                if p and p != "-" and os.path.exists(p) and \
                        not self.confirm(MSG['confirm_overwrite'] % (flag, p)):
                    return self.cancelled()
        return t

    def run(self, t, changed):
        """One action: herradura.main(argv), in this process."""
        if changed:
            self.say(MSG['echo'] % " ".join([PROG] + [quote(a) for a in redact(t)]), "hint")
        real_out, real_err = sys.stdout, sys.stderr
        spinner = Spinner(self.theme, t[0], real_err)
        sys.stdout = _Stream(real_out, spinner.stop, self.theme)
        sys.stderr = _Stream(real_err, spinner.stop, self.theme)
        def before_prompt():            # a prompt is about to wait on the terminal
            spinner.stop()
            for st in (sys.stdout, sys.stderr):
                st.flush_line()
        self.H._BEFORE_PROMPT = before_prompt
        t0 = time.monotonic()
        code, interrupted = 0, False
        spinner.start()
        try:
            self.H.main(list(t))
        except SystemExit as e:
            code = e.code
        except KeyboardInterrupt:
            interrupted = True
        except Exception:
            spinner.stop()
            traceback.print_exc()
            code = 1
        finally:
            spinner.stop()
            self.H._BEFORE_PROMPT = None
            for s in (sys.stdout, sys.stderr):
                s.flush_line()
            sys.stdout, sys.stderr = real_out, real_err
        if interrupted:
            self.err(MSG['interrupted'])
            return 130
        if code is not None and not isinstance(code, int):   # sys.exit("message")
            sys.stderr.write(str(code) + "\n")
            code = 1
        el = time.monotonic() - t0
        code = code or 0
        if code:
            self.err(MSG['exit_status'] % code)
        elif el >= 1.0:
            self.say(MSG['elapsed'] % ("%.1f" % el), "ok")
        return code

    def handle(self, line):
        """One line.  False ends the session."""
        t, e = split_line(line)
        if t is None:
            self.err(MSG['parse_error'] % e)
            return True
        if t and t[0] in (PROG, "herradura", "herradura_cli.py"):
            t = t[1:]
        if not t:
            return True
        if t[0].startswith("/"):
            return self.slash(t)
        if t[0] in ("exit", "quit"):
            return False
        if t[0] == "shell":
            self.err(MSG['already_in_shell'])
        elif t[0] not in CMDS:
            self.err(MSG['not_subcommand'] % t[0])
        else:
            typed = len(t)
            u = self.prepare(list(t))
            if u is not None:
                self.run(u, len(u) != typed)
        return True

    def loop(self):
        self.hist_load()
        self.banner()
        self.status()
        if self.hist_link:
            self.say(MSG['history_link'] % shown(self.hist_path), "hint")
        try:
            while True:
                line, r = self.read_line(self.prompt())
                if r == 0:
                    break
                if r < 0:
                    continue
                self.remember(line)
                try:
                    if not self.handle(line):
                        break
                except KeyboardInterrupt:
                    sys.stdout.write("\n")
                    self.say(MSG['cancelled'], "hint")
        finally:
            self.hist_save()
        return 0


# ---------------------------------------------------------------------------
# Live feedback while an action runs
# ---------------------------------------------------------------------------

class Spinner:
    """Elapsed-time spinner on stderr, drawn once an action has run
    SPINNER_DELAY_MS with no output.  Its first write, or a secret prompt,
    stops it for good."""

    def __init__(self, theme, label, stream):
        self.theme, self.label, self.stream = theme, label, stream
        self.lock = threading.Lock()
        self.done = threading.Event()
        self.drawn = False
        self.t0 = time.monotonic()

    def start(self):
        if self.stream.isatty():
            threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        if self.done.wait(SPINNER_DELAY_MS / 1000):
            return
        i = 0
        while not self.done.is_set():
            with self.lock:
                if self.done.is_set():
                    break
                el = time.monotonic() - self.t0
                self.stream.write("\r" + self.theme.paint("prompt", FRAMES[i % len(FRAMES)])
                                  + " " + self.label + " "
                                  + self.theme.paint("hint", "%4.1fs" % el) + "\033[K")
                self.stream.flush()
                self.drawn = True
            i += 1
            self.done.wait(0.1)

    def stop(self):
        with self.lock:
            if self.done.is_set():
                return
            self.done.set()
            if self.drawn:
                self.stream.write("\r\033[K")
                self.stream.flush()


class _Stream:
    """sys.stdout / sys.stderr while an action runs: stands the spinner aside
    on the first write and colours complete verdict lines, text unchanged.
    A partial line is held until its newline, as the other shells do."""

    def __init__(self, real, on_write, theme):
        self._real, self._on_write, self._theme = real, on_write, theme
        self._part = ""
        self.buffer = _Buffer(real.buffer, self) if hasattr(real, "buffer") else None

    def write(self, s):
        self._on_write()
        if not self._theme.tier:
            return self._real.write(s)
        s = self._part + s
        lines = s.split("\n")
        self._part = lines.pop()
        for l in lines:
            r = verdict_role(l)
            self._real.write((self._theme.paint(r, l) if r else l) + "\n")
        return len(s)

    def flush_line(self):
        if self._part:
            r = verdict_role(self._part)
            self._real.write(self._theme.paint(r, self._part) if r else self._part)
            self._part = ""
        self._real.flush()

    def flush(self):
        self._real.flush()

    def __getattr__(self, name):
        return getattr(self._real, name)


class _Buffer:
    """The binary side: written through as is, after any held text."""

    def __init__(self, real, stream):
        self._real, self._stream = real, stream

    def write(self, b):
        self._stream._on_write()
        self._stream.flush_line()
        return self._real.write(b)

    def __getattr__(self, name):
        return getattr(self._real, name)


def run(H):
    """Entry point from herradura.main (TODO #467)."""
    if termios is None:
        sys.exit(MSG['unsupported'])
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit(MSG['needs_terminal'])
    if getattr(H, "_IN_SHELL", False):
        sys.exit(MSG['already_in_shell'])
    H._IN_SHELL = True
    try:
        return Shell(H).loop()
    finally:
        H._IN_SHELL = False
