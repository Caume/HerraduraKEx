// herradura_shell.go -- the Go CLI's interactive shell and one-shot secret
// prompts (TODO #469; Python's is herradura_shell.py, #467; C's
// herradura_shell.h, #468).
//
// `herradura_cli_go shell`, `-i`, or a bare `herradura_cli_go` with stdin and
// stdout both terminals.  The shell is a layer ON TOP of the one-shot CLI:
// every action re-runs this binary with that action's arguments -- the
// one-shot path itself -- so exits, refusals, files and formats are the CLI's
// own.  (Go cannot fork; re-running is its equivalent of C's fork.)  The shell
// decides only WHICH arguments to run:
//
//   - a plain line is a subcommand, as on the command line;
//   - the session context (/algo, /use) fills --algo and key flags the line
//     left out, only where the generated key-label table (keySites) accepts
//     the key;
//   - a required flag still missing is asked for (guided mode), from the
//     generated shellCmds, never from a list of its own;
//   - whenever the arguments differ from what was typed, the equivalent
//     one-shot command is printed.
//
// Secrets: the shell never asks for a secret itself; a passphrase flag given
// without a value is prompted for by the CLI (promptSecret, echo off).  A
// secret TYPED on a shell line is handed to the action through a pipe on fd 3
// (`--passphrase-file /dev/fd/3`), never as an argument a process listing
// shows, and the echo shows `--FLAG-file -`.  Such a line is kept out of
// history; the history file is written 0600 through writeOutFile.
package main

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Held to the current release by spec/check_docs_consistency.py A5 (TODO #363).
const shellVersionBanner = "Herradura Suite CLI v24.1.0"

var shellVersion = strings.TrimPrefix(shellVersionBanner, "Herradura Suite CLI v")

const shellTarget = "go"

type shellReq struct{ flag, hint string }

type shellCmd struct {
	cmd, help            string
	flags, valued        []string
	req                  []shellReq
	algos                []string
}

type shellProto struct {
	id, name, algoTag, subcommands, status, quantumResistant, classicalBits, notes string
}

// BEGIN GENERATED shell tables (spec/generate_spec.py, TODO #469) -- DO NOT EDIT.
var shellCmds = []shellCmd{
	{"cred-issue", "HCRED: issue a credential (Stern-F sig over user public key) (TODO #128 Batch 5)",
		[]string{"--in", "--our", "--out", "--rounds"},
		[]string{"--in", "--our", "--out", "--rounds"},
		[]shellReq{{"--our", "Issuer hpks-stern PRIVATE KEY PEM"}, {"--in", "User HCRED PUBLIC KEY (or PRIVATE KEY) PEM"}},
		[]string{}},
	{"cred-prove", "HCRED: generate a presentation proof (ZKBoo MPCitH) (TODO #128 Batch 5)",
		[]string{"--in", "--msg", "--out", "--rounds"},
		[]string{"--in", "--msg", "--out", "--rounds"},
		[]shellReq{{"--in", "User HCRED PRIVATE KEY PEM"}},
		[]string{}},
	{"cred-verify", "HCRED: verify a presentation proof (and optional credential) (TODO #128 Batch 5)",
		[]string{"--cred", "--issuer", "--min-rounds", "--msg", "--proof", "--pubkey", "--rounds"},
		[]string{"--cred", "--issuer", "--min-rounds", "--msg", "--proof", "--pubkey", "--rounds"},
		[]shellReq{{"--proof", "HCRED PROOF PEM"}, {"--pubkey", "User HCRED PUBLIC KEY (or PRIVATE KEY) PEM"}},
		[]string{}},
	{"dec", "Decrypt",
		[]string{"--ad", "--algo", "--in", "--key", "--out"},
		[]string{"--ad", "--algo", "--in", "--key", "--out"},
		[]shellReq{{"--algo", ""}, {"--in", ""}, {"--out", ""}},
		[]string{"hske", "hske-otp", "hske-nla1", "hske-nla2", "hske-nla3", "hske-duplex", "hske-duplex3", "hpke", "hpke-nl", "hpke-nl3", "hpke-stern-kem", "hpke-rnl-kem"}},
	{"decfile", "Decrypt and authenticate a .hkx file",
		[]string{"--algo", "--in", "--key", "--out"},
		[]string{"--algo", "--in", "--key", "--out"},
		[]shellReq{{"--key", "Session key PEM (from kex) or hex key file"}, {"--in", "Encrypted .hkx file"}, {"--out", "Output plaintext file"}},
		[]string{"hske-nla1"}},
	{"dgst", "Compute a digest (default: HFSCX-256, hex to stdout)",
		[]string{"--algo", "--in", "--out"},
		[]string{"--algo", "--in", "--out"},
		[]shellReq{{"--in", "Input file (use - for stdin)"}},
		[]string{"hfscx-256", "hfscx-256-ds"}},
	{"enc", "Encrypt",
		[]string{"--ad", "--aead", "--algo", "--in", "--key", "--out", "--pubkey"},
		[]string{"--ad", "--algo", "--in", "--key", "--out", "--pubkey"},
		[]shellReq{{"--algo", ""}, {"--in", ""}, {"--out", ""}},
		[]string{"hske", "hske-otp", "hske-nla1", "hske-nla2", "hske-nla3", "hske-duplex", "hske-duplex3", "hpke", "hpke-nl", "hpke-nl3", "hpke-stern-kem", "hpke-rnl-kem"}},
	{"encfile", "Encrypt a file of any size (AEAD, binary .hkx output)",
		[]string{"--algo", "--in", "--key", "--out"},
		[]string{"--algo", "--in", "--key", "--out"},
		[]shellReq{{"--key", "Session key PEM (from kex) or hex key file"}, {"--in", "Plaintext file to encrypt"}, {"--out", "Output .hkx file"}},
		[]string{"hske-nla1"}},
	{"genpkey", "Generate a private key",
		[]string{"--algo", "--bits", "--kdf-iterations", "--level", "--out", "--passphrase", "--passphrase-file", "--xmss-height"},
		[]string{"--algo", "--bits", "--kdf-iterations", "--level", "--out", "--passphrase", "--passphrase-file", "--xmss-height"},
		[]shellReq{{"--algo", ""}},
		[]string{"hcred", "hkex-gf", "hkex-rnl", "hpke", "hpke-nl", "hpke-nl3", "hpke-rnl-kem", "hpke-stern", "hpke-stern-kem", "hpks", "hpks-nl", "hpks-stern", "hpks-wots", "hpks-xmss", "hpks-zkp-nl", "oprf"}},
	{"kex", "Key exchange",
		[]string{"--algo", "--kdf", "--our", "--our-kem", "--out", "--their", "--their-kem"},
		[]string{"--algo", "--kdf", "--our", "--our-kem", "--out", "--their", "--their-kem"},
		[]shellReq{{"--algo", ""}, {"--their", ""}, {"--out", ""}},
		[]string{"hkex-gf", "hkex-rnl", "hybrid-rnl-stern"}},
	{"oprf-blind", "OPRF client step 1: hash input and blind (TODO #80)",
		[]string{"--bits", "--in", "--out"},
		[]string{"--bits", "--in", "--out"},
		[]shellReq{{"--in", "Input bytes to blind (file or - for stdin)"}},
		[]string{}},
	{"oprf-eval", "OPRF server step: evaluate blinded input with OPRF key (TODO #80)",
		[]string{"--in", "--key", "--out"},
		[]string{"--in", "--key", "--out"},
		[]shellReq{{"--key", "OPRF PRIVATE KEY PEM (server key)"}, {"--in", "OPRF CLIENT STATE PEM (from oprf-blind)"}},
		[]string{}},
	{"oprf-unblind", "OPRF client step 2: unblind server response to get PRF output (TODO #80)",
		[]string{"--eval", "--out", "--state"},
		[]string{"--eval", "--out", "--state"},
		[]shellReq{{"--state", "OPRF CLIENT STATE PEM (from oprf-blind)"}, {"--eval", "OPRF EVALUATION PEM (from oprf-eval)"}},
		[]string{}},
	{"pake-demo", "aPAKE: run full register+login demo (both sides) (TODO #80 Batch 4)",
		[]string{"--key", "--password", "--password-file"},
		[]string{"--key", "--password", "--password-file"},
		[]shellReq{{"--key", "OPRF PRIVATE KEY PEM"}},
		[]string{}},
	{"pake-register", "aPAKE: register user and output server record PEM (TODO #80 Batch 4)",
		[]string{"--key", "--out", "--password", "--password-file"},
		[]string{"--key", "--out", "--password", "--password-file"},
		[]shellReq{{"--key", "OPRF PRIVATE KEY PEM (server OPRF key)"}},
		[]string{}},
	{"pkey", "Display or extract a key",
		[]string{"--decrypt", "--in", "--out", "--passphrase", "--passphrase-file", "--pubout", "--text"},
		[]string{"--in", "--out", "--passphrase", "--passphrase-file"},
		[]shellReq{{"--in", ""}},
		[]string{}},
	{"rand", "Generate deterministic bytes from an HDRBG seed/state",
		[]string{"--bytes", "--hex", "--out", "--personalization", "--reseed", "--seed", "--state"},
		[]string{"--bytes", "--out", "--personalization", "--reseed", "--seed", "--state"},
		[]shellReq{},
		[]string{}},
	{"sign", "Sign a message or generate a ZKP",
		[]string{"--algo", "--digest", "--in", "--key", "--out", "--ring", "--rounds"},
		[]string{"--algo", "--digest", "--in", "--key", "--out", "--ring", "--rounds"},
		[]shellReq{{"--algo", ""}, {"--key", ""}, {"--in", ""}, {"--out", ""}},
		[]string{"hpks", "hpks-nl", "hpks-stern", "rnl-sigma", "nl-zkboo", "nl-zkbpp", "hpks-xmss", "hpks-wots", "hpks-ring"}},
	{"threshold-aggregate", "HPKS-T phase 2 (coordinator): build aggregate PEM from commitments",
		[]string{"--commit", "--commits", "--digest", "--in", "--out"},
		[]string{"--commit", "--commits", "--digest", "--in", "--out"},
		[]shellReq{{"--in", "Message file to sign"}, {"--out", "Output aggregate PEM (broadcast to all signers)"}},
		[]string{}},
	{"threshold-combine", "HPKS-T phase 4 (coordinator): combine partial sigs into final sig",
		[]string{"--aggregate", "--out", "--partial", "--partials"},
		[]string{"--aggregate", "--out", "--partial", "--partials"},
		[]shellReq{{"--aggregate", "Aggregate PEM from threshold-aggregate"}, {"--out", "Output HPKST SIGNATURE PEM"}},
		[]string{}},
	{"threshold-commit", "HPKS-T phase 1: generate nonce and commitment PEMs",
		[]string{"--commit-out", "--key", "--nonce-out"},
		[]string{"--commit-out", "--key", "--nonce-out"},
		[]shellReq{{"--key", "hpks or hpks-nl private key PEM"}, {"--commit-out", "Output commitment PEM (share with coordinator)"}, {"--nonce-out", "Output nonce PEM (keep secret"}},
		[]string{}},
	{"threshold-respond", "HPKS-T phase 3: produce partial signature PEM",
		[]string{"--aggregate", "--commit", "--commits", "--digest", "--in", "--key", "--nonce", "--out"},
		[]string{"--aggregate", "--commit", "--commits", "--digest", "--in", "--key", "--nonce", "--out"},
		[]shellReq{{"--key", "hpks or hpks-nl private key PEM"}, {"--aggregate", "Aggregate PEM from coordinator"}, {"--nonce", "Nonce PEM from threshold-commit"}, {"--out", "Output partial signature PEM"}, {"--in", "The message being signed: respond recomputes e = H(R, message) and re..."}},
		[]string{}},
	{"twk", "Tweakable wide-block encrypt/decrypt a 256-bit block (78.B)",
		[]string{"--bidx", "--context", "--decrypt", "--encrypt", "--in", "--key", "--out", "--sector", "--v3"},
		[]string{"--bidx", "--context", "--in", "--key", "--out", "--sector"},
		[]shellReq{{"--key", "256-bit session key: a SESSION KEY PEM or a 0x hex file"}, {"--in", "Input file (exactly 32 bytes)"}},
		[]string{}},
	{"verify", "Verify a signature or ZKP proof",
		[]string{"--algo", "--digest", "--in", "--min-rounds", "--pubkey", "--ring", "--sig"},
		[]string{"--algo", "--digest", "--in", "--min-rounds", "--pubkey", "--ring", "--sig"},
		[]shellReq{{"--algo", ""}, {"--in", ""}, {"--sig", ""}},
		[]string{"hpks", "hpks-nl", "hpks-stern", "rnl-sigma", "nl-zkboo", "nl-zkbpp", "hpks-xmss", "hpks-wots", "hpks-ring", "hpks-t"}},
}

var shellProtocols = []shellProto{
	{"apake", "aPAKE (asymmetric password-authenticated key exchange)", "", "pake-demo pake-register", "pedagogical", "False", "~36.5 (n=256), inherited from the OPRF", "Asymmetric PAKE: the server record stores F(oprf_key, password) so that a stolen database cannot be attacked offline. That property is exactly what the oprf row breaks -- oprf_key is recoverable in ~2^36.5 group operations from one observed transcript, so a compromised database IS offline-guessable at the deployed n, which voids the construction's entire purpose. Independently, the shipped ZKBoo parameters are demo-grade (_HPAKE_ZKP_N = 32, _HPAKE_ROUNDS = 16, soundness error ~0.15%; production needs 219 rounds). Reached through the pake-register/pake-demo subcommands rather than an --algo tag, which is why it had no entry here at all before TODO #238."},
	{"fpe", "fpe", "", "", "production", "conjectured", "", "The arbitrary-length CONTEXT tweak, reached as `twk --context STR` rather than an --algo tag; it was its own `fpe` subcommand until TODO #443 (v22.0.0) renamed it and left `fpe` refused by name in all four CLIs. The construction and its tag (0x20) did not change, so `twk --context` reproduces and decrypts every ciphertext `fpe` wrote. BROKEN AS NAMED is what the old name claimed: this is not format-preserving encryption in the SP 800-38G (FF1/FF3-1) sense. It has no radix, no length and no domain -- it maps exactly 32 bytes to 32 bytes (any other length is refused since v16.0.0, TODO #377) and returns raw binary, so a 16-digit card number comes back as 32 bytes of binary; that is why the rename was the fix rather than a radix. It is NOT the same function as the (sector, bidx) tweak at any context length: TODO #242 (v4.0.0) separated them with tag 0x20 against twk's 0x21 and length-encoded the key/tweak boundary, so `twk --sector/--bidx --decrypt` does not undo `twk --context --encrypt` -- which is why the two tweak forms are refused together on one command line. (Before v4.0.0 both derived their subkey as the unseparated HFSCX-256(key || tweak) and a 12-byte context DID collide; that is history, not behaviour.) As a construction it is HSKE-NL-A2's nl_fscx_revolve_v2. Do not use where the output format must survive. v4.0.0 also rejection-samples the derived subkey away from the degenerate affine class, and runs it at R_VALUE=192 rather than I_VALUE=64. Implementing a real FF1/FF3-1 domain is still open and belongs under its own name (TODO #443 option 3). Wire-format breaking in v4.0.0 -- every earlier fpe ciphertext is undecryptable, silently, since the output is an unauthenticated permutation; see MIGRATING.md section 8. The v22.0.0 rename breaks no ciphertext: only the command name."},
	{"fpe-v3", "FPE-V3 (`twk --context --v3`, NL-FSCX v3 block permutation)", "", "", "production", "conjectured", "", "Reached as `twk --context STR --v3` (as `fpe --v3` until TODO #443 renamed it in v22.0.0; the tag 0x22 and the construction did not change), a flag on an existing subcommand rather than a new subcommand or an --algo tag (TODO #255 recorded the choice explicitly: fpe and twk are already filed by cli_binding rather than by tag, the flag keeps every other option identical between the two variants, and a new subcommand would have doubled a surface that TODO #241 found confusing enough already). STILL BROKEN AS NAMED, and the v3 round does not touch that: it is still not format-preserving encryption in the SP 800-38G sense -- no radix, no length, no domain, 32 bytes in and 32 raw bytes out. The v3 variant does inherit TODO #242's fixes (domain separation, length-encoded key/tweak boundary) with its own tag 0x22, so it is separated from twk --v3 (0x23) and from both v2 variants; the same (key, ctx) never yields the same subkey across the four. Its subkey derivation is a single hash with NO rejection loop, unlike v2's: a loop would reject ~2^-129 of subkeys for a degeneracy v3 does not have, while implying the rest had been screened for one that it does. The NL-FSCX v3 round is the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). It is ADDED alongside v2, not a replacement: no stored artifact changes and the v2 tag keeps working. Its margin is wider than v2's and for the first time in this family it rests in part on a PROOF -- chi gives the round an unconditional per-round DIFFERENTIAL floor of 4 - log2(5) = 1.6781 bits, a bound on the round's own DDT entry, which clears v3's own bar of 1.6 (256 bits over 160 rounds) at every width, so v3 has a proven differential trail bound at n = 256 (at 1.05x) where v2 provably has none (its linear-then-add-constant round hands every key a probability-1 one-round differential). The 1-bit LINEAR floor is layer-wise only: the round's own proven linear floor is 0.1926 bits, below the 0.8 bar (TODO #342, SecurityProofs-10.md 11.52). There is deliberately NO key check: both v2 weak classes dissolve under chi and there is no chi-specific class to screen, proven exhaustively rather than sampled (SecurityProofs-8.md 11.34.4). IT ARRIVES DEMO-ONLY ANYWAY, and that is the point of the rating: v3 still has no PRP/SPRP reduction, and no LINEAR trail bound at realistic width -- its exact asymptotic linear slope clears 0.8 for every key at n = 10 (least 1.47x) and every sampled key at n = 14 and 17 (TODO #257 item 3), but those are small widths, not a bound; the margin has a proven ceiling, since the LSB row receives no carry and its cycles cost the same at every width, capping the worst key's linear slope at 1.415, at most 1.77x the bar at n = 256 (SecurityProofs-10.md §11.53) -- and differential hulls are not covered. A wider margin is not a promotion."},
	{"hcred", "HCRED (hybrid credential)", "hcred", "", "research", "conjectured", "", "Hybrid Ring-LWR + Stern-F credential over a unified ZKBoo-(2,3) MPC-in-the-head circuit. All four CLIs dispatch cred-issue/cred-prove/cred-verify -- the \"Python and C CLI only, not in Go\" note this row used to carry was stale, and nothing checked it (TODO #238)."},
	{"hdrbg", "hdrbg", "", "rand", "demo-only", "conjectured", "", "Fast-key-erasure deterministic bit generator over HFSCX-256 and NL-FSCX v1 (TODO #96), reached through the `rand` subcommand rather than an --algo tag. NOT an SP 800-90A DRBG and does not claim to be: no health tests, no prediction-resistance request path, no entropy-source assessment, and no reseed counter beyond the output-block bound -- absent by design, not broken. DRBG_MAX_BLOCKS = 2^20 is derived rather than arbitrary: it holds the state-walk collision probability at 2^-179.8 against a 2^-128 requirement (nl_fscx_v1_ratchet_collision.py section 5). Effective state entropy is ~2^218.8 rather than 2^256, because the non-bijective walk's image contracts. Sound as a deterministic expander for seed material that is already full-entropy, under the block bound; not a drop-in RNG. Backtracking resistance is best-effort in Python (immutable ints cannot be erased); the C port erases. Classified in TODO #241."},
	{"hfscx-256", "HFSCX-256 (Merkle-Damgard hash)", "hfscx-256", "", "production", "conjectured", "256-bit digest; 128-bit collision resistance in the ideal-random-function model; >= 336-bit differential trail floor on the 192-round Matyas-Meyer-Oseas compression function (TODO #347, #351)", "COMPRESSION MOVED TO MATYAS-MEYER-OSEAS by TODO #351 (v11.0.0): v10.0.0-v10.0.4's Davies-Meyer step let a message block choose v1's B, and for B in {0, 2^255} the round is affine-nilpotent, so at 192 rounds a zero block was the identity and H(b || 0^32) = H(0^32 || b) for every 32-byte b. The chaining value is now B; the new DeltaB = 0 shape costs >= 336 bits in the trail-weight model (SecurityProofsCode/hfscx_mmo_compression.py, SecurityProofs-10.md 11.75). RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). Earlier: DEMOTED to demo-only by TODO #346 (v9.5.67): NL-FSCX v1 has a key- and width-independent iterative differential (beta = 2^254 + 1, alpha = 2^255 + 2^254 + 1) holding with probability exactly 1/4 per round, so the compression function has a semi-free-start collision characteristic (Delta h = alpha, Delta m = beta) at 2^-128 over its 64 rounds -- exactly the birthday bound, zero margin, and a ceiling since other paths only add probability. It is not a collision of the hash, which needs Delta h = 0 (no entry into or exit from the core of weight <= 22 within 3 rounds was found). 256-bit Merkle-Damgard hash on NL-FSCX v1 with Davies-Meyer feed-forward, re-derived in the ideal-random-function model under TODO #215. The generic Merkle-Damgard weaknesses apply and are not defects of this construction: Joux multicollisions and Kelsey-Schneier expandable-message second preimages both work against it as against any MD hash without a wide pipe. The compression function's own differential profile rests on the NL-FSCX v1 PRF conjecture, so treat the classification as conditional on that."},
	{"hfscx-256-ds", "HFSCX-256-DS (domain-separated variant)", "hfscx-256-ds", "", "production", "conjectured", "", "hfscx-256 with an explicit domain-separation parameter; same construction, same caveats, distinct digests per tag. Demoted with hfscx-256 by TODO #346, restored with it by TODO #347 (v10.0.0)."},
	{"hkex-gf", "HKEX-GF (Diffie-Hellman over GF(2^n)*)", "hkex-gf", "", "pedagogical", "False", "~36.5 (n=256)", "GF(2^n)* Diffie-Hellman. The binding classical attack is Pohlig-Hellman: the group order 2^256-1 has a 73-bit largest prime factor, so a discrete log costs about 2^36.5 group operations in constant memory (TODO #212, SecurityProofs-3.md 9.2.4) -- days on a single core, not the ~80-90 bits the function field sieve would suggest. NIST SP 800-57 Rev.5 (2020) and ENISA (2022) also deprecate GF(2^n)* groups for new designs; not suitable for production use at any deployed n."},
	{"hkex-rnl", "HKEX-RNL (Ring-LWR key exchange)", "hkex-rnl", "", "production", "conjectured", "~206 Core-SVP at n=1024/p=4096 (~187 quantum); the pre-v2.7.19 n=256 ring was worth only ~32/~29", "Ring-LWR key exchange at ring dimension 1024 (TODO #223). Keys generated before v2.7.19 used n=256 and are insecure — regenerate them, see MIGRATING.md section 4. The ring dimension is separate from the derived session key width, which stays 256 bits. Protocol caveats unrelated to the parameters still apply: the reconciliation hint is unauthenticated, and m_blind's uniformity rests on the initiator's RNG (TODO #89)."},
	{"hpke", "HPKE (El Gamal encryption over GF(2^n)*)", "hpke", "", "pedagogical", "False", "~36.5 (n=256)", "El Gamal encryption over GF(2^n)*; same group-choice caveat as hkex-gf, and the same ~2^36.5 Pohlig-Hellman recovery of the decryption key. Independently, the FSCX encryption layer leaks 126 of 256 linear functionals of the plaintext from the ciphertext alone (TODO #210, SecurityProofs-1.md 1.3.1)."},
	{"hpke-nl", "HPKE-NL (NL-FSCX-hardened El Gamal, classical only)", "hpke-nl", "", "pedagogical", "False", "~36.5 (n=256)", "NL-FSCX-hardened El Gamal over the same GF(2^n)* group as hpke, with the same ~2^36.5 Pohlig-Hellman recovery of the decryption key. Same `deprecated` -> `pedagogical` correction as hpks-nl (TODO #238)."},
	{"hpke-nl3", "HPKE-NL3 (NL-FSCX v3-hardened El Gamal, classical only)", "hpke-nl3", "", "pedagogical", "False", "~36.5 (n=256)", "hpke-nl's shape over the v3 round, with its own PEM labels. PEDAGOGICAL FOR THE SAME REASON hpke-nl IS, AND THE v3 ROUND DOES NOT HELP: the break is Pohlig-Hellman against the GF(2^n)* group, which recovers the decryption key in ~2^36.5 work without touching the symmetric layer at all. Hardening that layer changes nothing. Shipped for parity with the rest of the v3 family and to keep the cross-language matrix symmetric, not because it is usable. The NL-FSCX v3 round is the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). It is ADDED alongside v2, not a replacement: no stored artifact changes and the v2 tag keeps working. Its margin is wider than v2's and for the first time in this family it rests in part on a PROOF -- chi gives the round an unconditional per-round DIFFERENTIAL floor of 4 - log2(5) = 1.6781 bits, a bound on the round's own DDT entry, which clears v3's own bar of 1.6 (256 bits over 160 rounds) at every width, so v3 has a proven differential trail bound at n = 256 (at 1.05x) where v2 provably has none (its linear-then-add-constant round hands every key a probability-1 one-round differential). The 1-bit LINEAR floor is layer-wise only: the round's own proven linear floor is 0.1926 bits, below the 0.8 bar (TODO #342, SecurityProofs-10.md 11.52). There is deliberately NO key check: both v2 weak classes dissolve under chi and there is no chi-specific class to screen, proven exhaustively rather than sampled (SecurityProofs-8.md 11.34.4). IT ARRIVES DEMO-ONLY ANYWAY, and that is the point of the rating: v3 still has no PRP/SPRP reduction, and no LINEAR trail bound at realistic width -- its exact asymptotic linear slope clears 0.8 for every key at n = 10 (least 1.47x) and every sampled key at n = 14 and 17 (TODO #257 item 3), but those are small widths, not a bound; the margin has a proven ceiling, since the LSB row receives no carry and its cycles cost the same at every width, capping the worst key's linear slope at 1.415, at most 1.77x the bar at n = 256 (SecurityProofs-10.md §11.53) -- and differential hulls are not covered. A wider margin is not a promotion. Unlike hpke-nl, encryption does NOT resample the ephemeral scalar: there is no affine-degenerate key class to sample past."},
	{"hpke-rnl-kem", "HPKE-RNL-KEM (Saber-style LWR KEM on HKEX-RNL's ring)", "hpke-rnl-kem", "", "research", "conjectured", "~241 Core-SVP at n=1024/p=1024 (~219 quantum), on the same in-repo estimator as hkex-rnl", "Saber-style LWR KEM on HKEX-RNL's ring (TODO #455, v22.1.0): n=1024, q=65537, CBD(1) secrets, b and u rounded to p=1024, v to T=8, one message bit per coefficient for 256 bits. FO transform with implicit rejection: (Kbar, r) = G(m, H(pk)), s' expanded from r, decapsulation re-encrypts and returns KDF(z, H(ct)) on any mismatch, never an error. G, H, KDF and the expander are HFSCX-256-DS under tags 0x16-0x19 (TODO #450's rule). Decryption failure is bounded below 2^-307 per ciphertext by Chernoff over the exact rounding-error laws (an upper bound), and Core-SVP is ~241 classical / ~219 quantum bits (SecurityProofs-10.md 11.99, gated by rnl_kem_lwr.py). The private key is the 64-byte seed pair (d, z); the public key (1312 B) is re-derived from d. RESEARCH, not production: the construction and its four ports are new, the hardness figure comes from the same unreviewed in-repo estimator as hkex-rnl, and the FO proof models HFSCX-256 as a random oracle. It must NOT be paired with hkex-rnl as a hybrid: both halves would rest on the same ring at the same q (11.99.5). Promotion is a separate decision."},
	{"hpke-stern", "HPKE-Stern-F (Niederreiter KEM)", "hpke-stern", "", "demo-only", "conjectured", "", "Niederreiter KEM (Stern-based). Demo uses a known error vector e'. NO CONFIDENTIALITY: the CLI ciphertext carried e', and K = hash(seed, e') needs only the PUBLIC seed, so anyone holding the ciphertext and the public key decrypted it (found by TODO #410). TODO #413 (v20.0.0) removed enc/dec --algo hpke-stern from every CLI; hpke-stern-kem decodes with the private key. The tag remains a genpkey key type, a Stern signing key (the same error vector + seed as hpks-stern), and the suites keep the library functions as a demonstration."},
	{"hpke-stern-kem", "HPKE-Stern-KEM (Niederreiter KEM, alternate encoding)", "hpke-stern-kem", "", "demo-only", "conjectured", "", "Niederreiter/QC-MDPC KEM with a real Black-Gray-Flip (BGF) syndrome decoder (qcmdpc_keygen/encap/decap_bgf) -- unlike hpke-stern, decap does not need the plaintext error vector. BIKE-128 parameters (r=12323, d=71, t=134), adopted verbatim in TODO #276 together with BIKE's decoder -- its syndrome-adaptive threshold rule (a FUNCTION of the syndrome weight, not a constant in d) and NbIter=5. These replaced the toy set r=523, d=15, t=18 that shipped through v6.7.3, whose measured DFR was 0.264% per encapsulation (2^-8.6, n=120000, TODO #218) against the 2^-128 IND-CCA2 needs, and whose underlying QC syndrome-decoding instance was worth about 2^21 classical operations (TODO #276: Dumer with the quasi-cyclic speedups, calibrated against BIKE's three published levels; SecurityProofs-5.md 11.8.9) -- the binding constraint, and below even the Stern-F signature at a quarter the length, because ISD tracks the relative distance t/N. Reclassified demo-only in TODO #218, which listed four blockers; TODO #235 closed the two that were missing constructions rather than parameter choices, and TODO #276 closed the parameter one. Keygen screens weak keys (distance-spectrum multiplicity capped at QCMDPC_MAX_MULT=6 at these parameters -- a retry-budget choice stated in advance rather than the measured cliff the old bound of 5 was, though TODO #285 has since measured the cliff too and puts it at multiplicity 31-32, leaving the bound conservative by about 5x: what is unmeasurable at these parameters is a DFR DIFFERENCE among ORDINARY keys, and a weak key fails near 100% of the time). Since TODO #447 (v21.0.0) it uses BIKE's Fujisaki-Okamoto transform with implicit rejection: the sender draws m, derives e = H(m), and sends (c0, c1) = (e0 + e1*h_pub, m XOR L(e)) with K = K(m, c0, c1); decapsulation accepts only if the decoder succeeds AND H(m') = e', and otherwise returns K(z, c0, c1) instead of reporting a failure, so the GJS reaction attack has no oracle. H, L and K are HFSCX-256-DS under tags 0x13, 0x14 and 0x15 (TODO #450, SecurityProofs-5.md 11.8.12). Before #447 the sender chose e and only wt(e)=t was checked, so a sender could pick an error that fails to decode for every key (TODO #445). STILL DEMO-ONLY, and the reason has changed rather than gone: the DFR at these parameters is not measurable here -- that is precisely what the change bought -- so 2^-128 is INHERITED from BIKE's published analysis of BIKE's decoder, and this is a reimplementation of that decoder whose equivalence is checked by testing rather than proven, over a suite-specific FSCX-based PRF rather than BIKE's. Promotion is a separate decision from the parameter change and is not made here. CliTest scripts that decapsulate still source CliTest/lib_dfr.sh (TODO #221); at these parameters its retries are expected never to fire, which is the desired end state rather than evidence the policy is unneeded. Two consequences for callers: a decoding failure is silent (it surfaces as a shared secret the peer disagrees with, never an error), and the ciphertext and session key changed at TODO #447 -- the ciphertext gained the 32-byte c1 and the key is HFSCX-256-DS(0x15, m || c0 || c1) -- so pre-v21 builds do not interoperate; see MIGRATING.md. An imported private key is still unscreened."},
	{"hpks", "HPKS (Schnorr signature over GF(2^n)*)", "hpks", "", "pedagogical", "False", "~36.5 (n=256)", "Schnorr signature over GF(2^n)*; same group-choice caveat as hkex-gf, and the same ~2^36.5 Pohlig-Hellman key recovery, which yields arbitrary forgery. The challenge omits the public key, so about half of all signatures (those with gcd(e, 2^n - 1) > 1) also verify under a publicly computable second key C*z with z^e = 1: key substitution, not forgery; accepted (TODO #415)."},
	{"hpks-nl", "HPKS-NL (NL-FSCX-hardened Schnorr, classical only)", "hpks-nl", "", "pedagogical", "False", "~36.5 (n=256)", "NL-FSCX-hardened Schnorr over the same GF(2^n)* group as hpks, so the same ~2^36.5 Pohlig-Hellman key recovery applies unchanged -- the NL-FSCX challenge hardens the hash, not the group. NOT quantum-resistant despite the 'NL' naming suggesting a PQC upgrade; that claim is withdrawn and no lattice-based replacement is planned. This row said `deprecated` until TODO #238, which conflated the withdrawn PQC *claim* with the algo being superseded: it is neither superseded nor removed -- it still ships in all four implementations and is covered by the cross-language matrix. `pedagogical` is what SECURITY.md has always said, and matches hpks. Since v12.0.0 (TODO #348) the challenge is HFSCX-256-DS(0x30, R || msg) truncated to n bits, not nl_fscx_revolve_v1(R, msg, n/4), which put the signer's msg in v1's B. That challenge omits the public key, so hpks's key substitution applies (about half of all signatures also verify under a publicly computable second key); accepted (TODO #415)."},
	{"hpks-ring", "HPKS-Ring (anonymous ring signature)", "hpks-ring", "", "demo-only", "conjectured", "", "Redesigned in v20.0.0 (TODO #415): ONE Stern proof over the ring's block-diagonal statement diag([H_i | s_i]), proving that the signer knows one member's weight-t error under a block and position shuffle that hides which. Three valid openings of one round give a member's key, so a forger answers at most two challenges in three: (2/3)^219 < 2^-128 at the CLI's 219 rounds. The challenge binds the message, the canonical (sorted) ring and every commitment; salted commitments keep the signer hidden even from someone holding every member's key. The OR-composition it replaces (signatures labelled HERRADURA HPKS-RING SIGNATURE) was forgeable with no member's key and is refused by every CLI. Demo-only like hpks-stern: N = 256 is a ~24-38-bit instance; the 128-bit instance is the long form, N = 2304. Assembly/Arduino run the same construction as a 32-bit demo, N = 32, k = 2, 4 rounds (TODO #424)."},
	{"hpks-stern", "HPKS-Stern-F (Fiat-Shamir signature from Stern ZKID)", "hpks-stern", "", "demo-only", "conjectured", "~56-60 at shipped SDF_ROUNDS=32 (production requires SDF_PRODUCTION_ROUNDS=219 for 128-bit soundness)", "Fiat-Shamir signature from the Stern identification protocol (syndrome decoding). Shipped SDF_ROUNDS=32 is a demo parameter; herradura.h emits a #pragma message warning at compile time when SDF_ROUNDS < SDF_PRODUCTION_ROUNDS. The round count is a per-signature wire field (item[1] of the DER SEQUENCE), not a compile-time constant: all four CLIs accept `sign --rounds` and any reader accepts any count in [1, SDF_MAX_ROUNDS] regardless of its own SDF_ROUNDS, which is only the signing default (TODO #236). Before that the C reader rejected any count != SDF_ROUNDS, so two C builds were mutually unreadable and cross-language HCRED interop ran only at 32 rounds. Round count and instance hardness are independent axes -- 219 rounds over the deployed N=256 is still ~24-38 bits and still demo-only. The 128-bit instance is the long form, N=2304 (genpkey --level 128, TODO #382; SPEC.md 11.1): 256-bit commitments, ~2^133 classical by depth-3 BJMM (TODO #429)."},
	{"hpks-t", "HPKS-T (threshold Schnorr signature)", "hpks-t", "", "pedagogical", "False", "~36.5 (n=256)", "Threshold / aggregate Schnorr over GF(2^n)* (herradura.h 4074), with signing split across the commit/aggregate/respond/combine subcommands and only verification behind the --algo tag. It is the same group as hpks, so it carries the same ~2^36.5 Pohlig-Hellman recovery of a signer's share, which yields arbitrary forgery -- thresholding distributes trust in the signing protocol, it does not raise the hardness of the underlying group. This row said `production` until TODO #238: hpks was reclassified pedagogical under TODO #212 and nothing propagated that to the threshold variant, which is the same class of drift TODO #237 found three of."},
	{"hpks-wots", "HPKS-WOTS (Winternitz one-time signature)", "hpks-wots", "", "production", "conjectured", "", "RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). The chain step is 192 rounds too. Winternitz one-time signature (hash-based). Strictly one-time -- reuse of a WOTS key is refused by the CLI. Demoted with hfscx-256 by TODO #346 (v9.5.67): its security is that hash's, whose compression function has zero proven margin against semi-free-start collisions; see hfscx-256."},
	{"hpks-xmss", "HPKS-XMSS (stateful hash-based signature)", "hpks-xmss", "", "production", "conjectured", "", "RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). Earlier: demoted with hfscx-256 and hpks-wots by TODO #346 (v9.5.67); see hfscx-256. Stateful hash-based signature (XMSS over the WOTS chains of hpks-wots), with the next-unused leaf index kept in a <keyfile>.idx sidecar. Security rests on HFSCX-256's collision resistance and on that state being preserved: reusing a leaf index breaks the one-time property of the WOTS key at that leaf, so a restored-from-backup key must not be signed with again. Reclassified in TODO #238: this row said `pedagogical` because it was a Python-only prototype, which stopped being true at TODO #201/#208 -- all four implementations (C, Go, Python, Java) ship it and interoperate, proven per-release by CliTest/test_cross_lang_matrix.sh. Nothing checked the claim, which is what this item was filed about."},
	{"hpks-zkp-nl", "HPKS-ZKP-NL (keygen for ZKBoo/ZKB++)", "hpks-zkp-nl", "", "demo-only", "conjectured", "", "Key-generation entry point for the ZKB[oo/++] proof-of-knowledge protocols. It produces nothing but a keypair, so it has no soundness of its own -- its status is whatever the proofs consuming it are worth, and both nl-zkboo and nl-zkbpp ship at ZKP_NL_DEMO_ROUNDS=4 against the ZKP_NL_PROD_ROUNDS=219 needed for 128-bit soundness. Aligned with them in TODO #238; `production` for a keygen whose only consumers are demo-only was a classification with nothing behind it."},
	{"hske", "HSKE (classical symmetric encryption)", "hske", "", "pedagogical", "False", "", "Classical symmetric encryption via FSCX_REVOLVE; not quantum-resistant by design (a symmetric primitive, not a PQC construction). Reclassified from production under TODO #210: the key enters fscx_revolve only through the singular map M*S_i, whose co-rank is 126 of 256 at the deployed i = n/4, so the ciphertext alone discloses 126 linear functionals of the plaintext for every key (SecurityProofs-1.md 1.3.1, W9). Use hske-nla1/hske-nla2 instead."},
	{"hske-duplex", "HSKE-Duplex (single-pass AEAD)", "hske-duplex", "", "research", "conjectured", "", "Arbitrary-length single-pass AEAD: a MonkeyDuplex-style sponge using nl_fscx_revolve_v2 as the permutation (TODO #95 Option 2). Reclassified from production under TODO #237 to match both the proofs and the implementation's own banner: SecurityProofs-6.md 11.9 calls the single-pass sponge \"open research\" requiring the differential/linear characterisation of the v2 permutation tracked in TODO #99, and herradura.h marks it \"RESEARCH CONSTRUCTION -- not for production use without further cryptanalysis\". Bijectivity of v2 is proven; its standalone sponge profile is not. Use hske-nla1 --aead, whose encrypt-then-MAC tag rests on the studied \"v1 is a PRF\" assumption instead. Its tweak (the v2 permutation's B, HFSCX-256 of the key and nonce) is NOT screened by nl_v2_key_is_valid (TODO #359): about 2^-96 of tweaks fall below the screen's cut and 2^-121 in the short-arc class measured weak, and only a chosen-nonce decrypt querier can search for one, blind, at about 2^121 queries a hit (SecurityProofs-10.md 11.81.2, 11.81.4). Recorded rather than fixed, since a rehash would change this research row's wire format."},
	{"hske-duplex3", "HSKE-Duplex-V3 (single-pass AEAD over NL-FSCX v3)", "hske-duplex3", "", "research", "conjectured", "", "hske-duplex's MonkeyDuplex sponge over the v3 permutation, with its own domain-separation strings and its own format tag (4, against v2's 3), so a v2 artifact is rejected by the parser rather than surfacing as an opaque tag mismatch. The NL-FSCX v3 round is the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). It is ADDED alongside v2, not a replacement: no stored artifact changes and the v2 tag keeps working. Its margin is wider than v2's and for the first time in this family it rests in part on a PROOF -- chi gives the round an unconditional per-round DIFFERENTIAL floor of 4 - log2(5) = 1.6781 bits, a bound on the round's own DDT entry, which clears v3's own bar of 1.6 (256 bits over 160 rounds) at every width, so v3 has a proven differential trail bound at n = 256 (at 1.05x) where v2 provably has none (its linear-then-add-constant round hands every key a probability-1 one-round differential). The 1-bit LINEAR floor is layer-wise only: the round's own proven linear floor is 0.1926 bits, below the 0.8 bar (TODO #342, SecurityProofs-10.md 11.52). There is deliberately NO key check: both v2 weak classes dissolve under chi and there is no chi-specific class to screen, proven exhaustively rather than sampled (SecurityProofs-8.md 11.34.4). IT ARRIVES DEMO-ONLY ANYWAY, and that is the point of the rating: v3 still has no PRP/SPRP reduction, and no LINEAR trail bound at realistic width -- its exact asymptotic linear slope clears 0.8 for every key at n = 10 (least 1.47x) and every sampled key at n = 14 and 17 (TODO #257 item 3), but those are small widths, not a bound; the margin has a proven ceiling, since the LSB row receives no carry and its cycles cost the same at every width, capping the worst key's linear slope at 1.415, at most 1.77x the bar at n = 256 (SecurityProofs-10.md §11.53) -- and differential hulls are not covered. A wider margin is not a promotion. The sponge round count is I3_VALUE = 5n/16 = 80, and it is the FIRST duplex round count in this suite that is derived rather than inherited: the capacity is 128 bits, so 128 bits is the target, and the per-round floors put the requirement at r >= 77 differential (proven) and r >= 64 linear (layer-wise only; the same 0.8 bar as R3 once the round-level floor is used, TODO #342). hske-duplex's I_VALUE = 64 would have left the differential axis at 107 bits. That does not lift the rating: what keeps the v2 duplex at `research` is that the standalone sponge profile of the permutation has never been characterised (TODO #99), and a per-round trail floor is not that characterisation. Prefer hske-nla1 --aead for anything real."},
	{"hske-nla1", "HSKE-NL-A1 (NL-FSCX counter-mode AEAD)", "hske-nla1", "", "production", "conjectured", "", "TODO #347 (v10.0.0) runs the keystream generator and MAC key at 3n/4 = 192 rounds: every differential characteristic costs >= 384 bits in the trail-weight model, 1.5x the full-codebook bar of 256, and every linear trail >= 191, so the PER-KEY DATA LIMIT OF 2^64 BLOCKS set by TODO #346 IS LIFTED. CONJECTURE: v1 at 3n/4 rounds is a PRF. The record before v10.0.0 follows. NL-FSCX v1 counter-mode; supports --aead authenticated encryption. Unlike classical hske, a known-plaintext pair does NOT break this construction: it yields that one block's keystream and nothing else, which is inherent to counter mode rather than a weakness. The classical 1-pair attack works by solving E = M^i.P XOR T_i.K for T_i.K and reusing it on other ciphertexts; the v1 carry non-linearity makes the keystream non-affine in base, so that step has no analogue here (TODO #210, #237). Security rests on the conjecture that NL-FSCX v1 is a PRF (SecurityProofs-4.md 11.3.1) -- an assumption, not a proof. TODO #346 (v9.5.67) bounds it: v1's per-round differential cost is at most 2 bits at every width (an exact 1/4-per-round iterative characteristic), so over the n/4 = 64 rounds the full-codebook bar of 256 bits hske-nla2 is held to cannot be met. The rating holds only under a PER-KEY DATA LIMIT OF 2^64 BLOCKS: rekey before encrypting more under one key. CONJECTURE (TODO #346): no differential or linear distinguisher on the 64-round keystream generator has probability or squared correlation above 2^-64; the cheapest characteristic known costs 128 bits in its core alone (2x that bar), with no entry from a nonce difference of weight <= 22 within 3 rounds -- the best found, not a proven least. The --aead tag is keyed hfscx-256, demo-only since #346; the finding behind that needs a chaining difference an attacker cannot set under an unknown key, so it does not break the tag, but the tag inherits no production rating from this row. SUPERSEDED (TODO #452): TODO #347 restored hfscx-256 to production-track (conjectured), and since TODO #351 the tag rests on that row's conjecture directly rather than on the chaining-difference argument."},
	{"hske-nla2", "HSKE-NL-A2 (NL-FSCX revolve-mode encryption)", "hske-nla2", "", "production", "conjectured", "", "NL-FSCX v2 revolve-mode symmetric encryption -- a keyed bijection, not a stream cipher. CONJECTURE (TODO #345): the key-averaged per-round trail cost of NL-FSCX v2 at n = 256 stays at or above 1.71 differential and 0.865 linear (the share-held bars, about 60% of its value at n = 23). Promoted from demo-only by TODO #345 (v9.5.66), with twk, hske-nla3 and twk-v3, on the standard the other production-track rows use: a named conjecture, cryptanalysis at the criterion and no known attack. TODO #343 measured both trail axes exactly over real keys to n = 23 with its methodology corrected: the key average is 1.65x / 1.71x the bar there and rose at every width, 1.7% / 2.6% of keys sit below it, and on the linear axis this is better covered than hske-nla1. It is NOT a bound: n = 23 to 256 is an 11x extrapolation, each width step adds less than the one before, trails are not hulls, and v2 provably has no per-round differential floor (a probability-1 one-round differential for every key). For security-critical use prefer hske-nla3. Usage constraints: (1) DETERMINISTIC -- the same (P, K) gives the same E, so embed a nonce or prefer hske-nla1 when several messages share a key (SecurityProofs-4.md 11.3.2). (2) Keys with delta(K) in {0, 2^(n-1)} collapse the permutation to GF(2)-affine; about 2^-129 of the key space, refused by all four CLIs via nl_v2_key_is_valid. Since v14.0.0 (TODO #354) that check refuses every key with arc(delta(K)) <= n/4, the short-arc weak class (about 2^-121 of keys at n = 256 with arcs of 12 bits or fewer) and the affine class inside it; about 2^-96 of uniform keys, so it acts against hand-chosen keys (SecurityProofs-10.md 11.81.4). The self-similarity TODO #244 downgraded the row for was removed by TODO #245's round constants (v5.0.0)."},
	{"hske-nla3", "HSKE-NL-A3 (NL-FSCX v3 revolve-mode encryption)", "hske-nla3", "", "production", "conjectured", "", "NL-FSCX v3 revolve-mode symmetric encryption -- hske-nla2's shape over the v3 round: the deployed v2 round followed by a Keccak-chi layer over 47 five-bit and 3 seven-bit rows, at R3_VALUE = 5n/8 = 160 rounds (TODO #255). Added alongside v2, not a replacement. CONJECTURE (TODO #345), PROVEN by TODO #257 (v20.0.10): the per-round linear trail slope of NL-FSCX v3 at n = 256 is at least 0.8099 for every key, above its bar of 0.8 (a trail bound, not a hull bound; no PRF/SPRP reduction); the differential floor 4 - log2(5) = 1.6781 >= 1.6 is PROVEN. Promoted from demo-only by TODO #345 (v9.5.66), with hske-nla2, twk and twk-v3. Every key measured clears 0.8 (least 1.47x at n = 10, exhaustive; 2.01x and 1.77x in sample at n = 14 and 17) and the median key at n = 17 is above v2's key average at n = 23, so the evidence is at least as strong as v2's on both axes; promoting v2 alone would have recommended a demo-only variant over a production-track one. Better-founded, not proven: the round's own linear floor is 0.1926 bits, below 0.8 (TODO #342), and a proven LSB-row ceiling caps the worst key's linear margin at 1.77x (SecurityProofs-10.md 11.53). The variant to prefer when security is critical. Without --aead it is DETERMINISTIC and has no tag (embed a nonce or use --aead when messages share a key); there is deliberately NO key check, since both v2 weak classes dissolve under chi (SecurityProofs-8.md 11.34.4). --aead (TODO #430) is HSKE-NL-A3-AEAD: encrypt-then-MAC over a counter keystream ks_i = v3(nonce ^ i, K_enc, 160), tag HMAC-HFSCX-256(K_mac, ...), K_enc and K_mac = HFSCX-256-DS(0x33, 0x01/0x02 || K); ciphertext format tag 2, the layout hske-nla1 --aead uses, kept apart from it by the tag (SPEC.md 9.2)."},
	{"hske-otp", "HSKE-OTP (HSKE at the odd step split, one-time key)", "hske-otp", "", "pedagogical", "False", "", "HSKE at the odd step split (n/4 + 1, 3n/4 - 1) = (65, 191) at n = 256 (TODO #444, v22.2.0). The key map T_i has full rank there, so the 126 plaintext functionals hske leaks from the ciphertext alone are gone, and ONE-TIME use is Shannon-perfect: I(P; E) = 0 for a uniform 256-bit key (SecurityProofs-1.md 1.3.2, Corollary 4.3). Same 256 steps as hske. DEMO-ONLY, for the same reasons as hske's known-plaintext row: the map is affine in the key, so one known plaintext recovers T_i*K and every other message under it, and two ciphertexts under one key give away P1 XOR P2 with no key material. No nonce and no integrity check. Its ciphertext is format tag 5, SEQ(5, steps, E, n), which records the step count."},
	{"hybrid-rnl-stern", "hybrid-rnl-stern", "hybrid-rnl-stern", "", "demo-only", "conjectured", "~206 Core-SVP on the Ring-LWR half at n=1024; the QC-MDPC half is capped by its 2^-8.6 DFR, not by a work factor", "Hybrid key exchange combining HKEX-RNL with HPKE-Stern-KEM. Shipped as a `kex --algo` value by C, Go and Python since TODO #167 and by Java since TODO #261, but it had no entry in this spec at all until TODO #238 added the check that caught it: build_protocols keyed off _PRIV_ALGOS | SECURITY and hybrid-rnl-stern is in neither, being kex-only. It inherits the hpke-stern-kem row's properties on its KEM half -- `kex --algo hybrid-rnl-stern` used to report decapsulation failure with its own distinct message, the same GJS oracle, and since TODO #235 it does not report at all: the completion always succeeds and a KEM-half failure shows up as a session key the peer disagrees with. The hybrid stays demo-only for the KEM half's remaining reasons even though the Ring-LWR half is unaffected. Keys generated before v2.7.19 carry the ~32-bit n=256 ring and must be regenerated."},
	{"nl-zkboo", "ZKBoo (NL-FSCX preimage proof)", "nl-zkboo", "", "demo-only", "conjectured", "", "ZKBoo MPC-in-the-head proof of NL-FSCX preimage knowledge. Shipped default rounds is a demo parameter (ZKP_NL_DEMO_ROUNDS=4); production requires ZKP_NL_PROD_ROUNDS=219 for (2/3)^R soundness at 128 bits."},
	{"nl-zkbpp", "ZKB++ (NL-FSCX preimage proof)", "nl-zkbpp", "", "demo-only", "conjectured", "", "ZKB++ variant of the same construction; same demo-rounds caveat as nl-zkboo."},
	{"oprf", "OPRF (2HashDH oblivious PRF over GF(2^n)*)", "oprf", "", "pedagogical", "False", "~36.5 (n=256)", "2HashDH OPRF over GF(2^n)*. oprf_eval is gf_pow(alpha, k), the same exponentiation as hkex-gf/hpks/hpke, so the same Pohlig-Hellman recovery applies to the server key k: one observed (alpha, beta) transcript pair costs about 2^36.5 group operations at n=256 (TODO #212, #237). The base here is the client's blinded alpha rather than the fixed g=3, and alpha is primitive with density phi(2^n-1)/(2^n-1) = 0.4992; when it is not, k comes back modulo ord(alpha) instead. That is not a mitigation -- ord(alpha) is publicly computable, so an attacker watching a stream of transcripts attacks one of the ~50% whose alpha is primitive and recovers k in full. Obliviousness (the server not learning the client's input) is unaffected; what breaks is k's secrecy, and with it the only property that stops anyone who has seen one transcript from evaluating F(k, .) offline on inputs of their choosing. That is exactly the offline-dictionary-attack resistance the aPAKE built on this OPRF claims, so treat the aPAKE server record as offline-guessable at the deployed n."},
	{"rnl-sigma", "ZKP-RNL Sigma-protocol", "rnl-sigma", "", "production", "conjectured", "", "Sigma-protocol proof of knowledge of an HKEX-RNL private key. At the pre-v2.7.19 n=256 ring the witness was recoverable in ~2^32 work, so a proof evidenced nothing; TODO #223 moved the ring to 1024 and restored that property. Proofs about pre-v2.7.19 keys remain meaningless."},
	{"twk", "twk", "", "twk", "production", "conjectured", "", "Per-(sector, block-index) tweaked 256-bit permutation, reached through the `twk` subcommand rather than an --algo tag; per-tweak determinism is the expected XTS-style property. Since TODO #443 (v22.0.0) the same subcommand also carries the arbitrary-length context tweak as `twk --context STR` (the former `fpe`, filed as the `fpe` row): a SEPARATE construction under tag 0x20, refused on the same command line as --sector/--bidx. Domain-separated from it with tag 0x21, length-encoded key||tweak, nl_fscx_revolve_v2 at R_VALUE=192 (TODO #242). In the random-oracle model twk is an STPRP exactly if nl_fscx_revolve_v2 is an SPRP under a uniform key, so it moves with hske-nla2: promoted from demo-only by TODO #345 (v9.5.66) under the same CONJECTURE (TODO #345): the key-averaged per-round trail cost of NL-FSCX v2 at n = 256 stays at or above 1.71 differential and 0.865 linear (the share-held bars, about 60% of its value at n = 23). It is not a bound; see hske-nla2. Its subkey is a hash output, so key recovery is confined to one block and the affine class is unreachable. Prefer twk-v3 when security is critical. Wire-format breaking in v4.0.0; see MIGRATING.md section 8."},
	{"twk-v3", "TWK-V3 (`twk --v3`, NL-FSCX v3 tweakable block cipher)", "", "", "production", "conjectured", "", "Reached as `twk --v3`; see fpe-v3 for why a flag rather than a subcommand. twk's shape over the v3 round, domain-separated with tag 0x23, at R3_VALUE = 160 rounds (TODO #255). It moves with twk (the STPRP question is the permutation's) and with hske-nla3 (the same round): promoted from demo-only by TODO #345 (v9.5.66) under the same CONJECTURE (TODO #345), PROVEN by TODO #257 (v20.0.10): the per-round linear trail slope of NL-FSCX v3 at n = 256 is at least 0.8099 for every key; the differential floor 4 - log2(5) = 1.6781 >= 1.6 is PROVEN. The STPRP question (no SPRP result for the permutation) is unchanged; see hske-nla3. It keeps twk's advantages from a hashed subkey: key recovery confined to one block, no caller-supplied key reaches the permutation."},
}
// END GENERATED shell tables

// ── One-shot secret prompts (TODO #467, #469) ──────────────────────────────

// promptSentinel is the value parseArgs gives a secret flag that was given
// WITHOUT one.  It holds a NUL byte, which no command-line argument can.
const promptSentinel = "\x00<prompt>"

// secretFlags are the flags a missing value makes a prompt.
var secretFlags = map[string]bool{"passphrase": true, "password": true}

// confirmSecret: where the secret is being SET, it is asked for twice.
var confirmSecret = map[string]bool{"genpkey": true, "pake-register": true}

// readSecretLine reads one line from stdin with echo off.  ok is false at EOF.
func readSecretLine(prompt string) (string, bool) {
	os.Stderr.WriteString(prompt)
	var line []byte
	got := false
	withEchoOff(func() {
		var b [1]byte
		for {
			n, err := os.Stdin.Read(b[:])
			if n == 0 || err != nil {
				return
			}
			got = true
			if b[0] == '\n' {
				return
			}
			if len(line) <= secretFileMax+1 {
				line = append(line, b[0])
			}
		}
	})
	os.Stderr.WriteString("\n")
	if !got {
		return "", false
	}
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	return string(line), true
}

// promptSecret reads --FLAG from the terminal with echo off, with the Python
// CLI's rule and messages.  Off a terminal it is refused by name and nothing
// is read: a secret is never taken from a pipe that was not named as its
// source (--FLAG-file -).
func promptSecret(cmd, name string, confirm bool) string {
	fail := func(msg string) {
		fmt.Fprintf(os.Stderr, "%s: %s\n", cmd, msg)
		os.Exit(1)
	}
	if !isTerminal(os.Stdin) {
		fail(fmt.Sprintf("--%s was given without a value and stdin is not a terminal to "+
			"prompt on; give --%s-file FILE (- = stdin)", name, name))
	}
	a, ok := readSecretLine(fmt.Sprintf("%s --%s: ", cmd, name))
	if !ok {
		fail(fmt.Sprintf("no --%s entered", name))
	}
	if confirm {
		b, ok := readSecretLine(fmt.Sprintf("%s --%s (again): ", cmd, name))
		if !ok {
			fail(fmt.Sprintf("no --%s entered", name))
		}
		if a != b {
			fail(fmt.Sprintf("the two --%s entries differ", name))
		}
	}
	switch {
	case len(a) > secretFileMax:
		fail(fmt.Sprintf("--%s is longer than %d bytes", name, secretFileMax))
	case strings.IndexByte(a, 0) >= 0:
		fail(fmt.Sprintf("--%s holds a NUL byte", name))
	case !utf8.ValidString(a):
		fail(fmt.Sprintf("--%s is not valid UTF-8", name))
	}
	return a
}

// ── Theme: blue-favouring, three tiers (TODO #467 "Look") ─────────────────

const (
	tierNone = iota
	tier16
	tier256
	tierTrue
)

const (
	roleNone = iota - 1
	rolePrompt
	roleHeading
	roleHint
	roleOK
	roleWarn
	roleError
)

// role -> (RGB, 256-colour index, 16-colour SGR): the Python shell's ROLES.
var shellRoles = []struct {
	r, g, b, c256 int
	c16           string
}{
	{0x3B, 0x82, 0xF6, 33, "94"},
	{0x60, 0xA5, 0xFA, 75, "94"},
	{0x64, 0x74, 0x8B, 67, "2"},
	{0x22, 0xD3, 0xEE, 51, "96"},
	{0xFB, 0xBF, 0x24, 214, "33"},
	{0xF8, 0x71, 0x71, 203, "31"},
}

var (
	shellGrad    = [3][3]int{{0x1E, 0x3A, 0x8A}, {0x25, 0x63, 0xEB}, {0x38, 0xBD, 0xF8}}
	shellGrad256 = []int{18, 19, 20, 26, 27, 33, 32, 38, 39}
	shellGrad16  = []string{"34", "34", "34", "94", "94", "94", "36", "96", "96"}
	// The block-letter wordmark: the horseshoe mark, then HERRADURA.
	shellMark    = []string{"▄▀▀▀▄", "█   █", "▀   ▀"}
	shellLetters = [2][]string{
		{"█ █", "█▀▀", "█▀█", "█▀█", "▄▀█", "█▀▄", "█ █", "█▀█", "▄▀█"},
		{"█▀█", "██▄", "█▀▄", "█▀▄", "█▀█", "█▄▀", "█▄█", "█▀▄", "█▀█"},
	}
)

const shellLogoWidth = 45

type shellSession struct {
	tier                    int
	algo, key, pubkey       string
	hist                    []string
	histPath                string
}

var sh shellSession

func colorTier() int {
	term := os.Getenv("TERM")
	ct := strings.ToLower(os.Getenv("COLORTERM"))
	if !isTerminal(os.Stdout) || os.Getenv("NO_COLOR") != "" || term == "dumb" {
		return tierNone
	}
	if ct == "truecolor" || ct == "24bit" {
		return tierTrue
	}
	if strings.Contains(term, "256") {
		return tier256
	}
	return tier16
}

func sgrRole(role int) string {
	r := shellRoles[role]
	switch sh.tier {
	case tierTrue:
		return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", r.r, r.g, r.b)
	case tier256:
		return fmt.Sprintf("\x1b[38;5;%dm", r.c256)
	}
	return "\x1b[" + r.c16 + "m"
}

func paint(role int, text string) string {
	if sh.tier == tierNone || role == roleNone || text == "" {
		return text
	}
	return sgrRole(role) + text + "\x1b[0m"
}

func say(role int, format string, a ...interface{}) {
	fmt.Fprintln(os.Stdout, paint(role, fmt.Sprintf(format, a...)))
}

func shellErr(format string, a ...interface{}) {
	fmt.Fprintln(os.Stderr, paint(roleError, fmt.Sprintf(format, a...)))
}

func gradStop(i, n int, text string) string {
	if sh.tier == tierNone {
		return text
	}
	den := float64(n - 1)
	if den < 1 {
		den = 1
	}
	var sgr string
	if sh.tier == tierTrue {
		x := float64(i) / den * 2
		seg := int(x)
		if seg > 1 {
			seg = 1
		}
		u := x - float64(seg)
		var c [3]int
		for k := 0; k < 3; k++ {
			c[k] = int(float64(shellGrad[seg][k]) + float64(shellGrad[seg+1][k]-shellGrad[seg][k])*u + 0.5)
		}
		sgr = fmt.Sprintf("\x1b[38;2;%d;%d;%dm", c[0], c[1], c[2])
	} else {
		k := int(math.Floor(float64(i)*8/den + 0.5))
		if sh.tier == tier256 {
			sgr = fmt.Sprintf("\x1b[38;5;%dm", shellGrad256[k])
		} else {
			sgr = "\x1b[" + shellGrad16[k] + "m"
		}
	}
	return sgr + text + "\x1b[0m"
}

func shellBanner() {
	if sh.tier == tierNone || termCols() < shellLogoWidth {
		fmt.Printf("Herradura v%s · %s · /help for commands\n", shellVersion, shellTarget)
		return
	}
	for row := 0; row < 3; row++ {
		line := "  " + gradStop(0, 10, shellMark[row])
		if row < 2 {
			line += "   "
			for i, l := range shellLetters[row] {
				if i > 0 {
					line += " "
				}
				line += gradStop(i+1, 10, l)
			}
		}
		fmt.Println(line)
	}
	fmt.Println("          " + paint(roleHint,
		fmt.Sprintf("v%s · %s · /help for commands", shellVersion, shellTarget)))
}

// ── Tokens: POSIX-shell-style split and quote ─────────────────────────────

func shellSplit(line string) ([]string, error) {
	var toks []string
	var cur strings.Builder
	inTok := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inTok {
				toks = append(toks, cur.String())
				cur.Reset()
				inTok = false
			}
		case c == '\'':
			inTok = true
			j := strings.IndexByte(line[i+1:], '\'')
			if j < 0 {
				return nil, fmt.Errorf("No closing quotation")
			}
			cur.WriteString(line[i+1 : i+1+j])
			i += j + 1
		case c == '"':
			inTok = true
			i++
			for ; i < len(line) && line[i] != '"'; i++ {
				if line[i] == '\\' && i+1 < len(line) && strings.IndexByte("\"\\$`", line[i+1]) >= 0 {
					i++
				}
				cur.WriteByte(line[i])
			}
			if i >= len(line) {
				return nil, fmt.Errorf("No closing quotation")
			}
		case c == '\\' && i+1 < len(line):
			inTok = true
			i++
			cur.WriteByte(line[i])
		default:
			inTok = true
			cur.WriteByte(c)
		}
	}
	if inTok {
		toks = append(toks, cur.String())
	}
	return toks, nil
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// ── The CLI, as its generated tables describe it ──────────────────────────

func findCmd(cmd string) *shellCmd {
	for i := range shellCmds {
		if shellCmds[i].cmd == cmd {
			return &shellCmds[i]
		}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func anyAlgo(algo string) bool {
	for i := range shellCmds {
		if contains(shellCmds[i].algos, algo) {
			return true
		}
	}
	return false
}

// acceptsKey: the key-label table accepts PATH's PEM in SLOT.
func acceptsKey(cmd, algo, slot, path string) bool {
	label := pemFileLabel(path)
	if label == "" {
		return false
	}
	for _, r := range keySites {
		if r.cmd == cmd && r.algo == algo && r.flag == slot {
			return contains(r.labels, label)
		}
	}
	return false
}

func tokValue(t []string, flag string) (string, bool) {
	for i := 1; i < len(t); i++ {
		if t[i] == flag && i+1 < len(t) && !strings.HasPrefix(t[i+1], "--") {
			return t[i+1], true
		}
		if strings.HasPrefix(t[i], flag+"=") {
			return t[i][len(flag)+1:], true
		}
	}
	return "", false
}

func tokPresent(t []string, flag string) bool {
	for _, a := range t[1:] {
		if a == flag || strings.HasPrefix(a, flag+"=") {
			return true
		}
	}
	return false
}

func isSecretFlagTok(a string) bool { return a == "--passphrase" || a == "--password" }

// secretAt: token i is a secret flag given WITH a value, by this CLI's rule
// for a value (the next token, unless it is a flag the subcommand knows).
func secretAt(t []string, i int) bool {
	a := t[i]
	if strings.HasPrefix(a, "--passphrase=") || strings.HasPrefix(a, "--password=") {
		return true
	}
	c := findCmd(t[0])
	return isSecretFlagTok(a) && i+1 < len(t) && (c == nil || !contains(c.flags, t[i+1]))
}

func carriesSecret(t []string) bool {
	for i := 1; i < len(t); i++ {
		if secretAt(t, i) {
			return true
		}
	}
	return false
}

// redact: the arguments as shown, with a typed secret as `--FLAG-file -`.
func redact(t []string) []string {
	var out []string
	for i := 0; i < len(t); i++ {
		if i > 0 && secretAt(t, i) {
			name := t[i]
			if k := strings.IndexByte(name, '='); k >= 0 {
				name = name[:k]
			} else {
				i++
			}
			out = append(out, name+"-file", "-")
			continue
		}
		out = append(out, t[i])
	}
	return out
}

func echoCommand(t []string) {
	parts := []string{"  ↳ herradura_cli_go"}
	for _, a := range redact(t) {
		parts = append(parts, shellQuote(a))
	}
	say(roleHint, "%s", strings.Join(parts, " "))
}

// ── History ───────────────────────────────────────────────────────────────

const shellHistMax = 1000

func histAdd(line string) {
	if line == "" {
		return
	}
	sh.hist = append(sh.hist, line)
	if len(sh.hist) > shellHistMax {
		sh.hist = sh.hist[len(sh.hist)-shellHistMax:]
	}
}

func histSecure() {
	if fi, err := os.Stat(sh.histPath); err == nil && fi.Mode().Perm()&077 != 0 {
		os.Chmod(sh.histPath, 0600)
	}
}

func histLoad() {
	if p := os.Getenv("HERRADURA_HISTORY"); p != "" {
		sh.histPath = p
	} else {
		home := os.Getenv("HOME")
		if home == "" {
			home = "."
		}
		sh.histPath = filepath.Join(home, ".herradura_history")
	}
	histSecure()
	b, err := os.ReadFile(sh.histPath)
	if err != nil {
		return
	}
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		if l != "" && !strings.HasPrefix(l, "_HiStOrY_V2_") {
			histAdd(l)
		}
	}
}

func histSave() {
	var b strings.Builder
	for _, l := range sh.hist {
		b.WriteString(l + "\n")
	}
	writeOutFile(sh.histPath, []byte(b.String()), false) // the one output writer
	histSecure()
}

// remember records a line unless it carries a secret value.
func remember(line string) {
	t, err := shellSplit(line)
	if err != nil {
		return
	}
	if len(t) > 0 && carriesSecret(t) {
		return
	}
	histAdd(line)
}

// ── Line editor: raw mode, Tab completion, history ────────────────────────

var slashCommands = []string{"/help", "/algo", "/use", "/keys", "/explain", "/cd",
	"/history", "/clear", "/exit", "/quit"}

func addCand(c *[]string, s string) {
	if !contains(*c, s) {
		*c = append(*c, s)
	}
}

func fileCands(c *[]string, text string, onlyDirs bool) {
	dir, base := ".", text
	prefix := ""
	if k := strings.LastIndexByte(text, '/'); k >= 0 {
		dir, base, prefix = text[:k], text[k+1:], text[:k+1]
		if dir == "" {
			dir = "/"
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, ".") && !strings.HasPrefix(base, ".") {
			continue
		}
		if !strings.HasPrefix(n, base) {
			continue
		}
		fi, err := os.Stat(filepath.Join(dir, n))
		isDir := err == nil && fi.IsDir()
		if onlyDirs && !isDir {
			continue
		}
		suf := ""
		if isDir {
			suf = "/"
		}
		addCand(c, prefix+n+suf)
	}
}

func candidates(before, text string) []string {
	var c []string
	w, err := shellSplit(before)
	if err != nil {
		w = nil
	}
	pre := func(list []string) {
		for _, s := range list {
			if strings.HasPrefix(s, text) {
				addCand(&c, s)
			}
		}
	}
	allCmds := func() {
		for _, sc := range shellCmds {
			if strings.HasPrefix(sc.cmd, text) {
				addCand(&c, sc.cmd)
			}
		}
	}
	allAlgos := func() {
		for _, sc := range shellCmds {
			pre(sc.algos)
		}
	}
	if len(w) == 0 {
		allCmds()
		pre(slashCommands)
	} else if head := w[0]; strings.HasPrefix(head, "/") {
		switch head {
		case "/algo":
			allAlgos()
		case "/use":
			if len(w) == 1 {
				pre([]string{"key", "pubkey"})
			} else {
				fileCands(&c, text, false)
			}
		case "/help":
			allCmds()
		case "/explain":
			allCmds()
			allAlgos()
		case "/cd":
			fileCands(&c, text, true)
		}
	} else if sc := findCmd(head); sc != nil {
		prev := w[len(w)-1]
		switch {
		case prev == "--algo":
			pre(sc.algos)
		case strings.HasPrefix(text, "-"):
			pre(sc.flags)
		case strings.HasPrefix(prev, "--") && contains(sc.valued, prev):
			fileCands(&c, text, false)
		default:
			pre(sc.flags)
			if len(c) == 0 {
				fileCands(&c, text, false)
			}
		}
	}
	sort.Strings(c)
	return c
}

type lineEditor struct {
	prompt string
	buf    []byte
}

func (e *lineEditor) redraw() {
	fmt.Printf("\r%s%s\x1b[K", e.prompt, e.buf)
}

func (e *lineEditor) complete(listed *bool) {
	s := string(e.buf)
	ws := len(s)
	for ws > 0 && s[ws-1] != ' ' && s[ws-1] != '\t' && s[ws-1] != '=' {
		ws--
	}
	before, text := s[:ws], s[ws:]
	c := candidates(before, text)
	switch {
	case len(c) == 1:
		suf := " "
		if strings.HasSuffix(c[0], "/") {
			suf = ""
		}
		e.buf = []byte(before + c[0] + suf)
		*listed = false
	case len(c) > 1:
		common := c[0]
		for _, x := range c[1:] {
			k := 0
			for k < len(common) && k < len(x) && common[k] == x[k] {
				k++
			}
			common = common[:k]
		}
		if len(common) > len(text) {
			e.buf = []byte(before + common)
			*listed = false
		} else if !*listed {
			fmt.Print("\r\n" + strings.Join(c, "  ") + "\r\n")
			*listed = true
		}
	default:
		fmt.Print("\a")
	}
	e.redraw()
}

// readLine: 1 for a line, 0 at EOF (Ctrl-D on an empty line), -1 on Ctrl-C.
func readLine(prompt string, useHist bool) (string, int) {
	restore, ok := rawMode()
	if !ok {
		return "", 0
	}
	defer restore()
	e := &lineEditor{prompt: prompt}
	hi, listed := len(sh.hist), false
	saved := ""
	fmt.Print(prompt)
	in := bufio.NewReader(os.Stdin)
	for {
		ch, err := in.ReadByte()
		if err != nil {
			fmt.Print("\r\n")
			return "", 0
		}
		if ch != '\t' {
			listed = false
		}
		switch {
		case ch == '\r' || ch == '\n':
			fmt.Print("\r\n")
			return string(e.buf), 1
		case ch == 3:
			fmt.Print("^C\r\n")
			return "", -1
		case ch == 4:
			if len(e.buf) == 0 {
				fmt.Print("\r\n")
				return "", 0
			}
		case ch == 127 || ch == 8:
			for len(e.buf) > 0 {
				b := e.buf[len(e.buf)-1]
				e.buf = e.buf[:len(e.buf)-1]
				if b&0xC0 != 0x80 {
					break
				}
			}
			e.redraw()
		case ch == 21:
			e.buf = e.buf[:0]
			e.redraw()
		case ch == 23:
			n := len(e.buf)
			for n > 0 && e.buf[n-1] == ' ' {
				n--
			}
			for n > 0 && e.buf[n-1] != ' ' {
				n--
			}
			e.buf = e.buf[:n]
			e.redraw()
		case ch == '\t':
			e.complete(&listed)
		case ch == 27:
			b1, err := in.ReadByte()
			if err != nil || (b1 != '[' && b1 != 'O') {
				continue
			}
			b2, err := in.ReadByte()
			for err == nil && b2 >= '0' && b2 <= '9' {
				b2, err = in.ReadByte()
			}
			if !useHist || (b2 != 'A' && b2 != 'B') {
				continue
			}
			if b2 == 'A' && hi > 0 {
				if hi == len(sh.hist) {
					saved = string(e.buf)
				}
				hi--
				e.buf = []byte(sh.hist[hi])
			} else if b2 == 'B' && hi < len(sh.hist) {
				hi++
				if hi == len(sh.hist) {
					e.buf = []byte(saved)
				} else {
					e.buf = []byte(sh.hist[hi])
				}
			}
			e.redraw()
		case ch < 32:
		default:
			e.buf = append(e.buf, ch)
			os.Stdout.Write([]byte{ch})
		}
	}
}

func ask(prompt string) (string, bool) {
	s, r := readLine(prompt, false)
	if r != 1 {
		return "", false
	}
	return strings.TrimSpace(s), true
}

// confirm: the question on its own line, then a short prompt (TODO #467).
func confirm(text string) bool {
	say(roleWarn, "%s", text)
	a, ok := ask("  Continue? [y/N] ")
	a = strings.ToLower(a)
	return ok && (a == "y" || a == "yes")
}

// ── Banner, status, prompt ────────────────────────────────────────────────

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func shellStatus() {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "?"
	}
	if home := os.Getenv("HOME"); home != "" && (cwd == home || strings.HasPrefix(cwd, home+"/")) {
		cwd = "~" + cwd[len(home):]
	}
	say(roleHint, "  cwd %s · algo %s · key %s · pubkey %s", cwd, dash(sh.algo), dash(sh.key), dash(sh.pubkey))
}

func shellPrompt() string {
	ctx := ""
	if sh.algo != "" {
		ctx = "[" + sh.algo + "] "
	}
	return paint(rolePrompt, "herradura "+ctx+"› ")
}

// ── Slash commands ────────────────────────────────────────────────────────

var slashHelp = [][2]string{
	{"/help", "[subcommand]   commands, or one subcommand's flags"},
	{"/algo", "[tag | -]      set (or clear) the default --algo"},
	{"/use", "key|pubkey FILE | -   set (or clear) the default key"},
	{"/keys", "               PEM files here, with their labels"},
	{"/explain", "TAG|SUBCOMMAND the algorithm's status and security notes"},
	{"/cd", "DIR            change directory"},
	{"/history", "               recent lines"},
	{"/clear", "               clear the screen"},
	{"/exit", "               leave the shell (also /quit, Ctrl-D)"},
}

func slashHelpCmd(t []string) {
	if len(t) > 1 {
		c := findCmd(t[1])
		if c == nil {
			shellErr("/help: no subcommand '%s'", t[1])
			return
		}
		say(roleHeading, "%s — %s", c.cmd, c.help)
		say(roleNone, "  flags: %s", strings.Join(c.flags, " "))
		if len(c.req) > 0 {
			var r []string
			for _, q := range c.req {
				r = append(r, q.flag)
			}
			say(roleNone, "  required: %s", strings.Join(r, " "))
		}
		if len(c.algos) > 0 {
			say(roleNone, "  --algo: %s", strings.Join(c.algos, " "))
		}
		return
	}
	say(roleHint, "Type a subcommand as on the command line; a required flag left out is asked for.")
	say(roleHeading, "Subcommands")
	w := 0
	for _, c := range shellCmds {
		if len(c.cmd) > w {
			w = len(c.cmd)
		}
	}
	for _, c := range shellCmds {
		say(roleNone, "  %-*s  %s", w, c.cmd, c.help)
	}
	say(roleHeading, "Shell commands")
	for _, h := range slashHelp {
		say(roleNone, "  %-9s %s", h[0], h[1])
	}
}

func wrapText(text string, width int) {
	words := strings.Fields(text)
	line := ""
	for _, wd := range words {
		if line != "" && len(line)+1+len(wd) > width {
			say(roleNone, "  %s", line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += wd
	}
	if line != "" {
		say(roleNone, "  %s", line)
	}
}

func slashExplain(t []string) {
	if len(t) < 2 {
		shellErr("/explain: give an --algo tag or a subcommand")
		return
	}
	what, hits := t[1], 0
	width := termCols()
	if width > 100 {
		width = 100
	}
	width -= 4
	for _, p := range shellProtocols {
		if p.id != what && p.algoTag != what && !contains(strings.Fields(p.subcommands), what) {
			continue
		}
		hits++
		say(roleHeading, "%s", p.name)
		role := roleOK
		if p.status != "production" {
			role = roleWarn
		}
		line := "  status: " + paint(role, p.status) + " · quantum-resistant: " + p.quantumResistant
		if p.classicalBits != "" {
			line += " · classical: " + p.classicalBits
		}
		fmt.Println(line)
		wrapText(p.notes, width)
	}
	if hits == 0 {
		shellErr("/explain: no protocol entry for '%s'", what)
	}
}

func isArtifactName(n string) bool {
	for _, ext := range []string{".pem", ".pub", ".key", ".sig"} {
		if len(n) > 4 && strings.HasSuffix(n, ext) {
			return true
		}
	}
	return false
}

func samePath(a, b string) bool {
	if a == "" {
		return false
	}
	ra, e1 := filepath.EvalSymlinks(a)
	rb, e2 := filepath.EvalSymlinks(b)
	if e1 != nil || e2 != nil {
		return false
	}
	ra, _ = filepath.Abs(ra)
	rb, _ = filepath.Abs(rb)
	return ra == rb
}

func artifactNames() []string {
	ents, err := os.ReadDir(".")
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if isArtifactName(e.Name()) {
			if fi, err := os.Stat(e.Name()); err == nil && fi.Mode().IsRegular() {
				names = append(names, e.Name())
			}
		}
	}
	sort.Strings(names)
	return names
}

func slashKeys() {
	names := artifactNames()
	if len(names) == 0 {
		say(roleHint, "  no .pem / .pub / .key / .sig files here")
		return
	}
	w := 0
	for _, n := range names {
		if len(n) > w {
			w = len(n)
		}
	}
	for _, n := range names {
		label := pemFileLabel(n)
		if label == "" {
			label = "(not a PEM)"
		}
		line := fmt.Sprintf("  %-*s  %s", w, n, label)
		if samePath(sh.key, n) {
			line += paint(rolePrompt, "  ← key")
		} else if samePath(sh.pubkey, n) {
			line += paint(rolePrompt, "  ← pubkey")
		}
		fmt.Println(line)
	}
}

// slash runs a slash command; false ends the session.
func slash(t []string) bool {
	switch t[0] {
	case "/exit", "/quit":
		return false
	case "/help":
		slashHelpCmd(t)
	case "/algo":
		switch {
		case len(t) < 2:
			say(roleNone, "algo: %s", dash(sh.algo))
		case t[1] == "-":
			sh.algo = ""
		case anyAlgo(t[1]):
			sh.algo = t[1]
		default:
			shellErr("/algo: unknown tag '%s'; tab completes the tags", t[1])
		}
	case "/use":
		if len(t) != 3 || (t[1] != "key" && t[1] != "pubkey") {
			shellErr("/use: give `key FILE`, `pubkey FILE`, or FILE '-' to clear")
			return true
		}
		v := t[2]
		if v == "-" {
			v = ""
		} else if fi, err := os.Stat(v); err != nil || !fi.Mode().IsRegular() {
			shellErr("/use: %s: no such file", t[2])
			return true
		}
		if t[1] == "key" {
			sh.key = v
		} else {
			sh.pubkey = v
		}
		shellStatus()
	case "/keys":
		slashKeys()
	case "/explain":
		slashExplain(t)
	case "/cd":
		dir := os.Getenv("HOME")
		if len(t) > 1 {
			dir = t[1]
		}
		if err := os.Chdir(dir); err != nil {
			shellErr("/cd: %v", err)
		} else {
			shellStatus()
		}
	case "/history":
		start := len(sh.hist) - 20
		if start < 0 {
			start = 0
		}
		for _, l := range sh.hist[start:] {
			say(roleNone, "  %s", l)
		}
	case "/clear":
		fmt.Print("\x1b[2J\x1b[H")
		shellStatus()
	default:
		shellErr("%s: unknown command; /help lists them", t[0])
	}
	return true
}

// ── Preparing and running a subcommand ────────────────────────────────────

func cancelled() { say(roleHint, "  cancelled; nothing ran") }

// guide asks for one missing required flag; ok false cancels.
func guide(cmd string, rq shellReq, algo string) (string, bool) {
	sc := findCmd(cmd)
	if rq.flag == "--algo" && sc != nil && len(sc.algos) > 0 {
		sep := ""
		if rq.hint != "" {
			sep = " — "
		}
		say(roleHeading, "  --algo%s%s", sep, rq.hint)
		w := 0
		for _, a := range sc.algos {
			if len(a) > w {
				w = len(a)
			}
		}
		w += 6
		per := (termCols() - 2) / w
		if per < 1 {
			per = 1
		}
		for k := 0; k < len(sc.algos); k += per {
			line := "  "
			for j := k; j < k+per && j < len(sc.algos); j++ {
				line += fmt.Sprintf("%3d) %-*s", j+1, w-5, sc.algos[j])
			}
			fmt.Println(line)
		}
		a, ok := ask("  --algo (number or name, empty cancels): ")
		if !ok || a == "" {
			return "", false
		}
		if n, err := strconv.Atoi(a); err == nil && n >= 1 && n <= len(sc.algos) {
			return sc.algos[n-1], true
		}
		if !contains(sc.algos, a) {
			shellErr("  '%s' is not one of the choices", a)
			return "", false
		}
		return a, true
	}
	var fits []string
	for _, n := range artifactNames() {
		if len(fits) < 6 && acceptsKey(cmd, algo, rq.flag, n) {
			fits = append(fits, n)
		}
	}
	line := "  " + rq.flag
	if rq.hint != "" {
		line += " — " + rq.hint
	}
	if len(fits) > 0 {
		line += " (fits: " + strings.Join(fits, ", ") + ")"
	}
	say(roleHeading, "%s", line)
	a, ok := ask("  " + rq.flag + " (empty cancels): ")
	return a, ok && a != ""
}

var privateSlots = []string{"--key", "--our"}
var publicSlots = []string{"--pubkey", "--their"}

// prepare: context filled, missing required flags asked for, one-time state
// and overwrites confirmed.  ok false cancels.
func prepare(t []string) ([]string, bool) {
	cmd := t[0]
	sc := findCmd(cmd)
	if sc == nil {
		return t, true
	}
	if !tokPresent(t, "--algo") && sh.algo != "" && contains(sc.algos, sh.algo) {
		t = append(t, "--algo", sh.algo)
	}
	algo, _ := tokValue(t, "--algo")
	ctx := []string{sh.key, sh.pubkey}
	slots := [][]string{privateSlots, publicSlots}
	for c := 0; c < 2; c++ {
		if ctx[c] == "" {
			continue
		}
		for _, slot := range slots[c] {
			if tokPresent(t, slot) || !contains(sc.flags, slot) {
				continue
			}
			if acceptsKey(cmd, algo, slot, ctx[c]) {
				t = append(t, slot, ctx[c])
				break
			}
		}
	}
	for _, a := range t[1:] {
		if a == "--help" || a == "-h" {
			return t, true
		}
	}
	// A flag the subcommand does not have goes straight to the CLI, whose
	// refusal names it.
	for i := 1; i < len(t); i++ {
		a := t[i]
		if !strings.HasPrefix(a, "--") {
			continue
		}
		name := a
		if k := strings.IndexByte(name, '='); k >= 0 {
			name = name[:k]
		}
		if !contains(sc.flags, name) {
			if i > 1 && contains(sc.valued, t[i-1]) {
				continue
			}
			return t, true
		}
	}
	// Guided mode: --algo first (it decides which keys fit), then the rest.
	for pass := 0; pass < 2; pass++ {
		for _, rq := range sc.req {
			if (pass == 0) != (rq.flag == "--algo") || tokPresent(t, rq.flag) {
				continue
			}
			a, _ := tokValue(t, "--algo")
			ans, ok := guide(cmd, rq, a)
			if !ok {
				cancelled()
				return nil, false
			}
			t = append(t, rq.flag, ans)
		}
	}
	secretOut := cmd == "genpkey" ||
		(cmd == "pkey" && !tokPresent(t, "--pubout") && !tokPresent(t, "--text"))
	if secretOut && contains(sc.flags, "--out") && !tokPresent(t, "--out") {
		say(roleHeading, "  --out — this writes a private key; give a file, or - to print it here")
		a, ok := ask("  --out (empty cancels): ")
		if !ok || a == "" {
			cancelled()
			return nil, false
		}
		t = append(t, "--out", a)
	}
	if cmd == "threshold-respond" {
		if n, ok := tokValue(t, "--nonce"); ok {
			if !confirm(fmt.Sprintf("  threshold-respond consumes %s: it answers this one session "+
				"and can never be used again.", n)) {
				cancelled()
				return nil, false
			}
		}
	}
	if a, _ := tokValue(t, "--algo"); cmd == "sign" && (a == "hpks-wots" || a == "hpks-xmss") {
		k, ok := tokValue(t, "--key")
		if !ok {
			k = "?"
		}
		if !confirm(fmt.Sprintf("  this uses one-time signing state for %s (%s.idx); a used leaf "+
			"is never reused.", k, k)) {
			cancelled()
			return nil, false
		}
	}
	for _, flag := range sc.valued {
		if !strings.HasSuffix(flag, "out") {
			continue
		}
		if p, ok := tokValue(t, flag); ok && p != "-" {
			if _, err := os.Stat(p); err == nil {
				if !confirm(fmt.Sprintf("  %s %s exists and will be overwritten.", flag, p)) {
					cancelled()
					return nil, false
				}
			}
		}
	}
	return t, true
}

var shellFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

var okVerdict = regexp.MustCompile(`^[A-Z][A-Za-z0-9_ -]* OK$`)

// verdictRole: a verdict line keeps its text and takes the success or error colour.
func verdictRole(line string) int {
	if len(line) == 0 || len(line) > 120 {
		return roleNone
	}
	for i := 0; i < len(line); i++ {
		if line[i] < 32 || line[i] > 126 {
			return roleNone
		}
	}
	switch {
	case okVerdict.MatchString(line):
		return roleOK
	case strings.Contains(line, "FAILED"):
		return roleError
	case strings.HasPrefix(line, "WARNING"):
		return roleWarn
	}
	return roleNone
}

// relay writes a chunk of the action's output, colouring complete verdict lines.
func relay(pending *string, chunk string) {
	s := *pending + chunk
	for {
		k := strings.IndexByte(s, '\n')
		if k < 0 {
			break
		}
		line := s[:k]
		if sh.tier != tierNone {
			if r := verdictRole(line); r != roleNone {
				line = paint(r, line)
			}
		}
		os.Stdout.WriteString(line + "\n")
		s = s[k+1:]
	}
	// A partial line (a prompt) is written at once; nothing is held back.
	if s != "" {
		os.Stdout.WriteString(s)
	}
	*pending = ""
}

// run runs one action: this binary again, on these arguments, its output
// relayed through a pipe so the spinner can stand aside and verdicts take
// their colour; stdin stays the terminal, for the CLI's own secret prompts.
// A typed secret goes through fd 3, not the argument list.
func run(t []string, changed bool) {
	if changed || carriesSecret(t) {
		echoCommand(t)
	}
	args := make([]string, 0, len(t))
	var secret *string
	for i := 0; i < len(t); i++ {
		if i > 0 && secretAt(t, i) && secret == nil {
			a := t[i]
			var v string
			if k := strings.IndexByte(a, '='); k >= 0 {
				v, a = a[k+1:], a[:k]
			} else {
				i++
				v = t[i]
			}
			if tokPresent(t, a+"-file") { // both given: the CLI refuses it by name
				args = append(args, a+"="+v)
				continue
			}
			secret = &v
			args = append(args, a+"-file", "/dev/fd/3")
			continue
		}
		args = append(args, t[i])
	}
	self, err := os.Executable()
	if err != nil {
		shellErr("cannot run: %v", err)
		return
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		shellErr("cannot run: %v", err)
		return
	}
	c := exec.Command(self, args...)
	c.Args[0] = "herradura_cli_go"
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, pw, pw
	var sw *os.File
	if secret != nil {
		sr, w, err := os.Pipe()
		if err != nil {
			shellErr("cannot run: %v", err)
			return
		}
		c.ExtraFiles = []*os.File{sr}
		sw = w
		defer sr.Close()
	}
	t0 := time.Now()
	undo := ignoreInterrupt()
	defer undo()
	if err := c.Start(); err != nil {
		pw.Close()
		pr.Close()
		shellErr("cannot run: %v", err)
		return
	}
	pw.Close()
	if sw != nil {
		io.WriteString(sw, *secret+"\n")
		sw.Close()
	}
	chunks := make(chan string)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				chunks <- string(buf[:n])
			}
			if err != nil {
				close(chunks)
				return
			}
		}
	}()
	stopped, drawn, frame := false, false, 0
	pending := ""
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
loop:
	for {
		select {
		case ch, ok := <-chunks:
			if !ok {
				break loop
			}
			if !stopped {
				if drawn {
					os.Stderr.WriteString("\r\x1b[K")
				}
				stopped = true
			}
			relay(&pending, ch)
		case <-tick.C:
			if !stopped && isTerminal(os.Stderr) && time.Since(t0) > 400*time.Millisecond {
				os.Stderr.WriteString("\r" + paint(rolePrompt, shellFrames[frame%10]) +
					paint(roleHint, fmt.Sprintf(" %s %4.1fs", t[0], time.Since(t0).Seconds())) + "\x1b[K")
				frame++
				drawn = true
			}
		}
	}
	pr.Close()
	if !stopped && drawn {
		os.Stderr.WriteString("\r\x1b[K")
	}
	c.Wait()
	el := time.Since(t0).Seconds()
	if s, sig := waitSignal(c.ProcessState); sig {
		if s == sigintNumber {
			shellErr("interrupted")
		} else {
			shellErr("✗ killed by signal %d", s)
		}
		return
	}
	if code := c.ProcessState.ExitCode(); code != 0 {
		shellErr("✗ exit %d", code)
	} else if el >= 1.0 {
		say(roleOK, "✓ %.1fs", el)
	}
}

// handle runs one line; false ends the session.
func handle(line string) bool {
	t, err := shellSplit(line)
	if err != nil {
		shellErr("cannot parse the line: %v", err)
		return true
	}
	if len(t) > 0 && (t[0] == "herradura_cli_go" || t[0] == "herradura") {
		t = t[1:]
	}
	if len(t) == 0 {
		return true
	}
	switch {
	case strings.HasPrefix(t[0], "/"):
		return slash(t)
	case t[0] == "exit" || t[0] == "quit":
		return false
	case t[0] == "shell":
		shellErr("already in the shell")
	case findCmd(t[0]) == nil:
		shellErr("%s: not a subcommand; /help lists them", t[0])
	default:
		typed := len(t)
		if u, ok := prepare(append([]string(nil), t...)); ok {
			run(u, len(u) != typed)
		}
	}
	return true
}

func shellRun() int {
	if !ttySupported || !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		fmt.Fprintln(os.Stderr, "shell: stdin and stdout must both be terminals; for scripts, "+
			"run the subcommands directly")
		return 1
	}
	sh.tier = colorTier()
	histLoad()
	shellBanner()
	shellStatus()
	for {
		line, r := readLine(shellPrompt(), true)
		if r == 0 {
			break
		}
		if r < 0 {
			continue
		}
		remember(line)
		if !handle(line) {
			break
		}
	}
	histSave()
	return 0
}

// cmdShell: `herradura_cli_go shell` (TODO #469).  It takes no flags.
func cmdShell(args []string) {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "shell: unexpected argument '%s'\n", args[0])
		os.Exit(2)
	}
	os.Exit(shellRun())
}
