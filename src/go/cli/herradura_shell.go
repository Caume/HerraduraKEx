// herradura_shell.go -- the Go CLI's interactive shell and one-shot secret
// prompts (TODO #469, #471).
//
// `herradura_go shell`, `-i`, or a bare `herradura_go` with stdin and
// stdout both terminals.  The shell is a layer ON TOP of the one-shot CLI:
// every action is one runCLI(args) call -- the function a one-shot invocation
// runs -- in THIS process, so exits, refusals, files and formats are the CLI's
// own.  The shell decides only WHICH arguments to run:
//
//   - a plain line is a subcommand, as on the command line;
//   - the session context (/algo, /use) fills --algo and key flags the line
//     left out, only where the generated key-label table (keySites) accepts
//     the key;
//   - a required flag still missing is asked for (guided mode);
//   - whenever the arguments differ from what was typed, the equivalent
//     one-shot command is printed.
//
// TODO #471: one design for the four CLIs.  Every string this shell prints and
// every table it reads is the GENERATED region below, from SHELL_SPEC in
// spec/generate_spec.py -- the rows the Python, C and Java shells read too;
// the line editor is the same raw-mode editor and keymap as theirs.
//
// In-process, not re-run (#471 replaced #469's re-exec): an action that exits
// calls hkxExit, which in the shell unwinds that action alone (a shellExit
// panic recovered by runAction) instead of ending the process; the flag sets
// are ContinueOnError for the same reason.  No program is started, so a secret
// typed on a shell line is an in-memory argument -- never an argv a process
// listing shows, never a re-read binary.  Go strings cannot be wiped, so such
// a secret may stay in this process's memory until it ends (SECURITY.md).
//
// Secrets: the shell never asks for a secret itself; a passphrase flag given
// without a value is prompted for by the CLI (promptSecret, echo off).  A
// line carrying a secret VALUE is kept out of history, the history file is
// written 0600 through writeOutFile, and the echo shows `--FLAG-file -`.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Held to the current release by spec/check_docs_consistency.py A5 (TODO #363).
const shellVersionBanner = "Herradura Suite CLI v26.0.0"

var shellVersion = strings.TrimPrefix(shellVersionBanner, "Herradura Suite CLI v")

const (
	shellTarget  = "go"
	shellProgram = "herradura_go"
)

type shellReq struct{ flag, hint string }

type shellCmd struct {
	cmd, help     string
	flags, valued []string
	req           []shellReq
	algos         []string
}

type shellProto struct {
	id, name, algoTag, subcommands, status, quantumResistant, classicalBits, notes string
}

type shellRole struct {
	name, hex string
	c256      int
	c16       string
}

// BEGIN GENERATED shell tables (spec/generate_spec.py, TODO #471) -- DO NOT EDIT.
const (
	msgBannerLine = "Herradura v%s · %s · /help for commands"
	msgBannerTail = "v%s · %s · /help for commands"
	msgStatus = "  cwd %s · algo %s · key %s · pubkey %s"
	msgPrompt = "herradura %s› "
	msgPromptCtx = "[%s] "
	msgEcho = "  ↳ %s"
	msgHelpIntro = "Type a subcommand as on the command line; a required flag left out is asked for."
	msgHelpSubcommands = "Subcommands"
	msgHelpShell = "Shell commands"
	msgHelpTitle = "%s — %s"
	msgHelpFlags = "  flags: %s"
	msgHelpRequired = "  required: %s"
	msgHelpAlgos = "  --algo: %s"
	msgHelpUnknown = "/help: no subcommand '%s'"
	msgAlgoShow = "algo: %s"
	msgAlgoUnknown = "/algo: unknown tag '%s'; tab completes the tags"
	msgUseUsage = "/use: give `key FILE`, `pubkey FILE`, or FILE '-' to clear"
	msgUseMissing = "/use: %s: no such file"
	msgKeysNone = "  no .pem / .pub / .key / .sig files here"
	msgKeysNotPem = "(not a PEM)"
	msgKeysMarkKey = "  ← key"
	msgKeysMarkPubkey = "  ← pubkey"
	msgExplainUsage = "/explain: give an --algo tag or a subcommand"
	msgExplainNone = "/explain: no protocol entry for '%s'"
	msgExplainStatus = "  status: %s · quantum-resistant: %s"
	msgExplainClassical = " · classical: %s"
	msgCdError = "/cd: %s: no such directory"
	msgSlashUnknown = "%s: unknown command; /help lists them"
	msgCancelled = "  cancelled; nothing ran"
	msgGuideHeading = "  %s"
	msgGuideHint = " — %s"
	msgGuideFits = " (fits: %s)"
	msgGuideChoice = "%3s) %s"
	msgGuideAlgoPrompt = "  --algo (number or name, empty cancels): "
	msgGuidePrompt = "  %s (empty cancels): "
	msgGuideBadChoice = "  '%s' is not one of the choices"
	msgOutHeading = "  --out — this writes a private key; give a file, or - to print it here"
	msgOutPrompt = "  --out (empty cancels): "
	msgConfirmPrompt = "  Continue? [y/N] "
	msgConfirmNonce = "  threshold-respond consumes %s: it answers this one session and can never be used again."
	msgConfirmOneTime = "  this uses one-time signing state for %s (%s.idx); a used leaf is never reused."
	msgConfirmOverwrite = "  %s %s exists and will be overwritten."
	msgExitStatus = "✗ exit %s"
	msgElapsed = "✓ %ss"
	msgInterrupted = "interrupted"
	msgParseError = "cannot parse the line: %s"
	msgAlreadyInShell = "already in the shell"
	msgNotSubcommand = "%s: not a subcommand; /help lists them"
	msgNeedsTerminal = "shell: stdin and stdout must both be terminals; for scripts, run the subcommands directly"
	msgUnsupported = "shell: not available on this platform"
	msgLineMode = "  /bin/stty is missing: plain line input (no Tab completion or history keys)"
	msgHistoryLink = "  %s is a symbolic link: history is kept for this session only"
	msgSecretPrompt = "%s %s: "
	msgSecretAgain = "%s %s (again): "
	msgSecretNoTty = "%s: %s was given without a value and stdin is not a terminal to prompt on; give %s-file FILE (- = stdin)"
	msgSecretDiffer = "%s: the two %s entries differ"
	msgSecretNone = "%s: no %s entered"
	msgSecretTooLong = "%s: %s is longer than %s bytes"
	msgSecretNul = "%s: %s holds a NUL byte"
	msgSecretUtf8 = "%s: %s is not valid UTF-8"
	msgSecretRequired = "%s: %s required (stdin is not a terminal to prompt on)"
	shellLogoWidth = 45
	shellSpinnerDelayMs = 400
	shellHistoryMax = 1000
	shellFitsMax = 6
	shellHistoryFile = ".herradura_history"
	shellHistoryEnv = "HERRADURA_HISTORY"
)

var (
	shellFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	shellSecretFlags = []string{"--passphrase", "--password"}
	shellConfirmSecret = []string{"genpkey", "pake-register"}
	shellPrivateSlots = []string{"--key", "--our"}
	shellPublicSlots = []string{"--pubkey", "--their"}
	shellOneTimeAlgos = []string{"hpks-wots", "hpks-xmss"}
	shellArtifactSuffixes = []string{".pem", ".pub", ".key", ".sig"}
	shellPathFlags = []string{"--aggregate", "--commit", "--commit-out", "--commits", "--cred", "--eval", "--in", "--issuer", "--key", "--nonce", "--nonce-out", "--our", "--our-kem", "--out", "--partial", "--partials", "--passphrase-file", "--password-file", "--proof", "--pubkey", "--reseed", "--ring", "--seed", "--sig", "--state", "--their", "--their-kem"}
	shellLogoMark = []string{"▄▀▀▀▄", "█   █", "▀   ▀"}
	shellGradient = []string{"1E3A8A", "2563EB", "38BDF8"}
	shellGradient16 = []string{"34", "34", "34", "94", "94", "94", "36", "96", "96"}
	shellGradient256 = []int{18, 19, 20, 26, 27, 33, 32, 38, 39}
	shellLogoLetters = [][]string{[]string{"█ █", "█▀▀", "█▀█", "█▀█", "▄▀█", "█▀▄", "█ █", "█▀█", "▄▀█"}, []string{"█▀█", "██▄", "█▀▄", "█▀▄", "█▀█", "█▄▀", "█▄█", "█▀▄", "█▀█"}}
	shellRoles = []shellRole{{"prompt", "3B82F6", 33, "94"}, {"heading", "60A5FA", 75, "94"}, {"hint", "64748B", 67, "2"}, {"ok", "22D3EE", 51, "96"}, {"warn", "FBBF24", 214, "33"}, {"error", "F87171", 203, "31"}}
	shellSlash = [][2]string{{"/help", "[subcommand]   commands, or one subcommand's flags"}, {"/algo", "[tag | -]      set (or clear) the default --algo"}, {"/use", "key|pubkey FILE | -   set (or clear) the default key"}, {"/keys", "               PEM files here, with their labels"}, {"/explain", "TAG|SUBCOMMAND the algorithm's status and security notes"}, {"/cd", "DIR            change directory"}, {"/history", "               recent lines"}, {"/clear", "               clear the screen"}, {"/exit", "               leave the shell (also /quit, Ctrl-D)"}}
)

const (
	rolePrompt = 0
	roleHeading = 1
	roleHint = 2
	roleOk = 3
	roleWarn = 4
	roleError = 5
)

var shellCmds = []shellCmd{
	{"cred-issue", "HCRED: issue a credential (Stern-F sig over user public key) (TODO #128 Batch 5)", []string{"--in", "--our", "--out", "--rounds"}, []string{"--in", "--our", "--out", "--rounds"}, []shellReq{{"--our", "Issuer hpks-stern PRIVATE KEY PEM"}, {"--in", "User HCRED PUBLIC KEY (or PRIVATE KEY) PEM"}}, []string{}},
	{"cred-prove", "HCRED: generate a presentation proof (ZKBoo MPCitH) (TODO #128 Batch 5)", []string{"--in", "--msg", "--out", "--rounds"}, []string{"--in", "--msg", "--out", "--rounds"}, []shellReq{{"--in", "User HCRED PRIVATE KEY PEM"}}, []string{}},
	{"cred-verify", "HCRED: verify a presentation proof (and optional credential) (TODO #128 Batch 5)", []string{"--cred", "--issuer", "--min-rounds", "--msg", "--proof", "--pubkey", "--rounds"}, []string{"--cred", "--issuer", "--min-rounds", "--msg", "--proof", "--pubkey", "--rounds"}, []shellReq{{"--proof", "HCRED PROOF PEM"}, {"--pubkey", "User HCRED PUBLIC KEY (or PRIVATE KEY) PEM"}}, []string{}},
	{"dec", "Decrypt", []string{"--ad", "--algo", "--in", "--key", "--out"}, []string{"--ad", "--algo", "--in", "--key", "--out"}, []shellReq{{"--algo", ""}, {"--in", ""}, {"--out", ""}}, []string{"hske", "hske-otp", "hske-nla1", "hske-nla2", "hske-nla3", "hske-duplex", "hske-duplex3", "hpke", "hpke-nl", "hpke-nl3", "hpke-stern-kem", "hpke-rnl-kem"}},
	{"decfile", "Decrypt and authenticate a .hkx file", []string{"--algo", "--in", "--key", "--out"}, []string{"--algo", "--in", "--key", "--out"}, []shellReq{{"--key", "Session key PEM (from kex) or hex key file"}, {"--in", "Encrypted .hkx file"}, {"--out", "Output plaintext file"}}, []string{"hske-nla1"}},
	{"dgst", "Compute a digest (default: HFSCX-256, hex to stdout)", []string{"--algo", "--in", "--out"}, []string{"--algo", "--in", "--out"}, []shellReq{{"--in", "Input file (use - for stdin)"}}, []string{"hfscx-256", "hfscx-256-ds"}},
	{"enc", "Encrypt", []string{"--ad", "--aead", "--algo", "--in", "--key", "--out", "--pubkey"}, []string{"--ad", "--algo", "--in", "--key", "--out", "--pubkey"}, []shellReq{{"--algo", ""}, {"--in", ""}, {"--out", ""}}, []string{"hske", "hske-otp", "hske-nla1", "hske-nla2", "hske-nla3", "hske-duplex", "hske-duplex3", "hpke", "hpke-nl", "hpke-nl3", "hpke-stern-kem", "hpke-rnl-kem"}},
	{"encfile", "Encrypt a file of any size (AEAD, binary .hkx output)", []string{"--algo", "--in", "--key", "--out"}, []string{"--algo", "--in", "--key", "--out"}, []shellReq{{"--key", "Session key PEM (from kex) or hex key file"}, {"--in", "Plaintext file to encrypt"}, {"--out", "Output .hkx file"}}, []string{"hske-nla1"}},
	{"genpkey", "Generate a private key", []string{"--algo", "--bits", "--kdf-iterations", "--level", "--out", "--passphrase", "--passphrase-file", "--xmss-height"}, []string{"--algo", "--bits", "--kdf-iterations", "--level", "--out", "--passphrase", "--passphrase-file", "--xmss-height"}, []shellReq{{"--algo", ""}}, []string{"hcred", "hkex-gf", "hkex-rnl", "hpke", "hpke-nl", "hpke-nl3", "hpke-rnl-kem", "hpke-stern", "hpke-stern-kem", "hpks", "hpks-nl", "hpks-stern", "hpks-wots", "hpks-xmss", "hpks-zkp-nl", "oprf"}},
	{"kex", "Key exchange", []string{"--algo", "--kdf", "--our", "--our-kem", "--out", "--their", "--their-kem"}, []string{"--algo", "--kdf", "--our", "--our-kem", "--out", "--their", "--their-kem"}, []shellReq{{"--algo", ""}, {"--their", ""}, {"--out", ""}}, []string{"hkex-gf", "hkex-rnl", "hybrid-rnl-stern"}},
	{"oprf-blind", "OPRF client step 1: hash input and blind (TODO #80)", []string{"--bits", "--in", "--out"}, []string{"--bits", "--in", "--out"}, []shellReq{{"--in", "Input bytes to blind (file or - for stdin)"}}, []string{}},
	{"oprf-eval", "OPRF server step: evaluate blinded input with OPRF key (TODO #80)", []string{"--in", "--key", "--out"}, []string{"--in", "--key", "--out"}, []shellReq{{"--key", "OPRF PRIVATE KEY PEM (server key)"}, {"--in", "OPRF CLIENT STATE PEM (from oprf-blind)"}}, []string{}},
	{"oprf-unblind", "OPRF client step 2: unblind server response to get PRF output (TODO #80)", []string{"--eval", "--out", "--state"}, []string{"--eval", "--out", "--state"}, []shellReq{{"--state", "OPRF CLIENT STATE PEM (from oprf-blind)"}, {"--eval", "OPRF EVALUATION PEM (from oprf-eval)"}}, []string{}},
	{"pake-demo", "aPAKE: run full register+login demo (both sides) (TODO #80 Batch 4)", []string{"--key", "--password", "--password-file"}, []string{"--key", "--password", "--password-file"}, []shellReq{{"--key", "OPRF PRIVATE KEY PEM"}}, []string{}},
	{"pake-register", "aPAKE: register user and output server record PEM (TODO #80 Batch 4)", []string{"--key", "--out", "--password", "--password-file"}, []string{"--key", "--out", "--password", "--password-file"}, []shellReq{{"--key", "OPRF PRIVATE KEY PEM (server OPRF key)"}}, []string{}},
	{"pkey", "Display or extract a key", []string{"--decrypt", "--encrypt", "--in", "--kdf-iterations", "--out", "--passphrase", "--passphrase-file", "--pubout", "--text"}, []string{"--in", "--kdf-iterations", "--out", "--passphrase", "--passphrase-file"}, []shellReq{{"--in", ""}}, []string{}},
	{"rand", "Generate deterministic bytes from an HDRBG seed/state", []string{"--bytes", "--hex", "--out", "--personalization", "--reseed", "--seed", "--state"}, []string{"--bytes", "--out", "--personalization", "--reseed", "--seed", "--state"}, []shellReq{}, []string{}},
	{"sign", "Sign a message or generate a ZKP", []string{"--algo", "--digest", "--in", "--key", "--out", "--ring", "--rounds"}, []string{"--algo", "--digest", "--in", "--key", "--out", "--ring", "--rounds"}, []shellReq{{"--algo", ""}, {"--key", ""}, {"--in", ""}, {"--out", ""}}, []string{"hpks", "hpks-nl", "hpks-stern", "rnl-sigma", "nl-zkboo", "nl-zkbpp", "hpks-xmss", "hpks-wots", "hpks-ring"}},
	{"threshold-aggregate", "HPKS-T phase 2 (coordinator): build aggregate PEM from commitments", []string{"--commit", "--commits", "--digest", "--in", "--out"}, []string{"--commit", "--commits", "--digest", "--in", "--out"}, []shellReq{{"--in", "Message file to sign"}, {"--out", "Output aggregate PEM (broadcast to all signers)"}}, []string{}},
	{"threshold-combine", "HPKS-T phase 4 (coordinator): combine partial sigs into final sig", []string{"--aggregate", "--out", "--partial", "--partials"}, []string{"--aggregate", "--out", "--partial", "--partials"}, []shellReq{{"--aggregate", "Aggregate PEM from threshold-aggregate"}, {"--out", "Output HPKST SIGNATURE PEM"}}, []string{}},
	{"threshold-commit", "HPKS-T phase 1: generate nonce and commitment PEMs", []string{"--commit-out", "--key", "--nonce-out"}, []string{"--commit-out", "--key", "--nonce-out"}, []shellReq{{"--key", "hpks or hpks-nl private key PEM"}, {"--commit-out", "Output commitment PEM (share with coordinator)"}, {"--nonce-out", "Output nonce PEM (keep secret"}}, []string{}},
	{"threshold-respond", "HPKS-T phase 3: produce partial signature PEM", []string{"--aggregate", "--commit", "--commits", "--digest", "--in", "--key", "--nonce", "--out"}, []string{"--aggregate", "--commit", "--commits", "--digest", "--in", "--key", "--nonce", "--out"}, []shellReq{{"--key", "hpks or hpks-nl private key PEM"}, {"--aggregate", "Aggregate PEM from coordinator"}, {"--nonce", "Nonce PEM from threshold-commit"}, {"--out", "Output partial signature PEM"}, {"--in", "The message being signed: respond recomputes e = H(R, message) and re..."}}, []string{}},
	{"twk", "Tweakable wide-block encrypt/decrypt a 256-bit block (78.B)", []string{"--bidx", "--context", "--decrypt", "--encrypt", "--in", "--key", "--out", "--sector", "--v3"}, []string{"--bidx", "--context", "--in", "--key", "--out", "--sector"}, []shellReq{{"--key", "256-bit session key: a SESSION KEY PEM or a 0x hex file"}, {"--in", "Input file (exactly 32 bytes)"}}, []string{}},
	{"verify", "Verify a signature or ZKP proof", []string{"--algo", "--digest", "--in", "--min-rounds", "--pubkey", "--ring", "--sig"}, []string{"--algo", "--digest", "--in", "--min-rounds", "--pubkey", "--ring", "--sig"}, []shellReq{{"--algo", ""}, {"--in", ""}, {"--sig", ""}}, []string{"hpks", "hpks-nl", "hpks-stern", "rnl-sigma", "nl-zkboo", "nl-zkbpp", "hpks-xmss", "hpks-wots", "hpks-ring", "hpks-t"}},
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
	{"hpke-stern-kem", "HPKE-Stern-KEM (Niederreiter KEM, alternate encoding)", "hpke-stern-kem", "", "demo-only", "conjectured", "", "Niederreiter/QC-MDPC KEM with a real Black-Gray-Flip (BGF) syndrome decoder (qcmdpc_keygen/encap/decap_bgf) -- unlike hpke-stern, decap does not need the plaintext error vector. BIKE-128 parameters (r=12323, d=71, t=134), adopted verbatim in TODO #276 together with BIKE's decoder -- its syndrome-adaptive threshold rule (a FUNCTION of the syndrome weight, not a constant in d) and NbIter=5. These replaced the toy set r=523, d=15, t=18 that shipped through v6.7.3, whose measured DFR was 0.264% per encapsulation (2^-8.6, n=120000, TODO #218) against the 2^-128 IND-CCA2 needs, and whose underlying QC syndrome-decoding instance was worth about 2^21 classical operations (TODO #276: Dumer with the quasi-cyclic speedups, calibrated against BIKE's three published levels; SecurityProofs-5.md 11.8.9) -- the binding constraint, and below even the Stern-F signature at a quarter the length, because ISD tracks the relative distance t/N. Reclassified demo-only in TODO #218, which listed four blockers; TODO #235 closed the two that were missing constructions rather than parameter choices, and TODO #276 closed the parameter one. Keygen screens weak keys (distance-spectrum multiplicity capped at QCMDPC_MAX_MULT=6 at these parameters -- a retry-budget choice stated in advance rather than the measured cliff the old bound of 5 was, though TODO #285 has since measured the cliff too and puts it at multiplicity 31-32, leaving the bound conservative by about 5x: what is unmeasurable at these parameters is a DFR DIFFERENCE among ORDINARY keys, and a weak key fails near 100% of the time). Since TODO #447 (v21.0.0) it uses BIKE's Fujisaki-Okamoto transform with implicit rejection: the sender draws m, derives e = H(m), and sends (c0, c1) = (e0 + e1*h_pub, m XOR L(e)) with K = K(m, c0, c1); decapsulation accepts only if the decoder succeeds AND H(m') = e', and otherwise returns K(z, c0, c1) instead of reporting a failure, so the GJS reaction attack has no oracle. H, L and K are HFSCX-256-DS under tags 0x13, 0x14 and 0x15 (TODO #450, SecurityProofs-5.md 11.8.12). Before #447 the sender chose e and only wt(e)=t was checked, so a sender could pick an error that fails to decode for every key (TODO #445). STILL DEMO-ONLY, and the reason has changed rather than gone: the DFR at these parameters is not measurable here -- that is precisely what the change bought -- so 2^-128 is INHERITED from BIKE's published analysis of BIKE's decoder, and this is a reimplementation of that decoder whose equivalence is checked by testing rather than proven, over a suite-specific FSCX-based PRF rather than BIKE's. Promotion is a separate decision from the parameter change and is not made here. tests/cli scripts that decapsulate still source tests/cli/lib_dfr.sh (TODO #221); at these parameters its retries are expected never to fire, which is the desired end state rather than evidence the policy is unneeded. Two consequences for callers: a decoding failure is silent (it surfaces as a shared secret the peer disagrees with, never an error), and the ciphertext and session key changed at TODO #447 -- the ciphertext gained the 32-byte c1 and the key is HFSCX-256-DS(0x15, m || c0 || c1) -- so pre-v21 builds do not interoperate; see MIGRATING.md. An imported private key is still unscreened."},
	{"hpks", "HPKS (Schnorr signature over GF(2^n)*)", "hpks", "", "pedagogical", "False", "~36.5 (n=256)", "Schnorr signature over GF(2^n)*; same group-choice caveat as hkex-gf, and the same ~2^36.5 Pohlig-Hellman key recovery, which yields arbitrary forgery. The challenge omits the public key, so about half of all signatures (those with gcd(e, 2^n - 1) > 1) also verify under a publicly computable second key C*z with z^e = 1: key substitution, not forgery; accepted (TODO #415)."},
	{"hpks-nl", "HPKS-NL (NL-FSCX-hardened Schnorr, classical only)", "hpks-nl", "", "pedagogical", "False", "~36.5 (n=256)", "NL-FSCX-hardened Schnorr over the same GF(2^n)* group as hpks, so the same ~2^36.5 Pohlig-Hellman key recovery applies unchanged -- the NL-FSCX challenge hardens the hash, not the group. NOT quantum-resistant despite the 'NL' naming suggesting a PQC upgrade; that claim is withdrawn and no lattice-based replacement is planned. This row said `deprecated` until TODO #238, which conflated the withdrawn PQC *claim* with the algo being superseded: it is neither superseded nor removed -- it still ships in all four implementations and is covered by the cross-language matrix. `pedagogical` is what SECURITY.md has always said, and matches hpks. Since v12.0.0 (TODO #348) the challenge is HFSCX-256-DS(0x30, R || msg) truncated to n bits, not nl_fscx_revolve_v1(R, msg, n/4), which put the signer's msg in v1's B. That challenge omits the public key, so hpks's key substitution applies (about half of all signatures also verify under a publicly computable second key); accepted (TODO #415)."},
	{"hpks-ring", "HPKS-Ring (anonymous ring signature)", "hpks-ring", "", "demo-only", "conjectured", "", "Redesigned in v20.0.0 (TODO #415): ONE Stern proof over the ring's block-diagonal statement diag([H_i | s_i]), proving that the signer knows one member's weight-t error under a block and position shuffle that hides which. Three valid openings of one round give a member's key, so a forger answers at most two challenges in three: (2/3)^206 * 2^-8 < 2^-128 at the CLI's 206 rounds, each challenge vector costing 2^8 grinding hashes (TODO #500). The challenge binds the message, the canonical (sorted) ring and every commitment; salted commitments keep the signer hidden even from someone holding every member's key. The OR-composition it replaces (signatures labelled HERRADURA HPKS-RING SIGNATURE) was forgeable with no member's key and is refused by every CLI. Demo-only like hpks-stern: N = 256 is a ~24-38-bit instance; the 128-bit instance is the long form, N = 2304. Assembly/Arduino run the same construction as a 32-bit demo, N = 32, k = 2, 4 rounds (TODO #424)."},
	{"hpks-stern", "HPKS-Stern-F (Fiat-Shamir signature from Stern ZKID)", "hpks-stern", "", "demo-only", "conjectured", "~56-60 at shipped SDF_ROUNDS=32 (production requires SDF_PRODUCTION_ROUNDS=206, with 8 bits of grinding, for 128-bit soundness)", "Fiat-Shamir signature from the Stern identification protocol (syndrome decoding). Shipped SDF_ROUNDS=32 is a demo parameter; herradura.h emits a #pragma message warning at compile time when SDF_ROUNDS < SDF_PRODUCTION_ROUNDS. The round count is a per-signature wire field (item[1] of the DER SEQUENCE), not a compile-time constant: all four CLIs accept `sign --rounds` and any reader accepts any count in [1, SDF_MAX_ROUNDS] regardless of its own SDF_ROUNDS, which is only the signing default (TODO #236). Before that the C reader rejected any count != SDF_ROUNDS, so two C builds were mutually unreadable and cross-language HCRED interop ran only at 32 rounds. Round count and instance hardness are independent axes -- 206 rounds over the deployed N=256 is still ~24-38 bits and still demo-only. The 128-bit instance is the long form, N=2304 (genpkey --level 128, TODO #382; SPEC.md 11.1): 256-bit commitments, ~2^133 classical by depth-3 BJMM (TODO #429)."},
	{"hpks-t", "HPKS-T (threshold Schnorr signature)", "hpks-t", "", "pedagogical", "False", "~36.5 (n=256)", "Threshold / aggregate Schnorr over GF(2^n)* (herradura.h 4074), with signing split across the commit/aggregate/respond/combine subcommands and only verification behind the --algo tag. It is the same group as hpks, so it carries the same ~2^36.5 Pohlig-Hellman recovery of a signer's share, which yields arbitrary forgery -- thresholding distributes trust in the signing protocol, it does not raise the hardness of the underlying group. This row said `production` until TODO #238: hpks was reclassified pedagogical under TODO #212 and nothing propagated that to the threshold variant, which is the same class of drift TODO #237 found three of."},
	{"hpks-wots", "HPKS-WOTS (Winternitz one-time signature)", "hpks-wots", "", "production", "conjectured", "", "RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). The chain step is 192 rounds too. Winternitz one-time signature (hash-based). Strictly one-time -- reuse of a WOTS key is refused by the CLI. Demoted with hfscx-256 by TODO #346 (v9.5.67): its security is that hash's, whose compression function has zero proven margin against semi-free-start collisions; see hfscx-256."},
	{"hpks-xmss", "HPKS-XMSS (stateful hash-based signature)", "hpks-xmss", "", "production", "conjectured", "", "RESTORED by TODO #347 (v10.0.0): NL-FSCX v1's modes now run 3n/4 = 192 rounds, where every differential characteristic costs >= 384 bits in the trail-weight model (3x the 128-bit collision bar) and every linear trail >= 191; the model is not exact for v1 and the hull is not measured (SecurityProofsCode/v1_mode_rounds.py, SecurityProofs-10.md 11.72). Earlier: demoted with hfscx-256 and hpks-wots by TODO #346 (v9.5.67); see hfscx-256. Stateful hash-based signature (XMSS over the WOTS chains of hpks-wots), with the next-unused leaf index kept in a <keyfile>.idx sidecar. Security rests on HFSCX-256's collision resistance and on that state being preserved: reusing a leaf index breaks the one-time property of the WOTS key at that leaf, so a restored-from-backup key must not be signed with again. Reclassified in TODO #238: this row said `pedagogical` because it was a Python-only prototype, which stopped being true at TODO #201/#208 -- all four implementations (C, Go, Python, Java) ship it and interoperate, proven per-release by tests/cli/test_cross_lang_matrix.sh. Nothing checked the claim, which is what this item was filed about."},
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

// ── The exit contract (TODO #471) ─────────────────────────────────────────

// shellExit is how an exit inside a shell action unwinds that action alone.
type shellExit struct{ code int }

// inAction is true while the shell runs an action in this process.
var inAction bool

// hkxExit is the CLI's one exit: os.Exit in a one-shot run, the end of the
// current action in the shell.  Every exit of the CLI goes through it.
func hkxExit(code int) {
	if inAction {
		panic(shellExit{code})
	}
	os.Exit(code)
}

// runAction runs one action and returns its exit status.  Only a shellExit
// is recovered: any other panic is a bug and still crashes.
func runAction(args []string) (code int) {
	inAction = true
	defer func() {
		inAction = false
		if r := recover(); r != nil {
			e, ok := r.(shellExit)
			if !ok {
				panic(r)
			}
			code = e.code
		}
	}()
	return runCLI(args)
}

// ── One-shot secret prompts (TODO #467, #469) ──────────────────────────────

// promptSentinel is the value parseArgs gives a secret flag that was given
// WITHOUT one.  It holds a NUL byte, which no command-line argument can.
const promptSentinel = "\x00<prompt>"

// secretFlags are the flags a missing value makes a prompt; confirmSecret,
// where the secret is being SET, so it is asked for twice.  Both from the
// generated table.
var secretFlags, confirmSecret = func() (map[string]bool, map[string]bool) {
	a, b := map[string]bool{}, map[string]bool{}
	for _, f := range shellSecretFlags {
		a[strings.TrimPrefix(f, "--")] = true
	}
	for _, c := range shellConfirmSecret {
		b[c] = true
	}
	return a, b
}()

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
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	s := string(line)
	for i := range line { // the byte copy, at least, does not outlive the read
		line[i] = 0
	}
	return s, got
}

// promptSecret reads --FLAG from the terminal with echo off.  Off a terminal
// it is refused by name and nothing is read: a secret is never taken from a
// pipe that was not named as its source (--FLAG-file -).
func promptSecret(cmd, name string, confirm bool) string {
	flag := "--" + name
	fail := func(format string, a ...interface{}) {
		fmt.Fprintf(os.Stderr, format+"\n", a...)
		hkxExit(1)
	}
	if !isTerminal(os.Stdin) {
		fail(msgSecretNoTty, cmd, flag, flag)
	}
	a, ok := readSecretLine(fmt.Sprintf(msgSecretPrompt, cmd, flag))
	if !ok {
		fail("\n"+msgSecretNone, cmd, flag)
	}
	if confirm {
		b, ok := readSecretLine(fmt.Sprintf(msgSecretAgain, cmd, flag))
		if !ok {
			fail("\n"+msgSecretNone, cmd, flag)
		}
		if a != b {
			fail(msgSecretDiffer, cmd, flag)
		}
	}
	switch {
	case len(a) > secretFileMax:
		fail(msgSecretTooLong, cmd, flag, strconv.Itoa(secretFileMax))
	case strings.IndexByte(a, 0) >= 0:
		fail(msgSecretNul, cmd, flag)
	case !utf8.ValidString(a):
		fail(msgSecretUtf8, cmd, flag)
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

type shellSession struct {
	tier              int
	algo, key, pubkey string
	hist              []string
	histPath          string
	histLink          bool // TODO #481: the history file is a link; not saved
}

var sh shellSession

func colorTier() int {
	nc, term, ct := os.Getenv("NO_COLOR"), os.Getenv("TERM"), strings.ToLower(os.Getenv("COLORTERM"))
	if !isTerminal(os.Stdout) || nc != "" || term == "dumb" {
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

func hexRGB(h string) [3]int {
	v, _ := strconv.ParseUint(h, 16, 32)
	return [3]int{int(v >> 16 & 0xFF), int(v >> 8 & 0xFF), int(v & 0xFF)}
}

func sgrRole(role int) string {
	r := shellRoles[role]
	switch sh.tier {
	case tierTrue:
		c := hexRGB(r.hex)
		return fmt.Sprintf("\033[38;2;%d;%d;%dm", c[0], c[1], c[2])
	case tier256:
		return fmt.Sprintf("\033[38;5;%dm", r.c256)
	}
	return "\033[" + r.c16 + "m"
}

func paint(role int, text string) string {
	if sh.tier == tierNone || role < 0 || text == "" {
		return text
	}
	return sgrRole(role) + text + "\033[0m"
}

// shellOut and shellErrOut are the real terminal streams: an action's own
// output goes through the relay instead.
var shellOut, shellErrOut *os.File = os.Stdout, os.Stderr

func say(role int, format string, a ...interface{}) {
	fmt.Fprintln(shellOut, paint(role, fmt.Sprintf(format, a...)))
}

func shellErr(format string, a ...interface{}) {
	fmt.Fprintln(shellErrOut, paint(roleError, fmt.Sprintf(format, a...)))
}

// gradStop is gradient stop i of n: the computation every shell makes,
// rounding half up.
func gradStop(i, n int, text string) string {
	if sh.tier == tierNone {
		return text
	}
	den := n - 1
	if den < 1 {
		den = 1
	}
	if sh.tier == tierTrue {
		x := float64(i) * float64(len(shellGradient)-1) / float64(den)
		seg := int(x)
		if seg > len(shellGradient)-2 {
			seg = len(shellGradient) - 2
		}
		u := x - float64(seg)
		a, b := hexRGB(shellGradient[seg]), hexRGB(shellGradient[seg+1])
		var c [3]int
		for k := 0; k < 3; k++ {
			c[k] = int(float64(a[k]) + float64(b[k]-a[k])*u + 0.5)
		}
		return fmt.Sprintf("\033[38;2;%d;%d;%dm%s\033[0m", c[0], c[1], c[2], text)
	}
	k := int(float64(i)*float64(len(shellGradient16)-1)/float64(den) + 0.5)
	if sh.tier == tier256 {
		return fmt.Sprintf("\033[38;5;%dm%s\033[0m", shellGradient256[k], text)
	}
	return "\033[" + shellGradient16[k] + "m" + text + "\033[0m"
}

func shellBanner() {
	if sh.tier == tierNone || termCols() < shellLogoWidth {
		say(-1, msgBannerLine, shellVersion, shellTarget)
		return
	}
	n := len(shellLogoLetters[0]) + 1
	for row := range shellLogoMark {
		line := "  " + gradStop(0, n, shellLogoMark[row])
		if row < len(shellLogoLetters) {
			parts := make([]string, len(shellLogoLetters[row]))
			for i, l := range shellLogoLetters[row] {
				parts[i] = gradStop(i+1, n, l)
			}
			line += "   " + strings.Join(parts, " ")
		}
		say(-1, "%s", line)
	}
	say(-1, "          %s", paint(roleHint, fmt.Sprintf(msgBannerTail, shellVersion, shellTarget)))
}

// ── Tokens ─────────────────────────────────────────────────────────────────

// shellSplit splits a line as POSIX shell quoting does.
func shellSplit(line string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inTok := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inTok {
				out = append(out, cur.String())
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
		out = append(out, cur.String())
	}
	return out, nil
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// ── The CLI, as the generated table describes it ─────────────────────────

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

func allAlgos() []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range shellCmds {
		for _, a := range c.algos {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	sort.Strings(out)
	return out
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

// secretAt: token i is a secret flag given WITH a value -- `--FLAG=v`, or
// `--FLAG v` where v is not a flag this subcommand has (every shell's rule).
func secretAt(t []string, i int) bool {
	a := t[i]
	for _, f := range shellSecretFlags {
		if strings.HasPrefix(a, f+"=") {
			return true
		}
	}
	c := findCmd(t[0])
	return contains(shellSecretFlags, a) && i+1 < len(t) && (c == nil || !contains(c.flags, t[i+1]))
}

func carriesSecret(t []string) bool {
	for i := 1; i < len(t); i++ {
		if secretAt(t, i) {
			return true
		}
	}
	return false
}

// redact: the arguments as shown, a typed secret as `--FLAG-file -`.
func redact(t []string) []string {
	var out []string
	for i := 0; i < len(t); i++ {
		if i > 0 && secretAt(t, i) {
			name := strings.SplitN(t[i], "=", 2)[0]
			out = append(out, name+"-file", "-")
			if !strings.Contains(t[i], "=") {
				i++
			}
			continue
		}
		out = append(out, t[i])
	}
	return out
}

func echoCommand(t []string) {
	parts := []string{shellProgram}
	for _, a := range redact(t) {
		parts = append(parts, shellQuote(a))
	}
	say(roleHint, msgEcho, strings.Join(parts, " "))
}

// ── History ────────────────────────────────────────────────────────────────

func histAdd(line string) {
	if line == "" {
		return
	}
	sh.hist = append(sh.hist, line)
	if len(sh.hist) > shellHistoryMax {
		sh.hist = sh.hist[len(sh.hist)-shellHistoryMax:]
	}
}

// histLoad: TODO #481, the same rule in all four shells.  No history FILE with
// HOME unset (unless HERRADURA_HISTORY names one); a history file that is a
// symbolic link is neither read, narrowed nor saved, and that is said once at
// start; an existing file wider than 0600 is narrowed BEFORE anything is
// written to it, on the file that was opened (f.Chmod is fchmod), never on a
// link's target.  The open is judged as writeOutFile judges it: the opened
// file must be the non-link entry the path names.
func histLoad() {
	sh.histPath = ""
	if p := os.Getenv(shellHistoryEnv); p != "" {
		sh.histPath = p
	} else if home := os.Getenv("HOME"); home != "" {
		sh.histPath = filepath.Join(home, shellHistoryFile)
	} else {
		return
	}
	named, err := os.Lstat(sh.histPath)
	if err != nil {
		return
	}
	if named.Mode()&os.ModeSymlink != 0 {
		sh.histLink = true
		return
	}
	if !named.Mode().IsRegular() {
		return
	}
	f, err := os.Open(sh.histPath)
	if err != nil {
		return
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(opened, named) {
		sh.histLink = true // swapped for something else between the two
		return
	}
	if opened.Mode().Perm()&0o077 != 0 {
		f.Chmod(0o600)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if line != "" && !strings.HasPrefix(line, "_HiStOrY_V2_") {
			histAdd(line)
		}
	}
}

func histSave() {
	if sh.histPath == "" || sh.histLink {
		return
	}
	var b strings.Builder
	for _, l := range sh.hist {
		b.WriteString(l + "\n")
	}
	writeOutFile(sh.histPath, []byte(b.String()), false) // the one output writer
}

// remember records a line unless it carries a secret value (or cannot be split).
func remember(line string) {
	t, err := shellSplit(line)
	if err != nil || (len(t) > 0 && carriesSecret(t)) {
		return
	}
	histAdd(line)
}

// ── Line editor: raw mode, Tab completion, history ───────────────────────

func addCand(c *[]string, s string) {
	if !contains(*c, s) {
		*c = append(*c, s)
	}
}

func addPool(c *[]string, pool []string, text string) {
	for _, s := range pool {
		if strings.HasPrefix(s, text) {
			addCand(c, s)
		}
	}
}

// shown: a file name as the shell prints it (TODO #479).  Each byte of a
// control character (C0, DEL, C1) or of an undecodable byte becomes `\xNN`, so
// a name another user chose cannot drive the terminal.  The same rule in all
// four shells.
func shown(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); {
		r, size := utf8.DecodeRuneInString(name[i:])
		if (r == utf8.RuneError && size <= 1) || r < 0x20 || (r >= 0x7F && r <= 0x9F) {
			for j := 0; j < size; j++ { // size >= 1 inside the string
				fmt.Fprintf(&b, "\\x%02x", name[i+j])
			}
		} else {
			b.WriteString(name[i : i+size])
		}
		i += size
	}
	return b.String()
}

func needsEscape(name string) bool { return shown(name) != name }

func fileCands(c *[]string, text string, onlyDirs bool) {
	dir, base, prefix := ".", text, ""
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
		if (strings.HasPrefix(n, ".") && !strings.HasPrefix(base, ".")) || !strings.HasPrefix(n, base) {
			continue
		}
		if needsEscape(n) { // TODO #479: never typed into the line
			continue
		}
		st, err := os.Stat(filepath.Join(dir, n))
		isDir := err == nil && st.IsDir()
		if onlyDirs && !isDir {
			continue
		}
		s := prefix + n
		if isDir {
			s += "/"
		}
		addCand(c, s)
	}
}

func cmdNames() []string {
	out := make([]string, len(shellCmds))
	for i, c := range shellCmds {
		out[i] = c.cmd
	}
	return out
}

func candidates(before, text string) []string {
	w, err := shellSplit(before)
	if err != nil {
		w = nil
	}
	var c []string
	switch {
	case len(w) == 0:
		addPool(&c, cmdNames(), text)
		for _, s := range shellSlash {
			addPool(&c, []string{s[0]}, text)
		}
		addPool(&c, []string{"/quit"}, text)
	case strings.HasPrefix(w[0], "/"):
		switch w[0] {
		case "/algo":
			addPool(&c, allAlgos(), text)
		case "/use":
			if len(w) == 1 {
				addPool(&c, []string{"key", "pubkey"}, text)
			} else {
				fileCands(&c, text, false)
			}
		case "/help":
			addPool(&c, cmdNames(), text)
		case "/explain":
			addPool(&c, cmdNames(), text)
			addPool(&c, allAlgos(), text)
		case "/cd":
			fileCands(&c, text, true)
		}
	default:
		if sc := findCmd(w[0]); sc != nil {
			prev := w[len(w)-1]
			switch {
			case prev == "--algo":
				addPool(&c, sc.algos, text)
			case strings.HasPrefix(text, "-"):
				addPool(&c, sc.flags, text)
			case strings.HasPrefix(prev, "--") && contains(sc.valued, prev):
				fileCands(&c, text, false)
			default:
				addPool(&c, sc.flags, text)
				if len(c) == 0 {
					fileCands(&c, text, false)
				}
			}
		}
	}
	sort.Strings(c)
	return c
}

func redraw(prompt, buf string) {
	fmt.Fprint(shellOut, "\r"+prompt+buf+"\033[K")
}

func complete(prompt, buf string, listed *bool) string {
	ws := len(buf)
	for ws > 0 && strings.IndexByte(" \t=", buf[ws-1]) < 0 {
		ws--
	}
	before, text := buf[:ws], buf[ws:]
	c := candidates(before, text)
	switch {
	case len(c) == 1:
		buf = before + c[0]
		if !strings.HasSuffix(c[0], "/") {
			buf += " "
		}
	case len(c) > 1:
		common := c[0]
		for _, s := range c[1:] {
			k := 0
			for k < len(common) && k < len(s) && common[k] == s[k] {
				k++
			}
			common = common[:k]
		}
		if len(common) > len(text) {
			buf = before + common
		} else if !*listed {
			fmt.Fprint(shellOut, "\r\n"+strings.Join(c, "  ")+"\r\n")
			*listed = true
		}
	default:
		fmt.Fprint(shellOut, "\a")
	}
	redraw(prompt, buf)
	return buf
}

// readLine returns (line, 1); ("", 0) at EOF or Ctrl-D on an empty line;
// ("", -1) on Ctrl-C.
func readLine(prompt string, useHist bool) (string, int) {
	restore, ok := rawMode()
	if !ok {
		return "", 0
	}
	defer restore()
	buf, saved := "", ""
	hi, listed := len(sh.hist), false
	fmt.Fprint(shellOut, prompt)
	var b [1]byte
	read := func() (byte, bool) {
		n, err := os.Stdin.Read(b[:])
		return b[0], n == 1 && err == nil
	}
	for {
		ch, ok := read()
		if !ok {
			fmt.Fprint(shellOut, "\r\n")
			return "", 0
		}
		if ch != '\t' {
			listed = false
		}
		switch {
		case ch == '\r' || ch == '\n':
			fmt.Fprint(shellOut, "\r\n")
			return buf, 1
		case ch == 3:
			fmt.Fprint(shellOut, "^C\r\n")
			return "", -1
		case ch == 4:
			if buf == "" {
				fmt.Fprint(shellOut, "\r\n")
				return "", 0
			}
		case ch == 127 || ch == 8:
			if buf != "" {
				_, size := utf8.DecodeLastRuneInString(buf)
				buf = buf[:len(buf)-size]
			}
			redraw(prompt, buf)
		case ch == 21:
			buf = ""
			redraw(prompt, buf)
		case ch == 23:
			buf = strings.TrimRight(buf, " ")
			buf = buf[:strings.LastIndexByte(buf, ' ')+1]
			redraw(prompt, buf)
		case ch == '\t':
			buf = complete(prompt, buf, &listed)
		case ch == 27:
			b1, ok := read()
			if !ok || (b1 != '[' && b1 != 'O') {
				continue
			}
			b2, ok := read()
			for ok && b2 >= '0' && b2 <= '9' {
				b2, ok = read()
			}
			if !useHist || (b2 != 'A' && b2 != 'B') {
				continue
			}
			if b2 == 'A' && hi > 0 {
				if hi == len(sh.hist) {
					saved = buf
				}
				hi--
				buf = sh.hist[hi]
			} else if b2 == 'B' && hi < len(sh.hist) {
				hi++
				if hi == len(sh.hist) {
					buf = saved
				} else {
					buf = sh.hist[hi]
				}
			}
			redraw(prompt, buf)
		case ch >= 32:
			buf += string([]byte{ch})
			shellOut.Write([]byte{ch})
		}
	}
}

func ask(prompt string) (string, bool) {
	s, r := readLine(prompt, false)
	return strings.TrimSpace(s), r == 1
}

// confirm: the question on its own line, then a short prompt (TODO #467).
func confirm(text string) bool {
	say(roleWarn, "%s", text)
	a, ok := ask(msgConfirmPrompt)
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
	say(roleHint, msgStatus, cwd, dash(sh.algo), dash(sh.key), dash(sh.pubkey))
}

func shellPrompt() string {
	ctx := ""
	if sh.algo != "" {
		ctx = fmt.Sprintf(msgPromptCtx, sh.algo)
	}
	return paint(rolePrompt, fmt.Sprintf(msgPrompt, ctx))
}

// ── Slash commands ────────────────────────────────────────────────────────

func slashHelpCmd(t []string) {
	if len(t) > 1 {
		c := findCmd(t[1])
		if c == nil {
			shellErr(msgHelpUnknown, t[1])
			return
		}
		say(roleHeading, msgHelpTitle, c.cmd, c.help)
		say(-1, msgHelpFlags, strings.Join(c.flags, " "))
		if len(c.req) > 0 {
			var r []string
			for _, q := range c.req {
				r = append(r, q.flag)
			}
			say(-1, msgHelpRequired, strings.Join(r, " "))
		}
		if len(c.algos) > 0 {
			say(-1, msgHelpAlgos, strings.Join(c.algos, " "))
		}
		return
	}
	say(roleHint, "%s", msgHelpIntro)
	say(roleHeading, "%s", msgHelpSubcommands)
	w := 0
	for _, c := range shellCmds {
		if len(c.cmd) > w {
			w = len(c.cmd)
		}
	}
	for _, c := range shellCmds {
		say(-1, "  %-*s  %s", w, c.cmd, c.help)
	}
	say(roleHeading, "%s", msgHelpShell)
	for _, s := range shellSlash {
		say(-1, "  %-9s %s", s[0], s[1])
	}
}

// wrapText is textwrap.wrap's rule: break at the last space that fits, a word
// longer than the width split hard.
func wrapText(text string, width int) {
	p := strings.TrimLeft(text, " ")
	for p != "" {
		if len(p) <= width {
			say(-1, "  %s", p)
			return
		}
		cut := width
		for cut > 0 && p[cut] != ' ' {
			cut--
		}
		if cut == 0 {
			cut = width
		}
		say(-1, "  %s", strings.TrimRight(p[:cut], " "))
		p = strings.TrimLeft(p[cut:], " ")
	}
}

func slashExplain(t []string) {
	if len(t) < 2 {
		shellErr("%s", msgExplainUsage)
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
		role := roleWarn
		if p.status == "production" {
			role = roleOk
		}
		line := fmt.Sprintf(msgExplainStatus, paint(role, p.status), p.quantumResistant)
		if p.classicalBits != "" {
			line += fmt.Sprintf(msgExplainClassical, p.classicalBits)
		}
		say(-1, "%s", line)
		wrapText(p.notes, width)
	}
	if hits == 0 {
		shellErr(msgExplainNone, what)
	}
}

// artifactNames: the visible regular files here ending in an artifact suffix.
func artifactNames() []string {
	ents, err := os.ReadDir(".")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, ".") {
			continue
		}
		st, err := os.Stat(n)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		for _, suf := range shellArtifactSuffixes {
			if strings.HasSuffix(n, suf) {
				out = append(out, n)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func samePath(a, b string) bool {
	if a == "" {
		return false
	}
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	if err1 != nil || err2 != nil {
		return false
	}
	ra, _ = filepath.Abs(ra)
	rb, _ = filepath.Abs(rb)
	return ra == rb
}

func slashKeys() {
	names := artifactNames()
	if len(names) == 0 {
		say(roleHint, "%s", msgKeysNone)
		return
	}
	w := 0
	for _, n := range names {
		if len(shown(n)) > w {
			w = len(shown(n))
		}
	}
	for _, n := range names {
		label := pemFileLabel(n)
		if label == "" {
			label = msgKeysNotPem
		}
		mark := ""
		if samePath(sh.key, n) {
			mark = paint(rolePrompt, msgKeysMarkKey)
		} else if samePath(sh.pubkey, n) {
			mark = paint(rolePrompt, msgKeysMarkPubkey)
		}
		say(-1, "  %-*s  %s%s", w, shown(n), label, mark)
	}
}

// slash returns false to end the session.
func slash(t []string) bool {
	switch t[0] {
	case "/exit", "/quit":
		return false
	case "/help":
		slashHelpCmd(t)
	case "/algo":
		switch {
		case len(t) < 2:
			say(-1, msgAlgoShow, dash(sh.algo))
		case t[1] == "-":
			sh.algo = ""
		case contains(allAlgos(), t[1]):
			sh.algo = t[1]
		default:
			shellErr(msgAlgoUnknown, t[1])
		}
	case "/use":
		if len(t) != 3 || (t[1] != "key" && t[1] != "pubkey") {
			shellErr("%s", msgUseUsage)
			break
		}
		if t[2] != "-" {
			if st, err := os.Stat(t[2]); err != nil || !st.Mode().IsRegular() {
				shellErr(msgUseMissing, t[2])
				break
			}
		}
		v := t[2]
		if v == "-" {
			v = ""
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
		if dir == "" {
			dir = "."
		}
		if len(t) > 1 {
			dir = t[1]
		}
		if os.Chdir(dir) != nil {
			shellErr(msgCdError, dir)
		} else {
			shellStatus()
		}
	case "/history":
		from := len(sh.hist) - 20
		if from < 0 {
			from = 0
		}
		for _, l := range sh.hist[from:] {
			say(-1, "  %s", l)
		}
	case "/clear":
		fmt.Fprint(shellOut, "\033[2J\033[H")
		shellStatus()
	default:
		shellErr(msgSlashUnknown, t[0])
	}
	return true
}

// ── Preparing and running a subcommand ────────────────────────────────────

func cancelled() ([]string, bool) {
	say(roleHint, "%s", msgCancelled)
	return nil, false
}

// guide asks for one missing required flag; ok is false to cancel.
func guide(cmd string, rq shellReq, algo string) (string, bool) {
	sc := findCmd(cmd)
	hint := ""
	if rq.hint != "" {
		hint = fmt.Sprintf(msgGuideHint, rq.hint)
	}
	if rq.flag == "--algo" && sc != nil && len(sc.algos) > 0 {
		say(roleHeading, msgGuideHeading, "--algo"+hint)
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
			row := "  "
			for j := k; j < k+per && j < len(sc.algos); j++ {
				row += fmt.Sprintf(msgGuideChoice, strconv.Itoa(j+1), fmt.Sprintf("%-*s", w-5, sc.algos[j]))
			}
			say(-1, "%s", strings.TrimRight(row, " "))
		}
		a, ok := ask(msgGuideAlgoPrompt)
		if !ok || a == "" {
			return "", false
		}
		if n, err := strconv.Atoi(a); err == nil && a[0] >= '0' && a[0] <= '9' && n >= 1 && n <= len(sc.algos) {
			return sc.algos[n-1], true
		}
		if !contains(sc.algos, a) {
			shellErr(msgGuideBadChoice, a)
			return "", false
		}
		return a, true
	}
	var fits []string
	for _, n := range artifactNames() {
		if len(fits) < shellFitsMax && acceptsKey(cmd, algo, rq.flag, n) {
			fits = append(fits, n)
		}
	}
	head := rq.flag + hint
	if len(fits) > 0 {
		shownFits := make([]string, len(fits))
		for i, n := range fits {
			shownFits[i] = shown(n)
		}
		head += fmt.Sprintf(msgGuideFits, strings.Join(shownFits, ", "))
	}
	say(roleHeading, msgGuideHeading, head)
	a, ok := ask(fmt.Sprintf(msgGuidePrompt, rq.flag))
	return a, ok && a != ""
}

// prepare returns the arguments to run: context filled, required flags asked
// for, one-time state and overwrites confirmed; ok is false to cancel.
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
	for _, ctx := range []struct {
		path  string
		slots []string
	}{{sh.key, shellPrivateSlots}, {sh.pubkey, shellPublicSlots}} {
		if ctx.path == "" {
			continue
		}
		for _, slot := range ctx.slots {
			if tokPresent(t, slot) || !contains(sc.flags, slot) {
				continue
			}
			if acceptsKey(cmd, algo, slot, ctx.path) {
				t = append(t, slot, ctx.path)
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
		if strings.HasPrefix(t[i], "--") && !contains(sc.flags, strings.SplitN(t[i], "=", 2)[0]) &&
			!contains(sc.valued, t[i-1]) {
			return t, true
		}
	}
	for _, rq := range sc.req { // --algo first: it decides which keys fit
		if tokPresent(t, rq.flag) {
			continue
		}
		algo, _ := tokValue(t, "--algo")
		a, ok := guide(cmd, rq, algo)
		if !ok {
			return cancelled()
		}
		t = append(t, rq.flag, a)
	}
	secretOut := cmd == "genpkey" || (cmd == "pkey" && !tokPresent(t, "--pubout") && !tokPresent(t, "--text"))
	if secretOut && contains(sc.flags, "--out") && !tokPresent(t, "--out") {
		say(roleHeading, "%s", msgOutHeading)
		a, ok := ask(msgOutPrompt)
		if !ok || a == "" {
			return cancelled()
		}
		t = append(t, "--out", a)
	}
	if cmd == "threshold-respond" {
		if n, ok := tokValue(t, "--nonce"); ok && !confirm(fmt.Sprintf(msgConfirmNonce, n)) {
			return cancelled()
		}
	}
	if alg, _ := tokValue(t, "--algo"); cmd == "sign" && contains(shellOneTimeAlgos, alg) {
		k, ok := tokValue(t, "--key")
		if !ok {
			k = "?"
		}
		if !confirm(fmt.Sprintf(msgConfirmOneTime, k, k)) {
			return cancelled()
		}
	}
	for _, flag := range sc.valued {
		if !strings.HasSuffix(flag, "out") {
			continue
		}
		if p, ok := tokValue(t, flag); ok && p != "-" {
			if _, err := os.Stat(p); err == nil && !confirm(fmt.Sprintf(msgConfirmOverwrite, flag, p)) {
				return cancelled()
			}
		}
	}
	return t, true
}

var okVerdict = regexp.MustCompile(`^[A-Z][A-Za-z0-9_ -]* OK$`)

// verdictRole: a complete short ASCII line keeps its text and takes a colour
// when it is a verdict -- the one rule every shell applies.
func verdictRole(line string) int {
	if line == "" || len(line) > 120 {
		return -1
	}
	for i := 0; i < len(line); i++ {
		if line[i] < 32 || line[i] > 126 {
			return -1
		}
	}
	switch {
	case okVerdict.MatchString(line):
		return roleOk
	case strings.Contains(line, "FAILED"):
		return roleError
	case strings.HasPrefix(line, "WARNING"):
		return roleWarn
	}
	return -1
}

func relayLine(s string, nl bool) {
	if r := verdictRole(s); sh.tier != tierNone && r >= 0 {
		s = paint(r, s)
	}
	if nl {
		s += "\n"
	}
	shellOut.WriteString(s)
}

// run runs one action in this process.  Its stdout and stderr go to a pipe
// for the length of the action; a relay writes them to the terminal a line at
// a time (a partial line on a pause: a prompt waiting for input), colouring
// verdicts, and the spinner stands aside on the first byte.  stdin stays the
// terminal, for the CLI's own prompts.
func run(t []string, changed bool) int {
	if changed {
		echoCommand(t)
	}
	r, w, err := os.Pipe()
	if err != nil {
		shellErr(msgExitStatus, err.Error())
		return 1
	}
	chunks := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				chunks <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				close(chunks)
				return
			}
		}
	}()
	relayDone := make(chan struct{})
	t0 := time.Now()
	go func() {
		defer close(relayDone)
		part := ""
		stopped, drawn, frame := false, false, 0
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case b, ok := <-chunks:
				if !ok {
					if part != "" {
						relayLine(part, false)
					}
					if !stopped && drawn {
						shellErrOut.WriteString("\r\033[K")
					}
					return
				}
				if !stopped {
					if drawn {
						shellErrOut.WriteString("\r\033[K")
					}
					stopped = true
				}
				lines := strings.Split(part+string(b), "\n")
				part = lines[len(lines)-1]
				for _, l := range lines[:len(lines)-1] {
					relayLine(l, true)
				}
			case <-tick.C:
				if part != "" {
					relayLine(part, false)
					part = ""
				} else if !stopped && isTerminal(shellErrOut) &&
					time.Since(t0) > time.Duration(shellSpinnerDelayMs)*time.Millisecond {
					shellErrOut.WriteString("\r" + paint(rolePrompt, shellFrames[frame%len(shellFrames)]) +
						" " + t[0] + " " + paint(roleHint, fmt.Sprintf("%4.1fs", time.Since(t0).Seconds())) + "\033[K")
					frame++
					drawn = true
				}
			}
		}
	}()
	os.Stdout, os.Stderr = w, w
	stop := onInterrupt(func() { // Ctrl-C during an action: Go cannot cancel it mid-run
		os.Stdout, os.Stderr = shellOut, shellErrOut
		shellErr("%s", msgInterrupted)
		histSave()
		os.Exit(130)
	})
	code := runAction(t)
	stop()
	os.Stdout, os.Stderr = shellOut, shellErrOut
	w.Close()
	<-relayDone
	r.Close()
	el := time.Since(t0).Seconds()
	if code != 0 {
		shellErr(msgExitStatus, strconv.Itoa(code))
	} else if el >= 1.0 {
		say(roleOk, msgElapsed, fmt.Sprintf("%.1f", el))
	}
	return code
}

// handle runs one line; false ends the session.
func handle(line string) bool {
	t, err := shellSplit(line)
	if err != nil {
		shellErr(msgParseError, err.Error())
		return true
	}
	if len(t) > 0 && (t[0] == shellProgram || t[0] == "herradura") {
		t = t[1:]
	}
	switch {
	case len(t) == 0:
	case strings.HasPrefix(t[0], "/"):
		return slash(t)
	case t[0] == "exit" || t[0] == "quit":
		return false
	case t[0] == "shell":
		shellErr("%s", msgAlreadyInShell)
	case findCmd(t[0]) == nil:
		shellErr(msgNotSubcommand, t[0])
	default:
		typed := len(t)
		if u, ok := prepare(append([]string(nil), t...)); ok {
			run(u, len(u) != typed)
		}
	}
	return true
}

var inShell bool

func shellRun() int {
	if !ttySupported {
		fmt.Fprintln(os.Stderr, msgUnsupported)
		return 1
	}
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		fmt.Fprintln(os.Stderr, msgNeedsTerminal)
		return 1
	}
	if inShell || inAction {
		fmt.Fprintln(os.Stderr, msgAlreadyInShell)
		return 1
	}
	inShell = true
	defer func() { inShell = false }()
	shellOut, shellErrOut = os.Stdout, os.Stderr
	sh.tier = colorTier()
	histLoad()
	shellBanner()
	shellStatus()
	if sh.histLink {
		say(roleHint, msgHistoryLink, shown(sh.histPath)) // TODO #479: escaped
	}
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

// cmdShell is `herradura_go shell` (TODO #469).
func cmdShell(args []string) {
	hkxExit(shellRun())
}
