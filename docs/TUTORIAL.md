# Herradura Cryptographic Suite — Integration Tutorial

This guide shows how to use the Herradura suite as a library in your own C, Go, or Python
project, and how to drive the same protocols from the CLI. Sections are organized **by
cryptographic function** — each protocol has its own section with CLI, C, Go, and Python
examples together, so you can compare how the same operation looks across languages and
verify that a session key, ciphertext, or signature really is identical everywhere.

The suite implements four protocol families plus a hash primitive:

| Protocol | Classical | NL/PQC variant | Code-based PQC |
|----------|-----------|----------------|----------------|
| Key exchange | HKEX-GF | HKEX-RNL (Ring-LWR) | — |
| Symmetric encryption | HSKE | HSKE-NL-A1, HSKE-NL-A2 | — |
| Schnorr signature | HPKS | HPKS-NL | HPKS-Stern-F |
| El Gamal encryption | HPKE | HPKE-NL | HPKE-Stern-F |
| Hash / MAC | — | HFSCX-256 | — |
| OPRF | — | 2HashDH over GF(2^256) | — |
| aPAKE | — | HKEX-RNL + ZKBoo + OPRF | — |

**Security note:** The classical protocols (HKEX-GF, HSKE, HPKS, HPKE) are vulnerable to quantum
attacks. Use the NL/PQC or code-based variants for new deployments. See [Security notes](#security-notes).

**Background reading:** If you are new to the cryptographic concepts used here (finite fields,
Diffie-Hellman, lattices, zero-knowledge proofs, etc.), read
[docs/INTRODUCTION.md](INTRODUCTION.md) first — it covers every prerequisite in plain language
with toy examples and verified references. If you are new to cryptography and computing
altogether, start with [docs/CRYPTOGRAPHY_BASICS.md](CRYPTOGRAPHY_BASICS.md), a fundamentals
primer with formal notation aimed at recent graduates of any field.

---

## Contents

**Core — start here:**

- [Getting started](#getting-started)
- [Classical protocols](#classical-protocols)
- [NL/PQC protocols](#nlpqc-protocols)
- [Code-based PQC](#code-based-pqc)
- [Hash primitive and DRBG](#hash-primitive-and-drbg)

**Advanced — specialized protocols, read once the core is familiar:**

- [Hash-based stateful signatures](#hash-based-stateful-signatures)
- [HCRED — hybrid Ring-LWR + code-based credential](#hcred--hybrid-ring-lwr--code-based-credential)
- [ZKP Protocols](#zkp-protocols)
- [Threshold Signing (HPKS-T)](#threshold-signing-hpks-t)
- [OPRF and aPAKE](#oprf-and-apake)
- [MCP server](#mcp-server)

**Reference:**

- [Protocol reference](#protocol-reference)
- [Parameter reference](#parameter-reference)
- [Security notes](#security-notes)

---

## Getting started

**Not sure which protocol to use?** [`docs/INTRODUCTION.md` §11.2, "Decision tree: which
protocol should I use?"](INTRODUCTION.md#112-decision-tree-which-protocol-should-i-use)
picks a protocol family from your requirements (need PQC? signatures vs. encryption?
one-shot vs. session?) before you read the reference below.

**5-minute quickstart** — generate a keypair, exchange a session key, encrypt, and
decrypt, using only the classical protocols and the Python CLI:

```bash
CLI="python3 src/python/herradura_cli.py"

$CLI genpkey --algo hkex-gf --out alice.pem
$CLI genpkey --algo hkex-gf --out bob.pem
$CLI pkey --in alice.pem --pubout --out alice_pub.pem
$CLI pkey --in bob.pem   --pubout --out bob_pub.pem

$CLI kex --algo hkex-gf --our alice.pem --their bob_pub.pem --out alice_sk.pem
$CLI kex --algo hkex-gf --our bob.pem   --their alice_pub.pem --out bob_sk.pem
# alice_sk.pem and bob_sk.pem now hold the same 256-bit session key

# hske encrypts ONE 256-bit block, so the message is at most 32 bytes (a shorter
# one comes back zero-padded to 32, a longer one is refused; use hske-duplex for
# any length)
echo -n "hello herradura, a 32-byte block" > msg.bin
$CLI enc --algo hske --key alice_sk.pem --in msg.bin --out ct.pem
$CLI dec --algo hske --key bob_sk.pem   --in ct.pem  --out recovered.bin
cmp msg.bin recovered.bin && echo "round-trip OK"
```

The sections below walk through this same flow (and its NL/PQC, code-based, and
signature/encryption counterparts) in depth, in C, Go, and Python as well as the CLI.

Every protocol section below shows the same operation four ways: the CLI (Python, C, Go and Java
share identical subcommands and byte-for-byte compatible PEM files), and the C, Go, and Python
library APIs. Set these up once, then jump to whichever protocol section you need.

### CLI

The four CLIs (`bin/herradura_py`, `bin/herradura_c`, `bin/herradura_go` and
`bin/herradura_java`; TODO #472) share identical
subcommands and PEM wire formats. PEM files produced by one implementation are
byte-for-byte compatible with all others. The Python CLI requires no build step and
is the easiest starting point.

The compiled C and Go CLIs are **not checked into the repository** — build them
before use (TODO #229):

```bash
CLI="python3 src/python/herradura_cli.py"

./scripts/build_c.sh    # then: ./bin/herradura_c
./scripts/build_go.sh   # then: ./bin/herradura_go
```

See `tests/cli/` for full integration test scripts covering all algorithms and
cross-language interoperability.

### C

`herradura.h` is a **header-only library** — every function is `static inline`.
Copy `herradura.h` into your project (or keep it in the repo and use `-I`) then:

```c
#include "herradura.h"
```

No additional source files, no link flags, no build system changes.

```bash
gcc -O2 myapp.c -o myapp
# or, pointing at the repo:
gcc -O2 -I/path/to/HerraduraKEx myapp.c -o myapp
```

On embedded targets without `/dev/urandom`, seed `HDrbg` from any available
hardware entropy source (ADC noise, TRNG peripheral, etc.) and use
`drbg_generate` in place of `fopen("/dev/urandom", "rb")` throughout — see
[HDRBG](#hdrbg-forward-secure-drbg).

Complete runnable example: [`docs/examples/c/hello_herradura.c`](examples/c/hello_herradura.c).

### Go

The library lives in the `herradura/` subdirectory of the repo as `package herradura`
(module path `herradurakex/herradura`).

The root `go.mod` already declares `module herradurakex`. Any `.go` file in the
repo can import the package with:

```go
import "herradurakex/herradura"
```

or use a dot-import (all names imported directly into the calling package):

```go
import . "herradurakex/herradura"
```

To vendor it into your own module, copy the `herradura/` directory into your project
and add or update your `go.mod`:

```
require yourmodule/herradura v0.0.0
replace yourmodule/herradura => ./herradura
```

Then import as `yourmodule/herradura`.

Complete runnable example:

```bash
go run docs/examples/go/hello_herradura.go
```

See [`docs/examples/go/hello_herradura.go`](examples/go/hello_herradura.go).

### Python

The filename contains spaces, so a plain `import` statement will not work.
Use `importlib` instead:

```python
import importlib.util, pathlib

_path = pathlib.Path("/path/to/HerraduraKEx/src/python/herradura_suite.py")
_spec = importlib.util.spec_from_file_location("herradura", _path)
h = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(h)
```

After this, every public name is accessible as `h.<name>`.

Complete runnable example:

```bash
python3 docs/examples/python/hello_herradura.py
```

See [`docs/examples/python/hello_herradura.py`](examples/python/hello_herradura.py).

### Interactive shell (all four CLIs)

Run any of the four CLIs with no arguments on a terminal, or as `herradura_py shell`,
`herradura_c shell`, `herradura_go shell` or `herradura_java shell`, for an
interactive shell (TODO #467, #471).  Lines are ordinary subcommands; the shell adds session
defaults, guided prompts for flags left out, Tab completion, and a spinner for slow
operations:

```
$ python3 src/python/herradura_cli.py
herradura › /algo hpks
herradura [hpks] › genpkey
  --out — this writes a private key; give a file, or - to print it here
  --out (empty cancels): alice.pem
  ↳ herradura genpkey --algo hpks --out alice.pem
herradura [hpks] › pkey --in alice.pem --pubout --out alice.pub
herradura [hpks] › /use key alice.pem
herradura [hpks] › /use pubkey alice.pub
herradura [hpks] › sign --in msg.txt --out msg.sig
  ↳ herradura sign --in msg.txt --out msg.sig --algo hpks --key alice.pem
herradura [hpks] › verify --in msg.txt --sig msg.sig
  ↳ herradura verify --in msg.txt --sig msg.sig --algo hpks --pubkey alice.pub
Signature OK
```

Each action is one ordinary CLI invocation, and the `↳` line is its one-shot form, so
anything done in the shell can be scripted.  `/help` lists the shell commands
(`/algo`, `/use`, `/keys`, `/explain`, `/cd`, `/history`, `/clear`, `/exit`), and
`/help SUBCOMMAND` shows a subcommand's flags.  Before an action consumes one-time state
(a threshold nonce, a WOTS/XMSS leaf) or overwrites a file, the shell asks first.

Secrets: a `--passphrase` or `--password` given without a value is prompted for with
echo off, in the shell and in one-shot use alike (twice when the secret is being set).
A line that carries a typed secret is kept out of the history file
(`~/.herradura_history`, mode 0600, or `$HERRADURA_HISTORY`), and the `↳` line shows
`--passphrase-file -` in its place.  Colours follow the terminal (truecolor, 256 or
16); `NO_COLOR` turns them off.  The four shells are one design, from one generated
table, and print the same transcript; only the program name in the `↳` echo
(`herradura_py`, `herradura_c`, `herradura_go`, `herradura_java`) differs.  In the Go, Python and
Java shells a typed secret may stay in memory until the session ends (SECURITY.md).

---

## Classical protocols

The classical protocols (HKEX-GF, HSKE, HPKS, HPKE) rest on the discrete logarithm
problem in GF(2^256)* and the linear FSCX primitive. They are vulnerable to quantum
attacks — see [Security notes](#security-notes) — but are the simplest entry point and
share key material across most of the other sections in this guide (the NL/PQC variants
below reuse the same key types).

### HKEX-GF key exchange

**What it's for:** two parties who have never met agree on a shared secret over a channel
an eavesdropper can read — the "handshake" step every other classical protocol below
builds on. Use this first; its output key feeds directly into HSKE (encryption), HPKS
(signing), and HPKE (public-key encryption) in the sections that follow.

Diffie-Hellman over GF(2^n)*: `C = g^a`, `C2 = g^b`, `sk = C2^a = C^b = g^{ab}`.

#### CLI

```bash
$CLI genpkey --algo hkex-gf --out alice.pem
$CLI genpkey --algo hkex-gf --out bob.pem

# Extract the public key
$CLI pkey --in alice.pem --pubout --out alice_pub.pem

# Print key parameters in human-readable form: the same text in every CLI,
# ending in the key's parameter set (`level : demo`, `security : at most 2^36 ...`)
$CLI pkey --in alice.pem --text

$CLI kex --algo hkex-gf --our alice.pem --their bob_pub.pem   --out alice_sk.pem
$CLI kex --algo hkex-gf --our bob.pem   --their alice_pub.pem --out bob_sk.pem
# alice_sk.pem and bob_sk.pem contain the same 256-bit session key.
```

#### C

```c
#include "herradura.h"
#include <stdio.h>

int main(void) {
    FILE *urnd = fopen("/dev/urandom", "rb");

    BitArray alice_priv = BA_INIT, alice_pub = BA_INIT;
    BitArray bob_priv = BA_INIT, bob_pub = BA_INIT;
    BitArray alice_shared = BA_INIT, bob_shared = BA_INIT;

    ba_rand(&alice_priv, urnd);
    ba_rand(&bob_priv,   urnd);

    hkex_gf_pubkey(&alice_priv, &alice_pub);   /* publish alice_pub */
    hkex_gf_pubkey(&bob_priv,   &bob_pub);     /* publish bob_pub   */

    hkex_gf_agree(&alice_priv, &bob_pub,   &alice_shared);
    hkex_gf_agree(&bob_priv,   &alice_pub, &bob_shared);
    /* alice_shared == bob_shared */

    fclose(urnd);
}
```

#### Go

```go
import (
    "fmt"
    . "herradurakex/herradura"
)

func main() {
    const n = 256
    g := GfGenBA(n)          /* the generator as an n-bit BitArray */

    alicePriv := NewRandBitArray(n)
    bobPriv   := NewRandBitArray(n)

    alicePub := GfPow(g, alicePriv)
    bobPub   := GfPow(g, bobPriv)

    aliceShared := GfPow(bobPub, alicePriv)
    bobShared   := GfPow(alicePub, bobPriv)
    /* aliceShared.Equal(bobShared) */
}
```

#### Python

```python
n    = h.KEYBITS          # 256
poly = h.GF_POLY[n]
g    = h.GF_GEN           # 3

alice_priv = h.BitArray.random(n)
bob_priv   = h.BitArray.random(n)

alice_pub = h.BitArray(n, h.gf_pow(g, alice_priv.uint, poly, n))
bob_pub   = h.BitArray(n, h.gf_pow(g, bob_priv.uint,   poly, n))

alice_shared = h.BitArray(n, h.gf_pow(bob_pub.uint,   alice_priv.uint, poly, n))
bob_shared   = h.BitArray(n, h.gf_pow(alice_pub.uint, bob_priv.uint,   poly, n))
assert alice_shared == bob_shared
```

### HSKE symmetric encryption

**What it's for:** bulk-encrypting a message once both sides already hold the same
secret key (e.g. the `sk` produced by HKEX-GF above). This is the "encrypt the actual
data" step — fast, symmetric, and the direct analogue of AES-CTR in this suite.

`E = fscx_revolve(P, key, I_VALUE)`; `D = fscx_revolve(E, key, R_VALUE) = P`.

#### CLI

```bash
echo -n "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345" > msg.bin   # 32-byte (256-bit) message

$CLI enc --algo hske --key alice_sk.pem --in msg.bin       --out ct.pem
$CLI dec --algo hske --key alice_sk.pem --in ct.pem        --out recovered.bin
# cmp msg.bin recovered.bin  →  identical
```

Use `--algo hske-nla1` or `--algo hske-nla2` for the unauthenticated NL/PQC modes
(see [NL/PQC protocols](#nlpqc-protocols)).  `hske-nla1` accepts **any legal
BitArray width** — a multiple of 8 from 16 to 256 — and all four CLIs produce
the same keystream at each of them.  It was 256-bit only from v9.0.0 to v9.4.0,
because the four ports disagreed below 256; `MIGRATING.md` §19 records the
divergence and §23 the relaxation.  `encfile`/`decfile` are still 256-bit: the
`.hkx` container has no width field.

#### C

```c
BitArray plaintext = BA_INIT, key = BA_INIT, ciphertext = BA_INIT, recovered = BA_INIT;

ba_rand(&plaintext, urnd);
/* key = alice_shared from HKEX-GF above */

hske_encrypt(&plaintext,  &key, &ciphertext);
hske_decrypt(&ciphertext, &key, &recovered);
/* ba_equal(&plaintext, &recovered) == 1 */
```

#### Go

```go
const iValue = n / 4
const rValue = 3 * n / 4

plaintext  := NewRandBitArray(n)
ciphertext := FscxRevolve(plaintext,  aliceShared, iValue)
recovered  := FscxRevolve(ciphertext, aliceShared, rValue)
/* plaintext.Equal(recovered) */
```

#### Python

```python
plaintext  = h.BitArray.random(n)
ciphertext = h.fscx_revolve(plaintext,  alice_shared, h.I_VALUE)
recovered  = h.fscx_revolve(ciphertext, alice_shared, h.R_VALUE)
assert plaintext == recovered
```

### HPKS Schnorr signature

**What it's for:** proving a message came from the holder of a specific private key
(authenticity/integrity), without encrypting anything — the "sign and verify" step,
independent of both HKEX-GF and HSKE above (it uses its own keypair, generated below).

Schnorr over GF(2^n)*: `R = g^k`; `e = fscx_revolve(R, msg, i)`; `s = (k - a·e) mod ord(g)` (the order of g: `2^n - 1` at n = 64 and 256, a third of it
at 128 and a fifteenth at 32; TODO #423);
verify `g^s · C^e == R`.

#### CLI

```bash
$CLI genpkey --algo hpks --out sign_key.pem
$CLI pkey    --in sign_key.pem --pubout --out sign_pub.pem

$CLI sign   --algo hpks --key sign_key.pem --in msg.bin --out sig.pem
$CLI verify --algo hpks --pubkey sign_pub.pem --in msg.bin --sig sig.pem
# Prints: Signature OK
```

#### C

```c
BitArray msg = BA_INIT, R = BA_INIT, s = BA_INIT;
ba_rand(&msg, urnd);

hpks_sign(&msg, &alice_priv, &R, &s, urnd);    /* sign   */
int ok = hpks_verify(&msg, &alice_pub, &R, &s); /* verify */
```

#### Go

```go
msg := NewRandBitArray(n)

RS, sS := HpksSign(msg, alicePriv)         /* draws its own nonce */
ok     := HpksVerify(msg, alicePub, RS, sS)
```

`HpksSign` returns only `(R, s)`; the challenge `e` is a function of `R` and the message,
so recompute it with `FscxRevolve(RS, msg, n/4)` if you need it on the wire (the CLI does,
because it travels in the signature PEM).  `HpksNlSign` is the HPKS-NL counterpart — same
arithmetic, `NlFscxRevolveV1` as the challenge hash.  Both were added in v8.1.0 (TODO
#308); before that the Go CLI built the signature inline the way the C example above does
not have to.

#### Python

```python
poly = h.GF_POLY[n]
msg  = h.BitArray.random(n)

R, s = h.hpks_sign(msg, alice_priv.uint, poly, n)     # draws its own nonce
assert h.hpks_verify(msg, alice_pub.uint, R, s, poly, n)
```

`hpks_sign` returns only `(R, s)`; the challenge `e` is a function of `R` and the message,
so recompute it with `h.fscx_revolve(R, msg, n // 4)` if you need it on the wire (the CLI
does, because it travels in the signature PEM).  `hpks_nl_sign` is the HPKS-NL counterpart
— same arithmetic, `hpks_nl_challenge(R, msg)` as the challenge hash.  Both were added in
v8.1.0 (TODO #308).

#### One-time signatures (HPKS-WOTS-F)

See [Hash-based stateful signatures](#hash-based-stateful-signatures) — WOTS-F/XMSS-F are
a separate, hash-based key type, not a variant of HPKS.

#### Anonymous ring signatures (HPKS-Stern-Ring)

**What it's for:** one member of an ad-hoc group signs on behalf of the group, and a
verifier learns that *some* member signed, not which one. Every member has an ordinary
`hpks-stern` key; nobody coordinates, and the signer picks the group.

```bash
for m in m0 m1 m2; do
    $CLI genpkey --algo hpks-stern --out $m.pem
    $CLI pkey --in $m.pem --pubout --out ${m}_pub.pem
done
RING=m0_pub.pem,m1_pub.pem,m2_pub.pem
$CLI sign --algo hpks-ring --key m1.pem --ring $RING --in msg.bin --out sig.pem
$CLI verify --algo hpks-ring --ring m2_pub.pem,m0_pub.pem,m1_pub.pem --in msg.bin --sig sig.pem
# Signature OK
```

The ring may be given in any order (the signature binds it sorted), must list each member
once, and holds 1 to 1024 keys of one width. The signer's own public key must be in it.
The signature is ONE Stern proof over the whole ring (SPEC.md §11.2), so it grows with
the ring: about 57 KiB for 4 members at N = 256, 219 rounds. `--level 128` keys
(N = 2304) give the 128-bit instance; N = 256 is demo-only, like `hpks-stern` itself.

The ring signature that shipped before v20.0.0 was forgeable without any member's key
(TODO #415, SECURITY.md). Its signatures (`HERRADURA HPKS-RING SIGNATURE`) are refused
by name; re-sign with this release (MIGRATING.md §61).

### HPKE El Gamal encryption

**What it's for:** encrypting a message directly to someone's *public* key, with no prior
handshake — unlike HSKE above, the sender never needs to run HKEX-GF first. Use this
when Alice wants to send Bob a message knowing only his public key, e.g. a one-shot
message to someone she'll never talk to again.

`enc_key = C^r = g^{ar}`; `E = fscx_revolve(P, enc_key, i)`; `dec_key = R^a = g^{ra}`;
`D = fscx_revolve(E, dec_key, r) = P`.

#### CLI

```bash
$CLI genpkey --algo hpke --out enc_key.pem
$CLI pkey    --in enc_key.pem --pubout --out enc_pub.pem

$CLI enc --algo hpke --pubkey enc_pub.pem --in msg.bin --out ct.pem
$CLI dec --algo hpke --key enc_key.pem  --in ct.pem  --out recovered.bin
```

#### C

```c
BitArray plaintext = BA_INIT, R_ephem = BA_INIT, ciphertext = BA_INIT, recovered = BA_INIT;
ba_rand(&plaintext, urnd);

hpke_encrypt(&plaintext,  &alice_pub,  &R_ephem, &ciphertext, urnd);
hpke_decrypt(&ciphertext, &R_ephem, &alice_priv, &recovered);
```

#### Go

```go
rHpke  := NewRandBitArray(n)                                         /* ephemeral scalar   */
RHpke  := GfPow(g, rHpke)                       /* ephemeral pubkey   */
encKey := GfPow(alicePub, rHpke)                /* enc key = C^r      */
ct     := FscxRevolve(plaintext, encKey, n/4)   /* ciphertext         */

decKey := GfPow(RHpke, alicePriv)               /* dec key = R^a      */
dec    := FscxRevolve(ct, decKey, 3*n/4)                              /* recovered = P      */
/* dec.Equal(plaintext) */
/* Transmit RHpke alongside ct; Alice decrypts with her private key. */
```

#### Python

```python
r_hpke  = h.BitArray.random(n)                                              # ephemeral scalar
R_hpke  = h.BitArray(n, h.gf_pow(h.GF_GEN, r_hpke.uint, poly, n))          # ephemeral pubkey
enc_key = h.BitArray(n, h.gf_pow(alice_pub.uint, r_hpke.uint, poly, n))    # enc key = C^r
ct      = h.fscx_revolve(plaintext, enc_key, h.I_VALUE)

dec_key = h.BitArray(n, h.gf_pow(R_hpke.uint, alice_priv.uint, poly, n))   # dec key = R^a
dec     = h.fscx_revolve(ct, dec_key, h.R_VALUE)
assert dec == plaintext
# Transmit R_hpke alongside ct; Alice decrypts with her private key.
```

---

## NL/PQC protocols

The NL/PQC variants replace the linear FSCX revolve with NL-FSCX (a non-linear, harder to
invert construction) and add HKEX-RNL, a lattice-based (Ring-LWR) key exchange. HPKS-NL and
HPKE-NL still use the same GF(2^256)* key type as HPKS/HPKE — only the symmetric
sub-protocol is hardened; they are not fully post-quantum. See
[Security notes](#nlpqc-protocols-hske-nl-a1a2a3-hkex-rnl-hpks-nl-hpke-nl) for details.

### HPKS-NL Schnorr signature

Same key type as HPKS. The only difference is the challenge hash:
`hpks_nl_challenge(R, msg)` = HFSCX-256-DS(0x30, R ‖ msg), truncated to n bits, replaces
the linear FSCX revolve.  Until v11.x it was `nl_fscx_revolve_v1(R, msg, n/4)`; v12.0.0
moved it onto the hash so the signer's message never becomes NL-FSCX v1's B (TODO #348).

#### C

```c
BitArray msg_nl = BA_INIT, k_nl = BA_INIT, R_nl = BA_INIT, e_nl = BA_INIT, s_nl = BA_INIT;
ba_rand(&msg_nl, urnd);
ba_rand(&k_nl,   urnd);                              /* per-signature nonce */

gf_pow_ba(&R_nl, &GF_GEN, &k_nl);                   /* R = g^k             */
hpks_nl_challenge(&e_nl, &R_nl, &msg_nl);          /* NL challenge e      */
BitArray ae_nl = BA_INIT, s_nl2 = BA_INIT;
ba_mul_mod_ord(&ae_nl, &alice_priv, &e_nl);
ba_sub_mod_ord(&s_nl2, &k_nl, &ae_nl);              /* s = k - a·e mod ord */

/* Verify: g^s · C^e == R (same check as HPKS; challenge recomputed with NL) */
BitArray e_v = BA_INIT, gs = BA_INIT, Ce = BA_INIT, lhs = BA_INIT;
hpks_nl_challenge(&e_v, &R_nl, &msg_nl);
gf_pow_ba(&gs, &GF_GEN, &s_nl2);
gf_pow_ba(&Ce, &alice_pub, &e_v);
gf_mul_ba(&lhs, &gs, &Ce);
int ok_nl = ba_equal(&lhs, &R_nl);  /* 1 if valid */

explicit_bzero(&k_nl,  sizeof(k_nl));
explicit_bzero(&ae_nl, sizeof(ae_nl));
```

#### Go

```go
msgNl := NewRandBitArray(n)
kNl   := NewRandBitArray(n)                                          /* per-signature nonce */

RNl  := GfPow(g, kNl)                             /* R = g^k             */
eNl  := HpksNlChallenge(RNl, msgNl)              /* NL challenge e      */
sNl  := kNl.SubModOrd(alicePriv.MulModOrd(eNl))   /* s = k - a·e mod 2^n-1 */

/* Verify: g^s · C^e == R */
eV  := HpksNlChallenge(RNl, msgNl)
lhs := GfMul(GfPow(g, sNl), GfPow(alicePub, eV))
okNl := lhs.Equal(RNl)
```

#### Python

```python
poly = h.GF_POLY[n]
ord_ = (1 << n) - 1                              # group order 2^n - 1

msg_nl = h.BitArray.random(n)
k_nl   = h.BitArray.random(n)                    # per-signature nonce

R_nl   = h.BitArray(n, h.gf_pow(h.GF_GEN, k_nl.uint, poly, n))   # R = g^k
e_nl   = h.hpks_nl_challenge(R_nl, msg_nl)                      # NL challenge
s_nl   = (k_nl.uint - alice_priv.uint * e_nl.uint) % ord_         # s = k - a·e

# Verify: g^s · C^e == R
e_v   = h.hpks_nl_challenge(R_nl, msg_nl)
lhs   = h.gf_mul(h.gf_pow(h.GF_GEN, s_nl, poly, n),
                 h.gf_pow(alice_pub.uint, e_v.uint, poly, n), poly, n)
assert lhs == R_nl.uint
```

### HPKE-NL El Gamal encryption

Same key type as HPKE. The symmetric sub-protocol uses NL-FSCX v2 (bijective)
instead of the linear FSCX revolve, hardening the ciphertext against key recovery.

#### C

```c
BitArray r_nl = BA_INIT, R_nl2 = BA_INIT, enc_nl = BA_INIT, ct_nl = BA_INIT, dec_nl = BA_INIT, pt_nl = BA_INIT;
ba_rand(&r_nl, urnd);

gf_pow_ba(&R_nl2,  &GF_GEN,      &r_nl);    /* ephemeral R = g^r          */
gf_pow_ba(&enc_nl, &alice_pub,   &r_nl);    /* enc key = C^r              */
nl_fscx_revolve_v2_ba(&ct_nl, &plaintext, &enc_nl, I_VALUE);  /* encrypt  */

gf_pow_ba(&dec_nl, &R_nl2, &alice_priv);    /* dec key = R^a              */
nl_fscx_revolve_v2_inv_ba(&pt_nl, &ct_nl, &dec_nl, I_VALUE);  /* decrypt  */
/* ba_equal(&pt_nl, &plaintext) == 1 */
/* Transmit R_nl2 alongside ct_nl; Alice decrypts with her private key. */

explicit_bzero(&r_nl,   sizeof(r_nl));
explicit_bzero(&enc_nl, sizeof(enc_nl));
explicit_bzero(&dec_nl, sizeof(dec_nl));
```

#### Go

```go
rNl    := NewRandBitArray(n)
RNl2   := GfPow(g, rNl)                          /* ephemeral R = g^r  */
encNl  := GfPow(alicePub, rNl)                   /* enc key = C^r      */
ctNl   := NlFscxRevolveV2(plaintext, encNl, n/4) /* encrypt            */

decNl  := GfPow(RNl2, alicePriv)                 /* dec key = R^a      */
ptNl   := NlFscxRevolveV2Inv(ctNl, decNl, n/4)                      /* decrypt            */
/* ptNl.Equal(plaintext) */
/* Transmit RNl2 alongside ctNl; Alice decrypts with her private key. */
```

#### Python

```python
r_nl    = h.BitArray.random(n)
R_nl2   = h.BitArray(n, h.gf_pow(h.GF_GEN, r_nl.uint, poly, n))   # R = g^r
enc_nl  = h.BitArray(n, h.gf_pow(alice_pub.uint, r_nl.uint, poly, n))  # C^r
ct_nl   = h.nl_fscx_revolve_v2(plaintext, enc_nl, h.I_VALUE)       # encrypt

dec_nl  = h.BitArray(n, h.gf_pow(R_nl2.uint, alice_priv.uint, poly, n))  # R^a
pt_nl   = h.nl_fscx_revolve_v2_inv(ct_nl, dec_nl, h.I_VALUE)       # decrypt
assert pt_nl == plaintext
# Transmit R_nl2 alongside ct_nl; Alice decrypts with her private key.
```

### HSKE-NL-A1 counter-mode encryption

Counter-mode stream cipher based on NL-FSCX v1. A fresh random nonce must be
transmitted alongside the ciphertext so the recipient can reproduce the keystream.

#### CLI

```bash
$CLI enc --algo hske-nla1 --key alice_sk.pem --in msg.bin --out ct.pem
$CLI dec --algo hske-nla1 --key alice_sk.pem --in ct.pem  --out recovered.bin
```

#### C

```c
BitArray key = BA_INIT;       /* 256-bit key (e.g. from HKEX-GF or HKEX-RNL) */
BitArray plaintext = BA_INIT;
BitArray N_a1 = BA_INIT, base_a1 = BA_INIT, seed_a1 = BA_INIT, ks = BA_INIT, ciphertext = BA_INIT, recovered = BA_INIT;

ba_rand(&key, urnd);
ba_rand(&plaintext, urnd);

ba_rand(&N_a1, urnd);                        /* fresh per-session nonce     */
ba_xor(&base_a1, &key, &N_a1);              /* session base = K XOR N      */
ba_rnl_kdf_seed(&seed_a1, &base_a1);         /* seed = ROL(base,n/8) XOR DC */

/* Counter = 0 for first block; XOR counter into base_a1 for subsequent blocks */
nl_fscx_revolve_v1_ba(&ks, &seed_a1, &base_a1, I_VALUE);  /* keystream block 0 */
ba_xor(&ciphertext, &plaintext, &ks);       /* encrypt */
ba_xor(&recovered,  &ciphertext, &ks);      /* decrypt */
/* ba_equal(&plaintext, &recovered) == 1 */

explicit_bzero(&seed_a1, sizeof(seed_a1));
explicit_bzero(&base_a1, sizeof(base_a1));
```

#### Go

```go
key       := NewRandBitArray(n)
plaintext := NewRandBitArray(n)

nA1    := NewRandBitArray(n)
baseA1 := key.Xor(nA1)
bA1    := baseA1.XorUint(0)                             /* counter = 0 */
ks     := NlFscxRevolveV1(RnlKdfSeed(baseA1), bA1, n/4)
ct     := plaintext.Xor(ks)
dec    := ct.Xor(ks)
/* dec.Equal(plaintext) */
/* Transmit nA1 alongside ct so the recipient can reproduce the keystream. */
```

#### Python

```python
key   = h.BitArray.random(n)
nonce = h.BitArray.random(n)
pt    = h.BitArray.random(n)

base  = h.BitArray(n, key.uint ^ nonce.uint)
seed  = h.BitArray(n, base.rotated(n // 8).uint ^ h._RNL_KDF_DC_256)
ks    = h.nl_fscx_revolve_v1(seed, h.BitArray(n, base.uint ^ 0), n // 4)  # counter=0
ct    = h.BitArray(n, pt.uint ^ ks.uint)
dec   = h.BitArray(n, ct.uint ^ ks.uint)
assert dec == pt
# Transmit nonce alongside ct so the recipient can reproduce the keystream.
```

### HSKE-NL-A2 symmetric encryption

Bijective revolve-mode encryption based on NL-FSCX v2. Unlike A1, no nonce is
needed — the same key encrypts and decrypts via a dedicated inverse function.

#### CLI

```bash
$CLI enc --algo hske-nla2 --key alice_sk.pem --in msg.bin --out ct.pem
$CLI dec --algo hske-nla2 --key alice_sk.pem --in ct.pem  --out recovered.bin
```

#### C

```c
BitArray key2 = BA_INIT, plaintext2 = BA_INIT, ciphertext2 = BA_INIT, recovered2 = BA_INIT;

ba_rand(&key2,       urnd);
ba_rand(&plaintext2, urnd);

nl_fscx_revolve_v2_ba    (&ciphertext2, &plaintext2, &key2, R_VALUE);  /* encrypt */
nl_fscx_revolve_v2_inv_ba(&recovered2,  &ciphertext2, &key2, R_VALUE); /* decrypt */
/* ba_equal(&plaintext2, &recovered2) == 1 */
```

#### Go

```go
key2       := NewRandBitArray(n)
plaintext2 := NewRandBitArray(n)

ct2  := NlFscxRevolveV2(plaintext2, key2, 3*n/4)    /* encrypt (R_VALUE = 3n/4) */
dec2 := NlFscxRevolveV2Inv(ct2, key2, 3*n/4)        /* decrypt */
/* dec2.Equal(plaintext2) */
```

#### Python

```python
key       = h.BitArray.random(n)
plaintext = h.BitArray.random(n)

ciphertext = h.nl_fscx_revolve_v2(plaintext, key, h.R_VALUE)
recovered  = h.nl_fscx_revolve_v2_inv(ciphertext, key, h.R_VALUE)
assert plaintext == recovered
```

### NL-FSCX v3 (the χ-hardened round)

**Production-track since TODO #345, and the variant to prefer** — its named conjecture (a linear slope of at least 0.8 per round at n = 256) was proven for every key by TODO #257 (v20.0.10); v2's revolve mode stays conjectured. That is a trail bound, not a PRF reduction; see SECURITY.md. v3 is the v2 round followed by a Keccak-χ layer over the
`256 = 47×5 + 3×7` row partition, at the derived `R3_VALUE = 5n/8 = 160` rounds
(v2 uses `R_VALUE = 3n/4 = 192`). It is an *addition*: v2 is untouched, so every
stored v2 key, ciphertext and signature keeps working, and the two are not
interchangeable — a v3 ciphertext does not decrypt under v2 or vice versa.

Unlike v2, **v3 takes no key check**: there is no `nl_v3_key_is_valid`, because
both of v2's weak-key classes provably dissolve under χ. Any 256-bit key is fine.
See SecurityProofs-8.md §11.34.

#### C

```c
BitArray key3 = BA_INIT, plaintext3 = BA_INIT, ciphertext3 = BA_INIT, recovered3 = BA_INIT;

ba_rand(&key3,       urnd);
ba_rand(&plaintext3, urnd);

nl_fscx_revolve_v3_ba    (&ciphertext3, &plaintext3, &key3, R3_VALUE);  /* encrypt */
nl_fscx_revolve_v3_inv_ba(&recovered3,  &ciphertext3, &key3, R3_VALUE); /* decrypt */
/* ba_equal(&plaintext3, &recovered3) == 1 */
```

#### Go

```go
key3       := NewRandBitArray(256)
plaintext3 := NewRandBitArray(256)

ct3  := NlFscxRevolveV3(plaintext3, key3, R3Value)    /* encrypt (R3Value = 5n/8 = 160) */
dec3 := NlFscxRevolveV3Inv(ct3, key3, R3Value)        /* decrypt */
/* dec3.Equal(plaintext3) */
```

#### Python

```python
key        = h.BitArray.random(256)
plaintext  = h.BitArray.random(256)

ciphertext = h.nl_fscx_revolve_v3(plaintext, key, h.R3_VALUE)
recovered  = h.nl_fscx_revolve_v3_inv(ciphertext, key, h.R3_VALUE)
assert plaintext == recovered
```

#### Java

```java
BigInteger key3 = new BigInteger(256, new SecureRandom());
BigInteger pt3  = new BigInteger(256, new SecureRandom());

BigInteger ct3 = HerraduraNl.nlFscxRevolveV3(pt3, key3, HerraduraNl.R3_VALUE);
BigInteger rc3 = HerraduraNl.nlFscxRevolveV3Inv(ct3, key3, HerraduraNl.R3_VALUE);
// rc3.equals(pt3)
```

#### The five v3 consumers at the CLI

The primitive above ships with five constructions on top of it, each added
alongside its v2 counterpart rather than replacing it. Three are `--algo`
values; `twk`'s two tweak forms take a `--v3` flag instead, because both are
already reached by subcommand rather than by tag and a second pair of
subcommands would have doubled that surface.

| v2 | v3 | how | implementations |
|---|---|---|---|
| `hske-nla2` | `hske-nla3` | `--algo` | C, Go, Python, Java |
| `hpke-nl` | `hpke-nl3` | `--algo`, own PEM labels | C, Go, Python, Java |
| `hske-duplex` | `hske-duplex3` | `--algo` | C, Go, Python, Java |
| `twk --context` | `twk --context --v3` | flag | C, Go, Python, Java |
| `twk --sector/--bidx` | `twk --v3` | flag | C, Go, Python, Java |

```bash
# alice_sk.pem is the HKEX-GF session key from the quickstart; msg.bin is any file
# (hske-nla3 encrypts one 32-byte block, as hske does).
# Symmetric block encryption.  No key check: any 256-bit key is accepted,
# including ones hske-nla2 refuses as weak (short-arc delta, TODO #354).
$CLI enc --algo hske-nla3 --key alice_sk.pem --in msg.bin --out ct.pem
$CLI dec --algo hske-nla3 --key alice_sk.pem --in ct.pem  --out out.bin

# Public-key encryption.  Its own key type, so generate a fresh keypair —
# an hpke-nl key is not an hpke-nl3 key, and every CLI refuses one here (TODO #366).
$CLI genpkey --algo hpke-nl3 --out bob_nl3.pem
$CLI pkey --in bob_nl3.pem --pubout --out bob_nl3_pub.pem
$CLI enc --algo hpke-nl3 --pubkey bob_nl3_pub.pem --in msg.bin --out ct.pem
$CLI dec --algo hpke-nl3 --key bob_nl3.pem --in ct.pem --out out.bin

# Single-pass AEAD, arbitrary length.  Its ciphertexts carry format tag 4, so
# `dec --algo hske-duplex` refuses them outright rather than failing the tag.
$CLI enc --algo hske-duplex3 --key alice_sk.pem --in msg.bin --ad hdr --out ct.pem
$CLI dec --algo hske-duplex3 --key alice_sk.pem --in ct.pem  --ad hdr --out out.bin

# The two flag-selected variants.  --v3 changes the subkey domain as well as the
# round, so a v3 ciphertext will not decrypt without --v3 — and, being an
# unauthenticated permutation, it fails by returning wrong bytes, not an error.
# TODO #443 (v22.0.0): this was `fpe --v3` until v22; `fpe` is now refused by
# name, and the construction and its tag are unchanged, so old ciphertexts
# still decrypt here.
$CLI twk --v3 --encrypt --key alice_sk.pem --context ctx --in msg.bin --out ct.bin
$CLI twk --v3 --decrypt --key alice_sk.pem --context ctx --in ct.bin  --out out.bin
$CLI twk --v3 --encrypt --key alice_sk.pem --sector 7 --bidx 3 --in msg.bin --out ct.bin
$CLI twk --v3 --decrypt --key alice_sk.pem --sector 7 --bidx 3 --in ct.bin  --out out.bin
```

**Cost.** In the shipped C implementation the v3 round is about 1.16× the v2
round, so at 160 rounds against v2's 192 `hske-nla3`, `twk --context --v3` and `twk --v3`
come out at roughly 0.97× — no slower. The two exceptions are `hske-duplex3`,
~1.45× because its sponge runs 80 permutation rounds against v2's 64, and
`hpke-nl3`, ~2.92× because `hpke-nl`'s deployed wire format runs only
`I_VALUE = 64` rounds and v3 uses the derived 160. Measure with
`benchmarks/v3_consumer_cost.c`.

### HSKE-NL-AEAD authenticated encryption

Authenticated encryption with associated data (AD) built on HSKE-NL-A1. A fresh
random nonce must be generated for every encryption; the tag authenticates both
the ciphertext and the AD. Decryption is verify-then-decrypt and fails if the
tag does not match.

#### CLI

Add `--aead` to any `hske-nla1` enc/dec command. The `--ad` flag supplies
associated data (authenticated but not encrypted).

```bash
# Encrypt with AEAD (nonce embedded in ct.pem alongside ciphertext and tag)
$CLI enc --algo hske-nla1 --aead --ad "header-v1" \
         --key alice_sk.pem --in msg.bin --out ct_aead.pem

# Decrypt (--ad must match exactly; fails if ct, tag, or AD is tampered with)
$CLI dec --algo hske-nla1 --ad "header-v1" \
         --key alice_sk.pem --in ct_aead.pem --out recovered.bin
# cmp msg.bin recovered.bin  →  identical
```

All four CLIs accept the same `--aead` and `--ad` flags. AEAD PEMs are
cross-language compatible — see `tests/cli/test_aead.sh` for a 16-way interop test.

`hske-nla3` takes the same two flags (TODO #430). Its authenticated mode,
HSKE-NL-A3-AEAD, is encrypt-then-MAC over a counter keystream from the NL-FSCX
v3 permutation, with an HMAC-HFSCX-256 tag (SPEC.md §9.2). Use it when you want
the cipher SECURITY.md recommends together with a tag:

```bash
$CLI enc --algo hske-nla3 --aead --ad "header-v1" \
         --key alice_sk.pem --in msg.bin --out ct_a3.pem
$CLI dec --algo hske-nla3 --ad "header-v1" \
         --key alice_sk.pem --in ct_a3.pem --out recovered.bin
```

Both `--aead` modes write the same ciphertext layout. An `hske-nla1` artifact
fails `dec --algo hske-nla3`'s tag check, and the reverse, so pass the `--algo`
the ciphertext was made with.

Both `--aead` modes operate on a single 32-byte block. For **arbitrary-length**
single-pass authenticated encryption, use the `hske-duplex` algorithm (a
MonkeyDuplex sponge AEAD over `nl_fscx_revolve_v2`):

```bash
# Encrypt arbitrary-length input; nonce, ciphertext, and 32-byte tag in ct.pem
head -c 100000 /dev/urandom > large_msg.bin      # any length, including 0
$CLI enc --algo hske-duplex --ad "header-v1" \
         --key alice_sk.pem --in large_msg.bin --out ct_duplex.pem

# Decrypt (--ad must match; fails on any ciphertext / tag / AD tampering)
$CLI dec --algo hske-duplex --ad "header-v1" \
         --key alice_sk.pem --in ct_duplex.pem --out recovered.bin
```

`hske-duplex` requires a 256-bit key and is supported identically by all four
CLIs — see `tests/cli/test_duplex.sh` for the 16-way interop matrix (plus a 16-way
empty-plaintext matrix and tamper-rejection cases).

#### C

```c
#include "herradura.h"
#include <string.h>

BitArray aead_key = BA_INIT, aead_nonce = BA_INIT;
ba_rand(&aead_key,   urnd);
ba_rand(&aead_nonce, urnd);   /* must never be reused with the same key */

const uint8_t *pt  = (const uint8_t *)"hello AEAD";
size_t         pt_len = 10;
const uint8_t *ad  = (const uint8_t *)"header-v1";
size_t         ad_len = 9;

uint8_t ct[10], tag[32], recovered[10];

hske_nl_aead_encrypt(&aead_key, &aead_nonce, ad, ad_len, pt, pt_len, ct, tag);

int ok = hske_nl_aead_decrypt(&aead_key, &aead_nonce,
                               ad, ad_len, ct, pt_len, tag, recovered);
/* ok == 1 and memcmp(pt, recovered, pt_len) == 0 */
/* ok == 0 if ct, tag, ad, or nonce is tampered with */
```

#### Go

```go
import h "herradurakex/herradura"

aeadKey   := h.NewRandBitArray(n)
aeadNonce := h.NewRandBitArray(n)   // must never be reused with the same key

pt := []byte("hello AEAD")
ad := []byte("header-v1")

ct, tag := h.HskeNlAeadEncrypt(aeadKey, aeadNonce, ad, pt)

recovered, ok := h.HskeNlAeadDecrypt(aeadKey, aeadNonce, ad, ct, tag)
// ok == true and bytes.Equal(pt, recovered)
// ok == false if ct, tag, ad, or nonce is tampered with
```

#### Python

Returns `(nonce, ct, tag)` on encrypt; returns the plaintext or `None` on decrypt.
Decryption is verify-then-decrypt using `hmac.compare_digest`.

```python
aead_key = h.BitArray.random(n)
pt = b"hello AEAD"
ad = b"header-v1"

# encrypt — nonce is generated internally if not supplied
nonce, ct, tag = h.hske_nl_aead_encrypt(aead_key, pt, ad)

# decrypt — returns plaintext or None if tag/ct/ad/nonce is tampered with
recovered = h.hske_nl_aead_decrypt(aead_key, nonce, ct, tag, ad)
assert recovered == pt

# tamper detection
assert h.hske_nl_aead_decrypt(aead_key, nonce,
                               bytes([ct[0] ^ 1]) + ct[1:], tag, ad) is None
```

### HKEX-RNL key exchange (Ring-LWR, PQC)

**What it's for:** the same job as HKEX-GF, but with a hardness assumption (Ring-LWR)
believed to resist quantum attackers — use this instead of HKEX-GF for new deployments.

HKEX-RNL requires two rounds, unlike HKEX-GF's single exchange of public values: Ring-LWR
key agreement uses Peikert reconciliation, where one side (Bob) must compute a "hint"
derived from his own noisy rounded value *and* Alice's already-published public key, and
send that hint back to Alice so she can reconcile her side onto the same shared value.
That hint can only be computed after seeing Alice's public key, so Bob must respond
first — there's no way to make it a simultaneous, order-independent exchange the way
`g^a`/`g^b` are in HKEX-GF.

```mermaid
sequenceDiagram
    participant Alice
    participant Bob
    Alice->>Alice: keygen -> alice_rnl.pem, alice_rnl_pub.pem
    Alice->>Bob: alice_rnl_pub.pem
    Note over Bob: Round 1 - keygen + reconciliation hint
    Bob->>Alice: bob_resp.pem (public value + hint)
    Note over Alice: Round 2 - reconcile using Bob's hint
    Note over Alice,Bob: both now hold the same session key
```

#### CLI

```bash
$CLI genpkey --algo hkex-rnl --out alice_rnl.pem
$CLI pkey    --in alice_rnl.pem --pubout --out alice_rnl_pub.pem
$CLI genpkey --algo hkex-rnl --out bob_rnl.pem

# Round 1 — Bob sees Alice's public key and produces a RESPONSE PEM.
# No --our: Bob's RNL private key is sampled for this handshake and discarded
# (TODO #456 — a reused responder key is recovered from the hint it publishes).
$CLI kex --algo hkex-rnl --their alice_rnl_pub.pem \
         --out bob_resp.pem

# Round 2 — Alice sees Bob's response and derives the session key
$CLI kex --algo hkex-rnl --our alice_rnl.pem --their bob_resp.pem \
         --out alice_sk_rnl.pem
# Both bob_resp.pem and alice_sk_rnl.pem hold the same session key.
```

#### C

```c
#include "herradura.h"

/* Both parties agree on a shared public polynomial m_blind. */
rnl_poly_t m_poly, a_poly, m_blind;
rnl_m_poly(m_poly);
rnl_rand_poly(a_poly, urnd);
for (int i = 0; i < RNL_N; i++)
    m_blind[i] = (m_poly[i] + a_poly[i]) % RNL_Q;

/* Each party generates a secret and public polynomial. */
int32_t sA[RNL_N], CA[RNL_N];
int32_t sB[RNL_N], CB[RNL_N];
rnl_keygen(sA, CA, m_blind, urnd);
rnl_keygen(sB, CB, m_blind, urnd);

/* Key agreement with Peikert reconciliation. */
uint8_t  hintA[RNL_N / 8];
BitArray kA = BA_INIT, kB = BA_INIT;
rnl_agree(&kA, sA, CB, hintA, NULL);  /* Alice sends hintA to Bob */
rnl_agree(&kB, sB, CA, NULL, hintA);  /* Bob uses Alice's hint   */
/* kA == kB (raw key bits) */

/* KDF: ROL(K, n/8) breaks step-1 degeneracy; NL-FSCX-v1 finalizes. */
BitArray seed = BA_INIT, sk = BA_INIT;
ba_rol_k(&seed, &kA, KEYBITS / 8);
nl_fscx_revolve_v1_ba(&sk, &seed, &kA, I_VALUE);
```

#### Go

```go
mBase  := RnlMPoly(n)
aRand  := RnlRandPoly(n, RnlQ)
mBlind := RnlPolyAdd(mBase, aRand, RnlQ)

sA, CA := RnlKeygen(mBlind, n, RnlQ, RnlP)
sB, CB := RnlKeygen(mBlind, n, RnlQ, RnlP)

kA, hintA := RnlAgree(sA, CB, RnlQ, RnlP, RnlPP, n, n, nil)
kB, _      := RnlAgree(sB, CA, RnlQ, RnlP, RnlPP, n, n, hintA)
/* kA.Equal(kB) */

// KDF
skA := NlFscxRevolveV1(kA.RotateLeft(n/8), kA, n/4)
```

#### Python

```python
m_base  = h._rnl_m_poly(n)
a_rand  = h._rnl_rand_poly(n, h.RNLQ)
m_blind = h._rnl_poly_add(m_base, a_rand, h.RNLQ)

# hkex_rnl_keygen / hkex_rnl_agree are public aliases (v1.7.4+)
sA, CA = h.hkex_rnl_keygen(m_blind, n, h.RNLQ, h.RNLP, h.RNLB)
sB, CB = h.hkex_rnl_keygen(m_blind, n, h.RNLQ, h.RNLP, h.RNLB)

kA, hint_A = h.hkex_rnl_agree(sA, CB, h.RNLQ, h.RNLP, h.RNLPP, n, n)
kB         = h.hkex_rnl_agree(sB, CA, h.RNLQ, h.RNLP, h.RNLPP, n, n, hint=hint_A)
assert kA == kB

# KDF
skA = h.nl_fscx_revolve_v1(kA.rotated(n // 8), kA, n // 4)
```

---

## Code-based PQC

Stern identification protocol (a zero-knowledge proof for syndrome decoding), used
both as a Fiat-Shamir signature (HPKS-Stern-F) and as a Niederreiter-style KEM
(HPKE-Stern-F). Parameters: C/Go/Python use N=n=256, t=16, rounds=32; assembly/Arduino
use N=32, t=2, rounds=4.  The 128-bit set is N=2304, t=144 (`genpkey --algo hpks-stern
--level 128`, all four CLIs; SPEC.md §11.1): the same commands, a ~580-byte public key and a
147 KB signature at the CLI's 219 rounds.

### HPKS-Stern-F signature (code-based PQC)

#### C

```c
#include "herradura.h"

BitArray seed = BA_INIT, e = BA_INIT;
uint8_t  syndr[SDF_SYNBYTES];

stern_f_keygen(&seed, &e, syndr, urnd);  /* keygen: (seed, e) private; syndr public */

SternSig sig;
BitArray msg = BA_INIT;
ba_rand(&msg, urnd);

/* The round count is per-signature, not per-build (TODO #236): allocate for
 * the count you want, and pass SDF_ROUNDS for the build default.  Use
 * SDF_PRODUCTION_ROUNDS (206, with 8 bits of grinding) for 128-bit Fiat-Shamir soundness.  A verifier
 * takes the count from sig->rounds, so it need not have been built with the
 * same SDF_ROUNDS as the signer. */
stern_sig_alloc(&sig, SDF_ROUNDS);
hpks_stern_f_sign(&sig, &msg, &e, &seed, urnd);           /* sign   */
int ok = hpks_stern_f_verify(&sig, &msg, &seed, syndr);   /* verify */
stern_sig_free(&sig);
```

#### Go

```go
seed, e, syn := SternFKeygen(n)
msg := NewRandBitArray(n)
sig := HpksSternFSign(msg, e, seed, SdfRounds)
ok  := HpksSternFVerify(msg, sig, seed, syn)
```

#### Python

```python
seed, e_int, syndrome = h.stern_f_keygen(n)
msg = h.BitArray.random(n)
sig = h.hpks_stern_f_sign(msg, e_int, seed, syndrome, n)
ok  = h.hpks_stern_f_verify(msg, sig, seed, syndrome, n)
```

### HPKE-Stern-F KEM (code-based PQC, demo)

Niederreiter KEM: the ciphertext is a syndrome `H·e'^T`; the session key is
`hash(seed, e')`. Decapsulation requires recovering `e'` from the syndrome —
this is the syndrome decoding problem. The demo APIs take the plaintext error
vector directly; **production requires a QC-MDPC or similar decoder** to
recover `e'` from the syndrome.

#### C

```c
#include "herradura.h"

/* Keygen: same as HPKS-Stern-F — seed is private, syndrome is public. */
BitArray seed2 = BA_INIT, e2 = BA_INIT;
uint8_t  syndr2[SDF_SYNBYTES];
stern_f_keygen(&seed2, &e2, syndr2, urnd);

/* Encapsulate: generate fresh error e', compute ct = H·e'^T, derive K. */
BitArray K_enc = BA_INIT, e_prime = BA_INIT;
uint8_t  ct[SDF_SYNBYTES];
hpke_stern_f_encap(&K_enc, ct, &e_prime, &seed2, urnd);
/* Send ct to the recipient; keep e_prime secret (demo only). */

/* Decapsulate (demo — known e'): re-derive K from seed and e'. */
BitArray K_dec = BA_INIT;
hpke_stern_f_decap_known(&K_dec, &e_prime, &seed2);
/* ba_equal(&K_enc, &K_dec) == 1 */
/* Production: recover e_prime from ct using a QC-MDPC decoder first. */
```

#### Go

`HpkeSternFEncap` also returns `ePrime` for the demo decapsulation path.

```go
// Keygen: same as HPKS-Stern-F
seed2, _, _ := SternFKeygen(n)

// Encapsulate: returns (K, ct, ePrime)
//   K      — session key
//   ct     — syndrome *big.Int (send to recipient)
//   ePrime — plaintext error (keep secret; needed for demo decap)
Kenc, ct2, ePrime := HpkeSternFEncap(seed2, n)

// Decapsulate (demo — known ePrime)
Kdec := HpkeSternFDecapKnown(ePrime, seed2)
// bytes.Equal(Kenc.Bytes(), Kdec.Bytes())
// Production: recover ePrime from ct2 with a QC-MDPC decoder first.
_ = ct2
```

#### Python

`hpke_stern_f_decap(ct, 0, seed)` attempts brute-force but refuses if `C(n, t) > 2^32`.

```python
# Keygen: same as HPKS-Stern-F — seed private, syndrome public.
seed2, _, _ = h.stern_f_keygen(n)

# Encapsulate — returns (K, ct, e_prime)
#   K       — session key (BitArray)
#   ct      — syndrome int (send to recipient)
#   e_prime — plaintext error int (keep secret; needed for demo decap)
K_enc, ct2, e_prime = h.hpke_stern_f_encap_with_e(seed2, n)

# Decapsulate (demo — known e_prime)
K_dec = h.hpke_stern_f_decap(ct2, e_prime, seed2, n)
assert K_enc == K_dec
# Production: recover e_prime from ct2 with a QC-MDPC decoder, then call
# hpke_stern_f_decap(ct2, e_prime, seed2, n).
```

---

## Hash-based stateful signatures

`hpks-wots` is a hash-based **one-time** signature (Winternitz OTS over HFSCX-256).
A WOTS key may sign **exactly one** message; the CLI burns the key after signing
(tracked in a `<key>.idx` file next to the private key) and refuses any reuse.
Because that file is the key's state, the key must be a regular file — `genpkey` needs a
real `--out` and `sign` a real `--key`, never `-` — and a missing or damaged `.idx` stops
`sign` rather than reading as "unused".  Never recreate a lost `.idx` as `0`.
`hpks-xmss` is the many-time wrapper (library API only) that manages a tree of
WOTS leaves.

> **Statefulness warning:** A WOTS-F leaf key must **never** be reused. Sign
> only one message per leaf index — reuse catastrophically breaks security.
> XMSS-F is the multi-signature variant to use over raw WOTS-F (both are demo-only
> since TODO #346; see SECURITY.md) — it tracks the Merkle tree
> so each signing call advances the leaf counter automatically. Signatures are
> byte-for-byte interoperable across the Python, C, and Go CLIs (`tests/cli/test_wots.sh`).

### CLI

```bash
$CLI genpkey --algo hpks-wots --out otk.pem          # ONE-TIME key
$CLI pkey    --in otk.pem --pubout --out otk_pub.pem

$CLI sign   --algo hpks-wots --key otk.pem --in msg.bin --out sig.pem   # burns otk.pem
$CLI verify --algo hpks-wots --pubkey otk_pub.pem --in msg.bin --sig sig.pem
# Prints: Signature OK

$CLI sign   --algo hpks-wots --key otk.pem --in msg.bin --out sig2.pem
# Error: this HPKS-WOTS key was already used — WOTS keys are ONE-TIME.
```

### C

**WOTS-F** (one-time, single leaf):

```c
#include "herradura.h"

/* Keygen: master_seed is the long-term secret; leaf_idx=0 for a one-time key. */
uint8_t master_seed[KEYBYTES];
if (fread(master_seed, 1, KEYBYTES, urnd) != KEYBYTES) abort();   /* urnd = fopen("/dev/urandom", "rb") */

BitArray sk[WOTS_L], pk[WOTS_L];
ba_init_array(sk, WOTS_L); ba_init_array(pk, WOTS_L);   /* width-tagged, see BITARRAY.md */
hpks_wots_keygen(sk, pk, master_seed, /*leaf_idx=*/0);

const uint8_t msg[] = "hello world";
BitArray sig[WOTS_L];
ba_init_array(sig, WOTS_L);
hpks_wots_sign(sig, msg, sizeof msg - 1, master_seed, /*leaf_idx=*/0);

int ok = hpks_wots_verify(msg, sizeof msg - 1, sig, pk);   /* 1 = valid */
/* Do NOT reuse leaf_idx=0 — use a fresh leaf_idx for every message. */
```

**XMSS-F** (multi-signature, Merkle tree):

```c
/* Keygen: h=4 builds a tree with 2^4=16 leaves (16 one-time slots). */
uint8_t root[KEYBYTES];
uint8_t *flat_leaves;
size_t   num_leaves;
hpks_xmss_keygen(root, &flat_leaves, &num_leaves, master_seed, /*h=*/4);

/* Sign at leaf_idx=0, then 1, 2, … (never repeat an index). */
HpksXmssSig sig0;
hpks_xmss_sign(&sig0, msg, sizeof msg - 1, master_seed,
                flat_leaves, num_leaves, /*leaf_idx=*/0);

int ok2 = hpks_xmss_verify(msg, sizeof msg - 1, &sig0, root); /* 1 = valid */
hpks_xmss_sig_free(&sig0);   /* frees auth_path */
free(flat_leaves);
```

### Go

```go
import h "herradurakex/herradura"
import "crypto/rand"

masterSeed := make([]byte, 32)
rand.Read(masterSeed)

msg := []byte("hello world")

// --- WOTS-F (one-time) ---
_, pk0 := h.HpksWotsKeygen(masterSeed, 0)     // sk, pk for leaf 0
sig0   := h.HpksWotsSign(msg, masterSeed, 0)
ok     := h.HpksWotsVerify(msg, sig0, pk0)    // true
// Never call HpksWotsSign again with the same masterSeed and leaf index 0.

// --- XMSS-F (multi-signature, h=4 → 16 one-time slots) ---
kp    := h.HpksXmssKeygen(masterSeed, 4)     // builds 2^4-leaf Merkle tree
xsig  := h.HpksXmssSign(msg, kp, 0)          // sign at leaf 0
ok2   := h.HpksXmssVerify(msg, xsig, kp.Root)
_ = ok; _ = ok2
// Next signing call uses HpksXmssSign(msg2, kp, 1), then leaf 2, etc.
```

### Python

```python
import os

master_seed = os.urandom(32)
msg = b"hello world"

# --- WOTS-F (one-time, single leaf) ---
sk0, pk0 = h.hpks_wots_keygen(master_seed, leaf_idx=0)
sig0, _  = h.hpks_wots_sign(msg, master_seed, leaf_idx=0)
ok       = h.hpks_wots_verify(msg, sig0, pk0)   # True
# Never call hpks_wots_sign with the same master_seed and leaf_idx=0 again.

# --- XMSS-F (multi-signature, h=4 → 16 one-time slots) ---
ms, root, leaf_hashes = h.hpks_xmss_keygen(master_seed, h=4)
xsig = h.hpks_xmss_sign(msg, ms, leaf_hashes, leaf_idx=0)
ok2  = h.hpks_xmss_verify(msg, xsig, root)      # True
# Next message: hpks_xmss_sign(msg2, ms, leaf_hashes, leaf_idx=1), etc.
```

---

## HCRED — hybrid Ring-LWR + code-based credential

`hcred` is a **hybrid ZKP credential** combining Ring-LWR (lattice hardness) and a
code syndrome (SDP hardness) in a single MPCitH (ZKBoo-(2,3)) circuit. A user
proves knowledge of a Ring-LWR secret `s` that satisfies *both* `C ≈ round(m·s)`
*and* the code relation `H·φ(s)^T = y mod 2` — without revealing `s`. An issuer
(any `hpks-stern` key) can additionally sign the user's public statement, binding
the credential to a specific institution.

### CLI

```bash
# ── User key generation ──────────────────────────────────────────────────────
# Default width: n=256 in every CLI (TODO #369; Python's default was 32).
# --bits 32, 64 or 128 chooses a faster demo width, in every CLI (TODO #383 / #384;
# TODO #379's parameter-set table).
$CLI genpkey --algo hcred --out user.pem

# Extract public key (C and A receive this to verify/issue)
$CLI pkey --in user.pem --pubout --out user_pub.pem
$CLI pkey --in user.pem --text    # prints n, seed_H, syndr, φ(s) weight, level, security

# ── Issuer key (any hpks-stern keypair) ──────────────────────────────────────
$CLI genpkey --algo hpks-stern --out issuer.pem
$CLI pkey    --in issuer.pem --pubout --out issuer_pub.pem

# ── Issue credential (issuer signs user's public key binding) ────────────────
$CLI cred-issue --our issuer.pem --in user_pub.pem \
                --out cred.pem
# cred.pem = HERRADURA HCRED CREDENTIAL (Stern-F sig over the public statement)

# ── Generate presentation proof ──────────────────────────────────────────────
# The default is 219 rounds (128-bit Fiat-Shamir soundness), which takes minutes
# (table below).  This walkthrough uses a 16-round DEMO count; a verifier refuses
# fewer than 219 unless told otherwise, hence --min-rounds 16 below (TODO #364).
$CLI cred-prove --in user.pem --msg "session-nonce-42" --rounds 16 \
                --out proof.pem
# proof.pem = HERRADURA HCRED PROOF (ZKBoo MPCitH); sizes in the table below

# ── Verify proof (anyone with user public key) ───────────────────────────────
$CLI cred-verify --proof proof.pem --pubkey user_pub.pem \
                 --msg "session-nonce-42" --min-rounds 16
# Prints: Proof OK

# ── Verify proof + issuer binding ────────────────────────────────────────────
$CLI cred-verify --proof proof.pem  --pubkey user_pub.pem \
                 --cred  cred.pem   --issuer issuer_pub.pem \
                 --msg   "session-nonce-42" --min-rounds 16
# Prints: Credential OK / Proof OK
```

The proof convinces a verifier that the prover knows `s` satisfying the public
relations bound to `(C, m, seed_H, y)` *and* the presentation nonce `--msg` — but
nothing else. A proof generated for one nonce cannot be replayed under a different
nonce. PEM files are interoperable across all four CLIs at n=256
(`tests/cli/test_cross_lang_matrix.sh`; `tests/cli/test_cred_interop.sh` covers C,
Go and Python, `tests/cli/test_java_hcred_interop.sh` Java and Python).

> **Rounds and cost.** `cred-issue` and `cred-prove` both default to 219 rounds in
> every CLI (TODO #364), and `cred-verify` refuses fewer unless given
> `--min-rounds N`.  Measured on an aarch64 SBC at n=256 and 219 rounds, after
> TODO #369 moved every port's HFSCX-256 off BitArray (it was 90% of a proof):
>
> | CLI | cred-issue | cred-prove | cred-verify (proof + credential) |
> |---|---|---|---|
> | Java | 0.4 s | 6.8 s | 5.0 s |
> | C | 0.2 s | 12.7 s | 8.9 s |
> | Go | 0.1 s | 13.8 s | 9.9 s |
> | Python | 1.1 s | 465 s | 300 s |
>
> A 219-round proof is about 12.7 MB of PEM, about 58 KB a round, from every
> CLI, and every CLI verifies every other's.  Before #369, Go took about 193 s to
> prove 16 rounds, Java 494 s for 219, and Python about 61 s a round.

### C

`hcred` proves knowledge of a Ring-LWR secret `s` satisfying both the LWR relation
and a code syndrome, via ZKBoo-(2,3) MPCitH. C runs it at n = 32, 64, 128 or 256
(TODO #383 stage 3); `HCRED_N = 256` is the default and the largest, every array is
sized for it, and each function reads n from its operands (`seed_H`'s width, the
proof's `n`). The issuer key may be an hpks-stern key of any of those widths.

```c
#include "herradura.h"

FILE *urnd = fopen("/dev/urandom", "rb");

/* ── User key generation ─────────────────────────────────────────────────── */
const int n = 64;                              /* 32, 64, 128 or 256 */
int32_t m_poly[HCRED_N], s_poly[HCRED_N], c_poly[HCRED_N];
rnl_poly_t a_rand;
rnl_rand_poly(a_rand, urnd);                   /* public module polynomial: */
for (int k = 0; k < n; k++)                    /*   m = 1 + x + x^(n-1) + a */
    m_poly[k] = (a_rand[k] + (k == 0 || k == 1 || k == n - 1)) % RNL_Q;
BitArray e = BA_INIT;                          /* e = phi(s), kept secret */
hcred_user_keygen(s_poly, c_poly, &e, m_poly, urnd, n);

BitArray seed_H = BA_INIT;
ba_zero_w(&seed_H, n);                         /* n-bit public matrix seed */
ba_rand(&seed_H, urnd);

uint8_t syndr[SDF_SYNBYTES];
hcred_syndrome(syndr, &seed_H, &e);            /* public syndrome */

/* ── Issue credential (issuer = an hpks-stern key of any width) ─────────── */
BitArray issuer_seed = BA_INIT, issuer_e = BA_INIT;
uint8_t  issuer_syndr[SDF_SYNBYTES];
stern_f_keygen(&issuer_seed, &issuer_e, issuer_syndr, urnd);   /* 256-bit here */

SternSig cred;
stern_sig_alloc(&cred, SDF_ROUNDS);   /* or SDF_PRODUCTION_ROUNDS; TODO #236 */
hcred_issue(&cred, m_poly, c_poly, &seed_H, syndr,
             &issuer_e, &issuer_seed, urnd);
/* ... stern_sig_free(&cred) once the credential is written or verified. */

/* ── Prove ──────────────────────────────────────────────────────────────── */
const uint8_t nonce[] = "session-nonce-42";
HcredProof proof;
memset(&proof, 0, sizeof proof);
int proved = hcred_prove(&proof, s_poly, m_poly, c_poly, &seed_H, syndr,
                          HCRED_DEMO_ROUNDS, nonce, sizeof nonce - 1, urnd);
/* proved == 0 on success (-1 out of memory, -2 the key fails its own statement) */

/* ── Verify proof ───────────────────────────────────────────────────────── */
int ok = hcred_verify(m_poly, c_poly, &seed_H, syndr,
                       &proof, HCRED_DEMO_ROUNDS, nonce, sizeof nonce - 1);
/* ok == 1 */

/* ── Verify proof + issuer credential ──────────────────────────────────── */
int ok2 = hcred_cred_verify(m_poly, c_poly, &seed_H, syndr,
                              &cred, &issuer_seed, issuer_syndr);
/* ok2 == 1 */

hcred_proof_free(&proof);
fclose(urnd);
```

`hcred_proof_serialize` / `hcred_proof_deserialize` convert `HcredProof` to/from
the `HERRADURA HCRED PROOF` PEM wire format. The CLI subcommands `cred-issue`,
`cred-prove`, `cred-verify` wrap this API (see CLI above).

> **Demo parameters.** `HCRED_DEMO_ROUNDS = 4` (sub-128-bit soundness). Production
> use requires R ≥ 219 (`_HCRED_CLI_ROUNDS` in the CLI).

### Go

> **Note.** The Go CLI (`herradura_go`) has `cred-issue`, `cred-prove` and
> `cred-verify` like the other three; the calls below are the `herradura`
> package functions behind them.

```go
import h "herradurakex/herradura"

n := 256

// ── Public module polynomial and matrix seed ──────────────────────────────
mPoly := h.RnlPolyAdd(h.RnlMPoly(n), h.RnlRandPoly(n, h.RnlQ), h.RnlQ)
seedH := h.NewRandBitArray(n)

// ── User key generation ───────────────────────────────────────────────────
sPoly, cPoly, e := h.HcredUserKeygen(mPoly, n)   // e = φ(s), never published
syndr := h.HcredSyndrome(seedH, e, n)            // public syndrome (*big.Int)

// ── Issue credential (issuer = any hpks-stern key) ────────────────────────
issSeed, issE, issSyndr := h.SternFKeygen(n)
cred := h.HcredIssue(mPoly, cPoly, seedH, syndr, n, issE, issSeed, h.SdfRounds)

// ── Prove ─────────────────────────────────────────────────────────────────
nonce := []byte("session-nonce-42")
rounds := 4  // demo soundness; use 219 for production
proof, err := h.HcredProve(sPoly, mPoly, cPoly, seedH, syndr, n, rounds, nonce)
// err == nil on success

// ── Verify proof ──────────────────────────────────────────────────────────
ok := h.HcredVerify(mPoly, cPoly, seedH, syndr, proof, n, rounds, nonce)
// ok == true

// ── Verify proof + issuer credential ─────────────────────────────────────
ok2 := h.HcredCredVerify(mPoly, cPoly, seedH, syndr, n, cred, issSeed, issSyndr)
// ok2 == true
_ = ok; _ = ok2; _ = err
```

### Python

```python
n = h._HCRED_DEFAULT_N    # 32 (demo); C, Go and Python interoperate at 32-256

# ── Public module polynomial and matrix seed ──────────────────────────────
m_poly = h._rnl_poly_add(h._rnl_m_poly(n), h._rnl_rand_poly(n, h.RNLQ), h.RNLQ)
seed_H = h.BitArray.random(n)

# ── User key generation ───────────────────────────────────────────────────
s_poly, c_poly, e = h.hcred_user_keygen(m_poly, n)
# s_poly  — private secret
# c_poly  — public LWR commitment  (≈ round(m·s))
# e       — the hidden error vector e = φ(s); never published
syndr = h.hcred_syndrome(seed_H, e, n)   # public syndrome

# ── Issue credential (issuer = any stern_f keypair) ───────────────────────
iss_seed, iss_e, iss_syndr = h.stern_f_keygen(n)
cred = h.hcred_issue(m_poly, c_poly, seed_H, syndr, n,
                     iss_e, iss_seed, iss_syndr, issuer_n=n, rounds=h.SDFR)
# SternSig over the public statement (m, C, seed_H, y)

# ── Prove ─────────────────────────────────────────────────────────────────
nonce  = b"session-nonce-42"
rounds = h._HCRED_DEMO_ROUNDS   # demo; the CLIs use 219 for production
proof = h.hcred_prove(s_poly, m_poly, c_poly, seed_H, syndr, n, rounds, nonce)

# ── Verify proof ──────────────────────────────────────────────────────────
ok = h.hcred_verify(m_poly, c_poly, seed_H, syndr, proof, n, rounds, nonce)
assert ok

# ── Verify proof + issuer credential ─────────────────────────────────────
ok2 = h.hcred_cred_verify(m_poly, c_poly, seed_H, syndr, n,
                          cred, iss_seed, iss_syndr, issuer_n=n)
assert ok2
```

The CLI subcommands (`cred-issue`, `cred-prove`, `cred-verify`) wrap this API and
write/read the `HERRADURA HCRED {PRIVATE KEY,PUBLIC KEY,CREDENTIAL,PROOF}` PEM
types. See the CLI section above for the one-liner workflow.

---

## Hash primitive and DRBG

### HFSCX-256 hash and MAC

Merkle-Damgård hash built on NL-FSCX v1, returning 32 bytes. Pass an empty/`NULL`
IV for a bare digest; pass `iv = key XOR _HFSCX256_IV` for a keyed MAC.

#### C

```c
#include <string.h>

const uint8_t msg[] = "hello";
uint8_t digest[KEYBYTES];

/* Bare hash */
hfscx_256(msg, sizeof msg - 1, NULL, digest);

/* Keyed MAC: iv = key XOR _HFSCX256_IV */
uint8_t mac_iv[KEYBYTES];
for (int i = 0; i < KEYBYTES; i++)
    mac_iv[i] = alice_shared.b[i] ^ _HFSCX256_IV[i];
hfscx_256(msg, sizeof msg - 1, mac_iv, digest);
```

#### Go

```go
data := []byte("hello")

/* Bare hash */
digest := Hfscx256(data, nil)

/* Keyed MAC: iv = key XOR Hfscx256IV */
keyBytes := aliceShared.Bytes()
macIV := make([]byte, 32)
for i := range macIV {
    macIV[i] = keyBytes[i] ^ Hfscx256IV[i]
}
mac := Hfscx256(data, macIV)
```

#### Python

```python
data = b"hello"

# Bare hash
digest = h.hfscx_256(data)

# Keyed MAC: iv = key XOR IV
mac_iv = h.BitArray(n, alice_shared.uint ^ int.from_bytes(h._HFSCX256_IV_BYTES, 'big'))
mac = h.hfscx_256(data, iv=mac_iv)
```

### HDRBG (forward-secure DRBG)

Fast-key-erasure DRBG built on NL-FSCX v1, exposed as the `rand` CLI command. It is
a **deterministic** DRBG, *not* an OS entropy source: identical seed + personalization
+ byte count produce byte-identical output across all four CLIs. Suitable for constrained targets where `/dev/urandom` is
unavailable, or for deterministic test vectors. Seed from a full-entropy source
(≥ 32 bytes recommended); reseed after at most `DRBG_MAX_BLOCKS` (2^20) output blocks.

#### CLI

```bash
# A seed file: 32 bytes from a full-entropy source.  (rand is deterministic --
# it does not read the OS RNG -- so the seed is where the entropy comes from.)
head -c 32 /dev/urandom > seed.bin
head -c 32 /dev/urandom > more_entropy.bin   # for --reseed, below

# Generate 64 deterministic bytes from a seed (hex to stdout)
$CLI rand --seed seed.bin --bytes 64 --hex

# Domain-separate two streams from the same seed with --personalization
$CLI rand --seed seed.bin --personalization "stream-A" --bytes 32 --out a.bin

# Checkpoint/resume: --state writes (and later resumes) a DRBG STATE PEM, so a
# long stream can be produced across several invocations without repetition.
$CLI rand --seed seed.bin --state drbg.pem --bytes 32 --out part1.bin
$CLI rand --state drbg.pem               --bytes 32 --out part2.bin   # continues

# Fold fresh entropy into a saved state with --reseed (forward-secure advance)
$CLI rand --state drbg.pem --reseed more_entropy.bin --bytes 32 --out part3.bin
```

`--out` defaults to stdout; `--hex` hex-encodes the output. See
`tests/cli/test_rand.sh` for the cross-language KAT and state-resume matrix.

#### C

```c
#include "herradura.h"

HDrbg drbg;

/* Seed from OS entropy (or any full-entropy source). */
uint8_t seed_bytes[32];
FILE *urnd2 = fopen("/dev/urandom", "rb");
fread(seed_bytes, 1, sizeof seed_bytes, urnd2);
fclose(urnd2);

drbg_seed(&drbg,
          seed_bytes, sizeof seed_bytes,  /* entropy */
          NULL, 0);                        /* personalization (optional) */

/* Generate output. */
uint8_t out[64];
int ok = drbg_generate(&drbg, out, sizeof out);   /* 1 on success */
/* ok == 0 means DRBG_MAX_BLOCKS reached — call drbg_reseed first. */

/* Reseed with fresh entropy to forward-securely advance the state. */
uint8_t fresh[32];
/* ... fill fresh from entropy source ... */
drbg_reseed(&drbg, fresh, sizeof fresh);

explicit_bzero(seed_bytes, sizeof seed_bytes);
explicit_bzero(fresh, sizeof fresh);
```

#### Go

```go
import h "herradurakex/herradura"
import "crypto/rand"

// Seed from OS entropy.
entropy := make([]byte, 32)
rand.Read(entropy)

d := h.DrbgSeed(entropy, nil) // nil personalization

// Generate output.
out, ok := d.DrbgGenerate(64) // ok == false if DRBG_MAX_BLOCKS exceeded
_ = ok

// Reseed to forward-securely advance the state.
fresh := make([]byte, 32)
rand.Read(fresh)
d.DrbgReseed(fresh)
```

#### Python

```python
import importlib, importlib.util, pathlib, os

# Seed from OS entropy.
entropy = os.urandom(32)

d = h.drbg_seed(entropy)   # optional personalization: bytes

# Generate output.
out = h.drbg_generate(d, 64)

# Reseed to forward-securely advance the state.
fresh = os.urandom(32)
h.drbg_reseed(d, fresh)
```

### NumPy acceleration (Python only)

The NTT-based polynomial multiply used by HKEX-RNL runs roughly 10× faster when
NumPy is installed. The module auto-detects it:

```python
import numpy  # install via: pip install numpy
# Now h._NUMPY == True and _rnl_poly_mul uses the vectorised path automatically.
```

---

## ZKP Protocols

Zero-knowledge proof (ZKP) constructions allow a prover to demonstrate knowledge
of a secret (a Ring-LWR signing key, an NL-FSCX preimage) without revealing it.
Combined with the Fiat-Shamir heuristic they yield non-interactive signatures.

**When to use ZKP vs. conventional signatures:**

- Use **ZKP-RNL** when you need an anonymous credential: the verifier learns only
  that the signer holds *a* valid key, not which key relative to other keys.
  Post-quantum hardness follows Ring-LWR. A CLI proof at n=256 is 12,292 bytes of
  DER (16.7 KB as PEM) — the smallest post-quantum option here, though about five
  times ML-DSA-44's 2,420 bytes.
- Use **ZKP-NL** when the secret is an NL-FSCX preimage — e.g. to prove knowledge
  of the input to the one-way function without revealing it. The CLIs generate
  n=8 keys by default (40,085-byte proof at R=219) and accept `--bits` up to 64; n=256, through the library, yields 920 KB pending ZKB++
  optimisation.
- Use **HPKS-Stern-F** for conventional signatures where a formal reduction to
  syndrome decoding hardness is required (35,118 B at 219 rounds; demo parameters, see
  SecurityProofs-5.md §11.8.4).
- Use **HCRED** (see above) when the credential must bind two hard problems
  (Ring-LWR + SDP) at once.

See `SecurityProofs-7.md §11.10` for completeness, soundness, and zero-knowledge
proofs of both constructions.

### ZKP-RNL (Ring-LWR Σ-protocol)

The signer reuses an **HKEX-RNL key pair** (`m_blind`, secret `s`, public `C`).
Proof components: commitment polynomial `w`, sparse ternary challenge `c`,
response polynomial `z`. Parameters at n=256: γ=8192, t=16 challenge positions.

#### C

```c
#include "herradura.h"

/* Keygen: use HKEX-RNL keygen — same key type */
rnl_poly_t m_blind, s, C_pub;
rnl_m_poly(m_blind);
rnl_keygen(s, C_pub, m_blind, urnd);

/* Sign */
rnl_poly_t w, z;
int        c[RNL_N];
int ok = rnl_sigma_sign(s, m_blind, C_pub, RNL_N, msg, msglen, urnd, w, c, z);

/* Verify — only needs public key */
ok = rnl_sigma_verify(m_blind, C_pub, RNL_N, msg, msglen, w, c, z);
```

#### Go

```go
import h "herradurakex/herradura"

// Keygen: same as HKEX-RNL
n      := h.RnlN
mBlind := h.RnlMPoly(n)
sA, CA := h.RnlKeygen(mBlind, n, h.RnlQ, h.RnlP)

// Sign
w, c, z, err := h.RnlSigmaSign(sA, mBlind, CA, n, msg)

// Verify
ok := h.RnlSigmaVerify(mBlind, CA, n, msg, w, c, z)
```

#### Python

```python
# Keygen: same as HKEX-RNL
m_blind = h._rnl_m_poly(n)
s, C_pub = h.hkex_rnl_keygen(m_blind, n, h.RNLQ, h.RNLP, h.RNLB)

# Sign
w, c, z = h.rnl_sigma_sign(s, m_blind, C_pub, n, msg)

# Verify
ok = h.rnl_sigma_verify(m_blind, C_pub, n, msg, w, c, z)
```

### ZKP-NL (NL-FSCX ZKBoo)

Proves knowledge of `A` satisfying `F1(A, B) = y` via MPC-in-the-head.
The key pair is `(A secret, B and y public)`. Default parameters: n=8 (toy demo),
R=4 rounds (soundness error (1/3)^4 ≈ 1.2%). Use R=219 for 128-bit soundness.

#### C

```c
#include "herradura.h"

/* Keygen */
uint64_t A, B, y;
zkp_nl_keygen(ZKP_NL_DEFAULT_N, urnd, &A, &B, &y);  /* A secret; B, y public */

/* Prove */
int rounds = ZKP_NL_DEMO_ROUNDS;    /* 4; use ZKP_NL_PROD_ROUNDS=219 for production */
ZkpNlRound *proof = zkp_nl_prove(A, B, y, ZKP_NL_DEFAULT_N, rounds, msg, msglen, urnd);

/* Verify */
int ok = zkp_nl_verify(B, y, ZKP_NL_DEFAULT_N, rounds, msg, msglen, proof);
zkp_nl_proof_free(proof, rounds);
```

#### Go

```go
import h "herradurakex/herradura"

// Keygen
A, B, y, _ := h.ZkpNlKeygen(h.ZkpNlDefaultN)

// Prove (demo rounds=4; use h.ZkpNlProdRounds=219 for production)
proof, _ := h.ZkpNlProve(A, B, y, h.ZkpNlDefaultN, h.ZkpNlDemoRounds, msg)

// Verify
ok := h.ZkpNlVerify(B, y, h.ZkpNlDefaultN, h.ZkpNlDemoRounds, msg, proof)
```

#### Python

```python
# Keygen
A, B, y = h.zkp_nl_keygen(n)      # A secret; B, y public

# Prove (rounds=4 demo; 219 for 128-bit soundness)
proof = h.zkp_nl_prove(A, B, y, n, 4, msg)

# Verify
ok = h.zkp_nl_verify(B, y, n, 4, msg, proof)
```

### CLI usage

```bash
# ZKP-RNL — key type: hkex-rnl, algo: rnl-sigma
python3 src/python/herradura_cli.py genpkey --algo hkex-rnl --out priv.pem
python3 src/python/herradura_cli.py pkey    --in priv.pem --pubout --out pub.pem
python3 src/python/herradura_cli.py sign    --algo rnl-sigma --key priv.pem \
        --in msg.bin --out sig.pem
python3 src/python/herradura_cli.py verify  --algo rnl-sigma --pubkey pub.pem \
        --in msg.bin --sig sig.pem

# C and Go CLIs share identical subcommands
./bin/herradura_c     sign   --algo rnl-sigma --key priv.pem --in msg.bin --out sig.pem
./bin/herradura_go  sign   --algo rnl-sigma --key priv.pem --in msg.bin --out sig.pem

# ZKP-NL — key type: hpks-zkp-nl, algo: nl-zkboo
python3 src/python/herradura_cli.py genpkey --algo hpks-zkp-nl --out zkpnl.pem
python3 src/python/herradura_cli.py pkey    --in zkpnl.pem --pubout --out zkpnl_pub.pem
# All four CLIs take --rounds and default to 219.  A verifier refuses fewer
# rounds than 219 unless it passes --min-rounds (TODO #364), so a 4-round demo
# proof needs --min-rounds 4 on the verify side:
python3 src/python/herradura_cli.py sign   --algo nl-zkboo --key zkpnl.pem \
        --rounds 4 --in msg.bin --out proof.pem
python3 src/python/herradura_cli.py verify --algo nl-zkboo --pubkey zkpnl_pub.pem \
        --in msg.bin --sig proof.pem --min-rounds 4
./bin/herradura_c sign    --algo nl-zkboo --key zkpnl.pem --in msg.bin --out proof.pem
./bin/herradura_c verify  --algo nl-zkboo --pubkey zkpnl_pub.pem --in msg.bin --sig proof.pem
```

Proof PEM files are cross-language compatible: a proof produced by the Python CLI
verifies under the C and Go CLIs and vice versa. See `tests/cli/test_zkp_interop.sh`
for a 14-way cross-language interop test.

### Proof-size and performance comparison

| Construction | Proof / signature size | Hardness | Notes |
|---|---|---|---|
| HPKS | 110 B | DLP in GF(2^256) — quantum-broken | Fastest |
| ML-DSA-44 (reference) | 2,420 B | Module-LWE | NIST standard |
| ZKP-RNL (n=256) | **12,292 B** | Ring-LWR (heuristic) | Smallest post-quantum option here |
| HPKS-Stern-F (rounds=219) | 35,118 B | SD(N,t) + NL-FSCX v1 PRF | **Demo params** (N=256, ~24–38 bits); `--level 128` is N=2304 (~2^133, 147,249 B at 219 rounds) |
| ZKP-NL (n=8, R=219) | 40,085 B | NL-FSCX OWF | CLI default (the only CLI width); toy parameters |
| ZKP-NL (n=256, R=219) | 920 KB | NL-FSCX OWF | Library only; awaits ZKB++ (~180 KB est.) |

Sizes are the DER a CLI writes (the PEM file is about a third larger), measured on
v15.0.0 with each CLI's defaults; the n=256 ZKP-NL row is the library's figure, not
re-measured, since no CLI generates an n=256 `hpks-zkp-nl` key.

ZKP-RNL is the most compact post-quantum signing option in the suite.
For NL-FSCX witness statements, ZKP-NL is the only applicable construction.

---

## Threshold Signing (HPKS-T)

HPKS-T is an n-of-n MuSig2 threshold Schnorr signature over GF(2^256)*: each signer
commits to two nonces, and the session nonce is `R = R1 · R2^b` with `b` a hash of
the aggregate key, both nonce products and the message (TODO #466).  The second
nonce is what makes running several signing sessions at once safe: with one nonce, a
co-signer could combine many concurrent sessions into a signature on a message the
other signers never saw.
All n signers must participate in each round; the resulting signature is identical
in size to a single-party HPKS-NL signature and verifiable with the same code.

Keys are standard `hpks` or `hpks-nl` private key PEMs. The workflow is a
4-phase interactive protocol driven by a coordinator (any party).

### 4-phase CLI workflow

**Phase 1 — Each signer generates a nonce and commitment:**

```bash
# Each signer holds an ordinary hpks (or hpks-nl) key, and all agree on the message
python3 src/python/herradura_cli.py genpkey --algo hpks --out alice_hpks.pem
python3 src/python/herradura_cli.py genpkey --algo hpks --out bob_hpks.pem
echo "the message all signers agree on" > message.bin

# signer Alice
python3 src/python/herradura_cli.py threshold-commit \
  --key alice_hpks.pem --commit-out alice_commit.pem --nonce-out alice_nonce.pem

# signer Bob
python3 src/python/herradura_cli.py threshold-commit \
  --key bob_hpks.pem --commit-out bob_commit.pem --nonce-out bob_nonce.pem
```

Alice shares `alice_commit.pem` with the coordinator. `alice_nonce.pem` is secret
and must be kept private until phase 3.  It answers ONE challenge: a few partial
signatures under the same nonce (three, with two nonces per file) reveal Alice's
private key, so `threshold-respond`
overwrites the nonce file with a consumed marker before it writes her partial, and
refuses a nonce it has already consumed (TODO #461).  To sign again, run
`threshold-commit` again.  Never copy a nonce file: a copy is not protected.

**Phase 2 — Coordinator aggregates commitments and broadcasts challenge:**

```bash
python3 src/python/herradura_cli.py threshold-aggregate \
  --commits alice_commit.pem bob_commit.pem \
  --in message.bin \
  --out aggregate.pem
```

The coordinator broadcasts `aggregate.pem` to all signers.

**Phase 3 — Each signer produces a partial signature scalar:**

```bash
# Alice
python3 src/python/herradura_cli.py threshold-respond \
  --key alice_hpks.pem \
  --commits alice_commit.pem bob_commit.pem \
  --aggregate aggregate.pem \
  --nonce alice_nonce.pem \
  --in message.bin \
  --out alice_partial.pem

# Bob
python3 src/python/herradura_cli.py threshold-respond \
  --key bob_hpks.pem \
  --commits alice_commit.pem bob_commit.pem \
  --aggregate aggregate.pem \
  --nonce bob_nonce.pem \
  --in message.bin \
  --out bob_partial.pem
```

Each signer passes the message itself with `--in` (and the same `--digest` as the
coordinator, if not the default).  `threshold-respond` recomputes the aggregate key from
the commitments, checks its own commitment carries both of its nonces, recomputes `R` and the
challenge `e = H(R, message)`, and refuses to sign if any of them differs from
`aggregate.pem` (TODO #462): a coordinator cannot get a partial signature on a message
the signer was not shown.

**Phase 4 — Coordinator combines partial sigs into the final signature:**

```bash
python3 src/python/herradura_cli.py threshold-combine \
  --aggregate aggregate.pem \
  --partials alice_partial.pem bob_partial.pem \
  --out final_sig.pem
```

**Verify:**

```bash
python3 src/python/herradura_cli.py pkey --in alice_hpks.pem --pubout --out alice_pub.pem
python3 src/python/herradura_cli.py pkey --in bob_hpks.pem   --pubout --out bob_pub.pem
python3 src/python/herradura_cli.py verify --algo hpks-t \
  --pubkey alice_pub.pem,bob_pub.pem --in message.bin --sig final_sig.pem
```

`--pubkey` names the group you trust: every member's public key, comma-separated,
in any order.  `final_sig.pem` (HPKST SIGNATURE PEM) carries the aggregate key
C_agg it was made under, and the verifier recomputes C_agg from these keys and
rejects a signature that carries any other.  Until v20.0.0 the verifier read no
key at all, so a signature from ANY group verified (TODO #412).

### C CLI equivalent

The C CLI uses repeated `--commit` / `--partial` flags instead of `nargs+` (the
Python CLI accepts that form too, TODO #270):

```bash
C=./bin/herradura_c      # or ./bin/herradura_go

$C threshold-commit --key alice_hpks.pem \
  --commit-out alice_commit.pem --nonce-out alice_nonce.pem
$C threshold-commit --key bob_hpks.pem \
  --commit-out bob_commit.pem --nonce-out bob_nonce.pem

$C threshold-aggregate \
  --commit alice_commit.pem --commit bob_commit.pem \
  --in message.bin --out aggregate.pem

$C threshold-respond --key alice_hpks.pem \
  --commit alice_commit.pem --commit bob_commit.pem \
  --aggregate aggregate.pem --nonce alice_nonce.pem --in message.bin --out alice_partial.pem
$C threshold-respond --key bob_hpks.pem \
  --commit alice_commit.pem --commit bob_commit.pem \
  --aggregate aggregate.pem --nonce bob_nonce.pem --in message.bin --out bob_partial.pem

$C threshold-combine \
  --aggregate aggregate.pem \
  --partial alice_partial.pem --partial bob_partial.pem \
  --out final_sig.pem

$C verify --algo hpks-t --pubkey alice_pub.pem,bob_pub.pem --in message.bin --sig final_sig.pem
```

The Go CLI (`herradura_go`) and Java's `herradurakex.HerraduraCli` use the same
`--commit` / `--partial` repeated-flag convention as the C CLI.

### Cross-language interoperability

Commitment, aggregate, partial, and signature PEMs produced by any CLI are byte-for-byte
compatible with all other CLIs. The test `tests/cli/test_threshold_interop.sh` verifies
9 combinations (3 sign-CLIs × 3 verify-CLIs, plus a mixed-phase scenario).

### Security notes

- **Nonce reuse is catastrophic.** A nonce file must never be used twice with the
  same private key. Securely delete `*_nonce.pem` after phase 3.
- **Rogue-key protection.** The μ_j coefficient binds each signer's public key to the
  full set L via HFSCX-256(L ‖ C_j), preventing a rogue-key attack.
- **n-of-n only.** HPKS-T requires all n signers; threshold-of-n (t < n) is not
  supported.
- **The HPKS-NL challenge.** The challenge hash is `hpks_nl_challenge(R, msg)` =
  HFSCX-256-DS(0x30, R ‖ msg) (TODO #348, v12.0.0), the same one HPKS-NL single-party
  signing uses.

### Library API

The all-in-one library functions collapse all four CLI phases into a single call
and are intended for demos, tests, and single-process multi-party simulations.
For real multi-party deployments use the CLI phases so each signer runs
independently.

#### C

```c
#include "herradura.h"

FILE *urnd = fopen("/dev/urandom", "rb");

/* Key pairs: each signer holds a private scalar and its GF public key. */
BitArray secrets[3], pubkeys[3];
ba_init_array(secrets, 3); ba_init_array(pubkeys, 3);
for (int j = 0; j < 3; j++) {
    ba_rand(&secrets[j], urnd);
    gf_pow_ba(&pubkeys[j], &GF_GEN_BA, &secrets[j]);
}

BitArray msg = BA_INIT;
ba_rand(&msg, urnd);

/* Sign: all secrets and pubkeys known to the coordinator in a demo. */
BitArray C_agg = BA_INIT, R = BA_INIT, s = BA_INIT;
hpkst_sign(secrets, pubkeys, 3, &msg, NULL /* auto-generate nonces */, &C_agg, &R, &s, urnd);

/* Verify: identical to single-party HPKS-NL verify. */
int ok = hpkst_verify(&C_agg, &R, &s, &msg);  /* 1 if valid */

fclose(urnd);
```

#### Go

```go
import (
    "math/big"
    h "herradurakex/herradura"
)

n := 3
g := h.GfGenBA(256)

/* HPKS-T's scalars are *big.Int by the protocol's own definition, so they
   cross the BitArray boundary at NewBitArray / BigInt (BITARRAY.md §8.1). */
secrets := make([]*big.Int, n)
pubkeys := make([]*big.Int, n)
for j := range secrets {
    k := h.NewRandBitArray(256)
    secrets[j] = k.BigInt()
    pubkeys[j]  = h.GfPow(g, k).BigInt()
}

msg := h.NewRandBitArray(256)

// Sign (returns aggregate pubkey, nonce, scalar)
cAgg, R, s := h.HpkstSign(secrets, pubkeys, msg.Bytes())

// Verify (identical to single-party HPKS-NL verify)
ok := h.HpkstVerify(cAgg, R, s, msg.Bytes())
```

#### Python

```python
n_sig = 3
poly  = h.GF_POLY[n]

secrets = [h.BitArray.random(n).uint for _ in range(n_sig)]
pubkeys = [h.BitArray(n, h.gf_pow(h.GF_GEN, a_j, poly, n)) for a_j in secrets]

msg = h.BitArray.random(n)

# Sign — returns (C_agg, R, s) BitArrays
C_agg, R, s = h.hpkst_sign(secrets, pubkeys, msg)

# Verify — identical to single-party HPKS-NL verify
ok  = h.hpkst_verify(C_agg, R, s, msg)
bad = h.hpkst_verify(C_agg, R, h.BitArray(n, s.uint ^ 1), msg)  # tamper → False
assert ok and not bad
```

---

## OPRF and aPAKE

### OPRF overview

The **2HashDH OPRF** (Oblivious Pseudo-Random Function) lets a client compute
`F(k, x) = gf_pow(H(x), k)` without learning the server key `k` and without
the server learning the input `x`.

```
client                           server
------                           ------
r ← coprime random scalar
alpha = H(x)^r          ─── alpha ──►   beta = alpha^k
F = beta^{r^{-1}}       ◄── beta ────
```

`H` maps arbitrary bytes to a non-zero GF(2^256)* element via HFSCX-256.
The blinding factor `r` must be coprime to ORD = 2^256−1; all three
implementations retry automatically (expected two attempts on average).

### OPRF CLI usage (Python, C, Go, Java)

All four CLIs share the same subcommands and PEM wire format:

```bash
# The client's input is a file (every CLI reads it with --in)
echo -n "my-password" > input.bin

# --- Python CLI ---
# 1. Generate OPRF server key
python3 src/python/herradura_cli.py genpkey --algo oprf --out server.pem

# 2. Client blinds its input
python3 src/python/herradura_cli.py oprf-blind --in input.bin --out state.pem

# 3. Server evaluates (state.pem contains alpha; server.pem contains k)
python3 src/python/herradura_cli.py oprf-eval --key server.pem --in state.pem --out eval.pem

# 4. Client unblinds to obtain F(k, x) as 64-char hex
python3 src/python/herradura_cli.py oprf-unblind --state state.pem --eval eval.pem

# --- C CLI (identical subcommands) ---
./bin/herradura_c genpkey   --algo oprf --out server.pem
./bin/herradura_c oprf-blind  --in input.bin --out state.pem
./bin/herradura_c oprf-eval   --key server.pem --in state.pem --out eval.pem
./bin/herradura_c oprf-unblind --state state.pem --eval eval.pem

# --- Go CLI (identical subcommands) ---
./bin/herradura_go genpkey    --algo oprf --out server.pem
./bin/herradura_go oprf-blind  --in input.bin --out state.pem
./bin/herradura_go oprf-eval   --key server.pem --in state.pem --out eval.pem
./bin/herradura_go oprf-unblind --state state.pem --eval eval.pem

# --- Java CLI (identical subcommands; build with bash scripts/build_java.sh) ---
J="java -cp bin/java herradurakex.HerraduraCli"
$J genpkey      --algo oprf --out server.pem
$J oprf-blind   --in input.bin --out state.pem
$J oprf-eval    --key server.pem --in state.pem --out eval.pem
$J oprf-unblind --state state.pem --eval eval.pem
```

PEM files produced by any implementation are byte-for-byte compatible with the
others. See `tests/cli/test_oprf_interop.sh` for a 6-way cross-language
interop test (Python/C/Go key × blind × eval × unblind).

The OPRF also runs at the GF family's demo widths, 32, 64 and 128 (TODO #385):
`genpkey --algo oprf --bits N`, then `oprf-blind --bits N` with the same N.  The
CLIENT STATE and EVALUATION PEMs carry n, and `oprf-eval` / `oprf-unblind` refuse
a pair from two widths by name.  Below 256 bits `H(x)` is the high n bits of
HFSCX-256(x); `F` prints as n/4 hex digits.  `tests/cli/test_width_matrix.sh`
runs every (blinder, evaluator) pair of the four CLIs at every width.

### OPRF library API (C)

```c
#include "herradura.h"

FILE *urnd = fopen("/dev/urandom", "rb");
BitArray oprf_k = BA_INIT, oprf_r = BA_INIT, oprf_alpha = BA_INIT, oprf_beta = BA_INIT, oprf_F = BA_INIT, oprf_check = BA_INIT;

/* Key generation (server side) */
oprf_keygen(&oprf_k, urnd);

/* Blinding (client side) */
const char *input = "my-password";
oprf_blind((const uint8_t *)input, strlen(input), &oprf_r, &oprf_alpha, urnd);

/* Evaluation (server side) */
oprf_eval(&oprf_beta, &oprf_alpha, &oprf_k);

/* Unblinding (client side): yields F(k, input) */
oprf_unblind(&oprf_F, &oprf_beta, &oprf_r);

/* Direct evaluation (server, no blinding) — result matches */
oprf_direct(&oprf_check, (const uint8_t *)input, strlen(input), &oprf_k);
/* memcmp(oprf_F.b, oprf_check.b, KEYBYTES) == 0 */
```

`oprf_blind` retries internally until the random blinding factor `r` is coprime
to ORD = 2^256−1 (expected two attempts on average, since ORD has small factors
3, 5, 17, 257, 641). All OPRF functions are declared in `herradura.h`; the PEM
wire format for OPRF keys is identical across C, Go, and Python CLIs.

### OPRF library API (Go)

```go
import h "herradurakex/herradura"

// Key generation (server side)
k, _ := h.OprfKeygen(256)

// Blinding (client side)
r, alpha, _ := h.OprfBlind([]byte("my-password"), 256)

// Evaluation (server side)
beta := h.OprfEval(alpha, k, 256)

// Unblinding (client side): yields F(k, input)
F := h.OprfUnblind(beta, r, 256)

// Direct evaluation — result matches
check := h.OprfDirect([]byte("my-password"), k, 256)
// F.Cmp(check) == 0
```

`OprfBlind` retries internally until `r` is coprime to ORD = 2^256−1.
All return values are `*big.Int`.

### OPRF library API (Python)

```python
# Key generation (server side)
k = h.oprf_keygen()                      # random element of GF(2^256)*

# Blinding (client side)
r, alpha = h.oprf_blind(b"my-password")  # alpha = H(x)^r

# Evaluation (server side)
beta = h.oprf_eval(alpha, k)             # beta = alpha^k

# Unblinding (client side): yields F(k, x) = H(x)^k
F = h.oprf_unblind(beta, r)             # F = beta^{r^{-1}}

# Direct evaluation (same result, no blinding)
check = h.oprf_direct(b"my-password", k)
assert F == check
```

`oprf_blind` retries internally until `r` is coprime to ORD = 2^256−1.
All scalars are Python `int`; the hash-to-field function is `HFSCX-256`.

### aPAKE (augmented password-authenticated key exchange)

The aPAKE construction combines HKEX-RNL (Ring-LWR channel), ZKBoo (zero-knowledge
proof of password knowledge), and OPRF (server-side augmentation). The server
database stores an OPRF output — not a password hash — so a stolen database cannot
be attacked offline without also compromising the OPRF key.

Demo parameters: `_HPAKE_ZKP_N = 32`, `_HPAKE_ROUNDS = 16`.

#### C library API

The C library exposes `hpake_register` and `hpake_login_demo` in `herradura.h`.
The `HpakeRecord` struct (32-byte salt, two `uint32_t` ZKBoo values) is the
server-side record; store it in your database alongside the OPRF key.

```c
#include "herradura.h"

FILE *urnd = fopen("/dev/urandom", "rb");
BitArray oprf_key = BA_INIT;
oprf_keygen(&oprf_key, urnd);         /* server OPRF key — keep secret */

/* Registration (server side) */
HpakeRecord rec;
hpake_register(&rec,
               (const uint8_t *)"s3cr3t", 6,
               &oprf_key, urnd);
/* Store rec and oprf_key on the server; never store the password. */

/* Login (both sides — demo collapses into one call) */
uint8_t session_key[KEYBYTES];
int ok = hpake_login_demo(session_key, &rec,
                           (const uint8_t *)"s3cr3t", 6,
                           &oprf_key, urnd);
/* ok == 1 and session_key holds the 32-byte derived key */

int bad = hpake_login_demo(session_key, &rec,
                            (const uint8_t *)"wrong", 5,
                            &oprf_key, urnd);
/* bad == 0 — wrong password rejected */

fclose(urnd);
```

#### Go library API

The Go package exposes `HpakeRegister` and `HpakeLoginDemo`. `HpakeRecord` is
the server-side record type; `OprfKeygen` produces the server OPRF key.

```go
import (
    "fmt"
    h "herradurakex/herradura"
)

// Key generation (server side, one time)
oprfKey, _ := h.OprfKeygen(256)

// Registration (server side)
rec, _ := h.HpakeRegister([]byte("s3cr3t"), oprfKey)
// Store rec (*HpakeRecord) in your database; keep oprfKey secret.

// Login (both sides — demo collapses into one call)
sessionKey, _ := h.HpakeLoginDemo(rec, []byte("s3cr3t"), oprfKey)
// sessionKey is a 32-byte slice on success, nil on wrong password.
fmt.Printf("session key: %x\n", sessionKey)

wrongKey, _ := h.HpakeLoginDemo(rec, []byte("wrong"), oprfKey)
// wrongKey == nil — wrong password rejected
```

Demo parameters: `HpakeZkpN = 32`, `HpakeRounds = 16`.

#### CLI usage

All four CLIs have `pake-register` and `pake-demo`, and a record written by any of
them decodes in the others (`tests/cli/test_cross_lang_matrix.sh`).  `--username`
exists in the Python and Java CLIs only; the username is not stored in the record,
so C and Go simply omit it (spec `cli_surface_gaps`).

```bash
# 1. Generate OPRF server key (one time)
python3 src/python/herradura_cli.py genpkey --algo oprf --out server.pem

# 2. Register a user (stores PAKE RECORD PEM — no plaintext password)
python3 src/python/herradura_cli.py pake-register \
    --key server.pem --username alice --password s3cr3t --out record.pem

# 3. Demo login (runs both sides in one command for testing)
python3 src/python/herradura_cli.py pake-demo \
    --key server.pem --username alice --password s3cr3t
```

`pake-demo` does not read `record.pem`: it runs a fresh registration and a login
in one process from the OPRF key, prints the session key, and then checks that a
wrong password is rejected.  There is no two-party login subcommand; the library
APIs above are the integration point.  See
`tests/cli/test_pake.sh` for the full integration test.

#### Python library API

```python
# --- Registration (server side) ---
oprf_key = h.oprf_keygen()
record = h.hpake_register("alice", b"s3cr3t", oprf_key)
# record = {"salt": <int>, "B": <int>, "y": <int>}
# Store record in your user database; oprf_key stays on the server.

# --- Login (both sides) ---
session_key = h.hpake_login_demo(record, b"s3cr3t", oprf_key)
# Returns 32-byte session key on success, None on failure.
assert session_key is not None

wrong_pw = h.hpake_login_demo(record, b"wrong", oprf_key)
assert wrong_pw is None
```

`hpake_register` and `hpake_login_demo` are defined in
`src/python/herradura_suite.py`. The Python CLI (`herradura_cli.py`) exposes the
same flow via `pake-register` and `pake-demo` subcommands (see above).

---

## MCP server

`Mcp/herradura_mcp_server.py` exposes the Python CLI (`genpkey`, `pkey`, `kex`, `enc`,
`dec`, `sign`, `verify`, `dgst`) as MCP tools over stdio, so an agent can drive them as
tool calls instead of shelling out. It's a from-scratch, stdlib-only implementation of
the MCP stdio transport — no `mcp` SDK, no pip dependency, consistent with this
project's zero-external-dependency convention.

```bash
python3 Mcp/herradura_mcp_server.py          # run the server directly (stdio)
python3 Mcp/test_server.py                   # protocol + trust-model regression checks
python3 docs/examples/mcp/hello_herradura_mcp.py   # end-to-end HKEX-GF exchange, hske-nla3 --aead, HPKS sign/verify
```

**Read `Mcp/README.md`'s trust-model section before wiring this into a real agent.**
In short: every tool operates only on file paths the caller explicitly supplies (no
default key directory, no implicit state between calls), private-key file *contents*
are never echoed back in a tool response (only success/failure and the output path),
and the server performs no network I/O — every call is one local subprocess invocation
of the already-tested CLI, so "the agent can call this server" is exactly as much
blast radius as "the agent can run the CLI directly."

---

## Protocol reference

**Machine-readable version:** [`spec/herradura-protocol-spec.json`](../spec/herradura-protocol-spec.json)
(validated by [`spec/herradura-protocol-spec.schema.json`](../spec/herradura-protocol-spec.schema.json))
is the canonical source for every `--algo` tag, PEM wire-format label, and per-protocol security
classification (production / demo-only / pedagogical / deprecated / broken / research) across all
four CLI implementations — generated directly from source (`spec/generate_spec.py`) so it can't
drift from what the CLIs actually accept. The tables below are a human-readable summary; when a
tool or script needs the exact wire-format string or algo tag, read the JSON, not this table.

### Classical protocols

| Protocol | Key exchange | Encryption | Signature |
|----------|-------------|------------|-----------|
| HKEX-GF | `gf_pow(g, priv, poly, n)` → pub | — | — |
| HSKE | — | `fscx_revolve(pt, key, I_VALUE)` | — |
| HPKS | — | — | Schnorr over GF(2^n)* |
| HPKE | — | El Gamal + FSCX revolve | — |

### NL/PQC protocols

| Protocol | Primitive | Direction |
|----------|-----------|-----------|
| HSKE-NL-A1 | `nl_fscx_revolve_v1` | counter-mode (one-way); rekey after 2^64 blocks (TODO #346) |
| HSKE-NL-A2 | `nl_fscx_revolve_v2` / `_inv` | revolve-mode (invertible) |
| HSKE-NL-A3 | `nl_fscx_revolve_v3` / `_inv` | revolve-mode over the χ-hardened round; the variant to prefer (SECURITY.md) |
| HSKE-NL-A3-AEAD | v3 counter keystream + HMAC-HFSCX-256 | authenticated encryption, `hske-nla3 --aead` (recommended) |
| HSKE-NL-AEAD | HSKE-NL-A1 + HFSCX-256 MAC | authenticated encryption, `hske-nla1 --aead` |
| HKEX-RNL | Ring-LWR polynomial arithmetic | key exchange |
| HPKS-NL | HFSCX-256-DS as Schnorr challenge (NL-FSCX v1 until v11.x) | signature |
| HPKE-NL | `nl_fscx_revolve_v2` / `_inv` | El Gamal encryption |

### Code-based PQC

| Protocol | Security | Status |
|----------|----------|--------|
| HPKS-Stern-F | SD(N,t) + NL-FSCX v1 PRF | Demo params (rounds=32); production needs rounds≥219 |
| HPKE-Stern-F | SD(N,t) | Demo only; decap requires QC-MDPC decoder for production |

### Hash-based stateful signatures

| Protocol | Hard problem | Availability | Notes |
|----------|-------------|--------------|-------|
| HPKS-WOTS-F | Second-preimage of HFSCX-256 | C, Go, Python | One-time: one message per leaf index; reuse breaks security. Demo-only since TODO #346 (the hash's compression function has zero proven margin) |
| HPKS-XMSS-F | Second-preimage of HFSCX-256 | C, Go, Python | Multi-use: 2^h slots per master seed; persist leaf counter. Demo-only since TODO #346, with WOTS-F |

### ZKP protocols

| Construction | Key type | Sign / prove | Verify | Proof size |
|---|---|---|---|---|
| ZKP-RNL (Ring-LWR Σ-protocol) | `hkex-rnl` | `rnl_sigma_sign` | `rnl_sigma_verify` | 12,292 B (n=1024) |
| ZKP-NL (NL-FSCX ZKBoo) | `hpks-zkp-nl` | `zkp_nl_prove` | `zkp_nl_verify` | 40,085 B (n=8, R=219) |
| HCRED (Ring-LWR + SDP hybrid) | `hcred` | `hcred_prove` / `cred-prove` | `hcred_verify` / `cred-verify` | about 12.7 MB (n=256, R=219), about 58 KB a round |

### OPRF and aPAKE

| Protocol | Key type | Hard problem | Availability |
|----------|----------|--------------|--------------|
| OPRF (2HashDH) | `oprf` | DLP in GF(2^256) | C, Go, Python, all CLIs |
| aPAKE | `oprf` | DLP + Ring-LWR + NL-FSCX OWF | C, Go, Python (library); all four CLIs (`pake-register`, `pake-demo`) |

The OPRF output is `F(k, x) = gf_pow(H(x), k)` where `H` is HFSCX-256 hash-to-field.
The aPAKE protocol uses HKEX-RNL for the key exchange channel, ZKBoo for the
zero-knowledge proof of password knowledge, and the OPRF to augment the server
record (demo parameters: `_HPAKE_ZKP_N = 32`, `_HPAKE_ROUNDS = 16`).

### Hash primitive

| Primitive | Hard problem | Output |
|-----------|-------------|--------|
| HFSCX-256 | NL-FSCX v1 one-wayness | 256 bits (32 bytes) |

Merkle-Damgård construction: each 32-byte message block is fed through
`nl_fscx_revolve_v1(state, block, 64)` with the previous state as the chaining
variable. ISO 7816-4 padding appends `0x80` then zeros to a 32-byte boundary,
followed by a length block. The domain IV is the 32-byte ASCII string
`HFSCX-256/HERRADURA-SUITE\0\0\0\0\0\0\0`.

### C high-level wrappers (added in v1.7.4)

```c
/* HKEX-GF */
void hkex_gf_pubkey(const BitArray *priv, BitArray *pub);
int  hkex_gf_agree (const BitArray *my_priv, const BitArray *their_pub, BitArray *shared);
     /* 1 on success; 0, *shared unset, if their_pub is the identity or zero (TODO #131) */

/* HSKE */
void hske_encrypt(const BitArray *pt,  const BitArray *key, BitArray *ct);
void hske_decrypt(const BitArray *ct,  const BitArray *key, BitArray *pt);

/* HPKS */
void hpks_sign  (const BitArray *msg, const BitArray *priv, BitArray *R, BitArray *s, FILE *urnd);
void hpks_nl_sign(const BitArray *msg, const BitArray *priv, BitArray *R, BitArray *s, FILE *urnd);
int  hpks_verify(const BitArray *msg, const BitArray *pub,  const BitArray *R, const BitArray *s);

/* HPKE */
int  hpke_encrypt(const BitArray *pt, const BitArray *pub, BitArray *R, BitArray *ct, FILE *urnd);
int  hpke_decrypt(const BitArray *ct, const BitArray *R,   const BitArray *priv, BitArray *pt);
     /* both: 1 on success; 0, nothing written, if pub / R is the identity or zero */

/* PQC.  SternSig is heap-backed and carries its own round count since v3.1.0
 * (TODO #236): stern_sig_alloc before signing, stern_sig_free when done, and
 * hpks_stern_f_sign/-verify both follow sig->rounds rather than SDF_ROUNDS. */
void stern_f_keygen      (BitArray *seed, BitArray *e, uint8_t *syndr, FILE *urnd);
void stern_sig_alloc     (SternSig *sig, int rounds);
void stern_sig_free      (SternSig *sig);
void hpks_stern_f_sign   (SternSig *sig, const BitArray *msg, const BitArray *e,
                           const BitArray *seed, FILE *urnd);
int  hpks_stern_f_verify (const SternSig *sig, const BitArray *msg,
                           const BitArray *seed, const uint8_t *syndr);

/* OPRF (2HashDH) */
void oprf_keygen (BitArray *k, FILE *urnd);
void oprf_blind  (const uint8_t *x, size_t xlen,
                  BitArray *r, BitArray *alpha, FILE *urnd);
void oprf_eval   (BitArray *beta, const BitArray *alpha, const BitArray *k);
void oprf_unblind(BitArray *F, const BitArray *beta, const BitArray *r);
void oprf_direct (BitArray *F, const uint8_t *x, size_t xlen, const BitArray *k);
```

---

## Parameter reference

| Parameter | C macro | Go constant | Python constant | Value |
|-----------|---------|-------------|-----------------|-------|
| Key size (bits) | `KEYBITS` | — | `KEYBITS` | 256 |
| FSCX encrypt steps | `I_VALUE` | `iValue = n/4` | `I_VALUE` | 64 |
| FSCX decrypt steps | `R_VALUE` | `rValue = 3*n/4` | `R_VALUE` | 192 |
| RLWR modulus q | `RNL_Q` | `RnlQ` | `RNLQ` | 65537 |
| RLWR public modulus p | `RNL_P` | `RnlP` | `RNLP` | 4096 |
| RLWR reconciliation pp | `RNL_PP` | `RnlPP` | `RNLPP` | 4 |
| RLWR polynomial degree | `RNL_N` | (= key bits) | (= `KEYBITS`) | 256 |
| RLWR secret distribution | `RNL_ETA` | — | `RNLB` | 1 (CBD) |
| Stern error weight | `SDF_T` | `SdfT` | `SDFT` | 16 (N=256; T=N/16) |
| Stern ZKP rounds (demo) | `SDF_ROUNDS` | `SdfRounds` | `SDFR` | 32 (N=256) |
| GF generator | `GF_GEN` (BitArray) | `GfGen = 3` | `GF_GEN = 3` | 3 |
| HFSCX-256 domain IV | `_HFSCX256_IV[32]` | `Hfscx256IV` | `_HFSCX256_IV_BYTES` | `b'HFSCX-256/HERRADURA-SUITE\x00…'` |
| OPRF field order | `ORD` (2^256−1) | computed from `n=256` | computed from `KEYBITS` | 2^256−1 |
| aPAKE ZKBoo width | — | — | `_HPAKE_ZKP_N` | 32 (demo) |
| aPAKE ZKP rounds | — | — | `_HPAKE_ROUNDS` | 16 (demo) |
| HCRED default n (Python) | — | — | `_HCRED_DEFAULT_N` | 32 (demo) |
| HCRED CLI rounds | — | — | `_HCRED_CLI_ROUNDS` | 219 |
| HCRED demo rounds | `HCRED_DEMO_ROUNDS` | — | `_HCRED_DEMO_ROUNDS` | 4 |
| HCRED n (C, default and largest; 32-256 at runtime) | `HCRED_N` | — | — | 256 |

Stern-F parameters scale with N: T = N/16, rows = N/4. C/Go/Python support
N ∈ {32, 64, 128, 256}; assembly and Arduino targets are fixed at N=32 (T=2, rounds=4).

---

## Security notes

### Classical protocols (HKEX-GF, HSKE, HPKS, HPKE)

- **HKEX-GF, HPKS, HPKE** rest on the discrete logarithm problem in GF(2^256)*.
  Shor's algorithm solves DLP in polynomial time on a quantum computer.
- **HSKE** is vulnerable to linear key recovery from a single known-plaintext pair.

Use these protocols for compatibility testing, educational purposes, or in threat
models that exclude quantum adversaries.

### NL/PQC protocols (HSKE-NL-A1/A2/A3, HKEX-RNL, HPKS-NL, HPKE-NL)

- **HKEX-GF / HKEX-RNL raw shared secret:** The raw output of `hkex_gf_agree`
  (a GF(2^n) element) and `rnl_agree` (a Ring-LWR reconciliation value) both
  retain algebraic structure and non-uniform bit distribution. Post-hash through
  HFSCX-256 before using the value as a symmetric key. In the CLI, pass
  `--kdf hfscx-256` to `kex`; in library code call `hfscx_256` / `Hfscx256` /
  `hfscx_256` directly. Both parties must apply the same step.  For hkex-gf the CLI
  hashes the secret as exactly n/8 big-endian bytes and writes the whole digest as a
  SESSION KEY declaring n = 256, at every width n (TODO #389), so the key works with
  `enc --algo hske`; it is never truncated back to n bits.  `kex --algo hkex-gf`
  defaults to `--kdf none` and keeps that default on purpose (TODO #465): changing it
  would make old and new peers derive different keys without any error.  So pass
  `--kdf hfscx-256` explicitly, on both sides.
- **HKEX-RNL** rests on Ring-LWR hardness, which is conjectured quantum-hard, at
  ring dimension n=1024 since v2.7.19: ~206 classical / ~187 quantum Core-SVP bits.
  Keys generated before v2.7.19 used n=256 and are worth only ~32/~29 — regenerate
  them (`MIGRATING.md` §4).
  It has not been formally reduced from NIST-standardised parameters.
- **HKEX-RNL unauthenticated hint:** The Peikert reconciliation hint vector
  (`m_blind`, 64 bytes at n=256) is transmitted from Bob to Alice unauthenticated.
  An active adversary who can tamper with the channel can flip hint bits to steer
  the reconciled key toward a value of their choosing. **HKEX-RNL provides key
  agreement only; the caller is responsible for authenticating the transcript**
  (e.g. via HPKS-NL, or a MAC over `b_pub ‖ m_blind`) before using the derived key.
- **HPKS-NL and HPKE-NL** still use GF(2^256)* DLP for the public key; the NL
  extension hardens only the symmetric sub-protocol. They are not fully PQC.
- **HSKE-NL-A1/A2** are symmetric-only and do not depend on any public-key assumption.
- **HSKE-NL-AEAD nonce reuse is catastrophic.** Reusing a (key, nonce) pair with
  different plaintexts exposes the XOR of the two plaintexts and invalidates all
  confidentiality guarantees. Always generate the nonce from a cryptographic RNG;
  in library code `BitArray.random(256)` / `NewRandBitArray(256)` / `ba_rand` do
  this. The Python `hske_nl_aead_encrypt` function auto-generates the nonce when
  none is supplied.
- **HSKE-NL-AEAD does not provide key commitment** in the standard sense — a
  malicious server holding a different key cannot be distinguished from a MAC
  failure. For applications requiring key commitment (e.g. OPAQUE/aPAKE), apply
  an additional commitment step or use the OPRF-based aPAKE construction instead.

### Code-based PQC (HPKS-Stern-F, HPKE-Stern-F)

- **HPKS-Stern-F** has a complete security reduction to SD(N,t) + NL-FSCX v1 PRF
  (Theorem 17, `SecurityProofs-5.md §11.8.4`). SD(N,t) is NP-complete and believed
  quantum-hard (BMvT 1978).
- **Demo parameters** use `SDF_ROUNDS=32` (soundness error (2/3)^32 ≈ 2^-19).
  Production requires `rounds ≥ 219` for 128-bit soundness.
- **HPKE-Stern-F decapsulation** in the demo uses a known error vector (`e'`).
  A production deployment requires a QC-MDPC or similar decoder.

### HCRED — hybrid Ring-LWR + code-based credential

- **Soundness** relies on both Ring-LWR hardness (same as HKEX-RNL) and the
  Syndrome Decoding Problem (SD(N,t), same as HPKS-Stern-F). Breaking HCRED
  requires breaking *both* hard problems simultaneously.
- **Zero-knowledge** is statistical ZKBoo-(2,3) soundness: a cheating prover
  passes with probability at most (2/3) per round. For 128-bit soundness,
  `rounds ≥ 219` is required. The CLI default (`_HCRED_CLI_ROUNDS = 219`) is
  sufficient; the C demo constant (`HCRED_DEMO_ROUNDS = 4`) and the default
  Python CLI value for `cred-issue` (`SDF_ROUNDS = 32`) are not.
- **Issuer binding** is a standard Stern-F signature over the user's public
  statement `(C, m, seed_H, y)`. The credential proves that an issuer with the
  given syndrome verified the user's public key at issuance time. A credential
  does **not** bind to the presentation proof or nonce; it is reusable.
- **Proof nonce uniqueness:** `cred-prove --msg` must be a per-session nonce
  (e.g. a server challenge). Proofs do **not** commit to identity beyond the
  public key — if the same proof is accepted by multiple verifiers, unlinkability
  holds only if different nonces are used.
- **Demo parameter interop:** every CLI defaults to `n = 256` (TODO #369). The
  narrower demo widths (`--bits 32 | 64 | 128`) run in all four CLIs (TODO #383 /
  #384).
  All four CLIs default `cred-issue` and `cred-prove` to 219 rounds, and
  `cred-verify` refuses fewer unless given `--min-rounds N` (TODO #364).

### OPRF and aPAKE

- **OPRF security** rests on the DLP in GF(2^256)* — the same assumption as
  HKEX-GF. It is **not** quantum-resistant; a quantum adversary who breaks DLP
  can recover the server key `k` from any blinded query.
- **ORD = 2^256−1 is composite** with small factors (3, 5, 17, 257, 641, …).
  Roughly 50% of random 256-bit scalars share a factor with ORD and cannot be
  inverted. All four implementations retry until `gcd(r, ORD) = 1`. Never
  supply a static or low-entropy blinding factor; always generate `r` from a
  cryptographic RNG.
- **OPRF blinding factor leakage:** The client's blinding factor `r` must be kept
  secret. If `r` is leaked, the server can recover `x` from `alpha = H(x)^r`.
- **aPAKE demo parameters** (`_HPAKE_ZKP_N = 32`, `_HPAKE_ROUNDS = 16`) are for
  testing only. The ZKBoo soundness error with these parameters is not suitable
  for production — use `_HPAKE_ROUNDS ≥ 219` for 128-bit soundness.
- **aPAKE OPRF key compromise:** If the OPRF key `k` is stolen, an attacker can
  compute `F(k, pw)` for any guessed password offline. The aPAKE record stores
  the OPRF output, not the raw password hash, to prevent offline dictionary attacks
  on a stolen database *alone* — but the OPRF key must still be protected.

### Passphrase-encrypted private-key export (TODO #166)

```bash
# Generate a passphrase-protected private key instead of the default cleartext PEM.
$CLI genpkey --algo hkex-gf --passphrase "correct horse battery staple" --out alice_enc.pem

# Using the encrypted file directly fails closed with an actionable error —
# it is not silently misinterpreted as key material.
$CLI pkey --pubout --in alice_enc.pem --out pub.pem   # error: decrypt it first

# Recover the exact original cleartext PEM, then use it with any other subcommand.
$CLI pkey --decrypt --in alice_enc.pem --passphrase "correct horse battery staple" \
          --out alice.pem
$CLI pkey --pubout --in alice.pem --out alice_pub.pem

# A passphrase on the command line is visible to every local user (ps, /proc) and
# lands in shell history.  --passphrase-file reads it from a file, or from stdin with -.
printf '%s\n' "correct horse battery staple" > pass.txt && chmod 600 pass.txt
$CLI genpkey --algo hkex-gf --passphrase-file pass.txt --out bob_enc.pem
$CLI pkey --decrypt --in bob_enc.pem --passphrase-file - --out bob.pem < pass.txt

# A key generated in the clear can be encrypted afterwards (TODO #487); the result is
# what genpkey --passphrase would have written for it, and decrypts to the same bytes.
$CLI pkey --encrypt --in bob.pem --passphrase-file pass.txt --out bob_enc2.pem
```

- Wraps the *entire* generated PEM (any algorithm) under a new
  `HERRADURA ENCRYPTED PRIVATE KEY` label, using PBKDF2 (HMAC-HFSCX-256 as the PRF)
  for key derivation and this suite's own `HSKE-NL-AEAD` construction for encryption —
  no external dependencies.
- **Iteration count.** The C, Go and Java CLIs default `--kdf-iterations` to `20000`
  (about 1 s on an aarch64 SBC).  The pure-Python CLI defaults to `1000`, because its
  `HMAC-HFSCX-256` runs at only ~600 calls/sec, and prints a warning when it does.
  Both are below NIST SP 800-132's recommended `≥200000`: for a key that matters, give
  `--kdf-iterations` explicitly.  The count is stored in the file, so every CLI reads
  every other's envelope whatever count it used (`SECURITY.md`, TODO #464).
- A wrong `--passphrase` is rejected cleanly by the AEAD authentication tag — never a
  crash or silently-wrong key.
- All four CLIs take `genpkey --passphrase`, `pkey --encrypt` and `pkey --decrypt`,
  and decrypt each other's files (`tests/cli/test_passphrase_envelope.sh`,
  `tests/cli/test_pkey_encrypt.sh`).  `pkey --encrypt` needs `--in` to name a file,
  and refuses an `--out` that is the same file, so a failed write cannot destroy the
  only copy of the key.
- `--passphrase-file` (and `pake-register` / `pake-demo --password-file`) take the
  file's single line, one trailing line ending removed, in all four CLIs (TODO #396,
  `tests/cli/test_secret_files.sh`).

### Constant-time status

Only the **C** target has ever been leakage-tested.  Everything else below is
inspection or design intent.  `SECURITY.md`'s *Side-Channel Posture* section is
the authoritative statement; SecurityProofs-7.md §11.11 is the full audit.

- **C** (`herradura.h`, C CLI) — **audited** by statistical fixed-vs-random
  (dudect) leakage testing plus inspection, across the core arithmetic, the eight
  protocol entry points, WOTS/XMSS, Stern-F, HKEX-RNL reconciliation, ZKP-RNL and
  HCRED.  Two real leaks were found and fixed.
- **Assembly** (ARM Thumb-2, NASM i386) — branchless GF multiply and
  `stern_apply_perm` **by construction**, with the masking documented at the call
  sites, but **never leakage-tested**.  Do not read the C result as covering these.
- **Go** (`herradura/`, Go CLI) — avoids data-dependent branching in critical
  paths and carries the same Stern permutation fix as C, but **not audited**; no
  dudect equivalent exists.
- **Java** (`src/java/`) — **not audited, and not achievable as written**:
  `java.math.BigInteger` gives no constant-time guarantee however the arithmetic
  is expressed.
- **Python** — a reference implementation and **explicitly not** constant-time.
  Do not use it where timing side channels matter.

**Cache and power side channels are out of scope for every target**, C included:
the audit is wall-clock timing only, and no cache or power instrumentation has
been applied anywhere.
