# HerraduraKEx Protocol Specification

Version: 1.0.0 (tracks `spec/herradura-protocol-spec.json` schema version 1.0.0)
Status: Informational — describes the classical quartet and its NL/PQC and
code-based (Stern) variants as implemented in this repository. This is not
an IETF RFC; it borrows RFC conventions (MUST/SHOULD/MAY per RFC 2119,
numbered algorithm steps) to make independent reimplementation possible
from this document alone, in the style of the Noise Protocol Framework
and the `age` specification.

This document is prose and self-contained: it does not require reading
the suite source to reimplement a protocol. For a machine-readable
summary of PEM labels, CLI `--algo` tags, and security classification,
see `spec/herradura-protocol-spec.json`. For proofs and cryptanalysis
behind the design choices below, see `SecurityProofs.md` (index) and its
parts. For fixed test vectors to check a new implementation against, see
`KAT/classical_quartet.json` and `KAT/generate_kat.py --check`.

## 1. Notational Conventions

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are
to be interpreted as described in RFC 2119.

- `n` — the bit width of the working group/ring (`KEYBITS`; 256 in the
  C/Go/Python suite and CLI; 32 in the assembly/Arduino targets).
- `A ⊕ B` — bitwise XOR of two `n`-bit values.
- `A ‖ B` — concatenation of byte strings.
- `ROL(A)`, `ROR(A)` — left/right rotation of the `n`-bit value `A` by
  one bit position.
- `A + B`, `A − B` — addition/subtraction of `n`-bit values modulo `2^n`
  (unsigned wraparound), distinct from GF(2^n) addition (which is XOR).
- `g^x mod P(z)` — exponentiation in GF(2^n)*, the multiplicative group
  of the finite field GF(2^n) defined by a fixed irreducible polynomial
  `P(z)` of degree `n` (§3).
- All integers are unsigned and represented as `n`-bit (or otherwise
  stated width) big-endian byte strings when serialized, unless noted.
- `i = n/4`, `r = 3n/4` — the fixed FSCX-REVOLVE step counts used
  throughout the classical and NL protocol suite (§4.2, §5).

## 2. Design Goals and Non-Goals

HerraduraKEx is built from two primitives — FSCX (§3.1) and Diffie-Hellman
over GF(2^n)* (§3.2) — combined into four protocols: a key exchange
(HKEX-GF), a symmetric cipher (HSKE), a Schnorr-style signature (HPKS),
and an El Gamal-style asymmetric cipher (HPKE). §6–§8 describe non-linear
(NL-FSCX) and lattice-based (Ring-LWR) variants intended to resist
quantum adversaries, and §9 describes a code-based (Stern ZKID)
signature and KEM family with an independent, better-studied hardness
assumption.

**Non-goals of the classical quartet (§4–§5):** HKEX-GF, HPKS and HPKE
rely on the discrete-log problem in GF(2^n)*, a group family NIST SP
800-57 Rev.5 (2020) and ENISA (2022) deprecate for new designs regardless
of `n`, because of the existence of sub-exponential index-calculus attacks
specific to extension-field groups. The binding attack is cheaper still:
the group order is `2^n − 1`, whose largest prime factor is 73 bits at
`n = 256`, so Pohlig-Hellman recovers a private key in about `2^36.5`
group operations (`SecurityProofs-3.md` §9.2.4). HSKE is pedagogical for
an unrelated reason of its own — see §5.1. **The classical quartet MUST NOT be
used for anything requiring real confidentiality or authenticity
guarantees; it exists for pedagogy, cross-language testing, and as the
substrate the NL/PQC variants build on.** Deployments SHOULD use
HKEX-RNL / HSKE-NL / HPKS-Stern-F / HPKE-Stern-KEM (§6–§9) instead. This
distinction is also recorded in `security.status` per protocol in
`spec/herradura-protocol-spec.json`.

## 3. Core Primitives

### 3.1. FSCX (Full Surroundings Cyclic XOR)

FSCX combines two `n`-bit values using XOR and single-bit rotation:

```
FSCX(A, B) = A ⊕ B ⊕ ROL(A) ⊕ ROL(B) ⊕ ROR(A) ⊕ ROR(B)
```

Viewed as a function of `A` alone (`B` fixed), FSCX is affine: define the
linear map `M = I ⊕ ROL ⊕ ROR` (composition of the identity and the two
rotation operators, XORed together as `n×n` GF(2) matrices). Then

```
FSCX(A, B) = M(A) ⊕ M(B)
```

`M` has multiplicative order `n/2` over GF(2) (i.e. `M^(n/2) = I`), which
determines the period structure of the iteration below.

**FSCX-REVOLVE(A, B, steps)** iterates FSCX `steps` times, holding `B`
fixed and re-feeding the result as the new first argument:

```
FSCX_REVOLVE(A, B, 0)     = A
FSCX_REVOLVE(A, B, k+1)   = FSCX(FSCX_REVOLVE(A, B, k), B)
```

Because `M` has order `n/2`, orbits under repeated FSCX-with-fixed-`B`
have length dividing `n/2` (equivalently `n` for the affine map with the
`M(B)` offset); the specific step counts `i = n/4` and `r = n − i = 3n/4`
used by HSKE (§5) and HPKE (§5.4) are chosen so that encryption and
decryption are each other's inverse — see §5.1 for the correctness
argument, and `SecurityProofs-2.md` §2–3 for the full period analysis.

### 3.2. GF(2^n)* Arithmetic

The suite fixes one irreducible polynomial `P(z)` of degree `n` over
GF(2) per supported width (`n = 256` is the default; 32-bit is used in
the assembly/Arduino targets). Field elements are `n`-bit values;
addition is XOR; multiplication `gf_mul(A, B)` is carryless (polynomial)
multiplication of `A` and `B` reduced modulo `P(z)`. `gf_pow(g, x)`
computes `g^x mod P(z)` by square-and-multiply. The multiplicative group
GF(2^n)* has order `2^n − 1` and a fixed generator `g = 3` (chosen for
having, at `n = 256`, multiplicative order equal to the full group
order `2^256 − 1`, i.e. it generates the whole group — verify by
confirming `3^((2^256-1)/q) ≠ 1` for every prime factor `q` of `2^256-1`
before reusing this generator at a different `n`).

## 4. HKEX-GF — Diffie-Hellman Key Exchange over GF(2^n)*

**PEM labels:** `HERRADURA HKEX-GF PRIVATE KEY` / `HERRADURA HKEX-GF PUBLIC
KEY`. **CLI:** `genpkey --algo hkex-gf`, `kex --algo hkex-gf`.

### 4.1. Key Generation

1. Sample a private scalar `a` uniformly from `[1, 2^n − 2]` (`n` random
   bits, discarding `0` and `2^n − 1`, which trivially reveal or fix the
   shared secret).
2. Compute the public value `C = g^a mod P(z)` (§3.2).
3. The key pair is `(a, C)`.

### 4.2. Key Agreement

Given a local private scalar `a` and a peer's public value `C_peer`:

```
shared_secret = C_peer^a mod P(z)
```

Both parties compute the same value: if Alice holds `(a, C_A = g^a)` and
Bob holds `(b, C_B = g^b)`, then `C_B^a = g^{ba} = g^{ab} = C_A^b`. The
raw `shared_secret` MAY be passed through a KDF before use (the CLI's
`kex --kdf hfscx-256` option; `--kdf none` uses the raw field element, NOT
RECOMMENDED for anything but interop testing).  `none` is the default for
`--algo hkex-gf` and stays so on purpose (TODO #465): a different default would
make an old and a new peer derive different keys without an error.  `--kdf sp800227` binds the
whole public transcript and is defined for `--algo hkex-rnl` only.

`kex --algo hkex-gf --kdf hfscx-256` works the same way at every width n
(32, 64, 128 or 256; TODO #389):

```
raw  = shared_secret as exactly n/8 big-endian bytes (leading zeros kept)
sk   = HFSCX-256(raw)                       -- always 256 bits
SESSION KEY = SEQUENCE { INTEGER sk, INTEGER 256 }
```

The session key is the whole digest and declares `n_bits = 256`, its own
width, whatever n the key exchange ran at, so it can key HSKE (`enc --algo
hske --key`) like any 256-bit session key; HKEX-RNL's session key is
labelled the same way (TODO #228).  Without `--kdf` the SESSION KEY holds
the raw n-bit `shared_secret` and declares `n_bits = n`.  No CLI truncates
the digest.  A 256-bit digest of a 64-bit secret still carries at most 64
bits of entropy (and the demonstration widths far less security, see the
`genpkey` warnings); the KDF fixes the key's FORMAT, not its strength.

### 4.3. Wire Format

Private key: DER `SEQUENCE { INTEGER a, INTEGER n_bits }`, PEM-wrapped
under the private-key label above. Public key: DER `SEQUENCE { INTEGER
C, INTEGER n_bits }`, PEM-wrapped under the public-key label. See
`src/c/herradura_codec.h` for the exact DER INTEGER/SEQUENCE
subset (0x02/0x30 tags, long-form length 0x81–0x84) — the encoding rules
themselves are shared verbatim across all four classical-quartet
protocols and are summarized in §10.

## 5. HSKE — Symmetric Encryption via FSCX-REVOLVE

**CLI:** `enc --algo hske` / `dec --algo hske` (also `encfile`/`decfile`).
HSKE requires a pre-shared `n`-bit symmetric key (e.g. an HKEX-GF or
HKEX-RNL shared secret, optionally KDF'd).

### 5.1. Encryption / Decryption

Given plaintext block `P` (`n` bits) and key `K`:

```
E = FSCX_REVOLVE(P, K, i)      i = n/4
D = FSCX_REVOLVE(E, K, r)      r = 3n/4  =  n − i
```

`D = P` because FSCX-REVOLVE-with-fixed-`B` is the affine map `M`
composed with itself `i` times plus an offset that telescopes; running it
a further `r = n − i` times completes the map's period (§3.1) back to the
identity on `P`, canceling the `K`-dependent offset. See
`SecurityProofs-2.md` §3 for the full derivation and `SecurityProofsCode/
hkex_gf_test.py` for a runnable check.

Multi-block messages MUST use a mode of operation on top of this
primitive (the CLI's `enc --algo hske` runs one block; see
`HSKE-Duplex`/`HSKE-NL-A1` in §7 for authenticated multi-block streaming
modes — HSKE itself provides no authentication and MUST NOT be used
without a separate MAC in any setting where an active adversary is in
scope).

**Confidentiality note.** The key reaches `E` only through the linear map
`M · S_i`, and at `i = n/4` that map is singular with co-rank 126 out of
256: the ciphertext alone discloses 126 independent linear functionals of
the plaintext, for every key and with no known plaintext
(`SecurityProofs-1.md` §1.3.1). HSKE therefore offers no confidentiality
claim at any key size and MUST NOT be used to protect data; implement it
for cross-language conformance, and use `HSKE-NL-A1`/`HSKE-NL-A2` (§9.2)
where encryption is actually required.

**Ciphertext format tags (TODO #459).**  The single-block symmetric modes
write `HERRADURA CIPHERTEXT` with a leading format tag:

| Tag | Layout | Written by |
|---|---|---|
| 0 | `SEQUENCE(0, E, n)` | `hske`, `hske-nla2`, `hske-nla3` |
| 1 | `SEQUENCE(1, nonce, E, n)` | `hske-nla1` |
| 2 | `SEQUENCE(2, nonce, E, tag, n)` | `hske-nla1 --aead`, `hske-nla3 --aead` |
| 3, 4 | duplex, §7 | `hske-duplex`, `hske-duplex3` |
| 5 | `SEQUENCE(5, steps, E, n)`, §5.2 | `hske-otp` |

`dec` reads only the tags its `--algo` writes (`hske`, `hske-nla2`: 0;
`hske-nla1`: 1, 2; `hske-nla3`: 0, 2), and each tag only at its own item
count.  It refuses tags 3–5 with the `--algo` to use, and any other tag as
unknown.  A reader MUST NOT read an unknown tag as tag 0.

Tag 0 is deliberately shared, so `dec --algo hske` on an `hske-nla2`
ciphertext still decrypts to wrong bytes with exit 0.  Separate tags would
turn that one mistake into a refusal, but all three modes have no integrity
check, so the wrong key already gives the same silent result; a format
break (existing `hske-nla2` / `hske-nla3` ciphertexts would change layout)
buys too little.  Where a wrong `--algo` or key must be detected, use an
authenticated mode (`--aead`, the duplexes, `encfile`).  Tag 2 is shared by
the two AEAD modes for the same reason, and there a mismatch is already
refused by the authentication tag.

### 5.2. HSKE-OTP — the odd step split (TODO #444)

**CLI:** `enc --algo hske-otp` / `dec --algo hske-otp`, 256-bit key only.
HSKE with the step split moved by one:

```
E = FSCX_REVOLVE(P, K, i)      i = n/4 + 1      (65 at n = 256)
D = FSCX_REVOLVE(E, K, r)      r = 3n/4 − 1     (191)
```

Correctness needs only `i + r = n`, so the cost is HSKE's 256 steps.  At
odd `i` the key map `T_i` has full rank, so the 126 functionals of the
confidentiality note above are gone, and for a uniform key used ONCE the
ciphertext is statistically independent of the plaintext — Shannon's
perfect secrecy (`SecurityProofs-1.md` §1.3.2, Corollary 4.3).  That is a
one-time pad's guarantee and no more: the map is still affine in `K`, so
one known plaintext recovers `T_i·K` and with it every message under that
key, and two ciphertexts under one key give
`E₁ ⊕ E₂ = M^i·(P₁ ⊕ P₂)`, i.e. the XOR of the plaintexts with no key
material.  There is no nonce and no integrity check.  HSKE-OTP is
demo-only; it exists to show the parameter result in running code.

**Ciphertext.**  `HERRADURA CIPHERTEXT` with format tag 5:

```
SEQUENCE { INTEGER 5, INTEGER steps, INTEGER E (n/8 bytes), INTEGER n }
```

`steps` MUST equal `n/4 + 1`; a reader refuses any other value.  It
records the step count, which HSKE's format-tag-0 layout does not, and its
four items make a three-item format-0 reader fail to parse it instead of
decrypting it at `(n/4, 3n/4)`.  `dec --algo hske-otp` refuses every other
layout, and `dec` of any other symmetric `--algo` refuses tag 5.  Flipping
ciphertext bit `j` flips a fixed 85-bit pattern of plaintext bits (the
rotation by `j` of `M^r·e₀`) under every key.

## 6. HPKS — Schnorr Signature over GF(2^n)*

**PEM labels:** `HERRADURA HPKS PRIVATE KEY` / `HERRADURA HPKS PUBLIC KEY`.
**CLI:** `genpkey --algo hpks`, `sign --algo hpks`, `verify --algo hpks`.

### 6.1. Key Generation

Identical to HKEX-GF §4.1: private scalar `a`, public value `C = g^a`.

### 6.2. Signing

Given a private key `a`, message `msg`:

1. Sample a nonce `k` uniformly from `[1, 2^n − 2]` (fresh per signature
   — nonce reuse across two different messages under the same key
   MUST NOT happen; it leaks `a` via the standard Schnorr linear-equation
   attack, since `s` is an affine function of `k`, `a`, and `e`).
2. Compute the commitment `R = g^k mod P(z)`.
3. Compute the challenge `e = FSCX_REVOLVE(R, msg_digest, i)` where
   `msg_digest` is `msg` reduced/padded to `n` bits (`i = n/4` as in §3.1)
   — this is the suite's Fiat-Shamir hash-substitute, binding the
   challenge to both the commitment and the message.
4. Compute the response `s = (k − a·e) mod ord(g)`, the order of `g`.  `g = 3`
   generates all of GF(2^n)* at `n = 64` and `256`, so there `ord(g) = 2^n − 1`;
   at `n = 32` and `128` it generates a subgroup of index 15 and 3, so
   `ord(g) = (2^n − 1)/15` and `(2^n − 1)/3` (TODO #423).  Arithmetic is mod
   the order, not mod `2^n`.
5. The signature is `(s, e)` (equivalently `(s, R)`, since `e` is
   recomputable from `R` and `msg`; the CLI stores `(s, e)`).

### 6.3. Verification

Given public key `C`, message `msg`, signature `(s, e)`:

0. Refuse `s ≥ ord(g)` (TODO #423): `g^s` depends on `s mod ord(g)` only, so a
   larger `s` would be a second encoding of the same signature.
1. Recompute `R' = g^s · C^e mod P(z)`.
2. Recompute `e' = FSCX_REVOLVE(R', msg_digest, i)`.
3. Accept iff `e' = e`.

Correctness: `g^s · C^e = g^{k-ae} · g^{ae} = g^k = R`, so `R' = R` for a
genuine signature, making `e'` recompute to the same value as step 6.2.3.

## 7. HPKE — El Gamal Encryption over GF(2^n)*

**PEM labels:** same key format as HKEX-GF (§4.3) — HPKE reuses HKEX-GF
key pairs. **CLI:** `enc --algo hpke`, `dec --algo hpke`.

### 7.1. Encryption

Given recipient public key `C = g^a`, plaintext block `P`:

1. Sample an ephemeral scalar `r` uniformly from `[1, 2^n − 2]`, fresh
   per message (reuse leaks equality of plaintexts to an eavesdropper
   who sees two ciphertexts under the same `r`, as in classical El
   Gamal).
2. Compute the ephemeral public value `R = g^r mod P(z)` (sent alongside
   the ciphertext).
3. Compute the shared encryption key `enc_key = C^r = g^{ar}`.
4. Compute the ciphertext `E = FSCX_REVOLVE(P, enc_key, i)` (§5.1,
   `i = n/4`).
5. Transmit `(R, E)`.

### 7.2. Decryption

Given private key `a`, received `(R, E)`:

1. Compute `dec_key = R^a = g^{ra} = g^{ar} = enc_key`.
2. Compute `D = FSCX_REVOLVE(E, dec_key, r)` (`r = 3n/4`, §5.1) `= P`.

## 8. NL-FSCX — Non-Linear Hardening Primitive

FSCX (§3.1) is GF(2)-affine, which the classical protocols above do not
try to hide — the "classical" quartet's security rests entirely on the
GF(2^n)* discrete-log assumption, not on FSCX's non-linearity. NL-FSCX
replaces the affine step with two deliberately non-linear constructions,
each used by a different family of "-NL" protocols (§9).

### 8.1. NL-FSCX v1 (used by HSKE-NL-A1 and HFSCX-256; HPKS-NL's challenge hash through HFSCX-256)

```
NL_FSCX_v1(A, B) = FSCX(A, B) ⊕ ROL64((A + B) mod 2^n)
```

i.e. the affine FSCX combiner XORed with a 64-bit rotation of the
*modular* (not GF(2)) sum of `A` and `B` — the modular addition's carry
chain is what breaks GF(2)-linearity. `NL_FSCX_REVOLVE_v1(A, B, steps)`
iterates this the same way FSCX-REVOLVE does (§3.1). NL-FSCX v1 is
one-way but not proven invertible in general; see
`SecurityProofs-4.md` §11 for the non-linearity argument and
`SecurityProofsCode/hkex_nl_verification.py` for a runnable check.

### 8.2. NL-FSCX v2 (used by HSKE-NL-A2, HPKE-NL)

```
delta(B)          = ROL64( B · ((B + 1) / 2) mod 2^n )     (all arithmetic mod 2^n;
                                                             "/" is a 1-bit right shift,
                                                             i.e. floor division by 2)
NL_FSCX_v2(A, B)  = (FSCX(A, B) + delta(B)) mod 2^n
```

Unlike v1, v2 is constructed to be **invertible** for a fixed `B` (this is
required — HSKE-NL-A2 and HPKE-NL decrypt by running the inverse rather
than by re-revolving forward):

```
NL_FSCX_v2_inv(Y, B) = B ⊕ M^{-1}((Y − delta(B)) mod 2^n)
```

where `M^{-1}` is the inverse of the linear map from §3.1 (well-defined
since `M` is invertible — it has finite multiplicative order `n/2`).
`NL_FSCX_REVOLVE_v2(A, B, steps)` / `..._inv(Y, B, steps)` iterate the
forward/inverse map `steps` times.  v2 is a bijection in `A` for every
`B`; what `nl_v2_key_is_valid` (see `herradura.h`) refuses is a WEAK key.
Write `arc(d)` for `n` minus the longest cyclic run of zero bits in `d`
(`arc(0) = 0`): the shortest cyclic window holding every set bit.  Since
v14.0.0 (TODO #354) a key is valid iff

```
arc(delta(B)) > n/4
```

which contains the affine class `delta(B) ∈ {0, 2^(n−1)}` refused until
then (for those keys `NL_FSCX_v2` is GF(2)-affine), and refuses about
`2^(−3n/8)` of uniform keys, `2^−96` at `n = 256`.  Implementations
**MUST** perform this check before use.  See `SecurityProofs-4.md` §11.8
for the bijectivity proof and `SecurityProofs-10.md` §11.81 for the screen.

## 9. NL/PQC Protocol Variants

### 9.1. HKEX-RNL — Ring Learning-With-Rounding Key Exchange

**PEM labels:** `HERRADURA HKEX-RNL PRIVATE KEY` / `HERRADURA HKEX-RNL
PUBLIC KEY`. **CLI:** `genpkey --algo hkex-rnl`, two-round `kex --algo
hkex-rnl` (Bob responds first with no `--our` — his key is sampled per handshake,
TODO #456 — then Alice completes with `--our`). **Conjectured
quantum-resistant** (lattice-based; no known efficient quantum attack, as
opposed to HKEX-GF's Shor's-algorithm-breakable discrete log), at ring
dimension n=1024 since v2.7.19 — ~206 classical / ~187 quantum Core-SVP bits.
Keys generated before v2.7.19 used n=256 and are worth only ~32/~29; see
`MIGRATING.md` §4 and SecurityProofs-4.md §11.4.3.

**Parameters** (ring degree `n`, defaults to the CLI's `--bits`, 256):
modulus `q = 65537` (`2^16 + 1`), public-key rounding modulus `p = 4096`,
reconciliation modulus `pp = 4` (extracts 2 bits/coefficient), secret
noise distribution `CBD(b)` with `b = 1` (each secret coefficient drawn
from the centered binomial distribution on `{−1, 0, 1}`). Polynomials
are elements of `Z_q[x]/(x^n + 1)`.

1. **Public parameter.** Both parties derive the same public polynomial
   `m` deterministically (`m_base`, a fixed function of `n`), then each
   party additionally blinds it with a fresh random polynomial before
   using it as their own base — i.e. each party's `m_blind = m_base +
   a_rand` for an independently sampled `a_rand`, so the two parties do
   *not* share one base polynomial; correctness instead relies on the
   reconciliation step (§9.1 step 5) tolerating the resulting small
   rounding-noise mismatch. Implementers MUST reproduce `_rnl_m_poly(n)`
   exactly (`src/python/primitives.py`) bit-for-bit, since any
   deviation desynchronizes both parties' rounding.
2. **Key generation** (each party independently): sample private
   polynomial `s ← CBD(b)`; compute `C = round_p(m_blind · s mod q)`
   (`round_p` maps `Z_q → Z_p` by scaling, the "rounding" step that gives
   Learning-*With-Rounding* its name and avoids sampling encryption
   noise explicitly). Public key is `C`; private key is `s`.
3. **Round 1 (Bob):** Bob computes his own `(s_B, C_B)` per step 2, and
   additionally a reconciliation *hint* over `C_B` (`_rnl_hint`) that
   lets Alice correct for asymmetric rounding error without leaking `s_B`.
   Bob sends `(C_B, hint)`.
4. **Round 2 (Alice):** Alice computes her own `(s_A, C_A)`, then the raw
   shared value `k_raw = round_pp(C_B · s_A mod q)` using Bob's hint to
   pick the reconciliation bucket (`_rnl_reconcile_bits`), and sends
   `C_A` back.
5. **Completion (Bob):** Bob computes his side of the same raw value
   from `(C_A, s_B)` and the same reconciliation function (without
   needing a hint, since he already knows his own rounding).
6. **KDF.** Both parties pass `k_raw` through the contributory KDF
   `_rnl_contributory_kdf(k_raw, n, N_a, N_b)` — binding in each party's
   nonce `N_a`/`N_b` (exchanged alongside the public keys) to make the
   final key contributory (neither party can unilaterally force the
   final shared secret, unlike a bare `k_raw`).

Implementers **MUST** reproduce the CBD sampler, rounding functions, and
reconciliation bucket boundaries exactly — Ring-LWR key exchange is only
correct (both parties derive the same final key) with overwhelming
probability, not always; see `SecurityProofsCode/hkex_rnl_failure_rate.py`
for the measured decryption-failure rate and `SecurityProofs-4.md` §11.5
for the reconciliation proof.

### 9.2. HSKE-NL — Symmetric Encryption with NL-FSCX

Two independent constructions, both requiring a pre-shared `n`-bit key
`K` (e.g. from HKEX-RNL):

- **HSKE-NL-A1 (counter mode).** For a message split into `n`-bit blocks
  `P_0, P_1, …`: `ks_j = NL_FSCX_REVOLVE_v1(K, K ⊕ ctr_j, i)` (§8.1,
  `i = n/4`); `E_j = P_j ⊕ ks_j`. Decryption recomputes the same
  keystream and XORs again. `ctr_j` MUST be unique per block per key (a
  reused counter under the same key is a two-time-pad break, as with any
  stream cipher). The CLI's `--aead` flag additionally wraps this in an
  authenticated construction (HFSCX-256-based MAC over ciphertext +
  associated data) — HSKE-NL-A1 without `--aead` provides confidentiality
  only, MUST NOT be used without separate authentication.
  **`n` MUST be 256.** The construction is defined at any `n`, but the
  seed derivation truncates a 256-bit domain constant and conforming
  implementations disagreed about which end to truncate, producing
  different keystreams below 256 bits; since v9.0.0 every CLI REFUSES
  any other width, on the key and on the ciphertext's declared `nbits`
  alike. Because A1 without `--aead` has no tag, a divergence here is
  not detectable by the recipient — which is why this is a MUST and not
  a SHOULD. See `MIGRATING.md` §19.
- **HSKE-NL-A2 (revolve mode).** `E = NL_FSCX_REVOLVE_v2(P, K, r)`
  (§8.2, `r = 3n/4`); decryption is `D = NL_FSCX_REVOLVE_v2_inv(E, K, r)
  = P` by the invertibility property of NL-FSCX v2 (§8.2), not by
  re-revolving forward as HSKE (§5.1) does. `K` MUST pass
  `nl_v2_key_is_valid` (§8.2) before use.
- **HSKE-NL-A3 (revolve mode over NL-FSCX v3).** `E = NL_FSCX_REVOLVE_v3(P,
  K, R3)` with `R3 = 5n/8 = 160`; decryption is the inverse revolve.  v3's
  round is the v2 round followed by a Keccak-χ layer (SecurityProofs-8.md
  §11.34).  `n` MUST be 256.  There is no key check: v3 has no weak-key
  class.  The mode is deterministic and carries no tag.
- **HSKE-NL-A3-AEAD (`enc --algo hske-nla3 --aead`, TODO #430).**
  Encrypt-then-MAC over a counter keystream from the same v3 permutation.
  `K` and the nonce `N` are 256 bits; `N` MUST be fresh per encryption
  under `K` (a repeat is a two-time pad, as for A1):

  ```
  K_enc = HFSCX-256-DS(0x33, 0x01 || K)        K_mac = HFSCX-256-DS(0x33, 0x02 || K)
  ks_i  = NL_FSCX_REVOLVE_v3(N XOR i, K_enc, R3)    (i in the low 32 bits, big-endian)
  C     = P XOR (ks_0 || ks_1 || ...)                 (truncated to len(P))
  T     = HMAC-HFSCX-256(K_mac, "HSKE-NL-A3-AEAD-v1" || N || be64(len(AD)) || AD
                                || be64(len(C)) || C)
  ```

  Decryption recomputes `T`, compares it in constant time, and releases
  plaintext only on a match.  The construction accepts any length; `enc`
  encrypts one zero-padded 32-byte block and writes ciphertext format tag
  2, `SEQUENCE(2, N, C, T, n)`, the same layout as `hske-nla1 --aead`.  The
  layout does not say which algorithm made it.  What keeps the two apart
  is the tag: the DS string and the hash-derived subkeys differ, so an A1
  artifact fails A3's check and the reverse.  A `dec --algo hske-nla3` of a
  format-tag-0 ciphertext is the unauthenticated mode above, and it refuses
  `--ad`.  Confidentiality needs v3 only as a forward PRF, on the same
  footing as the HSKE-NL-A3 rating (SECURITY.md).

### 9.3. HPKS-NL — Schnorr Signature with NL-FSCX Challenge

**PEM labels:** `HERRADURA HPKS-NL PRIVATE KEY` / `HERRADURA HPKS-NL
PUBLIC KEY`. Identical to HPKS (§6) except the challenge hash in signing
step 3 / verification step 2 is `e = HFSCX-256-DS(0x30, R ‖ msg_digest)`,
truncated to the key width n (its high n bits), instead of plain
FSCX-REVOLVE. `R` and `msg_digest` are each n/8 big-endian octets, and
HFSCX-256-DS(t, d) = HFSCX-256(t ‖ d). Until v11.x the challenge was
`NL_FSCX_REVOLVE_v1(R, msg_digest, i)` (§8.1). That put the signer's
message in v1's B, which TODO #348 (v12.0.0) removed: for B in
{0, 2^(n−1)} v1 ignores A after n/2 rounds. HPKS-T (threshold) uses
the same challenge. HPKS-T is MuSig2 with two nonces per signer (TODO #466,
v24.0.0): signer j commits to `R_j1 = g^k_j1` and `R_j2 = g^k_j2`
(`HERRADURA HPKST COMMITMENT = SEQUENCE { R_j1, R_j2, C_j, n }`, its nonce file
`HERRADURA HPKST NONCE = SEQUENCE { k_j1, k_j2, n }`), and with
`R1 = Π R_j1`, `R2 = Π R_j2` the session nonce is

```
b = HFSCX-256-DS(0x34, C_agg ‖ R1 ‖ R2 ‖ msg)   -- high n bits; each item n/8 octets
R = R1 · R2^b,   e = HFSCX-256-DS(0x30, R ‖ msg)
s_j = k_j1 + b·k_j2 − a_j·μ_j·e mod (2^n − 1),   s = Σ s_j
```

Each HPKS-T signer computes its partial only after recomputing, from its own
inputs, what the coordinator's aggregate `(R, C_agg, e)` claims, and
refusing any mismatch (TODO #462, v23.0.0), in this order: `C_agg` from the
member keys in the commitment list; its own commitment's `R_j1 = g^k_j1` and
`R_j2 = g^k_j2` for the nonce it holds; `R = R1 · R2^b`; and `e` from `R` and
the message it was given (`threshold-respond --in`, under the same
`--digest`). Before v23.0.0 the signer signed the aggregate's `e` as given;
before v24.0.0 each signer had one nonce and `R = Π R_j`, which a co-signer
running concurrent sessions could forge against (ROS). Verification is
unchanged: `g^s · C_agg^e = R`. **Classical only** — the
underlying key pair is still a GF(2^n)* discrete-log key pair (§4.1), so
this variant is not quantum-resistant; NL-FSCX only strengthens the
challenge-derivation step against classical algebraic attacks that
exploit FSCX's linearity, per `spec/herradura-protocol-spec.json`'s
`hpks-nl` entry.

### 9.4. HPKE-NL — El Gamal Encryption with NL-FSCX

**PEM labels:** same as HPKE (§7) — HPKE-NL reuses HKEX-GF/HPKE key
pairs. Identical to HPKE (§7) except step 4 uses
`E = NL_FSCX_REVOLVE_v2(P, enc_key, i)` (§8.2) and decryption uses
`D = NL_FSCX_REVOLVE_v2_inv(E, dec_key, i)`. **Classical only, deprecated
PQC claim** — like HPKS-NL, the key pair's security rests on GF(2^n)*
discrete log (§4.1), so HPKE-NL is not quantum-resistant despite the
non-linear ciphertext step; `spec/herradura-protocol-spec.json` marks
`hpke-nl` `security.status: "deprecated"` with no lattice-based
replacement planned (use HKEX-RNL + HSKE-NL for an actually
quantum-resistant encryption path instead).

### 9.5. HPKE-RNL-KEM — Ring-LWR Key Encapsulation (TODO #455)

**PEM labels:** `HERRADURA HPKE-RNL-KEM PRIVATE KEY` / `HERRADURA HPKE-RNL-KEM
PUBLIC KEY` / `HERRADURA HPKE-RNL-KEM CIPHERTEXT`. **CLI:** `genpkey --algo
hpke-rnl-kem`, `pkey --pubout`, `enc` / `dec --algo hpke-rnl-kem`. **Status:**
research (SECURITY.md); analysis in SecurityProofs-10.md §11.99.

A Saber-style LWR KEM over HKEX-RNL's ring (§9.1): n = 1024, q = 65537, secrets
CBD(1). Rounding moduli p = 1024 (10 bits) for `b` and `u`, T = 8 (3 bits) for `v`;
256 message bits, one per coefficient. `round_p(x) = floor((x*p + floor(q/2)) / q) mod
p` and `lift_p(y) = floor((y*q + floor(p/2)) / p) mod q`, HKEX-RNL's maps. Polynomial
products are negacyclic mod x^n + 1.

**Hashes** (HFSCX-256-DS: HFSCX-256 over a one-byte tag prefix; tags used nowhere else):

```
X(dom, seed)  block_i = HFSCX-256-DS(0x19, dom || seed || i_be32),  i = 0, 1, ...
G(m, h)       Kbar = HFSCX-256-DS(0x16, 0x00 || m || h),  r = HFSCX-256-DS(0x16, 0x01 || m || h)
H(x)          HFSCX-256-DS(0x17, x)
KDF(x, ct)    HFSCX-256-DS(0x18, x || H(ct))
```

**Samplers.** `Uniform(seed)`: walk X(0x00, seed); from each 32-byte block take ten
3-byte big-endian windows at offsets 0, 3, ..., 27 (bytes 30-31 are skipped),
mask each to 17 bits and keep it when it is below q, until n coefficients.
`CBD1(seed)`: the first n/4 bytes of X(0x01, seed); coefficient i is bit 2k minus
bit 2k+1 of byte floor(i/4), k = i mod 4, reduced mod q.

**Packing.** Little-endian bit packing: coefficient i of a d-bit vector occupies
bits [i*d, (i+1)*d) of the byte string, bit j of the string being bit (j mod 8) of
byte floor(j/8). Message bit i is bit (i mod 8) of m[floor(i/8)].

**Key generation.** Draw d and z (32 bytes each). `seed_a = HFSCX-256-DS(0x19, 0x02
|| d)`, `sigma = HFSCX-256-DS(0x19, 0x03 || d)`, `a = Uniform(seed_a)`, `s =
CBD1(sigma)`, `b = round_p(a*s)`. pk = seed_a || pack10(b) (1312 bytes); sk = d ||
z (64 bytes) -- the public key is re-derived from d whenever it is needed.

**Encryption** of m under coins r: `s' = CBD1(r)`, `u = round_p(a*s')`, `w =
lift_p(b)*s'`, and for i < 256 `v_i = round_T(w_i + m_i*(q+1)/2)`. ct = pack10(u)
|| pack3(v) (1376 bytes).

**Encapsulation.** Draw m (32 bytes). `(Kbar, r) = G(m, H(pk))`; ct = Encrypt(pk, m,
r); K = KDF(Kbar, ct).

**Decapsulation** (implicit rejection; never fails). Re-derive (pk, s) from d. `x_i =
lift_T(v_i) - (lift_p(u)*s)_i mod q`; m'_i = 1 iff q/4 <= x_i <= q - q/4 (integer
q/4 = 16384). `(Kbar', r') = G(m', H(pk))`; ct' = Encrypt(pk, m', r'). K =
KDF(Kbar', ct) if ct' = ct, else KDF(z, ct). Implementations compute both candidate
inputs, compare the ciphertexts without an early exit and select by mask.

**Wire format.** Each field is one fixed-width DER INTEGER: PRIVATE KEY
`SEQUENCE(d[32], z[32])`; PUBLIC KEY `SEQUENCE(seed_a[32], b[1280])`; CIPHERTEXT
`SEQUENCE(u[1280], v[96], E[32])`, where `E = FSCX_REVOLVE(P, K, i)` encrypts one
32-byte block P under the KEM key exactly as `hpke-stern-kem` does, with no
integrity tag. KAT/operation_replay.json's `rnl_kem_keygen` and `rnl_kem_encap` rows
pin keygen, encapsulation and both decapsulation paths in all four ports.

**Not a hybrid partner for HKEX-RNL.** Both would rest on the same ring at the same
q (SecurityProofs-10.md §11.99.5).

## 10. Wire Format (Classical Quartet)

All four classical-quartet protocols (§4, §5 lacks a standalone key
format since HSKE consumes a raw symmetric key, §6, §7) and their -NL
variants (§9.3, §9.4, which reuse §4's key format) share one PEM/DER
convention, implemented identically in `src/c/herradura_codec.h`
(C), `src/python/codec.py` (Python), `src/go/herradura/codec.go` (Go), and
`src/java/herradurakex.Codec` (Java):

- **DER subset:** `INTEGER` (tag `0x02`) and `SEQUENCE` (tag `0x30`)
  only, with short-form length encoding for lengths `< 128` and
  long-form (`0x81`–`0x84` prefix + big-endian length bytes) above that.
  `INTEGER` values follow standard DER sign-byte rules (a leading `0x00`
  is prepended when the high bit of the first content byte would
  otherwise be misread as a sign bit).
- **PEM wrapping:** standard `-----BEGIN <LABEL>-----` /
  `-----END <LABEL>-----` armor around the Base64 encoding (76-character
  lines) of the DER bytes; `<LABEL>` is the protocol- and key-type-
  specific string given in each section above and enumerated in full in
  `spec/herradura-protocol-spec.json`'s `pem_labels` field per protocol.
- **Private-key encryption:** `genpkey --passphrase` wraps the DER
  payload in a PBKDF2-HFSCX256-derived-key encryption layer before PEM
  armor (see `_encrypt_pem`/`_decrypt_pem` in `src/python/herradura_cli.py`
  for the exact format — out of scope for this document's protocol-level
  focus, since it is a key-storage convention rather than part of any of
  the four protocols themselves).

A conformance suite implementing this section can cross-check
byte-for-byte compatibility against `KAT/classical_quartet.json`
(fixed test vectors covering HKEX-GF/HSKE/HPKS/HPKE at `n = 256`,
NIST-CAVP-`.rsp`-style) and against any of the four PEM-producing CLIs
directly (`tests/cli/test_c_interop.sh`, `test_go_interop.sh` exercise
exactly this).

### 10.1 Reading a PEM file (TODO #398, #400)

The bullet above is the WRITER's format: LF line ends, 76-character base64
lines, nothing before the BEGIN line, one LF after the END line.  A READER
accepts a little more than that and refuses everything else.  These rules
apply to every PEM file every CLI reads, whatever its label and whichever
section of this document defines it.  All four readers (`pem_unwrap` in C
and Python, `PemUnwrap` in Go, `Codec.pemUnwrap` in Java) scan in the order
below, so the refusal a file gets is specified as well as the fact of one.
Whitespace means space, tab, CR or LF, and nothing else (a vertical tab, a
form feed or a non-ASCII byte is not whitespace).

1. **Before the block:** only whitespace.  If the first non-whitespace
   characters are not `-----BEGIN ` (with its space), the file is refused:
   `PEM: text before the BEGIN line` when `-----BEGIN ` appears later in
   the file, `PEM: missing BEGIN marker` when it never does.
2. **The BEGIN line:** `-----BEGIN `, then the label, then `-----`, then
   only spaces or tabs up to a CR or LF.  The label runs to the first
   `-----` on the line and is 1 to 79 characters, each printable ASCII
   (0x20 to 0x7E, so a space is allowed inside it).  Any other shape,
   including an empty or 80-character label, a control character in it, a
   missing closing `-----`, other text after it, or a file that ends on
   this line, is `PEM: malformed BEGIN line`.
3. **The END line:** the first `-----END ` after the BEGIN line.  None at
   all is `PEM: missing END marker`.  It must start a line (the character
   before it is CR or LF; an indented END line is refused) and be followed
   on the same line by `-----`; otherwise `PEM: malformed END line`.
4. **The labels match**, byte for byte; otherwise
   `PEM: END label 'E' does not match BEGIN label 'B'`, with E cut to 79
   characters and each character of it outside 0x20 to 0x7E shown as `?`
   (the END label is not screened the way the BEGIN label is, so its bytes
   are never echoed raw; TODO #403).
5. **After the block:** only whitespace to the end of the file, so a file
   holds exactly one block; anything else, including a second block, is
   `PEM: text after the END line`.  A final line ending is optional.
6. **The body**, everything between the BEGIN line's line end and the END
   line, is base64: the alphabet `A-Z a-z 0-9 + /`, with whitespace allowed
   anywhere between characters (so CRLF files, any line length, one long
   line and blank lines all read).  The reader scans it once, and the
   first of these two it meets is the refusal:
   - a character outside the alphabet, `=` and whitespace (`-`, `_`, a
     vertical tab, a non-ASCII byte) is
     `PEM body is not valid base64: invalid character`;
   - a `=` in the first or second place of a group of four, a third `=`,
     or an alphabet character after a `=` is
     `PEM body is not valid base64: misplaced padding`;
   - after the scan, if the characters (`=` included, whitespace not) do not number
     a multiple of 4, `PEM body is not valid base64: length is not a
     multiple of 4` (padding is required, never implied);
   - then, if the bits the padding leaves over are not all zero,
     `PEM body is not valid base64: non-zero bits after the last byte`, so
     one DER encoding has exactly one body.
7. **The body is not empty:** a body that decodes to no bytes (nothing, or
   only whitespace) is `PEM: empty body`.

Only then is the DER parsed, under each label's own rules.  The quoted
texts are the reasons, identical in all four CLIs; each CLI may put its own
prefix before one (the C CLI, and `pkey --decrypt` in every CLI, print
`cannot parse PEM from: PATH: ` and then the reason).  The conformance cases
are `tests/cli/test_malformed_pem_matrix.sh`: the accepted layouts (CRLF, CR
only, spaces and tabs inside and after body lines, 64-character and
single-line bodies, a blank line,
whitespace around the block, no final line ending, blanks after the BEGIN
line) each decode to the same bytes, and every refusal above is checked by
its text in all four CLIs, with the 79/80-character label boundary.
`tests/cli/test_pem_reader_diff.sh` adds volume: 60,000 generated inputs, each
read by all four readers in process, which must give identical results.

### 10.2 Reading the DER SEQUENCE (TODO #405)

Every DER-bodied PEM (a key, a ciphertext, a signature, an envelope) is one
SEQUENCE of INTEGERs.  Every CLI reads it with one walk, left to right
(`der_seq_check` in C and Python, `DerSeqCheck` in Go, `Codec.derSeqCheck`
in Java), and the first of these faults the walk meets is the refusal.  Each
text below follows `malformed PEM 'LABEL': `, where LABEL is the PEM's.

1. **The tag:** the first byte is not 0x30: `not a DER SEQUENCE`.
2. **The SEQUENCE length**, then each INTEGER's length below, is read as it
   is met:
   - its first byte, or one of the bytes that byte announces, is past the
     end (for an INTEGER, past the end of the SEQUENCE body):
     `DER length field truncated`;
   - it announces more than four length bytes:
     `DER length field longer than 4 bytes`;
   - it is not in its shortest form (long form for a length under 0x80,
     a leading 0x00 length byte, or BER's indefinite 0x80):
     `DER length not in its shortest form`.
3. **The body** is longer than what follows the length:
   `DER SEQUENCE body truncated`; shorter, with N bytes left over:
   `N bytes after the DER SEQUENCE`.
4. **Each item** in turn, numbered from 0 as field N:
   - its tag is not 0x02: `field N is not an INTEGER (tag 0xTT)`, with TT the
     tag in two lowercase hex digits;
   - its length (rule 2), then: the content runs past the body,
     `field N runs past the DER SEQUENCE`; there is none,
     `field N is an empty INTEGER`; its first bit is set with no 0x00 sign
     byte, `field N is a negative INTEGER`.

Only a SEQUENCE passing all of these is counted and its fields checked, in
the texts §10's generated tables give: the item count
(`N DER items, expected M`, TODO #367), then each field's width, encoding
and value (TODO #372, #373).  A file breaking several rules is refused for
the first in this order, and the order and texts are the same in all four
CLIs, `pkey --decrypt`'s envelope included.  The conformance test is
`tests/cli/test_der_reader_diff.sh`: 60,000 generated inputs read by all four
parsers in process, which must give identical results, refusal texts
included, and each refusal above checked by its text through the four real
CLIs.

### 10.3 Raw-body PEMs (TODO #406, #407, #408)

Eight labels carry packed bytes instead of DER: ZKP-RNL PROOF, ZKP-NL
PRIVATE KEY / PUBLIC KEY / PROOF, ZKP-NL-PP SIGNATURE and HCRED PRIVATE
KEY / PUBLIC KEY / PROOF.  A 4-byte big-endian `n` leads (then the round
count, and for an HCRED proof `W` before it), and every block after it is
sized from those.  A reader accepts exactly the encoding its writer
produces.  Besides the header bounds and the trailing-byte rule
(`malformed PEM 'LABEL': N bytes after its last field`, TODO #372), it
refuses, each with one text, the same in all four CLIs:

- a per-round length byte other than the size `n` fixes, at the length
  byte and before any truncation check:
  `malformed PEM 'LABEL': round J FIELD is L bytes, n=N needs M`, where
  FIELD is `view_p1` or `view_p2` (ZKBoo, M = 2*ceil(n/8) + 32 + n - 1) or
  `gates_p2` (ZKB++, M = ceil(max(n - 1, 1)/8));
- a ZKB++ `has_share2` other than 1 for e != 2 and 0 for e = 2:
  `malformed PEM 'LABEL': round J has_share2 is V, e=E needs W`;
- a bit above `n` in an n-bit field (ZKP-NL key A, B, y; a ZKBoo view's
  share and output; ZKB++ `out_e` and `share2`):
  `malformed PEM 'LABEL': [round J ]FIELD has bits above n=N`;
- an HCRED Z_q value (3 bytes) not below q = 65537 or Z_p value (2 bytes)
  not below p = 4096, in a key or a proof, the first in wire order:
  `malformed PEM 'LABEL': value V at byte OFF is not below Q`;
- an HCRED proof `has_aux` other than 0 or 1:
  `malformed PEM 'LABEL': round J has_aux is V, expected 0 or 1`;
- an HCRED proof `W` outside 1..256: `HCRED proof: W out of range (W)`.

`verify` compares a ZKP-NL proof's `n` with the public key's before reading
the rest: `verify: proof n mismatch with pubkey n (P vs K)`.  An HCRED
verifier fails a round whose aux block the challenge does not open, as it
fails one that lacks a needed block.  `tests/cli/test_raw_body_diff.sh` sends
seeded mutations of each artifact through the four real CLIs and fails on
any crash or any case they answer differently, and checks every refusal
above by its text.  No encoding rule reaches a ZKBoo view's gate-byte bits
or its share's bit n - 1; the verifier does (TODO #409): each commitment is
`HFSCX-256(j ‖ p ‖ view)` over the whole view, every gate byte must be
exactly `a_i | c_i << 1 | ao_i << 2`, both revealed output shares are
recomputed from their views, and the Fiat-Shamir seed is
`HFSCX-256(commitments ‖ output shares ‖ B ‖ y ‖ msg)`, with every round's
three output shares in party order and the hidden one taken as
`y ^ out_p1 ^ out_p2` -- the ZKB++ transcript's order.

## 11. Code-Based (Stern ZKID) Variants

HPKS-Stern-F and HPKE-Stern-F/-KEM (§9, `hpks-stern`/`hpke-stern`/
`hpke-stern-kem` in `spec/herradura-protocol-spec.json`) are a separate
family built on the Stern identification protocol (zero-knowledge proof
of knowledge of a bounded-weight syndrome-decoding solution) rather than
on FSCX/NL-FSCX or GF(2^n)* — this is intentional diversification: Stern
ZKID's hardness rests on syndrome decoding, a much longer-studied
code-based assumption than the suite's own Ring-LWR construction (§9.1),
giving deployments choosing between HKEX-RNL/HSKE-NL and HPKS-Stern-F/
HPKE-Stern-KEM two structurally independent quantum-resistance bets
rather than one. Their algorithm-level description (commit/challenge/
response over a random `[N, N/2]` linear code, Fiat-Shamir transform for
signing, Niederreiter framing for the KEM) is intricate enough to warrant
its own document rather than a condensed section here; see
`SecurityProofs-5.md` §11.8.3–11.9 for the full construction and
`SecurityProofs-7.md` for the accompanying Σ-protocol/ZKBoo analysis.
One step is stated here because the four CLIs once disagreed on it
(TODO #390): the Fiat-Shamir challenges of hpks-stern and the
HCRED credential signature are derived from `ch_st` by
`ch_st = nl_fscx_v1(ch_st, i)` for round `i = 0, 1, …`, where `i` is the
WHOLE round index as an n-bit integer (not its low byte), and round `i`'s
challenge is `(ch_st mod 2^32) mod 3`.

**Grinding (TODO #500, v26.0.0).** The chain does not start at
`S = stern_hash(msg ‖ commitments)` itself. With `w = 8` and `g` a 32-bit
counter, big-endian:

- `work(S, g) = HFSCX-256-DS(0x35, 0x00 ‖ S ‖ g)` and
  `seed(S, g) = HFSCX-256-DS(0x35, 0x01 ‖ S ‖ g)`, where `S` is n/8 octets;
- the signer takes the SMALLEST `g` whose `work(S, g)` has its top `w` bits
  zero, and the chain starts at `ch_st` = the high n bits of `seed(S, g)`;
- the verifier checks `work(S, g)` first and refuses the signature if its
  top `w` bits are not zero; a larger counter that also passes is accepted,
  as the check has no way to tell.

Each challenge vector a forger tries costs 2^w work hashes, so the rounds
have to supply 128 − w bits: `SDF_PRODUCTION_ROUNDS` = ⌈120 / log2(3/2)⌉ =
206 (219 before, with no grinding), and every CLI verifier's default
`--min-rounds` for hpks-stern, hpks-ring and the HCRED credential is 206.
`SecurityProofsCode/stern_grinding_model.py` checks that the counter has to
feed the challenges for grinding to add anything. The signature carries
`g` after the round count: `SEQ(n, rounds, g, commitments, challenges,
responses)`, in the `HERRADURA SIGNATURE` and `HERRADURA HCRED CREDENTIAL`
PEMs alike. One with the pre-v26 layout (5 items, no `g`) is refused by name
in every CLI. The ZKP-NL signatures (`nl-zkboo`, `nl-zkbpp`) and the HCRED
presentation proof do not grind and keep 219, and neither do the 32-bit
assembly and Arduino demos.

### 11.1 The long form: N = 2304, the 128-bit set (TODO #382)

`genpkey --algo hpks-stern --level 128` (and `hpke-stern`) makes a key at
N = 2304, k = N/2 = 1152 parity rows, error weight t = N/16 = 144: about
2^133 classical by depth-3 BJMM and 2^106 by Grover-over-Prange
(`SecurityProofsCode/stern_f_parameter_selection.py`,
`SecurityProofsCode/stern_l_sieving_isd.py`; TODO #429). Its vectors are
wider than the 256-bit BitArray, so every value is an N-bit string, N/8
octets big-endian, integer bit `i` at octet `N/8 - 1 - i/8`, bit `i mod 8`.
The protocol is the short form's (same commitments, challenge rule,
responses, weight check and ds tags); these rules apply above N = 256:

- **Hash.** `H_ds(x_0, x_1, …) = HFSCX-256-DS(0x31, ds ‖ x_0 ‖ x_1 ‖ …)`,
  all 256 bits (the short form keeps the high N bits). Commitments
  `c0 = H_1(π-seed, H·rᵀ)`, `c1 = H_2(σ(r))`, `c2 = H_3(σ(y))` are 256 bits;
  the syndrome is hashed as an N-bit string (bit `i` = row `i`, the high
  half zero).
- **Matrix.** `sk = H_6(seed)`. Row `i` (0 ≤ i < N/2) is the concatenation
  `chunk(i, 0) ‖ … ‖ chunk(i, N/256 − 1)` read as an N-bit string, where
  `chunk(i, c) = HFSCX-256(i_hi ‖ i_lo ‖ c)` — a 3-octet message — with
  `sk` as HFSCX-256's initial chaining value.
- **Permutation.** σ is the short form's Fisher–Yates generator over N
  positions with its NL-FSCX v1 PRNG keyed by the 256-bit
  `k = H_5(π-seed)`: state `k`, key `ROL(k, 32)`, eight 32-bit draws per
  state, `j = (v · (i + 1)) >> 32`.
- **Message and challenges.** The signed message is 256 bits (the whole
  HFSCX-256 pre-hash, or the input's first 32 octets). `S =
  H_0(msg ‖ c0_0 ‖ c1_0 ‖ c2_0 ‖ …)`, 32 octets; the grinding above runs over
  it, `ch_st` is all 256 bits of `seed(S, g)`, and it advances by
  `nl_fscx_v1(ch_st, i)` at 256 bits, exactly as above.
- **Demo KEM (`hpke-stern`).** `K = H_4(seed, e′)`; the payload is one
  32-octet block, `E = fscx_revolve(P, K, 64)`.  Library only since v20.0.0
  (TODO #413): the CLI's ciphertext carried e′, so anyone holding it and the
  public key decrypted it, and `enc`/`dec --algo hpke-stern` are refused.
- **Wire.** The short form's PEM layouts with `n = 2304`: keys
  `(e or syndrome, seed, n)`, each N/8 octets; a signature
  `(n, rounds, g, commitments, challenges, responses)` with 3 × 32 commitment
  octets and 2 × N/8 response octets a round (138,514 DER octets at 206
  rounds).

Random draws keep the short form's order (seed, then the error; per round
`r`, then the π-seed), and `KAT/operation_replay.json` pins keygen,
signing and ring signing at N = 2304 in all four ports.

### 11.2 HPKS-Ring: one Stern proof over the ring (TODO #415)

`sign` / `verify --algo hpks-ring` prove that the signer holds the secret of
ONE of k hpks-stern keys `(seed_i, s_i)`, without saying which. It is a single
Stern proof over the ring's block-diagonal statement. It replaced (v20.0.0) an
OR-composition of k Stern proofs that split each round's challenge across the
members mod 3; that split was unsound for Stern's three challenges, and a
ring signature could be forged with no member's key. Signatures of that
construction carry the label `HERRADURA HPKS-RING SIGNATURE`, and every CLI
names and refuses them.

- **Ring.** 1 ≤ k ≤ 1024 keys of ONE width n (32, 64, 128 or 256, or the long
  form's 512..2304 in steps of 256), t = max(2, n/16). Member i's encoding is
  `seed_i ‖ s_i` (n/8 and n/16 octets, big-endian; `s_i` is the n/2-bit
  syndrome, bit `j` = row `j`). The ring is sorted by that encoding, and a ring
  listing one member twice is refused, so a signature does not depend on the
  order the ring is given in. `H_i` is member i's parity matrix (§11 for
  n ≤ 256, §11.1 above).
- **Statement.** `H~ = diag([H_1 | s_1], …, [H_k | s_k])`. A vector is
  `z = (x_1, …, x_k ; c)`, where each `x_i` has n bits and `c` is a k-bit
  indicator. The statement is `H~ z = 0`, that is `H_i x_i ⊕ c_i s_i = 0` for
  every i, together with `z ∈ S`. Here `S` holds the vectors with exactly one
  `c_p = 1`, `wt(x_p) = t`, and every other `x_q = 0`. The member at canonical
  index j proves it with `x_j = e_j`, `c = 1 << j`. A vector is
  `x_1 ‖ … ‖ x_k ‖ c` on the wire, `c` in ⌈k/8⌉ octets with every bit at or
  above k zero.
- **Hash.** `H_tag(x) = HFSCX-256-DS(0x32, tag ‖ x)`, 256 bits at every width:
  tag 0 is the digest, 1–3 the commitments c0–c2, 4 the member-shuffle key,
  5 a block's permutation key, 6 the challenge expander.
- **Permutation.** `Π = (τ, π_1, …, π_k)` from a 32-octet `π-seed`.
  `τ = gen(H_4(π-seed), k)` and `π_i = gen(H_5(π-seed ‖ i_hi ‖ i_lo), n)`,
  where `gen(key, N)` is §11.1's Fisher–Yates generator over N positions with
  the 256-bit key. `Π(z)` puts `π_i(x_i)` at block `τ(i)` and moves c's bit i
  to bit `τ(i)`, with `π(v)[π[j]] = v[j]`. `S` is one orbit of that group: a
  shuffled witness is uniform on `S` whoever signed, and anything in `S` is a
  member's key.
- **Round.** The round draws `r` (its k blocks, then ⌈k/8⌉ indicator octets
  masked to k bits), `π-seed`, `salt1` and `salt2`, 32 octets each, in that
  order. Set `y = r ⊕ z`. The commitments are
  `c0 = H_1(π-seed ‖ H~ r)`, where `H~ r` is k syndromes of n/16 octets and
  equals `H~ y`; `c1 = H_2(salt1 ‖ Π(r))`; and `c2 = H_3(salt2 ‖ Π(y))`.
- **Transcript.** `D = H_0(0x02 ‖ n ‖ k ‖ rounds ‖ msg ‖ ring ‖ c0 ‖ c1 ‖ c2 ‖ …)`,
  with n, k and rounds as 2-octet integers, `msg` the 32-octet pre-hash (or the
  input's first 32 octets), and the ring in canonical order. Each round's
  challenge `b ∈ {0, 1, 2}` comes from the octets of
  `H_6(seed(D, g) ‖ ctr)` for ctr = 0, 1, … (4 octets), where `g` is §11's
  grinding counter over `S = D` (TODO #500): an octet of 255 is skipped, and
  any other gives `b = octet mod 3`.
- **Signature.** The signature is `D`, the 4-octet counter `g`, then per
  round the ONE unopened commitment and the opening:
  - `b = 0`: `c0 ‖ salt1 ‖ salt2 ‖ Π(r) ‖ Π(y)`, and `Π(r) ⊕ Π(y)` must lie in `S`;
  - `b = 1`: `c2 ‖ π-seed ‖ salt1 ‖ r`;
  - `b = 2`: `c1 ‖ π-seed ‖ salt2 ‖ y`.

  The verifier rebuilds the two opened commitments of every round, from
  `H~ w` and `Π(w)` for the revealed `w`, then recomputes D and compares it.
  The verifier checks `work(D, g)` before anything else. The length is fixed
  by the challenges: 36 + Σ (96 + vector or two vectors).
- **Wire.** PEM `HERRADURA HPKS-RING-V2 SIGNATURE`, `SEQ(n, k, rounds, D, g, body)`.
  D is a fixed 32 octets and `g` 4; the body is the rest, minimal DER. One
  with the pre-v26 five items is refused by name. The verifier refuses
  `rounds` below `--min-rounds` (206 by default).

Soundness: three valid openings of one commitment give `r ⊕ y ∈ S` with
`H~ (r ⊕ y) = 0`, which is a member's key, or else a hash collision. So a
forger answers at most two of the three challenges per round:
(2/3)^206 · 2^-8 < 2^-128. Anonymity: each opening is uniform whoever signed, and the
salts keep `c1` and `c2` hiding even from someone who holds every member's key
(`c0` is hidden by the unopened 256-bit `π-seed`). `KAT/operation_replay.json`
pins whole signatures at N = 256 and N = 2304 in all four ports.

**32-bit demo (assembly, Arduino; TODO #424).** The ARM Thumb-2, NASM i386
and Arduino suites run the same construction at N = 32, t = 2, k = 2 and 4
rounds, with that port's 32-bit primitives in place of the 256-bit ones:
`H_ds(w…) = HFSCX-32(0x32000000 | ds, w…)` over 32-bit words, a 32-bit
`π-seed`, salts and D, `τ = H_4(π-seed) & 1`, `π_b` from
`H_5(π-seed, b)`, the challenges from the bytes of `H_6(D, ctr)` with 255
rejected, and D over `(2, k, rounds, msg, seed_0, s_0, seed_1, s_1)` and
the commitments. Each round is the unopened commitment and 8 words, the
unused ones zero. It has no security at these parameters and is not
interoperable with the 256-bit ports; the three harnesses' `[13]` pin one
signature (D = `0x4fb8b39f`) from a fixed PRNG state, which holds the three to
one construction.

This SPEC.md's §9 NL/PQC coverage and this pointer satisfy TODO #193's
scope (HKEX-GF, HSKE, HPKS, HPKE, and the NL/PQC/Stern variants).  Since
then §11.1 (TODO #382) and §11.2 (TODO #415) have specified the long form
and HPKS-Ring at algorithm level; the short form's steps and the
Niederreiter KEM are still specified by reference to `SecurityProofs-5.md`,
and no open TODO expands them.

## 12. Security Considerations

This document describes *what* each protocol computes, not whether doing
so is safe for a given deployment — read `SecurityProofs.md` (index) and
its parts before deploying any of these protocols, and note in
particular:

- The classical quartet (§4–§7) is pedagogical only (§2). Pohlig-Hellman
  recovers a GF(2^n)* private key in about `2^36.5` group operations at
  `n = 256` — cheaper than the index-calculus attacks that also apply —
  and HSKE leaks 126 of 256 plaintext functionals independently of any of
  that (§5.1).
- HPKE-NL's PQC framing is deprecated (§9.4) — it is not quantum-
  resistant despite using NL-FSCX.
- HKEX-RNL (§9.1) has a non-zero probabilistic decryption-failure rate;
  implementers MUST reproduce the CBD/rounding/reconciliation functions
  exactly and SHOULD consult `SecurityProofsCode/hkex_rnl_failure_rate.py`
  for the measured rate at their chosen `n`.
- Nonce/counter reuse breaks HPKS (§6.2 step 1), HPKE (§7.1 step 1), and
  HSKE-NL-A1 (§9.2) — each MUST use a fresh, non-repeating value per
  operation under a given key.
- Integrity (TODO #414, #430): only `hske-duplex`, `hske-duplex3`,
  `hske-nla1 --aead`, `hske-nla3 --aead` (both ciphertext format tag 2) and
  `encfile` carry an authentication tag.  Every other `enc --algo` — `hske`,
  `hske-nla1` and `hske-nla3` without `--aead`, `hske-nla2`, `hpke`,
  `hpke-nl`, `hpke-nl3` and `hpke-stern-kem` — has NO
  integrity: `dec` of a modified ciphertext, or under the wrong key, writes
  wrong bytes and exits 0.  `hske`, `hske-nla1`, `hpke` and `hpke-stern-kem` are
  moreover predictably malleable, being linear in E: flipping bit j of E flips
  plaintext bit j (`hske-nla1`, E = P ⊕ keystream) or bits j and j ± n/4 (the
  rest: E's part of `fscx_revolve` is M^(3n/4) = M^(n/4) = I ⊕ ROL^(n/4) ⊕
  ROR^(n/4)), whatever the key.  The NL-FSCX v2/v3 modes spread a flip over
  about half the block, which is still undetected.  The machine-readable
  statement is the spec's `enc_integrity` table; every CLI prints its warning to
  stderr on `enc` and `dec` of an untagged mode.
