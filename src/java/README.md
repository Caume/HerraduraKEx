# herradurakex — Java bindings (TODO #192, #197-#203)

A complete pure-Java port of the HerraduraKEx protocol suite — the
classical (v1.4.0) quartet (HKEX-GF, HSKE, HPKS, HPKE), the NL/PQC
(v1.5.0) quartet (HKEX-RNL, HSKE-NL-A1/A2, HPKS-NL, HPKE-NL),
HPKS-Stern-F/HPKE-Stern-F/HPKE-Stern-KEM (demo and the real QC-MDPC/BGF
KEM), OPRF, the stateful hash-based signatures HPKS-WOTS-F/HPKS-XMSS-F,
HCRED (the hybrid Ring-LWR + Stern-F credential), and aPAKE — at n=256
bits (n=32 for aPAKE's ZKBoo gadget, see `ZkpNl.java` below), for
JVM-based integrations. Values are represented as `java.math.BigInteger`
(always non-negative), mirroring `"Herradura cryptographic suite.py"`'s
`BitArray`/`fscx`/`gf_*`/`nl_fscx_*`/`_rnl_*` functions rather than
`herradura.h`'s constant-time C implementation: `BigInteger` gives no
constant-time guarantee regardless of how the bit tricks are written, so
there's nothing to gain from porting the C branchless code, and the
Python source is the more readable reference.

TODO #196, the umbrella that tracked porting this full surface, is now
closed — #197-#203 below were its child items. hybrid-rnl-stern,
ZKP-NL/ZKP-RNL's standalone signature scheme, HCRED's KKW transcript
variant, and the Stern-Ring OR-composition signature remain out of
scope for this binding.

## Files

- `herradurakex/Herradura.java` — the port: `fscx`/`fscxRevolve`,
  `gfMul`/`gfPow`, and the guarded protocol API (`hkexGfAgree`,
  `hpksSign`/`hpksVerify`, `hpkeEncrypt`/`hpkeDecrypt` — all reject a
  degenerate GF(2^n)\* public element per TODO #144/#131, mirroring the
  Python suite's `gf_pub_is_valid` guard).
- `herradurakex/KatVerify.java` — recomputes every vector in
  `KAT/classical_quartet.json` (TODO #190) using this package and
  confirms byte-identical results — cross-language proof of correctness
  independent of both the Python reference and the Go verifier
  (`KAT/verify_kat.go`).
- `herradurakex/SelfTest.java` — end-to-end round-trip smoke test with
  fresh random keys each run (HKEX-GF agreement, HSKE round-trip, HPKS
  sign/verify + tamper rejection, HPKE round-trip).  Carries Java's
  numbered checks `[1]`–`[35]`.
- `herradurakex/Bench.java` (TODO #333) — **this port's benchmark layer,
  and its only timing code.**  Before v9.5.23 a grep across the whole
  port for `bench`, `throughput`, `ops/sec` or `nanoTime` returned zero
  matches, in a port that ships the deployed QC-MDPC KEM and whose CI job
  is as REQUIRED as C's, Go's and Python's — so `[54]`'s cost figures
  existed in three ports of four and `tools/check_rate_format.py` held
  three rate formatters in a four-port repo.
  Carries `[36] qcmdpc_kem_throughput`: keygen, encapsulation and BOTH
  decapsulation paths, separately labelled because they cost different
  amounts (the GJS channel TODO #330 registered in dudect Batch 10), so
  an averaged figure would be unusable.
  It is a SEPARATE entry point from `SelfTest` and `Demo` because the
  three have different exit conditions — `SelfTest` asserts, `Demo` walks
  through, and a benchmark publishes a host-specific rate nothing asserts
  on (TODO #292) — and because it is the only one of the three that takes
  `-r`/`-t`.  Three things to know before extending it.  (a) `[36]`
  carries a CONTROL that DOES gate the exit status, which is how a cost
  figure earns a place in a required job: `decap(encap(pk))` must
  reproduce the key and a uniform syndrome must give a different one, so
  TODO #235's implicit-rejection path is reached rather than assumed.
  The decoder's outcome on the uniform syndrome is REPORTED and never
  asserted (about 2^-11193).  (b) The batch is DERIVED from one timed
  WARM probe call, never a constant — TODO #327's defect was a batch
  floor no time cap could reduce, and C's eight hand-picked constants are
  the form deliberately not copied here.  (c) The WARMUP COUNT IS PRINTED
  beside every rate, because the first decapsulation on an aarch64 SBC
  costs 110.79 ms against a warm 19.3 (5.7x) and the first keygen 30.95
  against 14.0: a figure whose warmup is unstated is not a figure.
  Adding a row is one method; adding a second rate formatter is a
  `check_rate_format.py` failure by design.
- `herradurakex/Codec.java` (TODO #197) — PEM/DER codec for the classical
  quartet's wire format: Base64 (76-char lines), PEM wrap/unwrap, and a
  minimal DER (INTEGER 0x02 / SEQUENCE 0x30) subset, byte-for-byte
  compatible with `HerraduraCli/codec.py` / `herradura_codec.h` /
  `herradura/codec.go` (including the long-form length encoding,
  0x81-0x84, TODO #190). Provides encode/decode helpers for classical
  private/public keys, HPKE ciphertexts, HPKS signatures, HSKE session
  keys, and digests.
- `herradurakex/CodecTest.java` — round-trip test for `Codec` (also
  doubles as a CLI-ish `decode-priv`/`decode-pub`/`encode-priv` tool used
  by `CliTest/test_java_codec.sh` for cross-language checks).
- `herradurakex/Hfscx256.java` (TODO #198) — NL-FSCX v1 and the
  HFSCX-256-DM hash built on it, plus the HSKE-NL-A1 `.hkx` file
  container, originally ported only far enough to give `HerraduraCli`'s
  `dgst` and `encfile`/`decfile` subcommands wire-format parity with the
  other three CLIs; `HerraduraNl` (TODO #199) reuses `nlFscxV1`/
  `nlFscxRevolveV1` from here rather than duplicating them.
- `herradurakex/HerraduraNl.java` (TODO #199) — the NL/PQC quartet: NL-FSCX
  v2 (`nlFscxV2`/`nlFscxV2Inv`/`nlFscxRevolveV2`/`nlFscxRevolveV2Inv`,
  bijective in A with an exact `M^{-1}`-based inverse), the Ring-LWR ring
  arithmetic underlying HKEX-RNL (negacyclic NTT over Z_65537 —
  `rnlPolyMul`/`rnlRound`/`rnlLift`/`rnlKeygen`/`rnlAgree`/`rnlHint`, at
  RNLQ=65537, RNLP=4096, RNLPP=4, RNLB=1), and the four protocol-level
  entry points (`hkexRnlDeriveC`/`rnlContributoryKdf` for HKEX-RNL,
  `hskeNlA1Encrypt`/`Decrypt` for counter-mode, `hskeNlA2Encrypt`/`Decrypt`
  for revolve-mode, `hpksNlSign`/`Verify`, `hpkeNlEncrypt`/`Decrypt`).
- `herradurakex/Stern.java` (TODO #200) — HPKS-Stern-F/HPKE-Stern-F (Stern's
  identification protocol Fiat-Shamir-compiled into a signature, plus its
  demo Niederreiter KEM sharing the same keypair — `sternFKeygen`,
  `hpksSternFSign`/`Verify`, `hpkeSternFEncapWithE`/`Decap`) and the real
  QC-MDPC/BGF Niederreiter KEM (`qcmdpcKeygen`/`Encap`/`DecapBgf`, at the
  shipped BIKE-128 parameters r=12323/d=71/t=134 since TODO #276 — they
  replaced a toy r=523/d=15/t=18 set), fixed at
  n=256. Reuses `Hfscx256`'s NL-FSCX v1 for every hash/PRF/PRNG in both
  constructions.
- `herradurakex/Oprf.java` (TODO #201) — the 2HashDH Oblivious PRF over
  GF(2^256)* (`keygen`/`blind`/`eval`/`unblind`/`direct`), reusing
  `Herradura`'s `gfPow`.
- `herradurakex/Wots.java` (TODO #201) — HPKS-WOTS-F, the suite's own
  Winternitz one-time-signature construction (a single deterministic
  NL-FSCX-v1 hash chain — not RFC 8391 WOTS+'s ADRS/bitmask-randomized
  variant), at the shipped w=16/L=67 parameters. Stateless; callers must
  never sign twice with the same (masterSeed, leafIdx).
- `herradurakex/Xmss.java` (TODO #201) — HPKS-XMSS-F: an RFC-6962-style
  Merkle accumulator over `Wots` leaves (`keygen`/`sign`/`verify`).
  Stateless — `leafIdx` is an explicit parameter; see `HerraduraCli`'s
  `.idx` sidecar-file convention below for the stateful part.
- `herradurakex/Hcred.java` (TODO #202) — HCRED, the hybrid Ring-LWR +
  Stern-F credential: a single unified ZKBoo-(2,3) MPCitH circuit
  proving both the Ring-LWR rounding relation and the Stern-F
  code-syndrome relation for the same witness in one proof
  (`userKeygen`/`syndrome`/`prove`/`verify`), plus issuer credential
  issuance/verification (`issue`/`credVerify`, a thin wrapper over
  `Stern`'s HPKS-Stern-F signature). Fixed at n=256, reusing `Stern`'s
  existing 256-bit-only parity-check-matrix PRF. The KKW
  preprocessing-model transcript variant is out of scope.
- `herradurakex/ZkpNl.java` (TODO #203) — the ZKBoo (3-party
  MPC-in-the-head) Sigma protocol proving knowledge of `A` such that
  `nl_fscx_v1(A, B) = y` (`prove`/`verify`). Unlike every other class
  here (fixed at n=256), this one is genuinely parameterized by
  bit-width — its only consumer, `Hpake`, needs it at n=32.
- `herradurakex/Hpake.java` (TODO #203) — aPAKE, augmented PAKE over
  HKEX-RNL + `Oprf` + `ZkpNl` (`register`/`loginDemo`). The server's
  password record stores the OPRF output rather than a plain hash,
  closing offline dictionary attacks against a leaked database.
  `loginDemo` runs both client and server sides in one call (a demo,
  not a real 2-party network protocol, matching the Python reference).
  Research-grade: no formal UC/SIM-BMP proof.
- `herradurakex/HerraduraCli.java` (TODO #198-#203) — a CLI mirroring
  `HerraduraCli/herradura.py`/`herradura_cli.c`/`herradura_cli.go`'s
  subcommand interface (`genpkey`, `pkey`, `kex`, `enc`, `dec`, `sign`,
  `verify`, `dgst`, `encfile`, `decfile`, `oprf-blind`, `oprf-eval`,
  `oprf-unblind`, `cred-issue`, `cred-prove`, `cred-verify`,
  `pake-register`, `pake-demo`) for the classical quartet (`--algo
  hkex-gf`/`hpks`/`hpke`, plus `hske` for symmetric enc/dec), the NL/PQC
  quartet (`--algo hkex-rnl`/`hske-nla1`/`hske-nla2`/`hpks-nl`/
  `hpke-nl`), the Stern-F family (`--algo hpks-stern`/`hpke-stern-kem`, and
  `hpke-stern` keys, whose enc/dec TODO #413 removed), OPRF/HPKS-WOTS-F/HPKS-XMSS-F (`--algo oprf`/
  `hpks-wots`/`hpks-xmss`), HCRED (`--algo hcred`), and aPAKE. `kex
  --algo hkex-rnl` is two-round, matching the other CLIs' convention:
  Bob responds first (NO `--our`, and one is refused -- his RNL private key
  is sampled for the handshake, TODO #456; `--their` Alice's pub key)
  with an RNL RESPONSE PEM; Alice then completes (`--our` her priv key,
  `--their` Bob's RNL RESPONSE PEM) into a plain SESSION KEY PEM.
  `genpkey --algo hpks-wots`/`hpks-xmss` additionally write a
  `<keyfile>.idx` sidecar file next to the private-key PEM — XMSS's
  authoritative next-unused-leaf-index counter (hard-fails once
  exhausted) or WOTS's used/unused flag (refuses a second sign) —
  exactly mirroring the Python CLI's state-file convention.  The key
  must be a file (no `--out -` / `--key -`), and a missing or damaged
  `.idx` is refused (TODO #419, #420).
  `pake-register` requires `--password` explicitly (no interactive
  `getpass` prompt fallback, unlike the Python CLI). PEM/DER output is
  byte-for-byte identical to the other three CLIs.
- `build.sh` — compiles the package with `javac`.

## Build and run

```bash
bash bindings/java/build.sh

java -cp bindings/java herradurakex.KatVerify KAT/classical_quartet.json
java -cp bindings/java herradurakex.SelfTest
java -cp bindings/java herradurakex.CodecTest

# Benchmarks (TODO #333) — [36], the deployed QC-MDPC KEM, with a control
java -cp bindings/java herradurakex.Bench
java -cp bindings/java herradurakex.Bench -t 0.25     # CI's reduced cap
java -cp bindings/java herradurakex.Bench -r 2        # cap timed ops per row
HTEST_TIME=2.0 java -cp bindings/java herradurakex.Bench   # env equivalent

# CLI (TODO #198)
java -cp bindings/java herradurakex.HerraduraCli genpkey --algo hkex-gf --out alice.pem
java -cp bindings/java herradurakex.HerraduraCli pkey --in alice.pem --pubout --out alice_pub.pem
```

`Bench` is run by its own `native-java` CI step at `-t 0.25`, not by any
`CliTest/` script: it asserts `[36]`'s control and nothing else, and the
rates it prints are host-specific by nature.

These are also run by `CliTest/test_java_bindings.sh` /
`CliTest/test_java_codec.sh` / `CliTest/test_java_keygen.sh` /
`CliTest/test_java_interop.sh` / `CliTest/test_java_nl_interop.sh` /
`CliTest/test_java_stern_interop.sh` / `CliTest/test_java_oprf_wots_interop.sh` /
`CliTest/test_java_hcred_interop.sh` / `CliTest/test_java_pake_interop.sh`
(the last seven cross-check the CLI against the Python CLI in both
directions — `test_java_nl_interop.sh` covers the NL/PQC quartet, TODO
#199; `test_java_stern_interop.sh` covers HPKS-Stern-F/HPKE-Stern-F/
HPKE-Stern-KEM, TODO #200, and is DFR-retry-aware for the real BGF
decoder; `test_java_oprf_wots_interop.sh` covers OPRF/HPKS-WOTS-F/
HPKS-XMSS-F, TODO #201, and cross-checks the OPRF result numerically
against Python's `oprf_direct`; `test_java_hcred_interop.sh` covers
HCRED, TODO #202, cross-verifying full user/issuer/proof generation in
both directions at `--rounds 8` for CI speed; `test_java_pake_interop.sh`
covers aPAKE, TODO #203, cross-checking wire-format compatibility of
`pake-register` records both directions plus each CLI's own `pake-demo`
correctness — there is no cross-language `pake-login` flow upstream to
test beyond that).

## Usage sketch

```java
import herradurakex.Herradura;
import java.math.BigInteger;
import java.security.SecureRandom;

SecureRandom rng = new SecureRandom();

// HKEX-GF
BigInteger alicePriv = new BigInteger(Herradura.N, rng).and(Herradura.MASK);
BigInteger alicePub  = Herradura.hkexGfPubkey(alicePriv);
// ... exchange pubs with Bob, then:
BigInteger shared = Herradura.hkexGfAgree(alicePriv, bobPub);

// HPKS
Herradura.Signature sig = Herradura.hpksSign(msg, alicePriv, rng);
boolean ok = Herradura.hpksVerify(msg, alicePub, sig.r, sig.s);
```

## Interop with the other language implementations

`Herradura` values are big-endian 256-bit unsigned integers, same as the
suite's `BitArray` and `herradura.h`'s `KEYBYTES`-byte arrays. To
exchange values with the Python/C/Go/PEM-based CLI:

```java
byte[] bytes = value.toByteArray(); // may have a leading 0x00 sign byte or be short — normalize to 32 bytes
```

`herradurakex.Codec` implements PEM/DER key, ciphertext, signature, and
proof/credential read/write for the whole ported surface, so JVM
consumers can exchange files directly with the Python/C/Go CLIs
(`CliTest/test_java_codec.sh` cross-checks the classical quartet in both
directions). `herradurakex.HerraduraCli` is a full CLI on top of that —
the interop test scripts listed above cross-check it against the Python
CLI in both directions for every subcommand, including HKEX-RNL's
two-round handshake and HCRED's issuer-credential flow (Java responding
to a Python initiator, and vice versa).
