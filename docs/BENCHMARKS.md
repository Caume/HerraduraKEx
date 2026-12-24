# Benchmark Comparison Against Established Libraries

`tests/suite/herradura_tests.*` tests [30]-[41] measure this suite's own protocols in isolation. This
page adds a reference point against familiar, established libraries, so a reader can judge
whether the FSCX-based approach is competitive, and where — if anywhere — it actually has an
edge (multi-language parity, simplicity, PQC option breadth) relative to something they
already know.

**Read this before citing any number below:** every comparison here is apples-to-oranges.
This suite is a research/pedagogical proof-of-concept (TODO #127); the libraries it's
compared against are production-hardened, heavily audited, and — in Dilithium/Kyber's case —
NIST-standardized. Treat the *ratios* as the useful signal, not the absolute microsecond
figures, and re-run the scripts on your own hardware before drawing conclusions.

## Scripts

Reproducible comparison scripts live in `benchmarks/`:

```bash
bash bindings/ffi/build.sh                          # once, for the three libsodium scripts
./scripts/build_c.sh                                        # once, for the two liboqs scripts
python3 benchmarks/compare_hpks_ed25519.py          # HPKS vs. libsodium Ed25519
python3 benchmarks/compare_stern_f_dilithium.py     # HPKS-Stern-F vs. liboqs Dilithium3
python3 benchmarks/compare_hkex_x25519.py           # HKEX-GF vs. libsodium X25519
python3 benchmarks/compare_hske_aead.py             # HSKE vs. libsodium AES-256-GCM/ChaCha20-Poly1305
python3 benchmarks/compare_hkex_rnl_kyber.py        # HKEX-RNL vs. liboqs ML-KEM (Kyber)
```

`compare_hpks_ed25519.py`, `compare_hkex_x25519.py`, and `compare_hske_aead.py` use the FFI
bindings (`bindings/ffi/`, TODO #137) for the HerraduraKEx side and libsodium via `ctypes` (no
`libsodium-dev` headers needed — only the runtime `.so`). `compare_stern_f_dilithium.py`
drives `bin/herradura_c` (`scripts/build_c.sh`) for HPKS-Stern-F, since the FFI bindings
intentionally scope out the Stern-F protocols, and loads liboqs via `ctypes` if present.
`compare_hkex_rnl_kyber.py` compiles `benchmarks/rnl_deployed_ring_cost.c` for HKEX-RNL,
reads its wire sizes from files the C CLI writes, and loads liboqs the same way.

## HPKS vs. Ed25519 (classical DLP-based signature)

Measured on this repo's dev hardware (aarch64), N=500 operations:

| | sign (µs/op) | verify (µs/op) |
|---|---|---|
| HPKS (this suite, FFI/C) | ~4,070 | ~8,140 |
| Ed25519 (libsodium) | ~64 | ~210 |

HPKS is roughly **60x slower to sign and 40x slower to verify** than Ed25519 in this
measurement.

Caveats specific to this comparison:
- Ed25519 uses a decade-audited, hand-optimized reference implementation (`ref10`); HPKS runs
  through this suite's general-purpose `BitArray`/`GF(2^n)` arithmetic, not curve-specific
  optimized code.
- HPKS's security is classical DLP over `GF(2^256)*` — broken by Shor's algorithm, and
  classically at about 2^36.5 operations via Pohlig-Hellman per the `GF(2^n)` table in the main
  README, far below Ed25519's 128-bit target.
- Both are measured through this suite's FFI shim / libsodium's C API respectively — not a
  cross-language comparison.

## HPKS-Stern-F vs. ML-DSA-65 (code-based PQC vs. lattice-based PQC signature)

Measured end-to-end (TODO #186) against a from-source build of upstream liboqs 0.16.0
(`https://github.com/open-quantum-safe/liboqs`, plain `cmake`/`make` build, no extra options)
on this repo's dev hardware (aarch64), N=30 operations, averaged over 5 runs of
`benchmarks/compare_stern_f_dilithium.py`:

| | sign (ms/op) | verify (ms/op) |
|---|---|---|
| HPKS-Stern-F (this suite, CLI/C, demo params) | ~39 | ~29 |
| ML-DSA-65 (liboqs) | ~0.8 | ~0.2 |

HPKS-Stern-F is roughly **50x slower to sign and 130x slower to verify** than ML-DSA-65 in
this measurement — noisier than the sign ratio because ML-DSA-65 verify is sub-millisecond,
so per-call timing jitter dominates at N=30.

Note on naming: liboqs registers this algorithm as `ML-DSA-65`, its final NIST FIPS 204
identifier, not the pre-standardization `Dilithium3` name this page and the script originally
used — `compare_stern_f_dilithium.py` tries both, preferring `ML-DSA-65`. Older liboqs builds
that predate the FIPS 204 rename may still only register `Dilithium3`; either way it's the
same NIST security category 3 (~128-bit) parameter set.

Caveats specific to this comparison:
- HPKS-Stern-F's demo parameters (`N=256, t=16, 32 rounds`) give only ~24-38 bits of security
  per the CLI's own runtime warning; the code documents `N>=2240` for ~128-bit security (TODO #382, #429),
  which would be substantially slower again. ML-DSA-65 targets NIST category 3 (~128-bit)
  out of the box.
- HPKS-Stern-F is measured through CLI process spawns (PEM encode/decode, file I/O per
  operation), not a direct library call — this adds fixed overhead a library-call benchmark
  wouldn't pay. A tighter comparison would extend `bindings/ffi/` to cover Stern-F and
  benchmark through that instead (out of scope for TODO #138/#186; see TODO #137's stated
  scope).

## HKEX-GF vs. X25519 (classical DLP-based key exchange)

Measured on this repo's dev hardware (aarch64), N=500 operations, averaged over 3 runs of
`benchmarks/compare_hkex_x25519.py`:

| | keygen (µs/op) | agree (µs/op) |
|---|---|---|
| HKEX-GF (this suite, FFI/C) | ~4,090 | ~8,180 |
| X25519 (libsodium) | ~75 | ~365 |

HKEX-GF is roughly **55x slower to generate a keypair and 22x slower to agree on a shared
secret** than X25519 in this measurement.

Caveats specific to this comparison:
- X25519 uses a decade-audited, hand-optimized reference implementation; HKEX-GF runs through
  this suite's general-purpose `BitArray`/`GF(2^n)` arithmetic and `gf_pow` (square-and-
  multiply), not curve-specific optimized code — the same gap noted for HPKS vs. Ed25519 above,
  since both share the same `GF(2^256)*` exponentiation machinery.
- HKEX-GF's security is classical DLP over `GF(2^256)*` — broken by Shor's algorithm, and
  classically at about 2^36.5 operations via Pohlig-Hellman per the `GF(2^n)` table in the main
  README, far below X25519's 128-bit target.
- Both are measured through this suite's FFI shim / libsodium's C API respectively — not a
  cross-language comparison.

## HSKE vs. AES-256-GCM / ChaCha20-Poly1305 (symmetric encryption)

Measured on this repo's dev hardware (aarch64, no AES-NI — AES-256-GCM is skipped when
libsodium reports it unavailable on the host CPU; see the script's runtime check), N=2000
operations on a 32-byte payload (HSKE's fixed block size), averaged over 3 runs of
`benchmarks/compare_hske_aead.py`:

| | encrypt (µs/op) | decrypt (µs/op) |
|---|---|---|
| HSKE (this suite, FFI/C) | ~8.0 | ~19.7 |
| ChaCha20-Poly1305 (libsodium) | ~5.8 | ~5.95 |

HSKE is roughly **1.4x slower to encrypt and 3.3x slower to decrypt** than ChaCha20-Poly1305 in
this measurement — closer than the DLP-based comparisons above, since FSCX_REVOLVE is a cheap
XOR/rotate transform rather than modular exponentiation.

Caveats specific to this comparison:
- This is not an apples-to-apples security comparison: AES-256-GCM and ChaCha20-Poly1305 are
  AEAD ciphers with built-in integrity/authentication over associated data; HSKE provides
  confidentiality only, with no tag or associated-data support. The numbers above are a raw
  throughput reference point for the underlying transform, not a like-for-like protocol
  comparison.
- HSKE operates on a single fixed 32-byte block per call (this suite's `KEYBYTES`); the AEAD
  ciphers are benchmarked on the same 32-byte payload for a like-for-like per-call figure, but
  real-world AEAD usage typically amortizes setup cost over much larger messages, which this
  micro-benchmark does not capture.
- AES-256-GCM's relative speed depends heavily on AES-NI (or ARM Crypto Extensions) hardware
  support; on a CPU without it, libsodium reports the primitive unavailable and the script
  skips it rather than falling back to a slow software path — re-run on AES-NI-capable
  hardware to get that comparison point.

## HKEX-RNL vs. ML-KEM (lattice-based PQC key exchange vs. KEM)

Measured (TODO #446) with `benchmarks/compare_hkex_rnl_kyber.py` against a from-source
build of liboqs 0.17.0 (shared library, `OQS_USE_OPENSSL=OFF`, minimal build of ML-KEM
and ML-DSA-65), on this repo's dev hardware (aarch64, gcc 15.2), three runs. Times are
ms per operation; HKEX-RNL is the deployed ring, n = 1024, timed by
`benchmarks/rnl_deployed_ring_cost.c` (herradura.h's own `rnl_keygen` / `rnl_agree`).

| | keygen | encaps | decaps | whole exchange | initiator sends | responder sends |
|---|---|---|---|---|---|---|
| HKEX-RNL n=1024 (this suite, C) | ~0.15 | ~0.24 | ~0.12 | ~0.51 | 6176 B | 2208 B |
| ML-KEM-512 (liboqs, category 1) | ~0.019 | ~0.022 | ~0.026 | ~0.067 | 800 B | 768 B |
| ML-KEM-768 (liboqs, category 3) | ~0.031 | ~0.034 | ~0.040 | ~0.104 | 1184 B | 1088 B |
| ML-KEM-1024 (liboqs, category 5) | ~0.046 | ~0.050 | ~0.058 | ~0.154 | 1568 B | 1568 B |

A whole HKEX-RNL exchange takes roughly **7.5x ML-KEM-512's time, 4.9x ML-KEM-768's and
3.3x ML-KEM-1024's**, and sends **5.3x, 3.7x and 2.7x the bytes** respectively. Bit-packed,
HKEX-RNL's messages would be 3744 B and 1696 B, which still exceeds ML-KEM-1024's.

How the rows are matched, since HKEX-RNL is a two-round exchange and not a KEM:
- "keygen" is the initiator's `m_blind` derivation plus key generation;
- "encaps" is the responder's key generation plus reconciliation with the hint;
- "decaps" is the initiator's reconciliation using the hint;
- "whole exchange" is the C program's measured full handshake.

The HKEX-RNL byte counts are read from the DER fields of files the C CLI writes:
- the initiator's public key carries C (2 bytes a coefficient), `m_blind` (4 bytes a
  coefficient) and a 32-byte nonce;
- the responder sends C_B, the 128-byte hint and its nonce. Its RESPONSE PEM also stores
  its own session key and two lengths, which stay local and are not counted.

Most of the byte gap is `m_blind`, which the initiator sends in full. ML-KEM sends a
32-byte seed for its public matrix instead.

Caveats specific to this comparison:
- HKEX-RNL's figures exclude its contributory KDF; ML-KEM's encaps and decaps include
  their hashing.
- The security targets differ. HKEX-RNL claims ~206 classical / ~187 quantum Core-SVP bits
  at n = 1024 (`SECURITY.md`), a figure computed in this repo and not externally reviewed.
  ML-KEM-512/768/1024 are NIST categories 1/3/5.
- HKEX-RNL is herradura.h's portable C at `gcc -O2`, while liboqs's ML-KEM may use
  hand-written vector code for this CPU. ML-KEM is timed through `ctypes`, which adds about
  a microsecond per call.

The script runs in CI without liboqs: it then prints the HKEX-RNL half with a NOTE and
exits 0. It exits non-zero if HKEX-RNL's control handshakes disagree, if ML-KEM's
encaps/decaps disagree, or if ML-KEM accepts a tampered ciphertext.

To install liboqs without root, build it as a shared library into `~/.local` and point
the loader at it:

```bash
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git ~/src/liboqs
cmake -S ~/src/liboqs -B ~/src/liboqs/build -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=OFF \
  -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=$HOME/.local \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_65"
cmake --build ~/src/liboqs/build -j"$(nproc)" && cmake --install ~/src/liboqs/build
export LD_LIBRARY_PATH=$HOME/.local/lib
```
