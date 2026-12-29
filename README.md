# Herradura Cryptographic Suite (v25.4.1)

[![CI](https://github.com/Caume/HerraduraKEx/actions/workflows/ci.yml/badge.svg)](https://github.com/Caume/HerraduraKEx/actions/workflows/ci.yml)

The Herradura Cryptographic Suite implements cryptographic protocols built on the FSCX (Full Surroundings Cyclic XOR) primitive, Diffie-Hellman key exchange over GF(2^n)*, and a post-quantum Ring-LWR key exchange. In short: it gives two parties a way to agree on a shared secret over an insecure channel, then use that secret to encrypt, sign, and verify messages — with both classical (pre-quantum) and post-quantum variants of each — implemented from scratch across six languages so the same protocols can be read, taught, and cross-checked in whichever one is most familiar.

**New to cryptography, or just to this repo?** Start with [`docs/CRYPTOGRAPHY_BASICS.md`](docs/CRYPTOGRAPHY_BASICS.md) (no prior background assumed), then [`docs/INTRODUCTION.md`](docs/INTRODUCTION.md) (plain-language walkthrough of every concept below), then [`docs/TUTORIAL.md`](docs/TUTORIAL.md) (copy-pasteable API recipes per language). The rest of this file is a compact technical reference, not a tutorial.

External tools and agents integrating HerraduraKEx as a dependency should start with [`llms.txt`](llms.txt) — a condensed, token-efficient API reference (function signatures, CLI subcommands, protocol identifiers) with pointers to the detailed docs.

---

# FSCX — The Core Primitive

FSCX is the mixing operation every protocol in this suite is built from: it takes two equal-size bitstrings and combines them by XOR-ing each with rotated copies of both, so that changing a single input bit flips bits throughout the output. Formally:

Let $A$, $B$, $C$ be bitstrings of size $P$, where $A_i$ is the $i$-th bit (from left to right), and $i \in \{0,\ldots,P-1\}$. Let $\oplus$ denote bitwise XOR and let $\circlearrowleft$, $\circlearrowright$ denote 1-bit cyclic left and right rotations respectively.

$$\text{FSCX}(A, B) = A \oplus B \oplus \circlearrowleft A \oplus \circlearrowleft B \oplus \circlearrowright A \oplus \circlearrowright B$$

Equivalently, defining the linear operator $M = I \oplus \text{ROL} \oplus \text{ROR}$:

$$\text{FSCX}(A, B) = M \cdot (A \oplus B)$$

**FSCX_REVOLVE(A, B, n)** iterates FSCX $n$ times with $B$ held constant:

$$\text{FSCX-REVOLVE}(A, B, n) = \text{FSCX}^{\circ n}(A, B)$$

For bitstrings of size $P = 2^k$, the orbit period is always $P$ or $P/2$, so $\text{FSCX-REVOLVE}(A, B, P) = A$ for all $A$, $B$.

---

# HKEX-GF — Key Exchange over GF(2^n)*

HKEX-GF is a standard Diffie-Hellman key exchange over the multiplicative group $\mathbb{GF}(2^n)^{\ast}$.

1. **Setup.** Both parties agree on an irreducible polynomial $p(x)$ of degree $n$ and a generator $g = 3$.
2. **Key generation.** Alice draws a private scalar $a$; Bob draws $b$.
3. **Public values.** Alice publishes $C = g^a$; Bob publishes $C_2 = g^b$ (all arithmetic in $\mathbb{GF}(2^n)$).
4. **Shared secret.** Alice computes $\mathit{sk} = C_2^a = g^{ab}$; Bob computes $\mathit{sk} = C^b = g^{ba}$. By commutativity of field multiplication, $g^{ab} = g^{ba}$.

```mermaid
sequenceDiagram
    participant Alice
    participant Bob
    Note over Alice,Bob: agree on p(x), g = 3
    Alice->>Alice: pick private a
    Bob->>Bob: pick private b
    Alice->>Bob: C = g^a
    Bob->>Alice: C2 = g^b
    Alice->>Alice: sk = C2^a = g^(ab)
    Bob->>Bob: sk = C^b = g^(ba)
    Note over Alice,Bob: both now hold the same sk
```

An eavesdropper who sees $C$ and $C_2$ still can't compute $a$, $b$, or $\mathit{sk}$ without solving the discrete log problem in $\mathbb{GF}(2^n)^{\ast}$ — see [`docs/CRYPTOGRAPHY_BASICS.md`](docs/CRYPTOGRAPHY_BASICS.md) for why that's believed hard.

| $n$ | Primitive polynomial | Classical security |
|-----|---------------------|-------------------|
| 32  | $x^{32}+x^{22}+x^2+x+1$ (`0x00400007`) | demo only — $2^{8.5}$ |
| 64  | $x^{64}+x^4+x^3+x+1$ (`0x1B`) | $2^{11.8}$ |
| 128 | $x^{128}+x^7+x^2+x+1$ (`0x87`) | $2^{23.3}$ |
| 256 | $x^{256}+x^{10}+x^5+x^2+1$ (`0x425`) | $2^{36.5}$ — days of single-core work; deprecated by NIST/ENISA at this bit width |

The binding attack is Pohlig–Hellman, not the function field sieve: the order of
$\mathbb{GF}(2^n)^{\ast}$ is $2^n - 1$, whose largest prime factor is only 73 bits at $n = 256$, so
a discrete log costs the square root of *that* rather than of the field. The sub-exponential FFS
$L[1/3]$ figure often quoted for these sizes (~80–90 bits at $n = 256$) is therefore not the
practical bound — see SecurityProofs-3.md §9.2.4. Every protocol in the HKEX-GF family is
demo-only for this reason; the post-quantum families below do not share the weakness.

---

# Herradura Cryptographic Suite

The suite builds protocols on top of HKEX-GF, FSCX_REVOLVE, and the v1.5.0 NL-FSCX extensions. There are three families, each giving the same basic toolkit — key exchange, symmetric encryption, signature, public-key encryption — under a different hardness assumption:

**Classical (v1.4.0)** — the baseline quartet, secure against classical (non-quantum) attackers, all built directly on HKEX-GF and FSCX_REVOLVE above:

1. **HKEX-GF** — key exchange (DH over $\mathbb{GF}(2^n)^{\ast}$, as above)
2. **HSKE** — symmetric encryption: $E = \text{FSCX-REVOLVE}(P, \mathit{key}, i)$; decrypt with $D = \text{FSCX-REVOLVE}(E, \mathit{key}, r)$; **HSKE-OTP** (`hske-otp`, demo-only) is the same cipher at the odd split $(i, r) = (65, 191)$, which removes HSKE's 126-functional ciphertext-only leak and gives a one-time pad's guarantee for a key used once (`SPEC.md` §5.2)
3. **HPKS** — Schnorr-style public key signature: $R = g^k$; $e = \text{FSCX-REVOLVE}(R, P, i)$; $s = (k - a \cdot e) \bmod (2^n - 1)$; verify $g^s \cdot C^e = R$
4. **HPKE** — El Gamal public key encryption: $R = g^r$; $\text{enc-key} = C^r$; $E = \text{FSCX-REVOLVE}(P, \text{enc-key}, i)$; Alice decrypts with $\text{dec-key} = R^a$

**Post-quantum / NL-hardened (v1.5.0)** — same four roles, but swap the classical building blocks for the non-linear FSCX variants (NL-FSCX) and a Ring-LWR key exchange, whose hardness is conjectured to survive a quantum attacker (see [`docs/CRYPTOGRAPHY_BASICS.md`](docs/CRYPTOGRAPHY_BASICS.md) §5.1, "Why quantum-resistant matters"):

5. **HSKE-NL-A1** — counter-mode with NL-FSCX v1: $\mathit{ks} = \text{NL-FSCX-revolve-v1}(K, K \oplus \mathit{ctr}, i)$; $E = P \oplus \mathit{ks}$
6. **HSKE-NL-A2** — revolve-mode with NL-FSCX v2: $E = \text{NL-FSCX-revolve-v2}(P, K, r)$; $D = \text{NL-FSCX-revolve-v2-inv}(E, K, r)$; **HSKE-NL-A3** (`hske-nla3`) is the same mode over NL-FSCX v3, the χ-hardened round, and is the variant to prefer — with `--aead` for integrity (`SECURITY.md`)
7. **HKEX-RNL** — Ring-LWR key exchange (conjectured quantum-resistant; ring dimension $n=1024$ since v2.7.19 — older $n=256$ keys are insecure, see `MIGRATING.md`): shared $m_\text{blind}$ in $\mathcal R_q = (\mathbb{Z}/q\mathbb{Z})[x]/(x^n+1)$; parties derive $C = \lfloor m_\text{blind} \cdot s \rceil_p$; agreement $K = \lfloor s \cdot \text{lift}(C_2) \rceil_{p'}$. The same ring also carries **HPKE-RNL-KEM** (`hpke-rnl-kem`, research status): a Saber-style LWR KEM with a Fujisaki–Okamoto transform and implicit rejection, rounding to p = 1024 instead of 4096, with a 1312-byte public key and a 1376-byte ciphertext (`SPEC.md` §9.5, `SecurityProofs-10.md` §11.99)
8. **HPKS-NL** — NL-hardened Schnorr: $e = \text{NL-FSCX-revolve-v1}(R, P, i)$
9. **HPKE-NL** — NL-hardened El Gamal: $E = \text{NL-FSCX-revolve-v2}(P, \text{enc-key}, i)$; $D = \text{NL-FSCX-revolve-v2-inv}(E, \text{dec-key}, i)$

**Code-based PQC (v1.5.18)** — the signature and KEM here rest on a different post-quantum hardness assumption, syndrome decoding (SD), via the Stern zero-knowledge identification protocol made non-interactive (Fiat-Shamir):

10. **HPKS-Stern-F** — Fiat-Shamir Stern ZKP signature. Security reduces to EUF-CMA ≤ SD($n$, $t$) + NL-FSCX v1 PRF — i.e. forging a signature ("EUF-CMA", existential unforgeability under chosen-message attack) would require either breaking syndrome decoding or the NL-FSCX v1 pseudorandom function ("PRF", an output indistinguishable from random without the key). Protocol: commit $(c_0, c_1, c_2)$; challenge $b \in \{0,1,2\}$ via NL-FSCX hash; response reveals permuted $r$, $y = e \oplus r$, or permutation $\pi$. Parameters (C/Go/Python): $N = n = 256$, $t = 16$, rounds $= 32$ (demo default; production needs 219, see the caveats section below — `herradura.h` emits a build warning at any count below `SDF_PRODUCTION_ROUNDS`; benchmarks use 4–8 rounds for throughput measurement). Assembly/Arduino: $N = 32$, $t = 2$, rounds $= 4$.
11. **HPKE-Stern-F** — Niederreiter KEM: $\mathit{ct} = H \cdot e'^T$; $K = \text{hash}(\mathit{seed}, e')$. The CLI's `hpke-stern` tag no longer encrypts (its ciphertext carried $e'$, so anyone could decrypt it; TODO #413) and survives only as a Stern key type; the separate `hpke-stern-kem` algo tag uses a real Black-Gray-Flip (BGF) QC-MDPC syndrome decoder (`qcmdpc_keygen`/`qcmdpc_encap`/`qcmdpc_decap_bgf` in all three suites) and does not need the plaintext error vector at decap; it uses BIKE's $e = H(m)$ Fujisaki–Okamoto transform.

Implementations are provided in C, Go, Python, ARM Thumb-2 assembly, NASM i386 assembly, and Arduino (all six targets at v1.5.19).

---

# FFI Bindings (C-backed, opt-in)

`bindings/ffi/` provides a `ctypes`-based Python wrapper and a `cgo`-based Go wrapper around `herradura.h`'s classical v1.4.0 quartet (HKEX-GF, HSKE, HPKS, HPKE), for performance-sensitive callers who want C's speed without hand-porting. The native Python and Go suites are untouched and remain the pedagogical reference implementations; the bindings are opt-in and packaged separately (`herradura_ffi.py` is independent of `src/python/primitives.py`; the Go package lives at `bindings/ffi/go`, separate from the `herradura` package in `src/go/herradura`).

Build the shared library once, then use either wrapper:

```bash
bash bindings/ffi/build.sh          # builds bin/libherradura_ffi.so

python3 bindings/ffi/python/test_ffi_correctness.py   # FFI vs. native Python, byte-for-byte
cd bindings/ffi/go && CGO_ENABLED=1 go test ./...      # FFI vs. native Go, byte-for-byte
```

Measured on this repo's dev hardware (aarch64), `hske_encrypt` (a single `FscxRevolve` call, 64 FSCX rounds):

| Path | ns/op | vs. native |
|---|---|---|
| Native Python (`fscx_revolve`) | ~322,000 | 1× |
| Python via FFI (`ctypes` → C) | ~8,900 | ~36× faster |
| Native Go (`FscxRevolve`) | ~254,700 | 1× |
| Go via FFI (`cgo` → C) | ~19,000 | ~13× faster |

The gap narrows for Go because native Go is already compiled; the FFI number there mostly reflects saved big-integer/allocation overhead plus cgo call cost. Prefer the bindings when running many operations in Python or when Go's `math/big`-based `BitArray` arithmetic is a bottleneck; prefer the native implementations for portability (no C toolchain/cgo dependency), for reading/teaching the algorithms, or when only the assembly/Arduino targets are relevant. Scope: only the classical quartet is bound — NL/PQC and Stern-F protocols are not exposed through this FFI layer (TODO #137).

---

# Build & Run Instructions

## make: configure, build, install

On Linux (Ubuntu, Debian, RHEL/Fedora) and compatible Unix systems:

```bash
./configure                 # finds the toolchains here; --prefix=DIR, --disable-LANG
make                        # every language it found; says which it skipped, and why
make lib                    # the libraries (see below)
sudo make install           # PREFIX=/usr/local by default; DESTDIR stages
sudo make uninstall         # removes exactly what install wrote
```

`./configure` is a short POSIX `sh` script, not autoconf. It looks for each tool with
`command -v` and honours the usual overrides (`CC`, `GO`, `JAVAC`, `PYTHON`, `NASM`,
`ARM_CC`, `AVR_CC`, ...). For a missing tool it prints this distribution's `apt-get` or
`dnf` package, and never installs anything. One language: `make c`, `go`, `py`, `java`,
`asm` (NASM i386), `s` (ARM Thumb-2) or `arduino`. Every output goes under `bin/`, and
`make install` builds nothing (run `make` and `make lib` first).

`make lib` builds:
- **C:** `libherradura_ffi.so` plus the headers (the C library itself is header-only);
  `make install` also writes a `herradurakex.pc` for `pkg-config`.
- **Java:** `herradurakex.jar`.
- **Python:** the pip package's wheel, where `setuptools` is installed. Install it with
  `pip`.
- **Arduino:** `Herradura32.zip`, for `arduino-cli lib install --zip-path`.

Go programs import the module by path, so Go has no library to install.

`make install` puts the four CLIs in `$PREFIX/bin` as `herradura_c`, `herradura_go`,
`herradura_py` and `herradura_java`. In a checkout, `bin/herradura_py` and
`bin/herradura_java` run the Python and Java CLIs in place. The per-language scripts below
still work on their own: the Makefile runs them.

### macOS

The same commands work on macOS, with the system's `make` and Apple clang (install the
Command Line Tools with `xcode-select --install`). Go and Python come from Homebrew
(`brew install go python`), and Java from any installed JDK (`brew install openjdk` also
works). `./configure` looks in `/opt/homebrew` and `/usr/local` even when they are not
on `PATH`, and prints `brew install` hints for what it doesn't find.

- **Library:** `make lib` builds `libherradura_ffi.dylib`. `make install` sets its
  install name to the installed path, so a program linked against it runs without
  `DYLD_LIBRARY_PATH`.
- **Not on macOS:** the i386 and ARM demos run only on Linux, so `./configure` turns
  them off and says why. Arduino builds with Homebrew's `osx-cross/avr/avr-gcc`, given
  `ARDUINO_HW=` an Arduino IDE's `hardware/arduino/avr` directory.
- **The CLI tests:** most of `tests/cli/` runs as is. Fourteen scripts need GNU
  `timeout`, `sha256sum` or `stat -c`, which come from `brew install coreutils` with
  its `gnubin` directory first on `PATH`. Two (`test_secret_files.sh`, `test_shell.sh`)
  also read `/proc`, so they run on Linux only. CI runs `tests/cli/` on Linux only.

### Windows

Windows executables are built on Linux, or in a Linux VM on Windows (WSL2 or any
Linux guest), with Linux tools: there is no native Windows build. With mingw-w64
installed (`sudo apt-get install -y gcc-mingw-w64-x86-64`; on RHEL/Fedora
`mingw64-gcc`), `./configure` reports `windows yes`, and:

```sh
make windows        # bin/windows/: the .exe files, the DLL and the launchers
make dist-windows   # bin/dist/herradurakex-V-windows-x86_64.zip, to copy to Windows
```

- **What's built:** `herradura_c.exe` and the C suite, tests and codec self-test (static:
  they need only system DLLs, `KERNEL32.dll`, `msvcrt.dll` and `ADVAPI32.dll`); `herradura_go.exe` when Go is found;
  `herradura_ffi.dll` with its import library; and `herradura_py.cmd` (runs the bundled
  sources with `py -3`) and `herradura_java.cmd` (runs the jar; needs a JDK at build
  time), the launchers of the Python and Java CLIs. `make windows` is not part of
  `make all`.
- **Not for Windows:** the i386 and ARM demos are Linux programs, the Arduino firmware
  is the same file for any host, and the interactive shell is not available.
- **The file rules hold:** on Windows every CLI creates a key or secret with an
  owner-only ACL and refuses to write through a symbolic link or a junction, as all
  four do on Linux (TODO #486); SECURITY.md ("Windows builds") has the details. CI runs
  the executables under wine, and on a real Windows host for the ACLs and links.

## Docker quickstart

Building by hand needs a gcc, a Go toolchain, an ARM Thumb-2 cross-compiler, a
NASM/i386-capable linker, and qemu — a real barrier for a first look. The included
`Dockerfile` installs exactly what `scripts/build_c.sh`/`scripts/build_go.sh`/`scripts/build_arm.sh`/
`scripts/build_asm_i386.sh`'s own header comments document, builds **five of the suite's seven
language targets** (C, Go, Python, ARM Thumb-2, NASM i386) and runs their test suites plus
one CLI integration test as a smoke test. Two targets are excluded on purpose: **Arduino**
needs a physical or simulated board target, and **Java** is omitted because the image
installs no JDK — `src/java` is a complete port with its own required CI job, so run it
locally rather than from this image. Both exclusions are checked by
`tools/check_docker_mirror.py`:

```bash
docker build -t herradurakex .
docker run --rm -it herradurakex
```

No local cross-toolchain installation required; everything happens inside the container. See
`scripts/docker-entrypoint.sh` for exactly what runs. A full run takes roughly **75–90 minutes on an
ARM SBC** and rather less on a modern x86_64 host; `HERRADURA_SMOKE_ROUNDS` and
`HERRADURA_SMOKE_TIME` trade coverage for time without changing the defaults.

## C

```bash
# Full cryptographic suite (all protocols: classical, NL/PQC, Stern-F code-based)
./scripts/build_c.sh          # all four C targets into bin/; or by hand:
mkdir -p bin && gcc -O2 -o bin/herradura_suite_c src/c/herradura_suite.c
./bin/herradura_suite_c

# Security & performance tests (in tests/suite/)
gcc -O2 -o bin/herradura_tests_c tests/suite/herradura_tests.c
./bin/herradura_tests_c
```

## Go

```bash
# Full cryptographic suite
cd src/go && go run herradura_suite.go      # src/go is the herradurakex module

# Security & performance tests (in tests/suite/)
cd tests/suite && go run herradura_tests.go
```

## Python

```bash
# Full cryptographic suite
python3 src/python/herradura_suite.py

# Security & performance tests (in tests/suite/)
python3 tests/suite/herradura_tests.py

# The CLI's interactive shell: guided prompts, completion, session defaults
bin/herradura_py          # the same shell from bin/herradura_c, bin/herradura_go
                          # or bin/herradura_java (each CLI: herradura_<lang>)
```

### Package managers

The `herradurakex` package (`pyproject.toml`, TODO #191) wraps the suite and
the Python CLI for distribution without duplicating either — it loads the
same source files via `src/python/herradurakex/_vendor/` (symlinks into the checkout,
bundled as package data in the wheel/sdist), so `pip install herradurakex`
runs byte-identical code to a source checkout:

```bash
pip install herradurakex        # once published to PyPI
python3 -c "import herradurakex as h; print(h.KEYBITS)"
herradurakex genpkey --algo hkex-gf --out alice.pem   # console script
```

The Go module (`module herradurakex`, `src/go/go.mod`) resolves via `go get`
from any commit on `master`, but has no versioned releases yet — `go get`
without a tag pulls the latest commit as a pseudo-version. To cut a real
release: tag the commit (`git tag -s v2.1.3 -m "v2.1.3"`, GPG-signed;
`git push origin v2.1.3`), then `go get herradurakex@v2.1.3` resolves it
via the Go module proxy.  Because the module sits in `src/go/`, a tag for it
takes that directory as its prefix (`src/go/vX.Y.Z`), per Go's
multi-module-repo convention; the FFI module (`bindings/ffi/go`) can be tagged
the same way once it has external consumers.  The Go CLI is the package
`herradurakex/cli` inside the module, no longer a module of its own (TODO #472).

## Assembly

```bash
# ARM Linux (32-bit Thumb) — one demo program per algorithm + the tests
./scripts/build_arm.sh
./scripts/run_arm.sh suite                          # every demo in src/arm/, under qemu-arm
qemu-arm -L /usr/arm-linux-gnueabi bin/demos/hpks_arm   # one demo
./scripts/run_arm.sh tests

# NASM i386 (pure Linux syscalls, no libc) — the same demos + the tests
# Requires: nasm, x86_64-linux-gnu-ld (or ld with elf_i386 support), qemu-i386
./scripts/build_asm_i386.sh
./scripts/run_asm_i386.sh suite
qemu-i386 bin/demos/hpks_i386
./scripts/run_asm_i386.sh tests
# On a native x86/x86_64 Linux host the binaries run directly without qemu-i386
```

`src/README.md` lists the twenty programs and what each one shows.

## Arduino

Each demo is a sketch of its own, `src/arduino/<name>/<name>.ino`, over the
`Herradura32` library in `src/arduino/libraries/Herradura32`.  To use the Arduino
IDE, copy that library into your sketchbook's `libraries/` folder, open a sketch and
upload it to an Arduino Mega 2560, with the serial monitor at 9600 baud.  Without a
board:

```bash
./scripts/build_arduino.sh            # every demo + the tests, for the ATmega2560
./scripts/run_arduino.sh suite        # every demo, under simavr
./scripts/run_arduino.sh tests

# The Arduino IDE path, without the IDE (needs arduino-cli and the arduino:avr core):
arduino-cli compile --fqbn arduino:avr:mega --libraries src/arduino/libraries src/arduino/hske
bash tools/check_arduino_cli.sh   # every demo sketch, as above
```

---

# Performance (v20.0.3, Orange Pi 5 — RK3588, Cortex-A76 @ 2.4 GHz)

Benchmarks from `tests/suite/herradura_tests.{c,go,py}` with `-r 20 -t 1.5` (gcc 15.2
`-O2`, Go 1.26, Python 3.14), single-threaded.  Columns are operand bit-widths; for HKEX-RNL
they are the ring degree $n$ of the harness's **retired** test rings (the deployed ring is
$n = 1024$, below), and for HPKS-Stern-F the code length $N = n$ at 8 Fiat-Shamir rounds (the
CLIs sign at 219).  Treat the figures as relative: they are host-specific, and none of these
implementations is constant-time or tuned.

## Deployed configurations (C)

| Operation | Rate |
|-----------|------|
| HKEX-RNL full handshake, $n = 1024$ (`benchmarks/rnl_deployed_ring_cost.c`) | 0.50 ms (≈2.0 K/sec) |
| HSKE-NL-A2 / HSKE-NL-A3, one 256-bit block (`benchmarks/v3_consumer_cost.c`) | 163 µs / 161 µs |
| `twk` / `twk --v3`, one block | 179 µs / 177 µs |
| HSKE-Duplex-V3, 64 B / 4 KiB message | 0.78 ms / 21.1 ms |
| HPKE-Stern-KEM (BIKE-128 parameters): keygen / encap / decap | 233 / 1.05 K / 369 ops/sec |
| ZKP-RNL sign+verify ($n = 256$) | 234 ops/sec |
| ZKP-NL prove+verify ($n = 32$, 16 rounds) | 25.6 ops/sec |

## C (gcc -O2)

The 256-bit column runs the shipped `BitArray` code.  The narrower widths use native
integer types, and where gcc folds the whole benchmark loop away the measured figure
(about 20 G ops/sec, or 2 G or 20 M) is not a real rate; those cells show —.

| Benchmark | 32-bit | 64-bit | 128-bit | 256-bit |
|-----------|--------|--------|---------|---------|
| FSCX single step | — | — | — | 9.98 M ops/sec |
| HKEX-GF gf\_pow | — | — | — | 183 ops/sec |
| HKEX-GF full handshake | — | — | — | 45.8 ops/sec |
| HSKE round-trip | 17.3 M | 11.4 M | 5.69 M | 508 K ops/sec |
| HPKE El Gamal round-trip | — | — | — | 61.2 ops/sec |
| NL-FSCX v1 revolve (n/4 steps) | — | — | — | 63.7 K ops/sec |
| NL-FSCX v2 enc+dec | — | — | — | 175 ops/sec |
| HSKE-NL-A1 counter-mode | 11.6 M | 7.60 M | 3.80 M | 21.0 K ops/sec |
| HSKE-NL-A2 revolve-mode round-trip | 17.3 M | 11.4 M | 4.40 M | 175 ops/sec |
| HKEX-RNL full handshake (retired $n$) | 100 K | 44.7 K | 20.0 K | 9.15 K ops/sec |
| HPKS-Stern-F sign+verify ($N = n$, 8 rounds) | 159 K | 961 | 595 | 18.1 ops/sec |

## Go

| Benchmark | 32-bit | 64-bit | 128-bit | 256-bit |
|-----------|--------|--------|---------|---------|
| FSCX single step | 576 K | 409 K | 311 K | 281 K ops/sec |
| HKEX-GF gf\_pow | 1.27 K | 308 | 79.7 | 11.6 ops/sec |
| HKEX-GF full handshake | 353 | 102 | 14.5 | 3.62 ops/sec |
| HSKE round-trip | 50.9 K | 39.3 K | 38.8 K | 23.8 K ops/sec |
| HPKE El Gamal round-trip | 450 | 79.3 | 18.0 | 2.81 ops/sec |
| NL-FSCX v1 revolve (n/4 steps) | 44.8 K | 22.4 K | 7.29 K | 3.22 K ops/sec |
| NL-FSCX v2 enc+dec | 3.08 K | 780 | 191 | 37.1 ops/sec |
| HSKE-NL-A1 counter-mode | 18.9 K | 6.29 K | 2.79 K | 961 ops/sec |
| HSKE-NL-A2 revolve-mode round-trip | 2.72 K | 822 | 181 | 31.2 ops/sec |
| HKEX-RNL full handshake (retired $n$) | 33.9 K | 16.3 K | 8.11 K | 3.77 K ops/sec |
| HPKS-Stern-F sign+verify ($N = n$, 8 rounds) | 411 | 168 | 51.7 | 9.97 ops/sec |

Deployed configurations: HPKE-Stern-KEM keygen / encap / decap 22.9 / 126 / 81.4 ops/sec;
ZKP-RNL sign+verify 320 ops/sec; ZKP-NL prove+verify ($n = 32$) 21.0 ops/sec.

## Python 3

| Benchmark | 32-bit | 64-bit | 128-bit | 256-bit |
|-----------|--------|--------|---------|---------|
| FSCX single step | 96.2 K | 91.4 K | 94.4 K | 87.6 K ops/sec |
| HKEX-GF gf\_pow | 2.10 K | 460 | 105 | 26.8 ops/sec |
| HKEX-GF full handshake | 519 | 109 | 26.0 | 6.34 ops/sec |
| HSKE round-trip | 2.97 K | 1.49 K | 721 | 338 ops/sec |
| HPKE El Gamal round-trip | 441 | 105 | 25.3 | 6.28 ops/sec |
| NL-FSCX v1 revolve (n/4 steps) | 8.85 K | 4.31 K | 2.21 K | 1.01 K ops/sec |
| NL-FSCX v2 enc+dec | 637 | 180 | 46.3 | 11.4 ops/sec |
| HSKE-NL-A1 counter-mode | 2.95 K | 1.49 K | 715 | 334 ops/sec |
| HSKE-NL-A2 revolve-mode round-trip | 635 | 180 | 47.1 | 11.6 ops/sec |
| HKEX-RNL full handshake (retired $n$) | 1.26 K | 595 | 277 | 129 ops/sec |
| HPKS-Stern-F sign+verify ($N = n$, 8 rounds) | 0.60 | 0.32 | 0.19 | 0.06 ops/sec |

Deployed configurations: HPKE-Stern-KEM keygen / encap / decap 48.5 / 33.4 / 33.4 ops/sec;
ZKP-RNL sign+verify 0.59 ops/sec; ZKP-NL prove+verify ($n = 32$) 0.04 ops/sec.

---

# Repository Structure

```
src/                                                — every language target, one directory each (TODO #472)
  c/        herradura.h (header-only library), herradura_suite.c, herradura_cli.c
            (the C CLI, built as bin/herradura_c), the codec and the shell headers
  go/       go.mod (module herradurakex), herradura/ (the package), herradura_suite.go,
            cli/ (the Go CLI, built as bin/herradura_go)
  python/   herradura_suite.py, herradura_cli.py (the Python CLI; bin/herradura_py runs
            it), codec.py, primitives.py, herradura_shell.py, herradurakex/ (pip package)
  java/     herradurakex/ (the port and its CLI, HerraduraCli; bin/herradura_java runs it)
  arm/ i386/ arduino/   the 32-bit targets: a shared core and one demo per algorithm
                                                      (src/README.md lists them)
                                                      Each CLI's interactive shell reads one generated
                                                      table (herradura_shell.{h,go,py}, Shell.java;
                                                      TODO #471)
tests/
  suite/    herradura_tests.{c,go,py,s,asm,ino} — security tests and benchmarks
  cli/      CLI integration and cross-language interop scripts
  fuzz/     the fuzzers (scripts in tests/fuzz/run_fuzz.sh)
  kat/      the KAT consumers (verify_kat_*, verify_bitarray_*)
scripts/                                            — build_*.sh and run_*.sh, docker-entrypoint.sh
bin/                                                — every build output (gitignored), plus two
                                                      tracked launchers: herradura_py, herradura_java
Mcp/                                                 — MCP server exposing the CLI as agent-callable
                                                      tools (stdlib-only, no external dependency);
                                                      see Mcp/README.md for the trust model
spec/                                                — machine-readable protocol spec (JSON Schema):
                                                      parameters, PEM wire-format labels, CLI --algo
                                                      tags, and security-level classification per
                                                      protocol — the canonical source for tooling/LLMs
SecurityProofsCode/                                 — standalone Python proof and analysis scripts
SecurityProofs-1.md                                 — formal analysis §1 (algebraic foundations)
SecurityProofs-2.md                                 — formal analysis §2–§8 (protocol security,
                                                      quantum attack analysis, experimental
                                                      code index)
SecurityProofs-3.md                                 — formal analysis §9–§10 (non-linear proposals,
                                                      v1.4.0 migration)
SecurityProofs-4.md                                 — formal analysis §11–§11.8.2 (non-linearity and
                                                      post-quantum extensions, NL-FSCX v1/v2, HKEX-RNL)
SecurityProofs-5.md                                 — formal analysis §11.8.3–§11.8.14 (PQ signature
                                                      options, HPKE-Stern-KEM)
SecurityProofs-6.md                                 — formal analysis §11.9 (HFSCX-256-DM hash)
SecurityProofs-7.md                                 — formal analysis §11.10–§11.13, §11.15–§11.33
                                                      (ZKP extensions, research-review sections)
SecurityProofs-8.md                                 — formal analysis §11.34–§11.36 (NL-FSCX v3
                                                      exact row analysis, weak keys; the
                                                      asymptotic differential and linear
                                                      slopes, measured exactly)
SecurityProofs-9.md                                 — formal analysis §11.37–§11.42 (the width
                                                      residue #252 and #254 shared; the
                                                      annealed threshold evaluated exactly
                                                      at n = 256; the pair correlation; the
                                                      quenched check against exact mu; the
                                                      certified ladder to n = 20; the
                                                      exact slope to n = 23)
SecurityProofs-10.md                                — formal analysis §11.43–§11.100 (the
                                                      local certificate: a sound lower
                                                      bound on mu at any width, why its
                                                      window must grow with n, and the
                                                      certificate solved at n = 256; the
                                                      linear hull, measured exactly to
                                                      n = 16; where the optimal cycles
                                                      pay, at delta's run boundaries; no
                                                      upper bound by search and no
                                                      monotone lift between widths;
                                                      the coupled ladder, where E[mu]
                                                      rises at every step to n = 17;
                                                      the period exponent, which
                                                      separates the n = 256 readings;
                                                      the period series to n = 20,
                                                      whose fall steepens in both
                                                      residue classes; what v3's
                                                      trail floors prove against
                                                      v3's own bars; v3's linear slope
                                                      at n = 14 and 17, and its
                                                      width-independent LSB-row
                                                      ceiling; an audit of the v2
                                                      methodology: real keys versus
                                                      uniform delta, and the r-round
                                                      transient the slope criterion
                                                      dropped; the period series
                                                      re-measured over keys to n = 20;
                                                      the certified solver with its
                                                      graph held implicitly; the
                                                      r-round transient over keys to
                                                      n = 20; the deployed criterion
                                                      over keys by quantile; the
                                                      short-window keys, whose window
                                                      and not the width caps the cost;
                                                      the r-round discount as a share
                                                      of mu, which holds while c/n
                                                      deepens; windows of 13-20 bits,
                                                      which carry most of the width
                                                      trend; a 43-key sample at
                                                      n = 22, the next width of
                                                      n = 256's residue class; its
                                                      tail, and the cyclic arc of the
                                                      round constant that the window
                                                      only bounds; the cost at a fixed
                                                      arc, which falls slowly with
                                                      the width; the cost at a fixed
                                                      gap n - arc, which rises at the
                                                      full random-key rate; and that
                                                      rise one class step further, at
                                                      n = 23; E[mu] and the
                                                      discount's share over keys at
                                                      n = 23; and the review that
                                                      moved the v2 and v3 block-
                                                      cipher rows to production-track
                                                      (conjectured); and NL-FSCX v1's
                                                      1/4-per-round iterative
                                                      characteristic, which caps its
                                                      two n/4-round modes; and the
                                                      floor under v1's two cores, what
                                                      breaking them buys, and v1's
                                                      modes at 3n/4 rounds)
SecurityProofs.md                                   — split index (redirects to the ten files above)
MIGRATING.md                                        — consolidated breaking-change history and
                                                      upgrade notes
docs/
  CRYPTOGRAPHY_BASICS.md                            — cryptography fundamentals primer (no prior background required)
  INTRODUCTION.md                                   — plain-language cryptographic concepts primer
  TUTORIAL.md                                       — integration tutorial (C/Go/Python API recipes)
  examples/                                         — minimal runnable examples (C, Go, Python, MCP)
```

---

# Known Limitations

These are accepted, currently-shipping limitations — not bugs, and not blocking issues.
Each is tracked and documented at the citation given; this section exists so they're
visible without having to search `TODO_DONE.md`.

- **HPKS-NL / HPKE-NL are not quantum-resistant.** They harden the classical Schnorr/El
  Gamal constructions with the non-linear FSCX primitive, but remain built on the DLP
  over `GF(2^n)*` — Shor's algorithm still breaks them. No lattice-based replacement is
  planned for these two specifically; use HPKS-Stern-F/HPKE-Stern-F or the HKEX-RNL
  quartet for genuine post-quantum security (TODO #5, `TODO_DONE.md` — deprecated by
  design, not an open item).
- **HPKS-Stern-F / HPKE-Stern-F ship at demo scale.** The default parameters (N = n =
  256, t = 16, 32 Fiat-Shamir rounds) are a low-soundness demonstration configuration.
  N = 256 is worth about 2^24 by BJMM. 128-bit classical security needs N ≥ 2240, and
  N = 2304 (t = 144) ships in all four CLIs as `genpkey --algo hpks-stern --level 128`
  (and `hpke-stern`): about 2^133 by depth-3 BJMM and 2^106 by Grover over Prange
  (SPEC.md §11.1; TODO #382, #429). Even there both stay demo-only as implementations,
  as `SECURITY.md` rates them: the weight-t sampler is not constant-time in any port,
  and the Python and Java permutations branch on secret bits. Treat them as reference
  implementations of the Stern ZKP construction, not as production-ready code signing
  or KEM. The `hpke-stern` CLI algo tag no longer
  encrypts: its ciphertext carried the plaintext error vector, so anyone could decrypt
  it, and v20.0.0 removed its `enc`/`dec` (TODO #413); the separate
  `hpke-stern-kem` tag uses a real BGF QC-MDPC decoder instead and doesn't share that
  particular limitation, but is demo-only for its own reasons: since v7.0.0 (TODO #276) it
  runs at BIKE-128's parameters (r = 12323, d = 71, t = 134), adopted verbatim together
  with BIKE's decoder, replacing a toy set (r = 523, d = 15, t = 18) whose measured
  decoding-failure rate was 0.264% = 2^-8.6 where IND-CCA2 needs 2^-128 and whose
  underlying QC syndrome-decoding instance was worth about 2^21 classical operations. What
  keeps it demo-only is a reason that changed rather than went away: the DFR at these
  parameters is not measurable here — that is exactly what the change bought — so 2^-128
  is *inherited* from BIKE's published analysis, while what ships is a reimplementation of
  BIKE's decoder whose equivalence rests on testing rather than proof, drawing from a
  suite-specific FSCX-based PRF rather than BIKE's. Since v3.3.0 (TODO #235) decapsulation
  applies an FO transform with implicit rejection and key generation screens the weak-key
  classes, so the GJS reaction attack no longer has an oracle; an *imported* private key is
  still unscreened. One consequence to know: a decoding
  failure is now silent, surfacing as a shared secret the peer disagrees with rather than
  an error. See `SECURITY.md` and `SecurityProofs-5.md` §11.8.7. The
  round count is a separate, independent axis from N: `sign --algo hpks-stern`/`hpks-ring`
  accepts `--rounds` in all four CLIs and defaults to 219, which reaches 128-bit
  Fiat-Shamir soundness. The count is a per-signature PEM field, not a compile-time
  constant (TODO #236). Every `verify` and `cred-verify` refuses an artifact declaring
  fewer than 219 rounds unless the verifier passes `--min-rounds N` (TODO #364). Raising rounds
  alone does not fix the N = 256 SD-hardness shortfall above.
- **No test is FAIL-by-design; every `[FAIL]` fails the build (TODO #233, v3.0.8).** This
  bullet used to say the opposite — that test `[4]` (bit-frequency bias) and C test `[18]`
  (HPKE-Stern-F brute-force decap) were expected to report FAIL and should not be treated
  as a build gate. Both were fixed in v3.0.8 and the harnesses were given an aggregate
  exit status at the same time: all six targets now aggregate their own `[FAIL]` markers
  and exit non-zero, with **no allow-list**. `[4]` scales its tolerance with the sample
  size (`6 × 50/sqrt(N)`) and `[18]` distinguishes an ambiguous syndrome from a decoder
  failure, so both assert what they measure. A `[FAIL]` in any language is a regression.
- **Arduino/AVR CI is a required, blocking job (TODO #185, v2.0.6).** It ran
  `continue-on-error: true` from its introduction (TODO #153, v1.9.120) until the
  ATmega2560 SRAM overflow behind its only failures was fixed (TODO #155, v1.9.122);
  it has passed 100% of runs since (0 failures across 74 runs as of this review) and
  now blocks merges like the native and ARM/i386 jobs.
- **The QC-MDPC BGF decoder and Ligero-lite IOP prototypes are research code**, not
  wired into any CLI subcommand or production path (`SecurityProofsCode/`
  `qc_mdpc_bgf_prototype.py`, `nl_fscx_ligero.py`).

See [`MIGRATING.md`](MIGRATING.md) if you're upgrading from a version predating v1.9.36
— three breaking changes in the suite's history are consolidated there.

---

# License

Dual-licensed under GPL v3.0 and MIT. Users may choose either.
