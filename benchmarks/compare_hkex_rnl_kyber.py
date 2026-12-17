"""TODO #446: benchmark HKEX-RNL (this suite's Ring-LWR key exchange, at the
deployed ring RNL_N = 1024) against liboqs's ML-KEM-512/768/1024 (FIPS 203,
formerly "Kyber"), on the same hardware.

THE HKEX-RNL HALF is benchmarks/rnl_deployed_ring_cost.c, compiled here and
run as is.  That program times herradura.h's own rnl_keygen / rnl_agree (the
shipped path, not a transcription), and it refuses to time anything unless 20
control handshakes reconcile to the same key.  This script parses its table
rather than re-timing the ring, so the two benchmarks cannot drift apart.

THE ML-KEM HALF loads liboqs via ctypes against its stable C API (OQS_KEM_*),
reusing compare_stern_f_dilithium.py's try_load_liboqs().  Each parameter set
must pass a control first (encaps and decaps agree on the shared secret, and a
tampered ciphertext does not).  If liboqs is absent the script prints the
HKEX-RNL half alone with a NOTE and exits 0, so CI can run it without liboqs.

THE OPERATIONS DO NOT LINE UP ONE-TO-ONE, so the table maps them by role:

    ML-KEM               HKEX-RNL
    keygen               initiator: m_blind derivation + keygen
    encaps               responder: keygen + agree with hint (reconciler side)
    decaps               initiator: agree with the hint (receiver side)
    whole exchange       the C program's measured full handshake

WIRE SIZES are what each side sends.  For HKEX-RNL they are read from the
DER fields of files the C CLI actually writes (HerraduraCli/herradura_cli,
build with build_c.sh): the initiator's public key carries C, m_blind and a
nonce; the responder sends C_B, the hint and its nonce.  The RESPONSE PEM
also stores the responder's own session key and two length fields, which
are local and never sent, so they are not counted.  Bit-packed minima (C at
12 bits a coefficient, m_blind at 17) are printed beside the shipped figures.

Run:
    ./build_c.sh                                    # once (for the wire sizes)
    LD_LIBRARY_PATH=$HOME/.local/lib python3 benchmarks/compare_hkex_rnl_kyber.py

Recorded figures are in docs/BENCHMARKS.md; they are host-specific and do
not belong in CI.
"""

import base64
import ctypes
import os
import re
import subprocess
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, _HERE)
from compare_stern_f_dilithium import try_load_liboqs  # noqa: E402

CLI = os.path.join(_ROOT, "HerraduraCli", "herradura_cli")
RNL_BENCH_C = os.path.join(_HERE, "rnl_deployed_ring_cost.c")
MLKEM_ALGS = (b"ML-KEM-512", b"ML-KEM-768", b"ML-KEM-1024")
BENCH_SECS = 1.0
CONTROL_ITERS = 20

# Deployed HKEX-RNL parameters, for the bit-packed minima only.  The shipped
# sizes come from the CLI's files, not from these.
RNL_N, RNL_Q_BITS, RNL_P_BITS, NONCE = 1024, 17, 12, 32


# --------------------------------------------------------------------------
# HKEX-RNL timing: compile and run the shipped-path benchmark.

_ROW = re.compile(r"^\s+(.+?)\s+([0-9.]+) ms\s+([0-9.]+) /s\s*$")


def bench_hkex_rnl(tmp):
    exe = os.path.join(tmp, "rnl_deployed_ring_cost")
    # herradura.h's SDF_ROUNDS #pragma message is expected noise; show the
    # compiler's output only if the build fails.
    cc = subprocess.run(["gcc", "-O2", "-I", _ROOT, "-o", exe, RNL_BENCH_C,
                         "-lpthread"], capture_output=True, text=True)
    if cc.returncode != 0:
        sys.stderr.write(cc.stdout + cc.stderr)
        print("*** FAILED: rnl_deployed_ring_cost.c did not compile ***",
              file=sys.stderr)
        sys.exit(1)
    r = subprocess.run([exe], capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        print("*** FAILED: rnl_deployed_ring_cost did not complete -- "
              "no HKEX-RNL figures ***", file=sys.stderr)
        sys.exit(1)
    rows = {}
    for line in r.stdout.splitlines():
        m = _ROW.match(line)
        if m:
            rows[m.group(1)] = float(m.group(2))
    need = ("keygen (s, C)", "agree, reconciler (+hint)", "agree, receiver",
            "m_blind derivation (rand+add)", "full two-party handshake")
    missing = [k for k in need if k not in rows]
    if missing:
        print(f"*** FAILED: rnl_deployed_ring_cost printed no row for {missing} "
              "-- its table format changed ***", file=sys.stderr)
        sys.exit(1)
    header = r.stdout.splitlines()[0].strip()
    return {
        "header": header,
        "keygen": rows["m_blind derivation (rand+add)"] + rows["keygen (s, C)"],
        "encaps": rows["keygen (s, C)"] + rows["agree, reconciler (+hint)"],
        "decaps": rows["agree, receiver"],
        "exchange": rows["full two-party handshake"],
    }


# --------------------------------------------------------------------------
# HKEX-RNL wire sizes: read from files the C CLI writes.

def _der_fields(der):
    """Top-level INTEGER contents lengths of one DER SEQUENCE."""
    def length(b, i):
        n = b[i]
        if n < 0x80:
            return n, i + 1
        k = n & 0x7F
        return int.from_bytes(b[i + 1:i + 1 + k], "big"), i + 1 + k
    if der[0] != 0x30:
        raise ValueError("not a DER SEQUENCE")
    total, i = length(der, 1)
    end, out = i + total, []
    while i < end:
        if der[i] != 0x02:
            raise ValueError("expected INTEGER")
        n, j = length(der, i + 1)
        # A leading 0x00 keeps a positive INTEGER positive; it is DER, not payload.
        body = der[j:j + n]
        out.append(n - 1 if n > 1 and body[0] == 0 and body[1] & 0x80 else n)
        i = j + n
    return out


def _pem_fields(path):
    with open(path) as f:
        lines = [x for x in f.read().splitlines() if x and not x.startswith("-----")]
    return _der_fields(base64.b64decode("".join(lines)))


def hkex_rnl_wire(tmp):
    """(initiator bytes, responder bytes), or None if the C CLI is not built."""
    if not os.path.exists(CLI):
        return None
    p = lambda name: os.path.join(tmp, name)  # noqa: E731
    run = lambda *a: subprocess.run([CLI, *a], check=True, capture_output=True)  # noqa: E731
    run("genpkey", "--algo", "hkex-rnl", "--out", p("a.pem"))
    run("pkey", "--in", p("a.pem"), "--pubout", "--out", p("a_pub.pem"))
    # TODO #456: the responder holds no long-lived key -- it samples one for the
    # handshake -- so there is no b.pem to generate and `kex` refuses `--our` here.
    # The measured sizes are unaffected: both come from a_pub.pem and resp.pem.
    run("kex", "--algo", "hkex-rnl", "--their", p("a_pub.pem"), "--out", p("resp.pem"))
    # PUBLIC KEY = (C, m_blind, n, nonce); RESPONSE = (K_B, C_B, hint, n, hint_len, n_B).
    pub = _pem_fields(p("a_pub.pem"))
    resp = _pem_fields(p("resp.pem"))
    if len(pub) != 4 or len(resp) != 6:
        print(f"*** FAILED: unexpected HKEX-RNL PEM layout {pub} / {resp} ***",
              file=sys.stderr)
        sys.exit(1)
    initiator = pub[0] + pub[1] + pub[3]
    responder = resp[1] + resp[2] + resp[5]
    return initiator, responder


def hkex_rnl_wire_packed():
    c = RNL_N * RNL_P_BITS // 8
    m = RNL_N * RNL_Q_BITS // 8
    hint = RNL_N // 2 * 2 // 8
    return c + m + NONCE, c + hint + NONCE


# --------------------------------------------------------------------------
# ML-KEM via liboqs.

class OQS_KEM(ctypes.Structure):
    # Only the prefix this script reads; liboqs has added fields after
    # length_shared_secret (the derand seed lengths, function pointers), never
    # before, and the struct is only ever handled through a pointer.
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("ind_cca", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_ciphertext", ctypes.c_size_t),
        ("length_shared_secret", ctypes.c_size_t),
    ]


def _timed(fn):
    ops, t0 = 0, time.perf_counter()
    while True:
        fn()
        ops += 1
        dt = time.perf_counter() - t0
        if dt >= BENCH_SECS:
            return dt / ops * 1e3


def bench_mlkem(lib, alg):
    lib.OQS_KEM_new.restype = ctypes.POINTER(OQS_KEM)
    lib.OQS_KEM_new.argtypes = [ctypes.c_char_p]
    for f in ("OQS_KEM_keypair", "OQS_KEM_encaps", "OQS_KEM_decaps"):
        getattr(lib, f).restype = ctypes.c_int
    kem = lib.OQS_KEM_new(alg)
    if not kem:
        return None
    k = kem.contents
    pk = ctypes.create_string_buffer(k.length_public_key)
    sk = ctypes.create_string_buffer(k.length_secret_key)
    ct = ctypes.create_string_buffer(k.length_ciphertext)
    ss_e = ctypes.create_string_buffer(k.length_shared_secret)
    ss_d = ctypes.create_string_buffer(k.length_shared_secret)

    # Control: honest round trips agree, and a tampered ciphertext does not
    # (ML-KEM rejects implicitly, so decaps still returns 0 -- compare bytes).
    for _ in range(CONTROL_ITERS):
        assert lib.OQS_KEM_keypair(kem, pk, sk) == 0
        assert lib.OQS_KEM_encaps(kem, ct, ss_e, pk) == 0
        assert lib.OQS_KEM_decaps(kem, ss_d, ct, sk) == 0
        if ss_e.raw != ss_d.raw:
            print(f"*** FAILED: {alg.decode()} encaps/decaps disagreed ***",
                  file=sys.stderr)
            sys.exit(1)
    bad = bytearray(ct.raw)
    bad[0] ^= 1
    bad_ct = ctypes.create_string_buffer(bytes(bad), len(bad))
    assert lib.OQS_KEM_decaps(kem, ss_d, bad_ct, sk) == 0
    if ss_d.raw == ss_e.raw:
        print(f"*** FAILED: {alg.decode()} accepted a tampered ciphertext ***",
              file=sys.stderr)
        sys.exit(1)

    keygen = _timed(lambda: lib.OQS_KEM_keypair(kem, pk, sk))
    encaps = _timed(lambda: lib.OQS_KEM_encaps(kem, ct, ss_e, pk))
    decaps = _timed(lambda: lib.OQS_KEM_decaps(kem, ss_d, ct, sk))

    def exchange():
        lib.OQS_KEM_keypair(kem, pk, sk)
        lib.OQS_KEM_encaps(kem, ct, ss_e, pk)
        lib.OQS_KEM_decaps(kem, ss_d, ct, sk)
    whole = _timed(exchange)

    out = {
        "name": k.method_name.decode(),
        "version": (k.alg_version or b"?").decode(),
        "level": k.claimed_nist_level,
        "keygen": keygen, "encaps": encaps, "decaps": decaps, "exchange": whole,
        "pk": k.length_public_key, "ct": k.length_ciphertext,
    }
    lib.OQS_KEM_free(kem)
    return out


CAVEATS = """
Caveats (apples-to-oranges -- see TODO #127 on this suite's proof-of-concept status):
  - HKEX-RNL is a two-round key exchange with reconciliation, not a KEM; the rows
    above are matched by role (see the script header), and its figures exclude the
    contributory KDF, which ML-KEM's encaps/decaps include.
  - Security targets differ.  HKEX-RNL at n = 1024 claims ~206 classical / ~187
    quantum Core-SVP bits (SECURITY.md), a figure computed in this repo, not
    externally reviewed; ML-KEM-512/768/1024 are NIST categories 1/3/5.
  - HKEX-RNL is herradura.h's portable C at gcc -O2; liboqs's ML-KEM may use
    hand-written vector code for this CPU.  ML-KEM is also timed through ctypes,
    which adds about a microsecond per call.
  - The figures are host-specific: treat the ratios as the signal and re-run on
    your own hardware.
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        rnl = bench_hkex_rnl(tmp)
        wire = hkex_rnl_wire(tmp)
    packed = hkex_rnl_wire_packed()

    print(rnl["header"])
    print(f"Each figure is the mean over >= {BENCH_SECS:.0f} s (HKEX-RNL: 2 s).\n")
    cols = ("keygen", "encaps", "decaps", "exchange")
    print(f"{'':30s}{'keygen':>10s}{'encaps':>10s}{'decaps':>10s}{'exchange':>10s}"
          f"{'init->':>9s}{'<-resp':>9s}")
    print(f"{'(ms/op; bytes on the wire)':30s}")

    if wire:
        w = f"{wire[0]:9d}{wire[1]:9d}"
    else:
        w = f"{'n/a':>9s}{'n/a':>9s}"
    print(f"{'HKEX-RNL n=1024 (C)':30s}" + "".join(f"{rnl[c]:10.3f}" for c in cols) + w)
    print(f"{'  bit-packed minimum':30s}{'':40s}{packed[0]:9d}{packed[1]:9d}")
    if not wire:
        print("  NOTE: HerraduraCli/herradura_cli not built -- run ./build_c.sh for "
              "the shipped wire sizes.")

    lib = try_load_liboqs()
    if lib is None:
        for alg in MLKEM_ALGS:
            print(f"{alg.decode() + ' (liboqs)':30s}" + f"{'n/a':>10s}" * 4)
        print("\nNOTE: liboqs not found -- the ML-KEM half was not run.  Build it as a "
              "shared library\n(cmake -DBUILD_SHARED_LIBS=ON; see docs/BENCHMARKS.md) "
              "and make it findable\n(ldconfig, or LD_LIBRARY_PATH) to complete this "
              "comparison.")
        print(CAVEATS)
        return

    results = []
    for alg in MLKEM_ALGS:
        r = bench_mlkem(lib, alg)
        if r is None:
            print(f"{alg.decode() + ' (liboqs)':30s}  not enabled in this liboqs build")
            continue
        results.append(r)
        label = f"{r['name']} (liboqs, L{r['level']})"
        print(f"{label:30s}" + "".join(f"{r[c]:10.3f}" for c in cols)
              + f"{r['pk']:9d}{r['ct']:9d}")

    if results:
        print()
        for r in results:
            ratio = rnl["exchange"] / r["exchange"]
            wr = (wire[0] + wire[1]) / (r["pk"] + r["ct"]) if wire else None
            line = f"HKEX-RNL's whole exchange takes {ratio:.1f}x {r['name']}'s"
            if wr:
                line += f", and sends {wr:.1f}x the bytes"
            print(line + ".")
        print(f"(liboqs algorithm version: {results[0]['version']})")
    print(CAVEATS)


if __name__ == "__main__":
    main()
