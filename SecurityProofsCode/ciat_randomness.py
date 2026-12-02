#!/usr/bin/env python3
"""ciat_randomness.py — TODO #431: the suite's output streams under CIAT's randomness
tests (https://github.com/Caume/CIAT, src/CL_Tests.c).

CIAT's CryptoLocator defines five statistical tests, each after NIST SP 800-22 at
alpha = 0.01: frequency (monobit), runs, serial (m = 2), approximate entropy (m = 2)
and the discrete Fourier transform (spectral).  It runs them over short sliding byte
windows (13, 13, 32, 32 and 125 bytes) to find byte runs that look random.  Before this
gate the suite applied none of them to what an algorithm EMITS: test [4] checks only
FSCX's per-position bit balance.

  §1  THE TESTS ARE RIGHT.  (a) The Python port of CIAT's five functions reproduces
      p-values CIAT's own C code computed (pinned, built from CIAT's source with a naive
      DFT in place of FFTW).  (b) The SP 800-22 versions reproduce the worked examples
      of SP 800-22 Rev. 1a §2.1, §2.3, §2.11, §2.12 and §2.6.  (c) Where CIAT departs
      from SP 800-22, both versions are reported: its DFT uses Rev. 1's threshold
      sqrt(3n) and variance n*0.95*0.05/2; its approximate-entropy wrap bit reads
      `byteStr[0]&0x80>>7`, which C parses as `byteStr[0] & 1`; its runs test counts
      EQUAL neighbours (SP 800-22 counts unequal ones) and has no frequency
      prerequisite.  Statistically these are near-harmless on balanced windows, but
      they are departures, and §1(c) shows the port keeps them.
  §2  CONTROLS.  A SHAKE-256 stream (accept-control) passes every test; a biased, a
      Markov and a periodic stream each fail the tests they target (each test fires).
      One exception, computed exactly: the DFT's p-values sit on a lattice (N1 is an
      integer), so SP 800-22's uniformity rule fires on an ideal source far above its
      nominal 1e-4; the DFT is read by its pass proportion only.
  §3  THE SUITE'S STREAMS, SP 800-22's way.  NSEQ sequences of SEQ_BITS bits per stream,
      every input seeded (the suite's os.urandom is replaced by a seeded SHAKE-256
      stream, so the run is reproducible).  Per p-value: the share of sequences with
      p >= 0.01 and the uniformity of the p-values (SP 800-22 §4.2).  A stream FAILS a
      test when it breaks a FAMILY-WISE threshold (FWER 0.01 over every check this
      section makes); SP 800-22's own per-check rule is printed beside it.
  §4  THE SUITE'S STREAMS, CryptoLocator's way.  The same bytes cut into CIAT's
      windows (non-overlapping, so they are independent); each test's pass share is
      compared with a SHAKE-256 reference of the same length (two-proportion z,
      family-wise).  A stream that SP 800-22's own per-check rule flags, but the
      family-wise threshold does not, is re-drawn on an independent 4x sample.
  §5  WHAT IT SHOWS.  Every non-linear algorithm passes both readings.  The two
      classical FSCX constructions do not: HSKE (a linear map of the plaintext) fails
      every test, and HPKE's ciphertext blocks span 130 of 256 dimensions -- TODO
      #210's co-rank -- which CIAT's 32-byte windows detect and SP 800-22 at 8192 bits
      does not.  Both rows are already demo-only in SECURITY.md.

Streams (256-bit blocks, one fixed seeded key, structured inputs on purpose):
  hske        classical HSKE, fscx_revolve(P, K, n/4) on counter plaintexts
  a1          HSKE-NL-A1 keystream, all-zero plaintext, counter nonces
  a2 / a3     HSKE-NL-A2 / A3 blocks on counter plaintexts
  twk / twk3  twk / twk --v3 on an all-zero block, counter sectors
  duplex3     HSKE-Duplex-V3 ciphertext of zero bytes, counter nonces
  hfscx       HFSCX-256 digests of 8-byte counters
  hkex_gf     HKEX-GF shared secrets, fixed Alice, seeded Bobs
  hkex_rnl    HKEX-RNL reconciled raw keys at the deployed ring (n = 1024)
  kem         HPKE-Stern-KEM (QC-MDPC) keys, one key pair, seeded encapsulations
  hpke        HPKE ciphertexts of the all-zero block
  hpke_nl     HPKE-NL ciphertexts of the all-zero block

Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/ciat_randomness.py [--quick | --regenerate]
      --quick      : §1, §2, and §3-§4 on the fast streams (hske a1 a2 twk hfscx)
      default      : every stream (~22 min; --quick is ~3 min)
      --regenerate : recompute and pin the record
      --capture-ciat HARNESS : re-pin §1(a)'s reference p-values from a build of
                     CIAT's CL_Tests.c (see capture_ciat())
"""

import argparse
import cmath
import hashlib
import importlib.util
import json
import math
import os
import random
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PINNED = os.path.join(HERE, "ciat_randomness.json")
FAIL = []
ALPHA = 0.01
SEQ_BITS = 8192
NSEQ = 100
SEED = 4310
FWER = 0.01
WINDOWS = {"freq": 13, "runs": 13, "serial": 32, "apen": 32, "dft": 125}
TESTS = ("freq", "runs", "dft", "serial", "apen")
FAST = ("hske", "a1", "a2", "twk", "hfscx")
SLOW = ("a3", "twk3", "duplex3", "hkex_gf", "hkex_rnl", "kem", "hpke", "hpke_nl")


def rule(t):
    print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78, flush=True)


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg), flush=True)
    if not ok:
        FAIL.append(msg)


# ── special functions ───────────────────────────────────────────────────────
def igamc(a, x):
    """Regularised upper incomplete gamma Q(a, x) for a a positive multiple of 1/2."""
    if x <= 0:
        return 1.0
    k2 = round(2 * a)
    if k2 % 2 == 0:
        k = k2 // 2
        term, s = 1.0, 1.0
        for j in range(1, k):
            term *= x / j
            s += term
        return math.exp(-x) * s
    k = k2 // 2
    s = math.erfc(math.sqrt(x))
    term = math.exp(-x) * math.sqrt(x) / math.gamma(1.5)
    for j in range(1, k + 1):
        s += term
        term *= x / (j + 0.5)
    return s


def fft(a):
    """Mixed-radix Cooley-Tukey DFT (exp(-2 pi i jk / n)); any length."""
    n = len(a)
    if n == 1:
        return list(a)
    p = next((q for q in (2, 3, 5, 7) if n % q == 0), None)
    if p is None:
        return [sum(a[j] * cmath.exp(-2j * math.pi * j * k / n) for j in range(n)) for k in range(n)]
    m = n // p
    subs = [fft(a[r::p]) for r in range(p)]
    out = [0j] * n
    w = [cmath.exp(-2j * math.pi * k / n) for k in range(n)]
    for k in range(n):
        out[k] = sum(subs[r][k % m] * w[(r * k) % n] for r in range(p))
    return out


def fft2(a):
    """Iterative radix-2 FFT for power-of-two lengths (SP 800-22's sequences)."""
    n = len(a)
    a = list(a)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j |= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    size = 2
    while size <= n:
        w = cmath.exp(-2j * math.pi / size)
        half = size // 2
        ws = [w ** k for k in range(half)]
        for s in range(0, n, size):
            for k in range(half):
                u, v = a[s + k], a[s + k + half] * ws[k]
                a[s + k], a[s + k + half] = u + v, u - v
        size *= 2
    return a


# ── CIAT's five tests, ported as written (src/CL_Tests.c) ──────────────────
def _bits(bs):
    return [(b >> (7 - i)) & 1 for b in bs for i in range(8)]


def ciat_freq(bs):
    n = 8.0 * len(bs)
    s = sum(2 * x - 1 for x in _bits(bs))
    return math.erfc(abs(s) / math.sqrt(n) / math.sqrt(2.0))


def ciat_runs(bs, sp_count=False):
    b = _bits(bs)
    n = float(len(b))
    pi = sum(b) / n
    v = 1.0 + sum(1 for i in range(1, len(b)) if (b[i] != b[i - 1]) == sp_count)
    # CL_Tests.c counts EQUAL neighbours ((r&1) == (r&2)>>1) and adds 1: its "runs"
    # are V = 1 + #{i: b_i = b_{i-1}}, as written; SP 800-22 counts UNEQUAL ones
    # (sp_count=True).  No frequency prerequisite.
    q = abs(v - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)) if 0 < pi < 1 else float("inf")
    return math.erfc(q)


def ciat_dft(bs):
    b = _bits(bs)
    n = float(len(b))
    X = fft([2.0 * x - 1 for x in b])
    T = math.sqrt(3 * n)
    N0 = 0.95 * n / 2
    N1 = sum(1 for k in range(1, int(n / 2)) if abs(X[k]) < T)
    d = (N1 - N0) / math.sqrt(n * 0.95 * 0.05 / 2.0)
    return math.erfc(abs(d) / math.sqrt(2.0))


def ciat_serial(bs):
    b = _bits(bs)
    n = float(len(b))
    v1 = sum(b)
    v0 = len(b) - v1
    pairs = [0, 0, 0, 0]
    for i in range(1, len(b)):
        pairs[2 * b[i - 1] + b[i]] += 1
    pairs[2 * b[-1] + (bs[0] >> 7)] += 1            # one wrap bit: the first
    psi2 = 4 / n * sum(c * c for c in pairs) - n
    psi1 = 2 / n * (v0 * v0 + v1 * v1) - n
    p1 = igamc(1, (psi2 - psi1) / 2.0)
    p2 = igamc(0.5, (psi2 - 2 * psi1) / 2.0)
    return min(p1, p2)


def ciat_apen(bs, msb_wrap=False):
    b = _bits(bs)
    n = float(len(b))
    c2, c3 = [0] * 4, [0] * 8
    r = 0
    for i, x in enumerate(b):
        r = ((r << 1) | x) & 0xFFFFFFFF
        if i >= 1:
            c2[r & 3] += 1
            c3[r & 7] += 1      # from i = 1, so the first block is "0 b0 b1", as written
    w1 = bs[0] >> 7 if msb_wrap else bs[0] & 1    # `byteStr[0]&0x80>>7` == byteStr[0] & 1
    r = (r << 1) | w1
    c2[r & 3] += 1
    c3[r & 7] += 1
    r = (r << 1) | ((bs[0] & 0x40) >> 6)
    c3[r & 7] += 1

    def phi(c):
        s = 0.0
        for v in c:
            v /= n
            if v == 0:
                return float("nan")          # C: 0 * log(0) = NaN
            s += v * math.log(v)
        return s
    apen = phi(c2) - phi(c3)
    x2 = 2 * n * (math.log(2.0) - apen)
    return igamc(2, x2 / 2.0) if x2 == x2 else float("nan")


CIAT = {"freq": ciat_freq, "runs": ciat_runs, "dft": ciat_dft, "serial": ciat_serial,
        "apen": ciat_apen}


# ── SP 800-22 Rev. 1a, the same five tests ─────────────────────────────────
def _counts(x, n, m):
    """Overlapping m-bit pattern counts of the n-bit sequence x (first bit = MSB),
    cyclic (the first m-1 bits appended)."""
    if m == 0:
        return []
    full = (1 << n) - 1
    y = ((x << (m - 1)) | (x >> (n - m + 1))) if m > 1 else x
    # A_j's bit at position k (from the LSB) is bit j of the window ending there
    A = [(y >> (m - 1 - j)) & full for j in range(m)]
    out = []
    for p in range(1 << m):
        acc = full
        for j in range(m):
            acc &= A[j] if (p >> (m - 1 - j)) & 1 else ~A[j] & full
        out.append(bin(acc).count("1"))
    return out


def sp_freq(x, n):
    s = 2 * bin(x).count("1") - n
    return math.erfc(abs(s) / math.sqrt(n) / math.sqrt(2.0))


def sp_runs(x, n):
    pi = bin(x).count("1") / n
    if abs(pi - 0.5) >= 2.0 / math.sqrt(n):
        return 0.0
    v = 1 + bin((x ^ (x >> 1)) & ((1 << (n - 1)) - 1)).count("1")
    return math.erfc(abs(v - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)))


def sp_dft(x, n):
    s = [1.0 if (x >> (n - 1 - i)) & 1 else -1.0 for i in range(n)]
    X = fft2(s) if n & (n - 1) == 0 else fft(s)
    T = math.sqrt(math.log(1 / 0.05) * n)
    N0 = 0.95 * n / 2
    # k = 1 .. n/2 - 1.  Rev. 1a's text says "the first n/2 elements" (k = 0 .. n/2 - 1);
    # its worked example (§2.6.8, N1 = 4 at n = 10) counts without the DC term k = 0,
    # whose modulus is the frequency statistic anyway.  CIAT's loop starts at 1 too.
    N1 = sum(1 for k in range(1, n // 2) if abs(X[k]) < T)
    d = (N1 - N0) / math.sqrt(n * 0.95 * 0.05 / 4)
    return math.erfc(abs(d) / math.sqrt(2.0))


def _psi2(x, n, m):
    if m <= 0:
        return 0.0
    return (1 << m) / n * sum(c * c for c in _counts(x, n, m)) - n


def sp_serial(x, n, m=2):
    p0, p1, p2 = _psi2(x, n, m), _psi2(x, n, m - 1), _psi2(x, n, m - 2)
    return (igamc(2 ** (m - 2), (p0 - p1) / 2), igamc(2 ** (m - 3), (p0 - 2 * p1 + p2) / 2))


def sp_apen(x, n, m=2):
    def phi(mm):
        return sum((c / n) * math.log(c / n) for c in _counts(x, n, mm) if c)
    apen = phi(m) - phi(m + 1)
    return igamc(2 ** (m - 1), n * (math.log(2) - apen))


def sp_all(bs):
    """The six SP 800-22 p-values of one sequence (serial gives two)."""
    n = 8 * len(bs)
    x = int.from_bytes(bs, "big")
    s1, s2 = sp_serial(x, n)
    return {"freq": sp_freq(x, n), "runs": sp_runs(x, n), "dft": sp_dft(x, n),
            "serial1": s1, "serial2": s2, "apen": sp_apen(x, n)}


PVALS = ("freq", "runs", "dft", "serial1", "serial2", "apen")
PV_TEST = {"freq": "freq", "runs": "runs", "dft": "dft", "serial1": "serial",
           "serial2": "serial", "apen": "apen"}


def _bitstr(s):
    return int(s, 2), len(s)


def spec_examples():
    """SP 800-22 Rev. 1a's worked examples: (name, computed, published)."""
    out = []
    x, n = _bitstr("1011010101")
    out.append(("§2.1.8 frequency, n = 10", sp_freq(x, n), 0.527089))
    x, n = _bitstr("1001101011")
    out.append(("§2.3.8 runs, n = 10", sp_runs(x, n), 0.147232))
    x, n = _bitstr("0011011101")
    p1, p2 = sp_serial(x, n, 3)
    out.append(("§2.11.8 serial m = 3, P-value1", p1, 0.808792))
    out.append(("§2.11.8 serial m = 3, P-value2", p2, 0.670320))
    x, n = _bitstr("0100110101")
    out.append(("§2.12.8 approximate entropy m = 3", sp_apen(x, n, 3), 0.261961))
    x, n = _bitstr("1001010011")
    out.append(("§2.6.8 DFT, n = 10", sp_dft(x, n), 0.029523))
    return out


# ── the suite, with a seeded os.urandom ────────────────────────────────────
class _SeededOs:
    """Stands in for the suite module's `os`: urandom is a SHAKE-256 stream."""

    def __init__(self, seed):
        self._h = hashlib.shake_256(b"ciat_randomness/os/" + str(seed).encode())
        self._pos = 0

    def urandom(self, k):
        out = self._h.digest(self._pos + k)[self._pos:]
        self._pos += k
        return out

    def __getattr__(self, name):
        return getattr(os, name)


def load_suite(seed):
    spec = importlib.util.spec_from_file_location(
        "herradura_suite_ciat", os.path.join(ROOT, "Herradura cryptographic suite.py"))
    S = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, ["suite"]
    try:
        spec.loader.exec_module(S)
    finally:
        sys.argv = argv
    S.os = _SeededOs(seed)
    return S


def shake(label, nbytes):
    return hashlib.shake_256(b"ciat_randomness/" + label.encode()).digest(nbytes)


def stream(name, nbytes, draw=0):
    """`nbytes` bytes of the named stream, reproducibly; `draw` > 0 is an independent
    re-draw (fresh key, seeds and counter range)."""
    S = load_suite(SEED * 1000 + sum(map(ord, name)) + 7919 * draw)
    BA, n = S.BitArray, 256
    rng = random.Random("%d/%s" % (SEED, name) + ("/draw%d" % draw if draw else ""))
    K = BA(n, rng.getrandbits(n))
    kb = bytes(rng.getrandbits(8) for _ in range(32))
    poly = S.GF_POLY[n]
    out = bytearray()
    ctr = draw << 32

    def blk(v):
        return v.uint.to_bytes(32, "big") if hasattr(v, "uint") else int(v).to_bytes(32, "big")

    if name == "kem":
        h = S.qcmdpc_keygen(rng.getrandbits(255))[4]
    if name in ("hkex_gf", "hpke", "hpke_nl"):
        A = S.gf_pow(S.GF_GEN, rng.getrandbits(n) | 1, poly, n)
    while len(out) < nbytes:
        if name == "hske":
            out += blk(S.fscx_revolve(BA(n, ctr), K, S.I_VALUE))
        elif name == "a1":
            out += blk(S.hske_nla1_encrypt(BA(n, 0), K, BA(n, ctr)))
        elif name == "a2":
            out += blk(S.nl_fscx_revolve_v2(BA(n, ctr), K, S.R_VALUE))
        elif name == "a3":
            out += blk(S.nl_fscx_revolve_v3(BA(n, ctr), K, S.R3_VALUE))
        elif name == "twk":
            out += blk(S.twk_encrypt(BA(n, 0), kb, ctr, 0))
        elif name == "twk3":
            out += blk(S.twk_v3_encrypt(BA(n, 0), kb, ctr, 0))
        elif name == "duplex3":
            out += S.hske_nl_v3_duplex_encrypt(K, bytes(1024), b"", BA(n, ctr))[1]
        elif name == "hfscx":
            out += S.hfscx_256(ctr.to_bytes(8, "big"))
        elif name == "hkex_gf":
            out += blk(S.hkex_gf_agree(rng.getrandbits(n) | 1, A, poly, n))
        elif name == "hkex_rnl":
            N, q, p, pp, b = S.RNLN, S.RNLQ, S.RNLP, S.RNLPP, S.RNLB
            mb = S._rnl_poly_add(S._rnl_m_poly(N), S._rnl_rand_poly(N, q), q)
            sa, Ca = S._rnl_keygen(mb, N, q, p, b)
            sb, Cb = S._rnl_keygen(mb, N, q, p, b)
            Ka, hint = S._rnl_agree(sa, Cb, q, p, pp, N, S.KEYBITS)
            assert S._rnl_agree(sb, Ca, q, p, pp, N, S.KEYBITS, hint).uint == Ka.uint
            out += blk(Ka)
        elif name == "kem":
            out += blk(S.qcmdpc_encap(h, rng.getrandbits(255))[1])
        elif name == "hpke":
            out += blk(S.hpke_encrypt(BA(n, 0), A, poly, n)[1])
        elif name == "hpke_nl":            # the suite's HPKE-NL: E = v2(P, pub^r, n/4)
            r = BA.random(n).uint
            out += blk(S.nl_fscx_revolve_v2(BA(n, 0), BA(n, S.gf_pow(A, r, poly, n)), S.I_VALUE))
        else:
            raise ValueError(name)
        ctr += 1
    return bytes(out[:nbytes])


def control(name, nbytes):
    rng = random.Random("%d/control/%s" % (SEED, name))
    nbits = 8 * nbytes
    if name == "shake":
        return shake("reference", nbytes)
    if name == "biased":              # P(1) = 0.52: the frequency test's target
        bits = [1 if rng.random() < 0.52 else 0 for _ in range(nbits)]
    elif name == "markov":            # repeat the last bit w.p. 0.55: runs, serial, ApEn
        bits, last = [], rng.getrandbits(1)
        for _ in range(nbits):
            last = last if rng.random() < 0.55 else 1 - last
            bits.append(last)
    elif name == "periodic":          # a 64-bit word repeated per sequence: the DFT
        bits = []
        while len(bits) < nbits:
            w = [rng.getrandbits(1) for _ in range(64)]
            bits += w * (SEQ_BITS // 64)
        bits = bits[:nbits]
    else:
        raise ValueError(name)
    return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, nbits, 8))


# ── readings ────────────────────────────────────────────────────────────────
def dft_bin_masses(n):
    """The 10 uniformity bins' masses for the DFT p-value under the test's own model:
    d = (N1 - N0) / sd ~ N(0, 1), with N1 an integer."""
    N0, sd = 0.95 * n / 2, math.sqrt(n * 0.95 * 0.05 / 4)
    Phi = lambda z: 0.5 * math.erfc(-z / math.sqrt(2))
    w = [0.0] * 10
    for j in range(int(N0 - 12 * sd), int(N0 + 12 * sd) + 2):
        mass = Phi((j + 0.5 - N0) / sd) - Phi((j - 0.5 - N0) / sd)
        w[min(9, int(math.erfc(abs(j - N0) / sd / math.sqrt(2)) * 10))] += mass
    return w


def chi2_quantile_upper(df, a):
    lo, hi = 0.0, 1000.0
    for _ in range(200):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if igamc(df / 2.0, mid / 2.0) > a else (lo, mid)
    return hi


def uniformity_false_alarm(w, s):
    """P(P_T < 1e-4) for s sequences drawn with bin masses w: the chi-square is (to first
    order) non-central with df 9 and lambda = s * sum (w - 0.1)^2 / 0.1."""
    lam = s * sum((x - 0.1) ** 2 / 0.1 for x in w)
    x = chi2_quantile_upper(9, 1e-4)
    tot, term = 0.0, math.exp(-lam / 2)
    for k in range(400):
        tot += term * igamc((9 + 2 * k) / 2.0, x / 2.0)
        term *= (lam / 2) / (k + 1)
    return tot


def binom_tail(k, n, p):
    return sum(math.comb(n, j) * p ** j * (1 - p) ** (n - j) for j in range(k, n + 1))


def uniformity(ps):
    """SP 800-22 §4.2.2: chi-square of the p-values over 10 bins, as igamc(9/2, chi2/2)."""
    bins = [0] * 10
    for p in ps:
        bins[min(9, int(p * 10))] += 1
    e = len(ps) / 10.0
    return igamc(4.5, sum((b - e) ** 2 / e for b in bins) / 2.0)


def sp_reading(bs):
    seqs = [bs[i:i + SEQ_BITS // 8] for i in range(0, len(bs), SEQ_BITS // 8)]
    P = [sp_all(s) for s in seqs]
    out = {}
    for k in PVALS:
        ps = [r[k] for r in P]
        out[k] = [sum(1 for p in ps if p < ALPHA), uniformity(ps)]
    return out


def ciat_reading(bs):
    out = {}
    for t in TESTS:
        w = WINDOWS[t]
        ps = [CIAT[t](bs[i:i + w]) for i in range(0, len(bs) - w + 1, w)]
        out[t] = [sum(1 for p in ps if p >= ALPHA), len(ps)]
    return out


REDRAW = 4                       # a flagged stream is re-drawn at REDRAW x NSEQ sequences


def sp_rule_flags_k(r, nseq):
    lo = (1 - ALPHA) - 3 * math.sqrt(ALPHA * (1 - ALPHA) / nseq)
    return sorted({PV_TEST[k] for k, (nf, u) in r.items() if (nseq - nf) / nseq < lo or _unif_bad(k, u, 1e-4)})


def redraw(nm):
    """An independent sample of REDRAW x NSEQ sequences, read by SP 800-22's per-check rule."""
    bs = stream(nm, REDRAW * NSEQ * SEQ_BITS // 8, draw=1)
    r = sp_reading(bs)
    return {"sp": r, "flags": sp_rule_flags_k(r, REDRAW * NSEQ), "sha256": hashlib.sha256(bs).hexdigest()}


def fw_limits(nstreams):
    """(least failing count out of NSEQ, uniformity floor, CIAT z-test floor)."""
    a = FWER / (2 * nstreams * len(PVALS))
    k = next(k for k in range(NSEQ + 1) if binom_tail(k, NSEQ, ALPHA) <= a)
    return k, a, FWER / (nstreams * len(TESTS))


# The DFT's p-value depends on one integer count N1 (sd ~10 at n = 8192), so its p-values
# take a few dozen distinct values and SP 800-22 §4.2.2's 10-bin uniformity check rejects
# an ideal source far more often than its nominal 1e-4 (§2 computes the rate exactly).
# The DFT is read by its pass proportion only.
NO_UNIFORMITY = {"dft"}


def _unif_bad(k, u, floor):
    return k not in NO_UNIFORMITY and u < floor


def sp_fails(r, kmin, umin):
    return sorted({PV_TEST[k] for k, (nf, u) in r.items() if nf >= kmin or _unif_bad(k, u, umin)})


def sp_rule_flags(r):
    """SP 800-22 §4.2's own per-check rule (proportion interval; P_T >= 1e-4)."""
    return sp_rule_flags_k(r, NSEQ)


def ciat_fails(r, ref, zmin):
    bad = []
    for t in TESTS:
        a, n = r[t]
        b, m = ref[t]
        p = (a + b) / float(n + m)
        se = math.sqrt(p * (1 - p) * (1.0 / n + 1.0 / m)) or 1e-12
        z = (a / float(n) - b / float(m)) / se
        if math.erfc(abs(z) / math.sqrt(2)) < zmin:
            bad.append(t)
    return bad


# ── --capture-ciat ──────────────────────────────────────────────────────────
def ciat_cases():
    """The windows §1(a) holds the port to: random windows of each test's CryptoLocator
    size, plus a biased and a periodic one so small p-values are covered too."""
    rng = random.Random("%d/ciat-cases" % SEED)
    cases = []
    for t in TESTS:
        w = WINDOWS[t]
        for i in range(12):
            cases.append((t, bytes(rng.getrandbits(8) for _ in range(w)).hex()))
        cases.append((t, bytes((rng.getrandbits(8) | 0x11) for _ in range(w)).hex()))
        cases.append((t, (bytes([0x5a, 0xc3]) * w)[:w].hex()))
    return cases


def capture_ciat(harness):
    """`harness` reads "test hex" lines and prints "test hex p" with %.17g, calling
    CIAT's CLFreqTestSubstr / CLRunsTestSubstr / CLSerialTestSubstr / CLApEnTestSubstr /
    CLDFTTestSubstr on the window.  The pinned values came from CIAT's src/CL_Tests.c
    and cephes (src/cephes/double), compiled with gcc -O2 against a naive R2HC DFT in
    place of FFTW (the only external library CL_Tests.c calls)."""
    inp = "".join("%s %s\n" % c for c in ciat_cases())
    r = subprocess.run([harness], input=inp, capture_output=True, text=True, check=True)
    ref = [[l.split()[0], l.split()[1], float(l.split()[2])] for l in r.stdout.splitlines()]
    ref = [[t, h, None if p != p else p] for t, h, p in ref]       # C's NaN -> null
    P = json.load(open(PINNED)) if os.path.exists(PINNED) else {}
    P["ciat_reference"] = ref
    json.dump(P, open(PINNED, "w"), indent=1)
    print("pinned %d CIAT p-values" % len(ref))


# ── the gate ────────────────────────────────────────────────────────────────
def section_1(P):
    rule("§1  The tests are right")
    ref = P["ciat_reference"]
    cases = ciat_cases()
    check([(t, h) for t, h, _ in ref] == [list(c) for c in cases] or
          [(t, h) for t, h, _ in ref] == cases,
          "the pinned CIAT windows are ciat_cases()'s %d, seeded" % len(cases))
    for t in TESTS:
        rows = [(h, p) for tt, h, p in ref if tt == t]
        num = [(h, p) for h, p in rows if p is not None]
        err = max(abs(CIAT[t](bytes.fromhex(h)) - p) for h, p in num)
        nan = [h for h, p in rows if p is None]
        nan_ok = all(CIAT[t](bytes.fromhex(h)) != CIAT[t](bytes.fromhex(h)) for h in nan)
        check(err < 1e-9 and nan_ok, "(a) CIAT's %-6s on %d windows of %d bytes: the port "
              "reproduces CIAT's C p-values (max |diff| %.1e; least p %.2g%s)"
              % (t, len(rows), WINDOWS[t], err, min(p for _, p in num),
                 "; NaN where C gives NaN, %d window" % len(nan) if nan else ""))
    for name, got, pub in spec_examples():
        check(abs(got - pub) < 5e-7, "(b) SP 800-22 %s: %.6f (published %.6f)" % (name, got, pub))
    for t, f, what in (("runs", lambda b: ciat_runs(b, True), "counts EQUAL neighbours "
                        "where SP 800-22 counts unequal ones"),
                       ("apen", lambda b: ciat_apen(b, True), "wraps with the first byte's "
                        "LOW bit (`byteStr[0]&0x80>>7` is `byteStr[0] & 1`), not its first bit")):
        rows = [(h, p) for tt, h, p in ref if tt == t and p is not None]
        moved = sum(1 for h, p in rows if abs(f(bytes.fromhex(h)) - p) > 1e-9)
        check(moved > 0, "(c) CIAT's %s %s: as written it reproduces C on every window, "
              "corrected it misses %d of %d" % (t, what, moved, len(rows)))


BYTES = {}


def gf2_rank(vs):
    basis = []
    for v in vs:
        for b in basis:
            v = min(v, v ^ b)
        if v:
            basis.append(v)
    return len(basis)


def block_rank(bs):
    return gf2_rank(int.from_bytes(bs[i:i + 32], "big") for i in range(0, len(bs), 32))


def run_streams(names, ref_len):
    rows = {}
    for nm in names:
        t0 = time.time()
        bs = stream(nm, NSEQ * SEQ_BITS // 8) if nm in FAST + SLOW else control(nm, ref_len)
        BYTES[nm] = bs
        rows[nm] = {"sp": sp_reading(bs), "ciat": ciat_reading(bs),
                    "sha256": hashlib.sha256(bs).hexdigest()}
        rows[nm]["seconds"] = round(time.time() - t0, 1)
    return rows


def show(nm, r, kmin, umin, zmin, ref):
    sp = sp_fails(r["sp"], kmin, umin)
    ci = ciat_fails(r["ciat"], ref, zmin)
    worst = max(nf for nf, _ in r["sp"].values())
    lu = min(u for _, u in r["sp"].values())
    print("    %-9s SP 800-22: fails %-22s (most failing seqs %3d/%d, least P_T %.1e; "
          "SP rule flags %s) | CIAT windows: fails %s"
          % (nm, ",".join(sp) or "none", worst, NSEQ, lu, ",".join(sp_rule_flags(r["sp"])) or "none",
             ",".join(ci) or "none"), flush=True)
    return sp, ci


def section_2(P, kmin, umin, zmin):
    rule("§2  Controls: a CSPRNG passes, and every test fires")
    nb = NSEQ * SEQ_BITS // 8
    rows = run_streams(("shake", "biased", "markov", "periodic"), nb)
    ref = rows["shake"]["ciat"]
    got = {}
    for nm in ("shake", "biased", "markov", "periodic"):
        got[nm] = show(nm, rows[nm], kmin, umin, zmin, ref)
    check(got["shake"] == ([], []), "ACCEPT: the SHAKE-256 stream fails no test")
    fired_sp = set(got["biased"][0]) | set(got["markov"][0]) | set(got["periodic"][0])
    check("freq" in got["biased"][0] and "dft" in got["periodic"][0]
          and {"runs", "serial", "apen"} <= set(got["markov"][0]) and fired_sp >= set(TESTS),
          "every SP 800-22 test fires on its control: biased -> freq, Markov -> runs, serial, "
          "apen, periodic -> dft")
    fired_ci = set(got["biased"][1]) | set(got["markov"][1]) | set(got["periodic"][1])
    check(fired_ci >= set(TESTS), "every CIAT window test fires on some control (%s)"
          % ", ".join("%s: %s" % (k, ",".join(got[k][1])) for k in ("biased", "markov", "periodic")))
    rec = P.get("record", {})
    same = all(rec.get(nm, {}).get("sha256") == rows[nm]["sha256"] for nm in rows)
    check(same, "the control streams are the pinned ones (SHA-256)")
    w = dft_bin_masses(SEQ_BITS)
    fa100, fa400 = uniformity_false_alarm(w, NSEQ), uniformity_false_alarm(w, REDRAW * NSEQ)
    check(min(w) < 0.08 and max(w) > 0.12 and fa400 > 100 * 1e-4,
          "CONTROL for the DFT's exception (exact, no sampling): under the test's own null "
          "model (d ~ N(0,1), N1 an integer) its p-values sit on a lattice and the 10 bins get "
          "masses %.3f to %.3f, not 0.1; so the uniformity rule P_T < 1e-4 fires on an IDEAL "
          "source with probability %.1e at %d sequences and %.1e at %d (nominal 1e-4), and is "
          "not applied to the DFT" % (min(w), max(w), fa100, NSEQ, fa400, REDRAW * NSEQ))
    return ref


def section_34(P, names, kmin, umin, zmin, ref):
    rule("§3-§4  The suite's streams (%d x %d bits each)" % (NSEQ, SEQ_BITS))
    rec = P["record"]
    rows = run_streams(names, 0)
    for nm in names:
        sp, ci = show(nm, rows[nm], kmin, umin, zmin, ref)
        pin = rec[nm]
        check(rows[nm]["sha256"] == pin["sha256"] and rows[nm]["sp"]["freq"][0] == pin["sp"]["freq"][0]
              and [sp, ci] == [pin["sp_fails"], pin["ciat_fails"]],
              "%s: the stream and its verdicts are the pinned ones (fails SP 800-22: %s; CIAT "
              "windows: %s)" % (nm, ", ".join(sp) or "none", ", ".join(ci) or "none"))
        flags = sp_rule_flags(rows[nm]["sp"])
        if flags and not sp:
            rd = redraw(nm)
            check(rd["sha256"] == pin["redraw"]["sha256"] and rd["flags"] == pin["redraw"]["flags"] == [],
                  "%s: SP 800-22's per-check rule flags %s at %d sequences (under the family-wise "
                  "threshold); an independent re-draw of %d sequences flags nothing (%s)"
                  % (nm, ", ".join(flags), NSEQ, REDRAW * NSEQ,
                     ", ".join("%s %d" % (PV_TEST[k] + ("" if k in ("freq", "runs", "dft", "apen") else k[-1]),
                                         rd["sp"][k][0]) for k in PVALS if PV_TEST[k] in flags)))
    if "hpke" in names:
        rh, rn = block_rank(BYTES["hpke"]), block_rank(BYTES["hpke_nl"])
        check(rh == 130 and rn == 256,
              "WHY HPKE fails CIAT's 32-byte windows: its %d ciphertext blocks span only a "
              "%d-dimensional subspace of GF(2)^256 (HPKE-NL's span %d).  That is TODO #210's "
              "co-rank 126 of fscx_revolve's key map, seen without being looked for; SP 800-22 at "
              "8192 bits does not see it" % (len(BYTES["hpke"]) // 32, rh, rn))
    return rows


def regenerate():
    P = json.load(open(PINNED)) if os.path.exists(PINNED) else {}
    nstreams = len(FAST + SLOW)
    kmin, umin, zmin = fw_limits(nstreams)
    nb = NSEQ * SEQ_BITS // 8
    rows = run_streams(("shake", "biased", "markov", "periodic"), nb)
    ref = rows["shake"]["ciat"]
    rows.update(run_streams(FAST + SLOW, 0))
    for nm, r in rows.items():
        r["sp_fails"] = sp_fails(r["sp"], kmin, umin)
        r["ciat_fails"] = ciat_fails(r["ciat"], ref, zmin)
        if nm in FAST + SLOW and sp_rule_flags(r["sp"]) and not r["sp_fails"]:
            r["redraw"] = redraw(nm)
        print("  %-9s %6.1f s  SP fails %s  CIAT fails %s" % (nm, r["seconds"], r["sp_fails"], r["ciat_fails"]),
              flush=True)
    P.update({"what": "TODO #431: the suite's output streams under CIAT's five randomness tests",
              "seed": SEED, "seq_bits": SEQ_BITS, "nseq": NSEQ, "alpha": ALPHA, "fwer": FWER,
              "record": rows})
    json.dump(P, open(PINNED, "w"), indent=1)
    print("pinned", PINNED)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--regenerate", action="store_true")
    ap.add_argument("--capture-ciat", metavar="HARNESS")
    a = ap.parse_args()
    if a.capture_ciat:
        capture_ciat(a.capture_ciat)
        return
    if a.regenerate:
        regenerate()
        return
    print(__doc__.split("\n\n")[0])
    P = json.load(open(PINNED))
    kmin, umin, zmin = fw_limits(len(FAST + SLOW))
    print("\n  family-wise thresholds (FWER %.2f over %d streams): a stream fails a test when "
          ">= %d of %d sequences fail one of its p-values, or their uniformity P_T < %.1e; a "
          "CIAT window share fails at two-sided p < %.1e" % (FWER, len(FAST + SLOW), kmin, NSEQ,
                                                             umin, zmin))
    section_1(P)
    ref = section_2(P, kmin, umin, zmin)
    names = FAST if a.quick else FAST + SLOW
    section_34(P, names, kmin, umin, zmin, ref)
    if a.quick:
        print("\n  §3-§4 n/a under --quick for: %s" % ", ".join(SLOW))
    rule("§5  What it shows")
    print("""
  Every non-linear stream -- A1, A2, A3, twk, twk --v3, Duplex-V3, HFSCX-256, HKEX-GF,
  HKEX-RNL, the KEM key, HPKE-NL -- passes CIAT's five tests read SP 800-22's way and
  CryptoLocator's way.  Classical HSKE, a linear map of the plaintext, fails all five;
  HPKE's ciphertexts span 130 of 256 dimensions (TODO #210's co-rank), which CIAT's
  32-byte windows catch and SP 800-22 at 8192 bits does not.  Both rows are already
  demo-only.  Passing statistical tests is necessary, not sufficient: these say nothing
  about a key-recovery or distinguishing attack that a test does not model.""")
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
