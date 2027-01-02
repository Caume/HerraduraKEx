#!/usr/bin/env python3
"""TODO #498: does random noise in parallel with Stern's shuffle hide it?

TODO #495 showed that one leaked Fisher-Yates permutation of one challenge-0
round gives the Stern private key.  TODO #498 asks whether "hiding" -- random
processing noise run in parallel with the operation -- would stop that.  There
is no power setup here, so this is a SIMULATED leakage model, and what it
shows holds in the model, not on silicon.

THE MODEL.  The shuffle is an instrumented copy of the shipped
`_stern_gen_perm` (held to it in §1).  Each Fisher-Yates step i leaks two 8-bit
values, the swap index j and the value x it moves into position i (x is the
permutation's final entry at i).  Each value leaks in K time samples ("points of
interest"), sample k being a fixed bit-weighted sum of the value's bits (a
different weighting per sample, as different instructions have) plus Gaussian
noise sigma.  The attacker knows the weightings (a profiled, template attacker)
and the public weight-t vector sigma(e) = sigma(r) XOR sigma(y) of a
challenge-0 round.  For each of its t positions it ranks every step by how well
that step's x-leak matches; the key is found after at most the product of the
true ranks guesses.  That product, in bits, is the verdict ("work"); blind
guessing costs about t log2 n.  It is one attack, not the best one: an attacker
who combines the positions (information-set decoding with soft information)
does better, so the work figures are upper bounds on what the noise buys.

"PARALLEL NOISE" with m dummy words: m random bytes processed in the SAME time
samples as x, so every sample of x also carries their leak.  They are the same
dummies in all K samples (one dummy value leaks through every instruction), so
the attacker cannot average them away within the trace.  For m = 1 the attacker
marginalises the dummy exactly; for m >= 2 it uses the Gaussian approximation
with the dummies' full covariance, which is not optimal.

SECTIONS (each a verdict; what did not run is reported n/a):

  §1  the instrumented copy equals the shipped `_stern_gen_perm` (n = 64, 256).
  §2  positive control: with no countermeasure the attack breaks the key at
      n = 64 and n = 256.  A model in which unprotected code survives is broken.
  §3  parallel noise on the moved value: the work rises steeply with one dummy
      word and then levels off well below blind guessing.
  §4  the index channel.  Noise on x does not touch j, and the permutation
      follows from the j sequence alone: decoding j and rebuilding sigma
      recovers the key.  So software noise on the data is not enough; the index
      computation (and the PRNG producing it) must be covered too.
  §5  averaging.  Noise that is fresh in every trace hides a value processed
      ONCE (a round's permutation), but not one processed in every signature,
      such as the long-term key e (y = e XOR r, every round): averaging T traces
      recovers it.  So e needs masking, not hiding.
  §6  code polymorphism: V functionally equal variants of the step, each
      leaking j through its own bit weightings, one chosen at random per step.
      If their costs differ, the trace shows which ran and the attacker uses
      that variant's template; if not, it marginalises over all V.  Either
      way every variant still processes the same value j, so at K = 16 the
      j leaks still give the key.  Variants help only if they process j under
      a different random encoding, and that is masking.
  §7  masks defined by polymorphic code: variant v computes on j XOR c_v, c_v
      a constant in its code, the variant chosen at random per step.  With
      IDENTICAL code apart from the constant, and the constant never leaking,
      the j leaks no longer give the key; with different code per variant the
      attacker identifies the variant, so the mask, and the key falls.  Under
      averaging (a first-order fixed-vs-random t-test) 16 constants still leak
      a value used in every trace, and 256 constants, every mask value, do
      not.  The model's key assumption, that an immediate constant and the
      address of the variant's code never leak, is not tested here and is
      known to fail on cores whose instruction fetch leaks.

  §8  first-order masking of the shuffle (TODO #499, option 1a): a masked copy
      of `_stern_gen_perm` -- Boolean shares of the PRNG state and key through
      NL-FSCX v1 (Goubin's B2A/A2B conversions around its addition), Lemire's
      j = (v R) >> 32 on arithmetic shares, j turned into shares (ja + jb)
      mod R by masking with r uniform on [2^b, 2^63), the swap done by rotating
      the pool by ja so that no address depends on j, pool entries XOR-masked.
      Its output equals the shipped generator's at (n, N) = (32, 32), (64, 64)
      and (256, 256).  Every intermediate value (every ALU result, every
      address) leaks its Hamming weight, with Gaussian noise of variance 1
      added to each sample's variance; a fixed-vs-random pi_seed Welch t-test
      over all of them, at n = N = 32, with a Bonferroni threshold for
      family-wise error 1e-3: the unprotected copy fails it, the masked copy
      passes it, and the masked copy with the index recombined once (a
      plausible bug) fails it, so the test fires.  Two more controls:
      drawing r with one bit forced (r = rand | 2^b, the prototype's first
      version) makes the conversion's output leak, and the uniform draw does
      not; masks drawn from 16 fixed streams (option 1b: masks from constants
      in 16 code copies) fail the t-test.  FIRST ORDER ONLY: two leaks
      combined (ja and jb, say) give j, and the HW model is not a device.

Deterministic: every random value comes from random.Random(<literal seed>).

Exit status: non-zero if any section fails.  --quick: fewer trials.

Usage: python3 SecurityProofsCode/sca_hiding_model.py [--quick]
"""
import argparse
import importlib.util
import math
import os
import random
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_suite():
    """The SHIPPED Python suite, not a copy (TODO #416's rule)."""
    spec = importlib.util.spec_from_file_location(
        "herradura_suite", os.path.join(ROOT, "src/python/herradura_suite.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Report:
    def __init__(self):
        self.fails, self.passes = [], 0

    def check(self, ok, what):
        print("  [%s] %s" % ("PASS" if ok else "FAIL", what), flush=True)
        if ok:
            self.passes += 1
        else:
            self.fails.append(what)
        return ok


def fy_instrumented(hs, pi_seed, N):
    """A copy of `_stern_gen_perm` that also returns each step's (i, j, x):
    the swap index and the value moved into position i."""
    n = pi_seed.size
    nb = n // 8
    key = pi_seed.rotated(n // 8)
    perm = list(range(N))
    st = pi_seed.copy()
    buf, cursor, steps = b"", nb, []
    for i in range(N - 1, 0, -1):
        if cursor + 4 > nb:
            st = hs.nl_fscx_v1(st, key)
            buf, cursor = st.bytes, 0
        v = int.from_bytes(buf[cursor:cursor + 4], "big")
        cursor += 4
        j = (v * (i + 1)) >> 32
        steps.append((i, j, perm[j]))
        perm[i], perm[j] = perm[j], perm[i]
    return perm, steps


class Device:
    """K fixed bit weightings (one per time sample) and the noise sigma."""

    def __init__(self, K, sigma, seed):
        R = random.Random(seed)
        self.K, self.sigma = K, sigma
        w = [[R.uniform(0.2, 1.8) for _ in range(8)] for _ in range(K)]
        self.L = [[sum(wk[b] for b in range(8) if x >> b & 1) for x in range(256)] for wk in w]
        self.mu = [sum(Lk) / 256 for Lk in self.L]
        self.C = [[sum((self.L[a][x] - self.mu[a]) * (self.L[b][x] - self.mu[b])
                       for x in range(256)) / 256 for b in range(K)] for a in range(K)]

    def leak(self, x, dummies, rng):
        return [self.L[k][x] + sum(self.L[k][d] for d in dummies) + rng.gauss(0, self.sigma)
                for k in range(self.K)]

    def scorer(self, m):
        """log-likelihood of value y given one step's K samples, with m dummies."""
        K, s2 = self.K, self.sigma ** 2
        if m == 0:
            return lambda S, y: -sum((S[k] - self.L[k][y]) ** 2 for k in range(K)) / (2 * s2)
        if m == 1:
            def ll1(S, y):
                tot = 0.0
                for d in range(256):
                    q = sum((S[k] - self.L[k][y] - self.L[k][d]) ** 2 for k in range(K))
                    tot += math.exp(-q / (2 * s2))
                return math.log(tot + 1e-300)
            return ll1
        Ci = invert([[m * self.C[a][b] + (s2 if a == b else 0.0) for b in range(K)]
                     for a in range(K)])

        def llg(S, y):
            r = [S[k] - self.L[k][y] - m * self.mu[k] for k in range(K)]
            return -sum(r[a] * Ci[a][b] * r[b] for a in range(K) for b in range(K)) / 2
        return llg


def invert(M):
    n = len(M)
    A = [row[:] + [float(i == j) for j in range(n)] for i, row in enumerate(M)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(A[r][c]))
        A[c], A[p] = A[p], A[c]
        f = A[c][c]
        A[c] = [v / f for v in A[c]]
        for r in range(n):
            if r != c:
                g = A[r][c]
                A[r] = [a - g * b for a, b in zip(A[r], A[c])]
    return [row[n:] for row in A]


def random_perm_steps(hs, n, rng):
    seed = hs.BitArray(n, rng.getrandbits(n))
    return fy_instrumented(hs, seed, n)


def moved_value_work(hs, dev, n, m, trials, rng):
    """Median work, in bits, of the moved-value attack on one round's shuffle."""
    t = max(2, n // 16)
    ll = dev.scorer(m)
    works = []
    for _ in range(trials):
        perm, steps = random_perm_steps(hs, n, rng)
        S = {i: dev.leak(x, [rng.randrange(256) for _ in range(m)], rng) for i, _j, x in steps}
        work = 0.0
        for bit in rng.sample(range(n), t):     # e's support; sigma(e) is public
            y = perm[bit]
            true = ll(S[bit], y) if bit else -1e300
            rank = sum(1 for i in range(1, n) if i != bit and ll(S[i], y) >= true)
            work += math.log2(1 + rank)
        works.append(work)
    return statistics.median(works)


def index_attack(hs, dev, n, trials, rng):
    """Key recoveries from the j leaks alone (no countermeasure touches j)."""
    t = max(2, n // 16)
    ll = dev.scorer(0)
    ok = 0
    for _ in range(trials):
        perm, steps = random_perm_steps(hs, n, rng)
        guess = list(range(n))
        for i, j, _x in steps:
            S = dev.leak(j, [], rng)
            jh = max(range(i + 1), key=lambda c: ll(S, c))
            guess[i], guess[jh] = guess[jh], guess[i]
        e = rng.sample(range(n), t)
        inv = {v: k for k, v in enumerate(guess)}
        ok += sorted(inv[perm[b]] for b in e) == sorted(e)
    return ok


def polymorphic_index_attack(hs, devs, n, trials, rng):
    """§6: each step runs one of the variants in `devs`, chosen at random; the
    attacker does not know which, and marginalises over their templates."""
    t = max(2, n // 16)
    K, s2 = devs[0].K, devs[0].sigma ** 2
    ok = 0
    for _ in range(trials):
        perm, steps = random_perm_steps(hs, n, rng)
        guess = list(range(n))
        for i, j, _x in steps:
            S = rng.choice(devs).leak(j, [], rng)

            def ll(c):
                return math.log(sum(math.exp(-sum((S[k] - d.L[k][c]) ** 2 for k in range(K)) / (2 * s2))
                                    for d in devs) + 1e-300)
            jh = max(range(i + 1), key=ll)
            guess[i], guess[jh] = guess[jh], guess[i]
        e = rng.sample(range(n), t)
        inv = {v: k for k, v in enumerate(guess)}
        ok += sorted(inv[perm[b]] for b in e) == sorted(e)
    return ok


def masked_index_attack(hs, devs, consts, n, trials, rng):
    """§7: variant v leaks j XOR consts[v] through devs[v]'s weightings."""
    t = max(2, n // 16)
    K, s2 = devs[0].K, devs[0].sigma ** 2
    V = len(consts)
    ok = acc = 0
    for _ in range(trials):
        perm, steps = random_perm_steps(hs, n, rng)
        guess = list(range(n))
        for i, j, _x in steps:
            v = rng.randrange(V)
            S = devs[v].leak(j ^ consts[v], [], rng)

            def ll(c):
                return math.log(sum(math.exp(-sum((S[k] - devs[u].L[k][c ^ consts[u]]) ** 2
                                                  for k in range(K)) / (2 * s2))
                                    for u in range(V)) + 1e-300)
            jh = max(range(i + 1), key=ll)
            acc += jh == j
            guess[i], guess[jh] = guess[jh], guess[i]
        e = rng.sample(range(n), t)
        inv = {v: k for k, v in enumerate(guess)}
        ok += sorted(inv[perm[b]] for b in e) == sorted(e)
    return ok, acc / (trials * (n - 1))


def tvla_masked(dev, consts, T, rng):
    """Largest first-order Welch t over the K samples: a fixed byte against
    random bytes, each trace masked by a constant chosen at random."""
    x0 = rng.randrange(256)
    cls = []
    for fixed in (True, False):
        rows = []
        for _ in range(T):
            x = x0 if fixed else rng.randrange(256)
            rows.append(dev.leak(x ^ rng.choice(consts), [], rng))
        cls.append(rows)
    best = 0.0
    for k in range(dev.K):
        a = [r[k] for r in cls[0]]
        b = [r[k] for r in cls[1]]
        t = (statistics.fmean(a) - statistics.fmean(b)) / math.sqrt(
            statistics.variance(a) / len(a) + statistics.variance(b) / len(b))
        best = max(best, abs(t))
    return best


def averaging(dev, m, T, trials, rng):
    """A fixed byte leaked in T traces with m fresh dummies each: ML from the mean."""
    K = dev.K
    ok = 0
    for _ in range(trials):
        x = rng.randrange(256)
        acc = [0.0] * K
        for _ in range(T):
            s = dev.leak(x, [rng.randrange(256) for _ in range(m)], rng)
            acc = [a + b for a, b in zip(acc, s)]
        mean = [a / T for a in acc]
        guess = min(range(256), key=lambda y: sum(
            (mean[k] - dev.L[k][y] - m * dev.mu[k]) ** 2 for k in range(K)))
        ok += guess == x
    return ok


# --- §8: first-order masking (TODO #499) -------------------------------------

def _rol(x, s, n):
    s %= n
    return ((x << s) | (x >> (n - s))) & ((1 << n) - 1) if s else x


def _fscx(a, b, n):
    return a ^ b ^ _rol(a, 1, n) ^ _rol(b, 1, n) ^ _rol(a, -1, n) ^ _rol(b, -1, n)


class HWLeak:
    """Records the Hamming weight of every value it is given, in order."""

    def __init__(self):
        self.v = []

    def __call__(self, x):
        self.v.append(bin(x).count("1"))


def _noleak(x):
    pass


def b2a(xp, r, g, K, L):
    """Goubin: x = xp ^ r  ->  A with x = A + r mod 2^K."""
    M = (1 << K) - 1
    T = xp ^ g; L(T); T = (T - g) & M; L(T); T ^= xp; L(T); g ^= r; L(g)
    A = xp ^ g; L(A); A = (A - g) & M; L(A); A ^= T; L(A)
    return A


def a2b(A, r, g, K, L):
    """Goubin: x = A + r mod 2^K  ->  x ^ r."""
    M = (1 << K) - 1
    G = (2 * g) & M; L(G); x = g ^ r; L(x); O = g & x; L(O); x = G ^ A; L(x)
    g ^= x; L(g); g &= r; L(g); O ^= g; L(O); g = G & A; L(g); O ^= g; L(O)
    for _ in range(K - 1):
        g = G & r; L(g); g ^= O; L(g); T = G & A; L(T); g ^= T; L(g); G = (2 * g) & M; L(G)
    x ^= G; L(x)
    return x


def masked_nl(a0, a1, b0, b1, n, R, L):
    """nl_fscx_v1(a, b) = fscx(a, b) ^ ROL(a + b, n/4) on Boolean shares."""
    M = (1 << n) - 1
    f0 = _fscx(a0, b0, n); L(f0); f1 = _fscx(a1, b1, n); L(f1)
    Aa = b2a(a0, a1, R.getrandbits(n), n, L)
    Ab = b2a(b0, b1, R.getrandbits(n), n, L)
    S0 = (Aa + Ab) & M; L(S0); S1 = (a1 + b1) & M; L(S1)
    s = a2b(S0, S1, R.getrandbits(n), n, L)
    o0 = f0 ^ _rol(s, n // 4, n); L(o0); o1 = f1 ^ _rol(S1, n // 4, n); L(o1)
    return o0, o1


def mod_shares(x0, x1, xbits, Rng, R, L, forced=False):
    """Boolean shares of x < 2^xbits  ->  (ja, jb) with x mod Rng = (ja + jb) mod Rng.
    r > x always, so x = A + r - 2^64 exactly; r uniform on [2^xbits, 2^63)
    makes A within 2^(xbits-63) of independent of x.  forced: the flawed draw
    r = rand | 2^xbits, whose low bits fix a window that moves with x."""
    if forced:
        r = R.getrandbits(63) | (1 << xbits)
    else:
        r = R.getrandbits(63)
        while r < (1 << xbits):
            r = R.getrandbits(63)
    t = x0 ^ r; L(t); t ^= x1; L(t)
    A = b2a(t, r, R.getrandbits(64), 64, L)
    ja = A % Rng; L(ja); jb = (r - (1 << 64)) % Rng; L(jb)
    return ja, jb


def masked_gen_perm(seed, n, N, R, L, bug=False):
    """Masked `_stern_gen_perm` (N a power of two): returns (P, vm), P[k] ^ vm
    being the shipped permutation."""
    nb = n // 8
    m = R.getrandbits(n); s0, s1 = seed ^ m, m
    k0, k1 = _rol(s0, n // 8, n), _rol(s1, n // 8, n)
    vm = R.randrange(N)
    P = [k ^ vm for k in range(N)]
    for x in P:
        L(x)
    cursor, buf0, buf1 = nb, b"", b""
    for i in range(N - 1, 0, -1):
        Rng = i + 1
        if cursor + 4 > nb:
            f = R.getrandbits(n); s0 ^= f; s1 ^= f; L(s0); L(s1)
            f = R.getrandbits(n); k0 ^= f; k1 ^= f; L(k0); L(k1)
            s0, s1 = masked_nl(s0, s1, k0, k1, n, R, L)
            buf0, buf1, cursor = s0.to_bytes(nb, "big"), s1.to_bytes(nb, "big"), 0
        v0 = int.from_bytes(buf0[cursor:cursor + 4], "big")
        v1 = int.from_bytes(buf1[cursor:cursor + 4], "big")
        cursor += 4
        L(v0); L(v1)
        K = 32 + Rng.bit_length(); MK = (1 << K) - 1   # v * Rng < 2^K
        r = R.getrandbits(64); t = v0 ^ r; L(t); t ^= v1; L(t)
        A = b2a(t, r, R.getrandbits(64), 64, L)        # v = A + r mod 2^64
        XA = (A * Rng) & MK; L(XA); XR = (r * Rng) & MK; L(XR)
        X = a2b(XA, XR, R.getrandbits(K), K, L)       # v * Rng = X ^ XR
        J0 = X >> 32; L(J0); J1 = XR >> 32; L(J1)      # j = J0 ^ J1
        ja, jb = mod_shares(J0, J1, Rng.bit_length(), Rng, R, L)
        if bug:
            L((ja + jb) % Rng)
        tmp = [0] * Rng
        for k in range(Rng):
            a = k + ja - (Rng if k + ja >= Rng else 0); L(a); tmp[k] = P[a]; L(tmp[k])
        u, w = jb, (Rng - 1 - ja) % Rng; L(u); L(w)
        tmp[u], tmp[w] = tmp[w], tmp[u]; L(tmp[u]); L(tmp[w])
        for k in range(Rng):
            a = k + ja - (Rng if k + ja >= Rng else 0); L(a); P[a] = tmp[k]; L(P[a])
    return P, vm


def plain_gen_perm(hs, seed, n, N, L):
    """The unprotected generator, leaking the same kinds of value."""
    nb = n // 8
    key, st = hs.BitArray(n, _rol(seed, n // 8, n)), hs.BitArray(n, seed)
    perm, cursor, buf = list(range(N)), nb, b""
    for i in range(N - 1, 0, -1):
        if cursor + 4 > nb:
            st = hs.nl_fscx_v1(st, key); L(st.uint); buf, cursor = st.bytes, 0
        v = int.from_bytes(buf[cursor:cursor + 4], "big"); cursor += 4; L(v)
        j = (v * (i + 1)) >> 32; L(j); L(perm[j]); L(perm[i])
        perm[i], perm[j] = perm[j], perm[i]
    return perm


def welch_max(gen, T, rng, var_noise=1.0):
    """Fixed-vs-random over the seed: the largest |t| over all points, and the
    number of points.  gen(seed, leak) runs one trace."""
    fixed = rng.getrandbits(32)
    acc = []
    for cls in (0, 1):
        S = Q = None
        for _ in range(T):
            L = HWLeak()
            gen(fixed if cls == 0 else rng.getrandbits(32), L)
            v = L.v
            if S is None:
                S, Q = list(v), [x * x for x in v]
            else:
                S = [a + b for a, b in zip(S, v)]
                Q = [a + b * b for a, b in zip(Q, v)]
        acc.append((S, Q))
    (S0, Q0), (S1, Q1) = acc
    best = 0.0
    for p in range(len(S0)):
        m0, m1 = S0[p] / T, S1[p] / T
        v0 = Q0[p] / T - m0 * m0 + var_noise
        v1 = Q1[p] / T - m1 * m1 + var_noise
        best = max(best, abs(m0 - m1) / math.sqrt((v0 + v1) / T))
    return best, len(S0)


def bonferroni(P, alpha=1e-3):
    return statistics.NormalDist().inv_cdf(1 - alpha / (2 * P))


def conversion_t(forced, T, rng):
    """§8 control: the largest |t| of mod_shares alone, x = 31 against random
    x < 32, R = 32.  With the forced bit, A's low six bits run over the window
    (x, x + 32], so x = 31 moves their mean weight by about 0.5 from the
    average: the largest shift there is."""
    x0 = 31

    def gen(x, L):
        m = rng.getrandbits(5)
        mod_shares(x ^ m, m, 5, 32, rng, L, forced)
    rows = []
    for cls in (0, 1):
        tr = []
        for _ in range(T):
            L = HWLeak(); gen(x0 if cls == 0 else rng.randrange(32), L); tr.append(L.v)
        rows.append(tr)
    best = 0.0
    for p in range(len(rows[0][0])):
        a = [r[p] for r in rows[0]]; b = [r[p] for r in rows[1]]
        va, vb = statistics.pvariance(a) + 1, statistics.pvariance(b) + 1
        best = max(best, abs(statistics.fmean(a) - statistics.fmean(b)) / math.sqrt((va + vb) / T))
    return best, len(rows[0][0])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    q = a.quick
    hs = load_suite()
    rep = Report()

    print("§1 the instrumented copy is the shipped generator")
    rng = random.Random(4981)
    same = all(fy_instrumented(hs, s, n)[0] == hs._stern_gen_perm(s, n)
               for n in (64, 256) for s in [hs.BitArray(n, rng.getrandbits(n)) for _ in range(10)])
    rep.check(same, "the copy's permutation equals _stern_gen_perm's, 10 seeds at n = 64 and at n = 256")

    dev4 = Device(4, 0.25, 4982)
    t64, t256 = 4 * 6, 16 * 8
    print("§2 positive control: no countermeasure (K = 4 samples per value, sigma = 0.25)")
    base64 = moved_value_work(hs, dev4, 64, 0, 20 if q else 40, random.Random(4983))
    base256 = moved_value_work(hs, dev4, 256, 0, 6 if q else 12, random.Random(4984))
    rep.check(base64 <= 8, "n = 64: median work %.1f bits of %d blind -- broken" % (base64, t64))
    rep.check(base256 <= 24, "n = 256: median work %.1f bits of %d blind -- broken" % (base256, t256))

    print("§3 parallel noise on the moved value (the same m dummies in every sample)")
    row = {}
    for m in (1, 4, 16):
        row[m] = moved_value_work(hs, dev4, 64, m, 10 if q else 20, random.Random(4985 + m))
    print("  n = 64 median work: m=0 %.1f, " % base64 +
          ", ".join("m=%d %.1f" % (m, row[m]) for m in row) + " (of %d)" % t64)
    rep.check(row[1] >= base64 + 6 and row[16] >= row[1] and row[16] < t64 - 2,
              "n = 64: one dummy word adds at least 6 bits, more add less, and none reaches blind")
    w256 = moved_value_work(hs, dev4, 256, 4, 4 if q else 8, random.Random(4990))
    rep.check(w256 >= base256 + 48 and w256 < t256,
              "n = 256: m = 4 dummies raise the median work from %.1f to %.1f bits, short of %d"
              % (base256, w256, t256))

    print("§4 the index channel: noise on the data leaves j, and j gives sigma")
    dev16 = Device(16, 0.25, 4991)
    tr = 15 if q else 30
    got = index_attack(hs, dev16, 256, tr, random.Random(4992))
    rep.check(got >= tr * 2 // 3,
              "n = 256, K = 16: the j leaks alone give the key in %d of %d trials" % (got, tr))

    print("§5 averaging: fresh noise does not hide a value processed in every trace")
    one = averaging(dev4, 16, 1, 40, random.Random(4993))
    T = 2048 if q else 4096
    many = averaging(dev4, 16, T, 10 if q else 20, random.Random(4994))
    tm = 10 if q else 20
    rep.check(one <= 4 and many >= tm * 8 // 10,
              "m = 16: one trace identifies the byte %d/40 times; %d traces, %d/%d" % (one, T, many, tm))

    print("§6 code polymorphism: 16 equal-cost variants, chosen at random per step")
    variants = [Device(16, 0.25, 5000 + v) for v in range(16)]
    tp = 4 if q else 8
    gp = polymorphic_index_attack(hs, variants, 256, tp, random.Random(4995))
    rep.check(gp >= tp * 3 // 4,
              "n = 256, K = 16: the j leaks still give the key in %d of %d trials" % (gp, tp))

    print("§7 masks defined by polymorphic code (16 constants)")
    consts = random.Random(4996).sample(range(256), 16)
    same = [Device(16, 0.25, 4991)] * 16
    tq = 3 if q else 6
    ok_same, acc_same = masked_index_attack(hs, same, consts, 256, tq, random.Random(4997))
    rep.check(ok_same == 0 and acc_same < 0.4,
              "identical code: j right in %.2f of steps, the key in %d of %d trials" % (acc_same, ok_same, tq))
    ok_dist, acc_dist = masked_index_attack(hs, variants, consts, 256, tq, random.Random(4998))
    rep.check(ok_dist >= tq * 2 // 3,
              "different code per variant: j right in %.2f of steps, the key in %d of %d trials"
              % (acc_dist, ok_dist, tq))
    T7 = 2000 if q else 4000
    t16 = tvla_masked(dev16, consts, T7, random.Random(4999))
    t256 = tvla_masked(dev16, list(range(256)), T7, random.Random(5100))
    rep.check(t16 > 4.5 and t256 < 4.5,
              "first-order t-test over %d traces a class: 16 constants |t| = %.1f (leaks), "
              "256 constants |t| = %.1f (does not)" % (T7, t16, t256))

    print("§8 first-order masking of the shuffle (TODO #499)")
    rng = random.Random(4990)
    same = all([x ^ vm for x in P] == hs._stern_gen_perm(hs.BitArray(n, sd), N)
               for n, N in ((32, 32), (64, 64), (256, 256))
               for sd in [rng.getrandbits(n) for _ in range(10)]
               for P, vm in [masked_gen_perm(sd, n, N, rng, _noleak)])
    rep.check(same, "the masked copy's permutation, unmasked, equals _stern_gen_perm's, "
                    "10 seeds at (n, N) = (32, 32), (64, 64), (256, 256)")
    T8 = 800 if q else 3000
    r8 = random.Random(4991)
    tp, Pp = welch_max(lambda sd, L: plain_gen_perm(hs, sd, 32, 32, L), T8, r8)
    tm, Pm = welch_max(lambda sd, L: masked_gen_perm(sd, 32, 32, r8, L), T8, r8)
    tb, Pb = welch_max(lambda sd, L: masked_gen_perm(sd, 32, 32, r8, L, bug=True), T8, r8)
    zp, zm, zb = bonferroni(Pp), bonferroni(Pm), bonferroni(Pb)
    rep.check(tp > zp, "unprotected, %d traces a class: max |t| = %.1f over %d points > %.2f -- leaks"
              % (T8, tp, Pp, zp))
    rep.check(tm < zm, "masked, %d traces a class: max |t| = %.1f over %d points < %.2f -- no first-order leak"
              % (T8, tm, Pm, zm))
    rep.check(tb > zb, "masked with the index recombined once: max |t| = %.1f > %.2f -- the test fires"
              % (tb, zb))
    Tc = 6000 if q else 20000
    tf, Pc = conversion_t(True, Tc, random.Random(4992))
    tu, _ = conversion_t(False, Tc, random.Random(4993))
    zc = bonferroni(Pc)
    rep.check(tf > zc and tu < zc,
              "the index conversion alone, %d traces a class: r with a forced bit |t| = %.1f (leaks), "
              "r uniform |t| = %.1f (does not), threshold %.2f" % (Tc, tf, tu, zc))
    seeds16 = random.Random(4994).sample(range(1 << 30), 16)
    r1b = random.Random(4995)
    t1b, P1b = welch_max(lambda sd, L: masked_gen_perm(
        sd, 32, 32, random.Random(r1b.choice(seeds16)), L), T8, r1b)
    rep.check(t1b > bonferroni(P1b),
              "masks from 16 fixed streams (option 1b's constants): max |t| = %.1f > %.2f -- leaks"
              % (t1b, bonferroni(P1b)))

    if rep.fails:
        print("*** FAILED: %d of %d checks ***" % (len(rep.fails), rep.passes + len(rep.fails)))
        return 1
    print("*** OK: %d checks: noise slows a single-trace attack on the moved values, "
          "but leaves the index channel and averaging open, polymorphism alone does not close it, polymorphic masks do only in the model, and first-order masking passes the t-test that the unprotected shuffle fails ***" % rep.passes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
