#!/usr/bin/env python3
"""stern_l_sieving_isd.py -- TODO #429: the long Stern form, N = 2304, k = 1152, t = 144,
against sieving-style ISD and depth-3 BJMM.

stern_f_parameter_selection.py (§11.8.9) put `--level 128`'s instance at 137.4 bits by
depth-2 BJMM, 9.4 above the 128-bit crossing, and modelled neither sieving-style ISD
(Guo-Johansson-Nguyen 2023; Ducas-Esser-Etinski-Kirshanova, Eurocrypt 2024, "DEEK24")
nor depth-3 BJMM.  #428 found 2026 concrete sieving-ISD gains of the margin's size
(ePrint 2026/633: 5-12 bits over non-progressive sieving-ISD, 7-9 bits off HQC's state
of the art).  This script writes both attacks into cost formulas and costs the instance.

THE MODELS, written from DEEK24 (the Eurocrypt version, §3-§5):

  SievingISD (Algorithm 2 + 3, Theorem 3.1).  Puncture the [n, k] code to n' positions;
      e must put weight w' there (p1).  Sieve N weight-w' codewords of the punctured code
      through a tower of n' - k codes, N set by (C 2) = 4 C(n',w') / (C(w',w'/2)
      C(n'-w',w'/2)); the target is among them with p2 = N 2^(n'-k) / C(n',w') <= 1 (C 1).
      T = (p1 p2)^-1 T_NNS.  Two near-neighbour searches:
        GJN    (Lemma 4.2)   T_NNS = N C(w', w'/2), the deterministic filters 2026/633
                             builds its progressive sieve on;
        Hash   (Theorem 4.3) coded-hash LSF, centres of weight v, r = log C(w'/2, v) - log n':
                             T_NNS = N (C(w',v)/C(r,v) + C(w',v) 2^-r N C(w',v)/C(n',v)).
      DEEK24's best, RPC, is 0.0006 under Hash at the worst case and is not modelled.
  BJMM depth 3.  Weights p, p1 = p/2 + e1, p2 = p1/2 + e2 on k + l positions, each
      level's merge fixing as many syndrome bits as it has representations.

  §1  CALIBRATION, asymptotic.  Every model's exponent, maximised over the rate at the
      Gilbert-Varshamov distance, must land within 0.0005 of DEEK24's Table 1 (Prange
      0.1207, MMT 0.1116, BJMM 0.1020, Sisd-GJN 0.1169, Sisd-Hash 0.1007).  CONTROL:
      depth-2 BJMM misses Table 1's BJMM, so the check separates the depths.
  §2  THE POINT, asymptotic: R = 1/2, w = 1/16.  Sieving-ISD's exponent against BJMM's.
      CONTROL: at R = 0.4 on the GV distance the same comparison goes the other way
      (DEEK24: sieving beats BJMM for rates <= 0.6 at full distance), so "behind BJMM"
      is a property of Stern's weight, not of the formulas.
  §3  CONCRETE, N = 2304.  The same polynomial conventions as §11.8.9 (Gaussian
      elimination (n-k)^2 (n+k)/2, list elements at one operation; the sieve also pays
      its n' - k layers).  Depth-3 BJMM is held to BIKE's three levels as depth 2 is;
      then the binding attack, its margin over 128, and whether even 2026/633's full
      12-bit progressive gain brings sieving under it.

CAVEATS.  Heuristic cost models (DEEK24's Binary-Sieve Heuristic; BJMM's usual
independence), memory unconstrained, a few bits of polynomial-factor error.  The
progressive sieve itself is modelled only as its reported gain: 2026/633's PDF was not
readable (HTTP 403), so its 5-12 bits are taken from the abstract at their top end.
Both-May / May-Ozerov are not modelled (galactic at these lengths, §11.8.3).

Findings gate: exits non-zero if a finding stops reproducing.
Run:  python3 SecurityProofsCode/stern_l_sieving_isd.py [--quick]
      --quick : fewer optimiser restarts (~20 s); default ~1 min
"""

import argparse
import importlib.util
import math
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "stern_f_parameter_selection", os.path.join(HERE, "stern_f_parameter_selection.py"))
SP = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SP)
lc, l2, ladd, gauss = SP.lc, SP.l2, SP.ladd, SP.gauss

INF = float("inf")
FAILS = []
N, K, T = 2304, 1152, 144

# DEEK24 Table 1: worst-case time exponents (rate maximised, w on the GV bound)
TABLE1 = {"prange": 0.1207, "mmt": 0.1116, "bjmm3": 0.1020, "sisd_gjn": 0.1169,
          "sisd_hash": 0.1007}
TOL = 0.0005
PROGRESSIVE_GAIN = 12          # ePrint 2026/633: 5-12 bits; the top end is taken
BAR = 128


def check(ok, what):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", what))
    if not ok:
        FAILS.append(what)


def rule(title):
    print("\n" + "=" * 78 + "\n" + title + "\n" + "=" * 78)


# ---------------------------------------------------------------- asymptotic models
def H(x):
    if x <= 0 or x >= 1:
        return 0.0
    return -x * math.log2(x) - (1 - x) * math.log2(1 - x)


def Hb(a, b):
    """a H(b/a) = lim log2 C(an, bn) / n."""
    if a <= 0 or b <= 0:
        return 0.0
    return a * H(min(b / a, 1.0))


def Hinv(y):
    lo, hi = 0.0, 0.5
    for _ in range(80):
        m = (lo + hi) / 2
        lo, hi = (m, hi) if H(m) < y else (lo, m)
    return lo


def a_prange(_x, k, w):
    return H(w) - Hb(1 - k, w)


def _iters(Kl, p, w):
    return H(w) - Hb(Kl, p) - Hb(1 - Kl, w - p)


def a_bjmm2(x, k, w):
    l, p, e1 = x
    Kl = k + l
    if min(l, p, e1) < 0 or Kl > 1 or p > w or w - p > 1 - Kl or Kl - p < e1:
        return INF
    p1 = p / 2 + e1
    r1 = p + Hb(Kl - p, e1)
    if p1 > Kl or l < r1:
        return INF
    L2 = Hb(Kl / 2, p1 / 2)
    L1 = Hb(Kl, p1) - r1
    return _iters(Kl, p, w) + max(L2, 2 * L2 - r1, 2 * L1 - (l - r1), 0)


def a_mmt(x, k, w):
    return a_bjmm2((x[0], x[1], 0.0), k, w)


def a_bjmm3(x, k, w):
    l, p, e1, e2 = x
    Kl = k + l
    if min(l, p, e1, e2) < 0 or Kl > 1 or p > w or w - p > 1 - Kl or Kl - p < e1:
        return INF
    p1 = p / 2 + e1
    p2 = p1 / 2 + e2
    if p2 > Kl or Kl - p1 < e2:
        return INF
    r1 = p + Hb(Kl - p, e1)
    r2 = p1 + Hb(Kl - p1, e2)
    if not l >= r1 >= r2:
        return INF
    L3 = Hb(Kl / 2, p2 / 2)
    L2 = Hb(Kl, p2) - r2
    L1 = Hb(Kl, p1) - r1
    return _iters(Kl, p, w) + max(L3, 2 * L3 - r2, 2 * L2 - (r1 - r2), 2 * L1 - (l - r1), 0)


def _sisd(nu, wp, k, w):
    if not (k < nu <= 1 and 0 < wp <= w and wp / 2 <= nu - wp and w - wp <= 1 - nu):
        return None
    lp1 = Hb(nu, wp) + Hb(1 - nu, w - wp) - H(w)
    lam = Hb(nu, wp) - wp - Hb(nu - wp, wp / 2)               # (C 2)
    lp2 = lam + (nu - k) - Hb(nu, wp)                          # (4); (C 1) is lp2 <= 0
    return None if lp2 > 1e-12 else (lp1, lp2, lam)


def a_sisd_gjn(x, k, w):
    s = _sisd(x[0], x[1], k, w)
    if s is None:
        return INF
    lp1, lp2, lam = s
    return -lp1 - lp2 + lam + x[1]                             # Lemma 4.2


def a_sisd_hash(x, k, w):
    nu, wp, v = x
    s = _sisd(nu, wp, k, w)
    if s is None or not 0 < v <= wp / 2:
        return INF
    lp1, lp2, lam = s
    r = Hb(wp / 2, v)
    if v > r:
        return INF
    tvf = Hb(wp, v) - Hb(r, v)
    bucket = lam + Hb(wp, v) - Hb(nu, v)
    return -lp1 - lp2 + lam + max(tvf, Hb(wp, v) - r + bucket, 0)   # Theorem 4.3


def _nm(f, x0, scale, iters):
    n = len(x0)
    pts = [list(x0)] + [[x0[j] + (scale[j] if i == j else 0) for j in range(n)]
                        for i in range(n)]
    vals = [f(p) for p in pts]
    for _ in range(iters):
        o = sorted(range(n + 1), key=lambda i: vals[i])
        pts, vals = [pts[i] for i in o], [vals[i] for i in o]
        c = [sum(p[j] for p in pts[:-1]) / n for j in range(n)]
        xr = [2 * c[j] - pts[-1][j] for j in range(n)]
        fr = f(xr)
        if fr < vals[0]:
            xe = [3 * c[j] - 2 * pts[-1][j] for j in range(n)]
            fe = f(xe)
            pts[-1], vals[-1] = (xe, fe) if fe < fr else (xr, fr)
        elif fr < vals[-2]:
            pts[-1], vals[-1] = xr, fr
        else:
            xc = [(c[j] + pts[-1][j]) / 2 for j in range(n)]
            fc = f(xc)
            if fc < vals[-1]:
                pts[-1], vals[-1] = xc, fc
            else:
                for i in range(1, n + 1):
                    pts[i] = [(pts[0][j] + pts[i][j]) / 2 for j in range(n)]
                    vals[i] = f(pts[i])
    i = min(range(n + 1), key=lambda i: vals[i])
    return vals[i], pts[i]


MODELS = {"prange": (a_prange, None),
          "mmt": (a_mmt, lambda k, w: [(0, 0.15), (0, w)]),
          "bjmm2": (a_bjmm2, lambda k, w: [(0, 0.15), (0, w), (0, 0.02)]),
          "bjmm3": (a_bjmm3, lambda k, w: [(0, 0.2), (0, w), (0, 0.03), (0, 0.01)]),
          "sisd_gjn": (a_sisd_gjn, lambda k, w: [(k, 1), (0, w)]),
          "sisd_hash": (a_sisd_hash, lambda k, w: [(k, 1), (0, w), (0, w / 2)])}


def exponent(name, k, w, starts):
    f, box = MODELS[name]
    if box is None:
        return f(None, k, w)
    box = box(k, w)
    rng = random.Random(429)
    g = lambda x: f(x, k, w)
    best, tries = INF, 0
    while tries < starts:
        x0 = [rng.uniform(a, b) for a, b in box]
        if g(x0) == INF:
            continue
        tries += 1
        v, x = _nm(g, x0, [(b - a) / 10 for a, b in box], 1500)
        v, _ = _nm(g, x, [(b - a) / 100 for a, b in box], 1500)
        best = min(best, v)
    return best


# ------------------------------------------------------------------ concrete models
def c_sisd(n, k, t, step=4):
    """(log2 cost, n', w', v) over the GJN and Hash near-neighbour searches; the
    syndrome instance is a weight-t codeword of the [n, k + 1] code."""
    Kc = k + 1
    best = (INF, None, None, None)
    for npr in range(Kc + 2, n + 1, step):
        for wp in range(2, min(t, npr // 3) + 1, 2):
            lp1 = lc(npr, wp) + lc(n - npr, t - wp) - lc(n, t)
            lam = 2 + lc(npr, wp) - lc(wp, wp // 2) - lc(npr - wp, wp // 2)
            lp2 = lam + (npr - Kc) - lc(npr, wp)
            if lp2 > 0:
                continue
            base = -lp1 - lp2 + l2(npr - Kc)
            c = base + ladd(lam + lc(wp, wp // 2), gauss(n, k))
            if c < best[0]:
                best = (c, npr, wp, None)
            for v in range(1, wp // 2 + 1):
                r = lc(wp // 2, v) - l2(npr)
                if r < v:
                    continue
                tvf = lc(wp, v) - lc(int(r), v)
                bucket = lam + lc(wp, v) - lc(npr, v)
                tn = lam + ladd(tvf, lc(wp, v) - r + max(bucket, 0.0), 0.0)
                c = base + ladd(tn, gauss(n, k))
                if c < best[0]:
                    best = (c, npr, wp, v)
    return best


def c_bjmm3(n, k, t, pmax=80, lmax=500):
    """(log2 cost, p, e1, e2, l, l1, l2): depth-3 BJMM, §11.8.9's conventions."""
    best = (INF,)
    for p in range(4, min(t, pmax) + 1, 4):
        for e1 in range(0, 16):
            p1 = p // 2 + e1
            if p1 % 4:
                continue
            for e2 in range(0, 8):
                p2 = p1 // 2 + e2
                if p2 % 2:
                    continue
                for l in range(0, lmax + 1, 4):
                    Kl = k + l
                    if t - p > n - Kl:
                        continue
                    R1 = lc(p, p // 2) + lc(Kl - p, e1)
                    R2 = lc(p1, p1 // 2) + lc(Kl - p1, e2)
                    l1 = min(l, max(0, int(R1)))
                    l2_ = min(l1, max(0, int(R2)))
                    L3 = lc(Kl // 2, p2 // 2)
                    S2 = 2 * L3 - l2_
                    S1 = 2 * S2 - (l1 - l2_)
                    S0 = 2 * S1 - (l - l1)
                    good = (lc(Kl, p) + lc(n - Kl, t - p) - lc(n, t)
                            + min(0.0, R1 - l1) + min(0.0, R2 - l2_))
                    c = max(0.0, -good) + ladd(gauss(n, k), 3 + L3, 2 + S2, 1 + S1,
                                               S0 + l2(n - k))
                    if c < best[0]:
                        best = (c, p, e1, e2, l, l1, l2_)
    return best


# ----------------------------------------------------------------------- sections
def section1(starts):
    rule("§1  Calibration: DEEK24 Table 1, worst case over the rate at the GV distance")
    worst = {}
    for name in list(TABLE1) + ["bjmm2"]:
        worst[name] = max(exponent(name, k, Hinv(1 - k), starts) for k in (0.42, 0.44, 0.46))
    print("\n    %-10s %8s %8s" % ("model", "ours", "Table 1"))
    for name in worst:
        print("    %-10s %8.4f %8s" % (name, worst[name],
                                       "%.4f" % TABLE1[name] if name in TABLE1 else "-"))
    print()
    for name, pub in TABLE1.items():
        check(abs(worst[name] - pub) <= TOL,
              "%s lands within %.4f of DEEK24's %.4f (%.4f)" % (name, TOL, pub, worst[name]))
    check(abs(worst["bjmm2"] - TABLE1["bjmm3"]) > TOL,
          "CONTROL: depth-2 BJMM (%.4f) misses Table 1's BJMM %.4f, so the check separates "
          "the depths" % (worst["bjmm2"], TABLE1["bjmm3"]))


def section2(starts):
    rule("§2  The point R = 1/2, w = 1/16, asymptotic")
    e = {name: exponent(name, 0.5, 1 / 16, starts) for name in MODELS}
    print()
    for name, v in e.items():
        print("    %-10s 2^(%.5f n)   x 2304 = %6.1f" % (name, v, v * N))
    sieve = min(e["sisd_gjn"], e["sisd_hash"])
    print("\n  Sieving-ISD's best here is %+.1f bits against depth-2 BJMM and %+.1f against"
          "\n  depth 3, at n = 2304 and before polynomial factors."
          % ((sieve - e["bjmm2"]) * N, (sieve - e["bjmm3"]) * N))
    check(sieve > e["bjmm3"], "sieving-ISD's exponent is above depth-3 BJMM's at Stern's weight")
    check(e["prange"] > e["sisd_gjn"] > e["bjmm2"] > e["bjmm3"],
          "Prange > Sisd-GJN > BJMM depth 2 > depth 3 at the point")
    check(0 < (e["bjmm2"] - e["bjmm3"]) * N < 6,
          "depth 3 gains under 6 bits over depth 2 asymptotically (%.1f)"
          % ((e["bjmm2"] - e["bjmm3"]) * N))
    kg, wg = 0.4, Hinv(0.6)
    sg = exponent("sisd_hash", kg, wg, starts)
    bg = exponent("bjmm3", kg, wg, starts)
    check(sg < bg, "CONTROL: at R = 0.4 on the GV distance (w = %.4f) Sisd-Hash %.4f is UNDER "
          "BJMM %.4f, so the comparison can go either way" % (wg, sg, bg))
    return e


def section3(e):
    rule("§3  Concrete, N = 2304, k = 1152, t = 144")
    print("\n  Depth-3 BJMM against BIKE's published levels (message attack, DOOM -0.5 log2 r):")
    offs = []
    for lam, (r, _d, t) in sorted(SP.BIKE.items()):
        b3 = c_bjmm3(2 * r, r, t, lmax=300)[0] - 0.5 * l2(r)
        offs.append(b3 - lam)
        print("    BIKE-%d  2^%.1f  (%+.1f)" % (lam, b3, b3 - lam))
    check(all(abs(o) <= 2.0 for o in offs),
          "depth-3 BJMM lands within 2 bits of every BIKE level, as depth 2 does")
    b2 = SP.bjmm(N, K, T)
    b3 = c_bjmm3(N, K, T)
    sv = c_sisd(N, K, T)
    print("""
    BJMM depth 2   2^%.1f   (p, e1, l, l1) = %s
    BJMM depth 3   2^%.1f   (p, e1, e2, l, l1, l2) = %s
    sieving-ISD    2^%.1f   (n', w', v) = %s   (v = None: GJN filters)
    sieving-ISD less 2026/633's progressive %d bits: 2^%.1f
""" % (b2[0], b2[1:], b3[0], b3[1:], sv[0], sv[1:], PROGRESSIVE_GAIN, sv[0] - PROGRESSIVE_GAIN))
    binding = min(b3[0], sv[0] - PROGRESSIVE_GAIN)
    check(abs(b2[0] - 137.4) < 0.05, "depth 2 reproduces §11.8.9's 137.4 (%.1f)" % b2[0])
    check(b3[0] < b2[0] and b2[0] - b3[0] < 6,
          "depth 3 is under depth 2 by less than 6 bits (%.1f)" % (b2[0] - b3[0]))
    check(sv[0] / N >= min(e["sisd_gjn"], e["sisd_hash"]),
          "the concrete sieve is not under its own asymptotic exponent")
    check(sv[0] - PROGRESSIVE_GAIN > b3[0],
          "even less %d progressive bits, sieving-ISD stays above depth-3 BJMM" % PROGRESSIVE_GAIN)
    check(binding >= BAR + 5,
          "the binding attack (depth-3 BJMM, 2^%.1f) leaves N = 2304 at least 5 bits over "
          "%d (%.1f)" % (binding, BAR, binding - BAR))
    cross = None
    for n in range(2048, 2400, 32):
        if c_bjmm3(n, n // 2, n // 16)[0] >= BAR:
            cross = n
            break
    print("\n  Depth-3 BJMM first reaches 2^%d at N = %s (step 32; depth 2: 2144)." % (BAR, cross))
    check(cross is not None and 2144 < cross <= 2304,
          "depth 3 moves the 128-bit crossing above depth 2's 2144 but not past 2304 (%s)" % cross)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    print(__doc__.split("\n\n")[0])
    starts = 10 if a.quick else 30
    section1(starts)
    e = section2(starts)
    section3(e)
    print()
    if FAILS:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAILS))
        return 1
    print("*** OK: every finding reproduced ***")
    return 0


if __name__ == "__main__":
    sys.exit(main())
