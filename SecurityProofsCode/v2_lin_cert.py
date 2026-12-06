#!/usr/bin/env python3
"""v2_lin_cert.py — TODO #433 (split from #257): the window certificate on NL-FSCX v2's LINEAR
axis, solved at n = 256.

HSKE-NL-A2 and `twk` rest on v2's key-averaged linear per-round cost at n = 256 staying at or
above 0.865 (TODO #345).  #257's seventh pass (§11.44, local_certificate_n256.py) solved a
window-potential certificate at n = 256 on the DIFFERENTIAL axis only.  This gate builds the
linear one (v2_lin_cert.c, read its header): for any potential phi made of k-bit window
functions, mu >= min over edges of w + phi(gamma) - phi(gamma'), and that minimum is a pass
over bit positions.  The seventh pass's DP kept non-negative carry slots; on correlations
that drops every sign cancellation and certifies about 0.  Here each DP state carries the
convex hull of the SIGNED carry vectors that reach it, which makes the pass EXACT.  The best
table F is found by trust-region constraint generation (HiGHS) from the DP's traced edges.
Whatever table the search stops at, the DP's value at it is a sound floor.

  §1  THE DP IS EXACT.  With random tables at n = 7 and 8 (k = 3, 4), the DP's value equals
      the brute-force minimum of w + phi(gamma) - phi(gamma') over every edge.  CONTROL:
      keeping one vertex per hull (an inner approximation) overshoots it, so a DP that lost
      part of the reachable set would show.
  §2  WHY THE HULL.  At the pinned n = 20 tables the seventh pass's relaxation (absolute
      values) certifies nothing: every value is negative.
  §3  NEVER ABOVE MU.  The pinned n = 20 certificates (k = 4; eight keys with exact mu)
      re-derive from their tables and are at most mu.
  §4  THE SOLVER REPRODUCES.  (default; needs highspy, else a NOTE) one n = 20 key re-solved
      from F = 0 gives its pinned certificate.
  §5  AT n = 256.  The pinned tables for four keys (seed 4340, #434's) re-derive.  Each
      search stopped when the LP inside the final trust region (radius 0.001) agreed with the
      certificate to 1e-4.  The certified value is concave in the table, so that is close to
      the certificate's best, but the stopping rule does not bound the gap.
  §6  WHAT THIS CHANGES.  Prose.

Deterministic; the pinned tables are in v2_lin_cert.json (--regenerate rebuilds them, ~1.5 h
at 8 threads, needs highspy).  Needs a C compiler (absent means FAIL).  Exits non-zero if a finding stops
reproducing.

Run:  python3 SecurityProofsCode/v2_lin_cert.py [--quick]
      --quick : §1-§3 and §5                                (~10 s on an aarch64 SBC)
      default : adds §1 at more seeds and §4               (~20 s)
"""

import argparse
import json
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CSRC = os.path.join(HERE, "v2_lin_cert.c")
PINNED = os.path.join(HERE, "v2_lin_cert.json")
N20 = os.path.join(HERE, "v2_fail_n20.json")
BAR = 0.865
K = 4
SEED256 = 4340
N256, ITERS256 = 4, 500       # n = 256: keys, and the cap on trust-region iterations per key
FAIL = []
EXE = None


def rule(t):
    print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78)


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg), flush=True)
    if not ok:
        FAIL.append(msg)


def build():
    global EXE
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        print("  no C compiler found (gcc/cc/clang): this gate cannot run.")
        sys.exit(1)
    exe = os.path.join(tempfile.mkdtemp(prefix="v2lc_"), "v2_lin_cert")
    r = subprocess.run([cc, "-O3", "-fopenmp", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:
        r = subprocess.run([cc, "-O3", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr)
        print("  v2_lin_cert.c FAILED TO BUILD with a present compiler")
        sys.exit(1)
    EXE = exe


# ── the round ───────────────────────────────────────────────────────────────────
def Tm(d, a, v):
    s = -1.0 if v else 1.0
    if d == 0:
        return ((0.0 if a else 1.0, 0.0), (s / 2, (-s if a else s) / 2))
    return ((s / 2, (-s if a else s) / 2), (0.0, 0.0 if a else 1.0))


def corr(n, d, g, b):
    p0, p1 = 1.0, 0.0
    for i in range(n):
        M = Tm((d >> i) & 1, ((g ^ b) >> i) & 1, (b >> i) & 1)
        p0, p1 = p0 * M[0][0] + p1 * M[1][0], p0 * M[0][1] + p1 * M[1][1]
    return p0 + p1


def Mx(x, n):
    m = (1 << n) - 1
    return (x ^ ((x << 1 | x >> (n - 1)) & m) ^ ((x >> 1 | x << (n - 1)) & m)) & m


def wins(x, n, k):
    return [sum(((x >> ((s + j) % n)) & 1) << j for j in range(k)) for s in range(n)]


def delta(B, n):
    m = (1 << n) - 1
    v = (B * (((B + 1) & m) >> 1)) & m
    r = n // 4
    return ((v << r) | (v >> (n - r))) & m


def dp(n, d, k, F, ntr=0, **env):
    e = dict(os.environ)
    e.update({a: str(b) for a, b in env.items()})
    inp = "%d %d %d\n%x\n" % (n, k, ntr, d) + " ".join("%.17g" % x for x in F) + "\n"
    r = subprocess.run([EXE], input=inp, capture_output=True, text=True, env=e)
    if r.returncode:
        raise RuntimeError("v2_lin_cert: rc=%d %s" % (r.returncode, r.stderr))
    out = r.stdout.split("\n")
    tr = [tuple(int(x, 16) for x in l.split()) for l in out[1:] if l.strip()]
    return float(out[0].split()[1]), tr


def certify(n, d, k, iters=300, r0=0.25, rmin=1e-3, ntr=512, tol=1e-4):
    """Trust-region constraint generation.  The LP over the traced edges, restricted to a box of
    radius r around the best certified table, proposes a table; the DP certifies it and traces
    new edges.  A step is taken when it gains at least a tenth of what the LP predicted (then r
    doubles), otherwise r halves.  Returns (certified, F, lp)."""
    import numpy as np
    import highspy
    P = 1 << k
    dw = wins(d, n, k)
    NV = P * P
    Fc = [0.0] * NV
    bc, tr = dp(n, d, k, Fc, ntr)
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    inf = highspy.kHighsInf
    lo, hi = np.full(1 + NV, -inf), np.full(1 + NV, inf)
    lo[0], hi[0] = -1e3, 1e3
    h.addVars(1 + NV, lo, hi)
    cc = np.zeros(1 + NV)
    cc[0] = -1
    h.changeColsCost(1 + NV, np.arange(1 + NV, dtype=np.int32), cc)
    seen = set()

    def add(tr):
        st, ix, vl, up = [], [], [], []
        for g, gp in tr:
            if (g, gp) in seen or not g or not gp:
                continue
            c = abs(corr(n, d, g, Mx(gp, n)))
            if c < 1e-300:
                continue
            seen.add((g, gp))
            co = {}
            for a, dd in zip(wins(g, n, k), dw):
                co[a * P + dd] = co.get(a * P + dd, 0) + 1.0
            for a, dd in zip(wins(gp, n, k), dw):
                co[a * P + dd] = co.get(a * P + dd, 0) - 1.0
            st.append(len(ix))
            ix.append(0)
            vl.append(1.0)
            for q, v in co.items():
                if v:
                    ix.append(1 + q)
                    vl.append(-v)
            up.append(-math.log2(c))
        if st:
            h.addRows(len(st), np.full(len(st), -inf), np.array(up), len(ix), np.array(st, dtype=np.int32),
                      np.array(ix, dtype=np.int32), np.array(vl))
        return len(st)

    add(tr)
    r, t = r0, 1e9
    for _ in range(iters):
        Fa = np.array(Fc)
        h.changeColsBounds(NV, np.arange(1, 1 + NV, dtype=np.int32), Fa - r, Fa + r)
        h.run()
        sol = h.getSolution().col_value
        t, Fl = sol[0], list(sol[1:])
        if t - bc < tol:
            if r <= rmin:
                break
            r = max(rmin, r / 4)
            continue
        b, tr = dp(n, d, k, Fl, ntr)
        new = add(tr)
        if b - bc > 0.1 * (t - bc):
            bc, Fc, r = b, Fl, min(4.0, r * 2)
        else:
            r = max(rmin, r / 2)
            if r <= rmin and new == 0:
                break
    return bc, Fc, t


# ── sections ────────────────────────────────────────────────────────────────────
def brute_min(n, d, k, F):
    P = 1 << k
    dw = wins(d, n, k)
    ph = [sum(F[a * P + dd] for a, dd in zip(wins(x, n, k), dw)) for x in range(1 << n)]
    best = float("inf")
    for g in range(1, 1 << n):
        for gp in range(1, 1 << n):
            c = abs(corr(n, d, g, Mx(gp, n)))
            if c > 1e-15:
                best = min(best, -math.log2(c) + ph[g] - ph[gp])
    return best


def section_1(quick):
    rule("§1  The hull DP is exact")
    cases = [(7, 3, 1), (7, 4, 2), (8, 4, 3)] + ([] if quick else [(7, 3, 4), (8, 4, 5), (8, 3, 6)])
    worst, over = 0.0, 0
    for n, k, seed in cases:
        rnd = random.Random(seed)
        d = rnd.getrandbits(n)
        F = [rnd.uniform(-1, 1) for _ in range((1 << k) ** 2)]
        ex = brute_min(n, d, k, F)
        v, _ = dp(n, d, k, F)
        bad, _ = dp(n, d, k, F, BADHULL=1)
        worst = max(worst, abs(v - ex))
        over += bad > ex + 1e-9
    check(worst < 1e-9, "on %d random tables at n = 7-8 (k = 3, 4) the DP equals the brute-force minimum of "
          "w + phi(gamma) - phi(gamma') over every edge (largest difference %.1e)" % (len(cases), worst))
    check(over > 0, "CONTROL: one vertex per hull overshoots the minimum on %d of %d tables, so a DP that "
          "lost part of the reachable set would show" % (over, len(cases)))


def section_2_3(P):
    rule("§2  Why the hull, and §3  never above mu (pinned n = 20 certificates)")
    rel, ok, gaps, shares = [], True, [], []
    for e in P["n20"]:
        v, _ = dp(20, e["delta"], K, e["F"])
        a, _ = dp(20, e["delta"], K, e["F"], NOSLOT=1)
        rel.append((v, a))
        ok &= abs(v - e["cert"]) < 1e-6
        gaps.append(e["mu"] - v)
        shares.append(v / e["mu"])
    check(all(a <= 0 < v for v, a in rel), "at every pinned table the seventh pass's relaxation (absolute "
          "values) certifies nothing -- its value is negative, largest %.3f -- where the hull certifies %.3f-%.3f"
          % (max(a for _, a in rel), min(v for v, _ in rel), max(v for v, _ in rel)))
    check(ok, "the %d pinned n = 20 certificates (k = %d) re-derive from their tables" % (len(P["n20"]), K))
    check(min(gaps) >= -1e-9, "each is at most exact mu (least gap %.3f); the share of mu certified is "
          "%.2f-%.2f, mean %.2f" % (min(gaps), min(shares), max(shares), sum(shares) / len(shares)))


def section_4(P):
    rule("§4  The solver reproduces")
    try:
        import highspy  # noqa: F401
        import numpy  # noqa: F401
    except ImportError:
        print("  NOTE: highspy/numpy not installed, so the re-solve is skipped (n/a).  pip install highspy")
        return
    e = P["n20"][0]
    b, _, t = certify(20, e["delta"], K)
    check(abs(b - e["cert"]) < 1e-6, "n = 20, delta = %x re-solved from F = 0: %.6f (pinned %.6f; LP %.6f)"
          % (e["delta"], b, e["cert"], t))


def section_5(P):
    rule("§5  At n = 256")
    vals, ok = [], True
    for e in P["n256"]:
        v, _ = dp(256, int(e["delta"], 16), K, e["F"])
        ok &= abs(v - e["cert"]) < 1e-6
        vals.append(v)
    check(ok, "the %d pinned n = 256 certificates re-derive: %s" % (len(vals), " ".join("%.3f" % x for x in vals)))
    check(max(vals) < BAR and min(vals) > 0, "every one is positive and below the 0.865 bar (mean %.3f, "
          "largest %.3f)" % (sum(vals) / len(vals), max(vals)))


def section_6():
    rule("§6  What this changes")
    print("""  v2's linear axis now has the seventh pass's certificate, made exact by carrying signed
  hulls instead of non-negative slots (the slot relaxation certifies nothing here).  With
  4-bit windows it certifies 0.14-0.54 of exact mu at n = 20 (mean 0.41).  At n = 256 the
  four sampled keys get 0.065-0.450 (mean 0.27) against 0.865: about the share of the bar
  that the differential certificate reached against 1.71 (§11.44: 0.54-0.90).  The window
  certificate does not reach the bar at the deployed width, as the sixth and seventh passes'
  falling share predicted.  No rating moves: HSKE-NL-A2 and `twk` stay conjectured.""")


def regenerate():
    rows = json.load(open(N20))["rows"]
    rows = rows[:: len(rows) // 8][:8]
    out = {"what": "TODO #433: pinned window-certificate tables (k = 4) for v2's linear axis", "k": K,
           "n20": [], "n256": []}
    for r in rows:
        d = delta(r[1], 20)
        b, F, t = certify(20, d, K)
        out["n20"].append({"B": r[1], "delta": d, "mu": r[3][0], "cert": b, "lp": t, "F": F})
        json.dump(out, open(PINNED, "w"))
        print("n=20 %x cert %.6f mu %.4f" % (d, b, r[3][0]), flush=True)
    rnd = random.Random(SEED256)
    for _ in range(N256):
        d = delta(rnd.getrandbits(256), 256)
        b, F, t = certify(256, d, K, iters=ITERS256)
        out["n256"].append({"delta": "%x" % d, "cert": b, "lp": t, "F": F})
        print("n=256 cert %.6f" % b, flush=True)
        json.dump(out, open(PINNED, "w"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--regenerate", action="store_true")
    a = ap.parse_args()
    print(__doc__.split("\n\n")[0])
    build()
    if a.regenerate:
        regenerate()
        return
    P = json.load(open(PINNED))
    section_1(a.quick)
    section_2_3(P)
    if not a.quick:
        section_4(P)
    section_5(P)
    section_6()
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
