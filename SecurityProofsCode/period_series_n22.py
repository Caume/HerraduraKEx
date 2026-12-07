#!/usr/bin/env python3
"""period_series_n22.py — TODO #257 (twenty-fifth pass): the period from n = 19 to
n = 22, the next one in n = 256's residue class -- E[mu] still rises, and the
per-period ratio does NOT fall further.

§11.51 (period_series_n20.py) left #257's item (1) at one question: whether the
per-period ratio of P(n) = E[mu_{n+3}] - E[mu_n] holds or keeps falling.  A held
ratio levels E[mu] well above the criteria; a falling one leaves it near 2x or
below.  The next period in the n = 1 (mod 3) class, the class of n = 256, is
P(19), and it needs one exact solve at n = 22 per pair.  §11.53's implicit-edge
mode of the certified solver does that in ~9 min (linear) to ~19 min
(differential) at under 1 GB, so the cell was solved at §11.50's size.

  §1  THE PINNED SAMPLE.  500 pairs per axis from period_series_n19.py's own
      draws() (seed 2257, start n = 19), pinned in period_series_n22.json because
      the cell is ~36 h at 7 solves in parallel on an aarch64 SBC.  The gate shows
      the file is the WHOLE seeded sample and re-solves part of it.

  §2  THE PERIOD TO n = 22.
      (a) E[mu_19] agrees between two independent samples -- the end of P(16)
          (period_series_n19.json) and the start of P(19) (this file).
      (b) E[mu] still RISES over the new period: P(19) is 25 / 34 standard
          errors above zero.
      (c) P still falls from P(16) to P(19), on both axes.
      (d) The ratio does NOT fall further: P(19)/P(16) = 0.78 / 0.87, at or above
          P(16)/P(13) = 0.68 / 0.79 (+1.8 / +1.8 standard errors -- not a rise,
          but not the further fall §11.51 left open).
      (e) The local exponent does not steepen (printed, with its error).
      E[mu_22] = 2.774 / 1.452 over uniform deltas.

  §3  WHERE THE MEASURED RATIOS WOULD LEAVE E[mu].  Printed, not scored: held at
      the new ratio, E[mu] would level near 3.5 / 2.4; held at the previous
      period's lower ratio, near 3.2 / 2.0.  Both are scenarios, not bounds.

  §4  WHAT THIS CHANGES.  Prose.

The verdicts are computed from the pinned files, so they cannot flake; the
re-solves use the certified C solver, so no C compiler is a FAILURE, not a skip.

Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/period_series_n22.py [--quick | --full]
      --quick      : re-solve the n = 19 end of 2 pinned pairs per axis, and one
                     whole linear pair at n = 22                (~4 min on an aarch64 SBC)
      default      : the n = 19 end of 8 pairs per axis, and the same n = 22 pair
                                                                 (~11 min)
      --full       : re-solve every pinned pair, both ends       (~240 h single-core)
      --regenerate : rebuild period_series_n22.json in parallel, then exit (~36 h
                     at --workers 7; one n = 22 solve stays under 1 GB here)
"""

import argparse
import importlib.util
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PINNED = os.path.join(HERE, "period_series_n22.json")
FAIL = []

N0, K = 19, 500
NAME = {0: "differential", 1: "linear"}
CRITERION = {0: 4 / 3, 1: 2 / 3}
BAR = {0: 1.710, 1: 0.865}        # §11.60's share-held bars at n = 256
SHIFT = {0: 0.04, 1: 0.03}        # control: a further fall, ~1 period's worth
WHOLE_PAIR = 181                  # the quickest pinned linear pair at n = 22 (~1.5 min)


def rule(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)


def check(cond, what):
    print("  [%s] %s" % ("PASS" if cond else "FAIL", what))
    if not cond:
        FAIL.append(what)
    return cond


def _load(name):
    path = os.path.join(HERE, name)
    spec = importlib.util.spec_from_file_location(name[:-3], path)
    mod = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, [name]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


PS = _load("period_series_n19.py")   # draws(), period_stats(), load_pinned(), curvature()
P20 = _load("period_series_n20.py")  # load_pinned(): the period from n = 17
ESL = PS.ESL                         # the certified C solver


def _solve(job):
    axis, d, e, exe = job
    ESL.EXE = exe
    return ESL.cmu(N0, d, axis)[0], ESL.cmu(N0 + 3, e, axis, implicit=True)[0]


def regenerate(workers):
    from multiprocessing import Pool
    ESL.build()
    cells = []
    with Pool(workers) as pool:
        for axis in (0, 1):
            jobs = [(axis, d, e, ESL.EXE) for d, e in PS.draws(N0, K, axis)]
            mus = pool.map(_solve, jobs, chunksize=1)
            cells.append({"n": N0, "axis": axis,
                          "mu": [[round(a, 9), round(b, 9)] for a, b in mus]})
            print("  n = %d, %s: %d pairs" % (N0, NAME[axis], K), flush=True)
    what = ("TODO #257 twenty-fifth pass: exact mu (certified_cycle_mean.c; n = 22 in "
            "its implicit-edge mode) of each (delta, three-bit insertion) pair drawn by "
            "period_series_n19.py's draws() (seed %d) for the period starting at n = %d, "
            "in draw order: [mu_%d(delta), mu_%d(inserted)]." % (PS.SEED, N0, N0, N0 + 3))
    with open(PINNED, "w") as f:
        f.write('{"what": %s,\n "seed": %d,\n "cells": [\n' % (json.dumps(what), PS.SEED))
        f.write(",\n".join('  {"n": %d, "axis": %d, "mu": %s}'
                           % (c["n"], c["axis"], json.dumps(c["mu"], separators=(",", ":")))
                           for c in cells))
        f.write("\n ]}\n")


def load_pinned():
    with open(PINNED) as f:
        doc = json.load(f)
    return doc["seed"], {(c["n"], c["axis"]): c["mu"] for c in doc["cells"]}


def mean_se(v):
    m = sum(v) / len(v)
    return m, math.sqrt(sum((x - m) ** 2 for x in v) / (len(v) - 1) / len(v))


# ═══════════════════════════════════════════════════════════════════════════
# §1  the pinned sample is the seeded sample, and the solver reproduces it
# ═══════════════════════════════════════════════════════════════════════════
def section_1(seed, pinned, k19, full):
    rule("§1  The pinned sample is the seeded sample, and the solver reproduces it")
    print("""Every pair below was drawn by period_series_n19.py's draws() -- the same seed and
the same coupling as §11.50 and §11.51 -- and solved exactly by §11.42's certified C
solver, the n = 22 end in §11.53's implicit-edge mode (the same certified mu, without
the edge list in memory).  The cell is ~36 h of solving, so it is pinned; this
section shows that the file holds the WHOLE seeded sample, in draw order, and
re-solves part of it: the cheap n = 19 end of a prefix, and one whole pair.
""")
    check(seed == PS.SEED and set(pinned) == {(N0, 0), (N0, 1)}
          and all(len(v) == K for v in pinned.values()),
          "the pinned file is seed %d's period starting at n = %d, %d pairs on each "
          "axis -- no pair was dropped" % (PS.SEED, N0, K))
    worst, done, whole = 0.0, 0, 0
    for axis in (0, 1):
        draws = PS.draws(N0, K, axis)
        for i, ((d, e), (m0, m3)) in enumerate(zip(draws, pinned[(N0, axis)])):
            if not full and i >= k19:
                break
            worst = max(worst, abs(ESL.cmu(N0, d, axis)[0] - m0))
            done += 1
            if full:
                worst = max(worst, abs(ESL.cmu(N0 + 3, e, axis, implicit=True)[0] - m3))
                whole += 1
    if not full:
        d, e = PS.draws(N0, K, 1)[WHOLE_PAIR]
        m0, m3 = pinned[(N0, 1)][WHOLE_PAIR]
        worst = max(worst, abs(ESL.cmu(N0, d, 1)[0] - m0),
                    abs(ESL.cmu(N0 + 3, e, 1, implicit=True)[0] - m3))
        whole = 1
    check(worst < 1e-8,
          "re-solving reproduces the pinned mu: the n = 19 end of %d pairs, and %d "
          "whole pair(s) including the n = 22 solve (max |diff| %.1e)"
          % (done, whole, worst))


# ═══════════════════════════════════════════════════════════════════════════
# §2  the period to n = 22
# ═══════════════════════════════════════════════════════════════════════════
def section_2(cells):
    rule("§2  The period to n = 22")
    print("""P(n) = E[mu_{n+3}] - E[mu_n] with §11.50's estimator (run-count control variate at
its exact mean).  Periods 7 -> 19 are §11.50's pinned sample, 17 -> 20 is §11.51's,
19 -> 22 is new.  n = 22, like n = 256, is 1 (mod 3).
""")
    plan = PS.PLAN + ((17, 500), (N0, K))
    P = {}
    for axis in (0, 1):
        print("  %s" % NAME[axis].upper())
        print("  %9s  %6s  %8s  %7s" % ("period", "pairs", "cv P", "se"))
        for n, k in plan:
            _, _, pc, ec = PS.period_stats(n, PS.draws(n, k, axis), cells[(n, axis)])
            P[(n, axis)] = (pc, ec)
            print("  %3d -> %2d  %6d  %8.4f  %7.4f%s"
                  % (n, n + 3, k, pc, ec, "   <- new" if n == N0 else ""))
        print()
    for axis in (0, 1):
        nm = NAME[axis]
        ma, sa = mean_se([m3 for _, m3 in cells[(16, axis)]])
        mb, sb = mean_se([m0 for m0, _ in cells[(N0, axis)]])
        z = abs(ma - mb) / math.hypot(sa, sb)
        check(z < 3, "%s: E[mu_19] from two independent samples agrees -- the end of "
              "P(16), %.4f +- %.4f, and the start of P(19), %.4f +- %.4f (%.1f sigma)"
              % (nm, ma, sa, mb, sb, z))
        p, e = P[(N0, axis)]
        check(p / e > 10, "%s: E[mu] still RISES over the new period -- P(19) = %.4f, "
              "%.0f standard errors above zero" % (nm, p, p / e))
        p16, e16 = P[(16, axis)]
        z = (p16 - p) / math.hypot(e16, e)
        check(z > 2.5, "%s, n = 1 (mod 3): P still falls, P(16) = %.3f to P(19) = %.3f "
              "(%.1f standard errors)" % (nm, p16, p, z))
    ratios = {}
    for axis in (0, 1):
        nm = NAME[axis]
        rr = []
        for a, b in ((13, 16), (16, N0)):
            (pa, ea), (pb, eb) = P[(a, axis)], P[(b, axis)]
            r = pb / pa
            rr.append((r, r * math.hypot(ea / pa, eb / pb)))
        (r1, s1), (r2, s2) = rr
        z = (r2 - r1) / math.hypot(s1, s2)
        ratios[axis] = rr
        check(r2 >= r1, "%s: the ratio does NOT fall further -- P(19)/P(16) = %.3f +- "
              "%.3f against P(16)/P(13) = %.3f +- %.3f (%+.1f sigma; at or above, "
              "not a significant rise)" % (nm, r2, s2, r1, s1, z))
        # CONTROL: the same predicate on a copy whose every mu_22 is lowered by
        # SHIFT -- a period that fell further -- must FAIL, or the check is vacuous.
        bent = [[m0, m3 - SHIFT[axis]] for m0, m3 in cells[(N0, axis)]]
        pb = PS.period_stats(N0, PS.draws(N0, K, axis), bent)[2]
        rb = pb / P[(16, axis)][0]
        check(not rb >= r1, "%s CONTROL: lowering every pinned mu_22 by %.2f makes the "
              "ratio %.3f, below %.3f, and the check above FIRES on it"
              % (nm, SHIFT[axis], rb, r1))
    for axis in (0, 1):
        nm = NAME[axis]
        rows = [(n,) + P[(n, axis)] for n in (13, 16, N0)]
        x1, x2, dx, se = PS.curvature(rows)
        print("  %s, n = 1 (mod 3): exponent %+.2f over 13 -> 16, %+.2f over 16 -> 19, "
              "change %+.2f +- %.2f" % (nm, x1, x2, dx, se))
        check(dx > -se, "%s: the local exponent does not steepen over the new period "
              "(change %+.2f +- %.2f)" % (nm, dx, se))
    print()
    m22 = {}
    for axis in (0, 1):
        nm = NAME[axis]
        m, s = mean_se([m3 for _, m3 in cells[(N0, axis)]])
        m22[axis] = m
        print("  %s: E[mu_22] = %.3f +- %.3f over uniform deltas, %.2fx the %s "
              "criterion and %.2fx the share-held bar %.3f"
              % (nm, m, s, m / CRITERION[axis], "4/3" if axis == 0 else "2/3",
                 m / BAR[axis], BAR[axis]))
    return P, ratios, m22


# ═══════════════════════════════════════════════════════════════════════════
# §3  where the measured ratios would leave E[mu] -- printed, not scored
# ═══════════════════════════════════════════════════════════════════════════
def section_3(P, ratios, m22):
    rule("§3  Where the measured ratios would leave E[mu] -- scenarios, not bounds")
    print("""If every later period kept one measured ratio r, the remaining increments would
form a geometric series and E[mu] would level at E[mu_22] + P(19) r / (1 - r).
Printed for the new ratio and for the previous period's lower one.  Neither is
scored: nothing here excludes a later fall, and the levels are over uniform deltas,
which §11.54 found overstate the key average by a few percent.
""")
    for axis in (0, 1):
        (r_old, _), (r_new, _) = ratios[axis]
        p = P[(N0, axis)][0]
        for tag, r in (("new", r_new), ("previous", r_old)):
            lim = m22[axis] + p * r / (1 - r)
            print("  %-12s %-8s ratio %.3f -> E[mu] would level near %.2f, %.2fx the "
                  "bar %.3f" % (NAME[axis], tag, r, lim, lim / BAR[axis], BAR[axis]))


def section_4():
    rule("§4  What this changes for #257")
    print("""ANSWERED, as far as one period can: §11.51 left item (1) at whether the per-period
ratio holds or keeps falling.  Over P(19), the first period past n = 20 and the
next in n = 256's class, it does not fall: P(19)/P(16) is at or above P(16)/P(13)
on both axes, and the local exponent does not steepen.  E[mu] still rises, to
2.77 / 1.45 at n = 22 over uniform deltas.

UNCHANGED: what this is.  It is one more measured period, not a bound at n = 256.
Held at either measured ratio, E[mu] would level about 1.9x-2.8x the share-held
bars; a later period could still fall faster, and only a proof excludes that.

No rating moves: HSKE-NL-A2 and `twk` stay production-track (conjectured).  The
measurement is evidence for their conjecture, not a proof of it.""")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--regenerate", action="store_true")
    ap.add_argument("--workers", type=int, default=7)
    a = ap.parse_args()
    if a.regenerate:
        regenerate(a.workers)
        return 0
    print(__doc__)
    ESL.build()
    seed, new = load_pinned()
    section_1(seed, new, 2 if a.quick else 8, a.full)
    cells = PS.load_pinned()
    cells.update(P20.load_pinned()[1])
    cells.update(new)
    P, ratios, m22 = section_2(cells)
    section_3(P, ratios, m22)
    section_4()
    rule("Summary")
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        for f in FAIL:
            print("    - " + f)
        return 1
    print("*** OK: every finding reproduced ***")
    return 0


if __name__ == "__main__":
    sys.exit(main())
