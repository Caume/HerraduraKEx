#!/usr/bin/env python3
"""v2_trail_search_reach.py — TODO #436: can an exact r-round trail search prove v2's
per-round bar at n = 256?  No: the rounds it would need grow like n / 2.

For one key, let W(r) be the least weight of any r-round trail.  W is superadditive, so
by Fekete's lemma mu = sup W(r) / r (v2_discount_share.py §1 gates both facts on every
pinned key).  So W(r) / r is a PROVEN floor on that key's mu for EVERY r, and an exact
r-round search at the deployed width -- a SAT/SMT model of addition by a constant, as
in Azimi et al., ePrint 2020/1025 -- would give proven per-key floors at n = 256 with no
width extrapolation.  The route stands or falls on how many rounds r* it takes for
W(r*) / r* to clear the bar, because W(r) = mu * r + c(r) with a start-up discount
c < 0 (§11.57).  This gate reads that r* off the pinned exact W(1..2n) of
v2_transient_series.json (1243 stratified keys, n = 10..20).  No solves.

  §1  r* OVER KEYS.  r*(key) = the least r <= 2n with W(r) / r >= the n = 256 bar on mu
      (1.71 differential, 0.865 linear: v2_discount_share.py §4's share-held bars), or
      "never" within 2n.  Stratified quantiles of r* / n by width, printed.
      (a) Among keys whose mu is at least 1.3x the bar (so "never" is not what sets
          it), the median r* / n is at least 0.4 at every width from n = 16, both axes
          (0.45 at n = 20).  It drifts down slowly (0.56 -> 0.45 over 16..20), so the
          naive scaling of §2 is not the argument; (b) is.
      (b) WHY, and the n = 256 figure: W(r) / r >= bar is mu + c(r) / r >= bar, i.e.
          r >= |c(r)| / (mu - bar), and |c| grows with n (c(r) is already about as
          deep a few rounds in as at 2n, §11.57.3(b)) (§11.57: E[c(2n)] / n is -0.45
          differential, -0.24 linear at n = 20, and deepening).  With the discount held
          at its n = 20 share and mu at the HIGHEST level any measured period ratio
          extrapolates to (3.46 / 2.38, §11.97) -- both choices favour the search --
          the typical key at n = 256 still needs over 1.5x the ~20 rounds an exact ARX
          trail search reaches on 64- to 128-bit words (66 and 40 rounds).
      (c) Every key whose own mu is below the bar never reaches it -- the Fekete bound
          W(r) / r <= mu, read the other way.
      CONTROL: with the discount removed (W(r) := mu * r), the median r* / n of (a)
      falls below 0.1 at every width, so (a) FIRES: the finding is the discount.

  §2  WHAT IT LEAVES.  PRINTED, NOT SCORED: the all-key medians, which include the
      "never" keys, and the naive scaling median r* / n x 256 (115-128 rounds).
      TODO #436 is closed on §1; TODO #437 (the annealed model made rigorous by
      Markov's inequality over delta) is the open sibling.

Every verdict is computed from the pinned file, so it cannot flake.

Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/v2_trail_search_reach.py      (~2 s)
"""

import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FAIL = []
NAME = {0: "differential", 1: "linear"}
BAR256 = {0: 1.71, 1: 0.865}     # v2_discount_share.py §4: bar / (3/4 - lambda)
SEARCH_REACH = 20                # rounds an exact ARX trail search reaches (literature)
LATE = 16
MU_TOP = {0: 3.46, 1: 2.38}     # §11.97: highest level a measured period ratio gives
WELL = 1.3                       # (a): keys with mu >= WELL * bar
NEVER = float("inf")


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


TS = _load("v2_transient_series.py")
KS = TS.KS
WIDTHS = [n for n, _ in TS.PLAN]


def rstar(mu, W, bar, nodiscount=False):
    for r in range(1, len(W) + 1):
        w = mu * r if nodiscount else W[r - 1]
        if w / r >= bar - 1e-12:
            return r
    return NEVER


def table(rec, nodiscount=False):
    """{(n, axis): (all-key median r*/n, p90, never share, median r*/n of mu >= WELL*bar
    keys, mu<bar keys that reach, E[c(2n)]/n)}"""
    out = {}
    for n in WIDTHS:
        S = KS.strata(n)
        rows = rec["widths"][str(n)]
        for axis in (0, 1):
            bar = BAR256[axis]
            rs = [rstar(r[2 + axis][0], r[2 + axis][1], bar, nodiscount) for r in rows]
            q = [[r[0], r[1], x / n, x / n] for r, x in zip(rows, rs)]
            qw = [[r[0], r[1], x / n, x / n] for r, x in zip(rows, rs)
                  if r[2 + axis][0] >= WELL * bar]
            nev = KS.estimate(S, [[r[0], r[1], float(x == NEVER), 0] for r, x in
                                  zip(rows, rs)], 0)[0]
            bad = sum(1 for r, x in zip(rows, rs) if r[2 + axis][0] < bar and x != NEVER)
            cn = [(r[2 + axis][1][-1] - r[2 + axis][0] * len(r[2 + axis][1])) / n
                  for r in rows]
            c = KS.estimate(S, [[r[0], r[1], x, x] for r, x in zip(rows, cn)], 0)[0]
            out[(n, axis)] = (KS.wquantile(S, q, 0, 0.5), KS.wquantile(S, q, 0, 0.9), nev,
                              KS.wquantile(S, qw, 0, 0.5) if qw else NEVER, bad, c)
    return out


def section_1(rec):
    rule("§1  r*: the rounds an exact search needs for W(r) / r to clear the n = 256 bar")
    T = table(rec)
    print("     n   differential: median r*/n (mu >= %.1f bar)  never     "
          "linear: median r*/n (mu >= %.1f bar)  never" % (WELL, WELL))
    for n in WIDTHS:
        d, l = T[(n, 0)], T[(n, 1)]
        print("  %4d                  %5.2f                    %5.1f%%           "
              "%5.2f                    %5.1f%%" % (n, d[3], 100 * d[2], l[3], 100 * l[2]))
    for axis in (0, 1):
        nm, bar = NAME[axis], BAR256[axis]
        late = [n for n in WIDTHS if n >= LATE]
        lo = min(T[(n, axis)][3] for n in late)
        check(lo >= 0.4, "%s: among keys with mu >= %.1fx the bar, the median r*/n is at "
              "least 0.4 at every width from n = %d (lowest %.2f)" % (nm, WELL, LATE, lo))
        c20 = T[(WIDTHS[-1], axis)][5]
        need = -c20 * 256 / (MU_TOP[axis] - bar)
        print("  %s: |c| at n = 256 >= %.0f bits (n = 20 share held); with mu = %.2f, "
              "r* >= %.0f rounds" % (nm, -c20 * 256, MU_TOP[axis], need))
        check(need > 1.5 * SEARCH_REACH, "%s: even with the discount held at its n = %d "
              "share and mu at its highest extrapolated level, r* at n = 256 is about %.0f "
              "rounds, over 1.5x the ~%d an exact ARX trail search reaches"
              % (nm, WIDTHS[-1], need, SEARCH_REACH))
        bad = sum(T[(n, axis)][4] for n in WIDTHS)
        check(bad == 0, "%s: no key whose mu is below the bar ever reaches it (Fekete: "
              "W(r)/r <= mu), %d exceptions" % (nm, bad))
    C = table(rec, nodiscount=True)
    for axis in (0, 1):
        hi = max(C[(n, axis)][3] for n in WIDTHS if n >= LATE)
        check(hi < 0.1, "CONTROL (%s): with the discount removed (W(r) := mu * r) the "
              "median r*/n of those keys is at most %.2f, so the 0.4 check FIRES -- the "
              "finding is the discount" % (NAME[axis], hi))
    return T


def section_2(T):
    rule("§2  What it leaves (printed, not scored)")
    print("     n   all keys, median r*/n and p90 (never = inf):  differential     linear")
    for n in WIDTHS:
        d, l = T[(n, 0)], T[(n, 1)]
        print("  %4d                                          %5.2f %5.2f    %5.2f %5.2f"
              % (n, d[0], d[1], l[0], l[1]))
    for axis in (0, 1):
        print("  %s: the naive scaling, median r*/n at n = %d x 256 = %.0f rounds"
              % (NAME[axis], WIDTHS[-1], T[(WIDTHS[-1], axis)][0] * 256))
    print("""
  An exact r-round search proves floors only for r far below n / 2 at n = 256, where
  W(r) / r is still mostly discount.  TODO #436 closes on §1; TODO #437 is the open
  sibling.""")


def main():
    rec = json.load(open(TS.PINNED))
    T = section_1(rec)
    section_2(T)
    rule("Verdict")
    if FAIL:
        print("  %d finding(s) did not reproduce:" % len(FAIL))
        for f in FAIL:
            print("   -", f)
        sys.exit(1)
    print("  every finding reproduces")


if __name__ == "__main__":
    main()
