#!/usr/bin/env python3
"""v2_sweep_bound.py — TODO #434 (split from #257): a cycle-level lower bound on NL-FSCX v2's
LINEAR slope from the sweep of the mask's highest bit, and why it stays far below the bar.

HSKE-NL-A2 and `twk` rest on v2's key-averaged linear per-round cost at n = 256 staying at or
above 0.865 (TODO #345).  #257's ninth and tenth passes showed a single v2 round can cost ~0,
so no per-round floor exists and a bound must amortise over cycles.  The linear axis has a
structural handle no earlier pass used as a bound (v2_sweep_bound.c, read its header): a
non-zero correlation of addition with a constant needs EQUAL HIGHEST mask bits, and M moves
the highest bit down by one per round, so outside the top two bit positions a trail can only
descend, and every cycle passes through the top.  A node keeps the w-1 mask bits under the
highest one; everything below is left free, and the best case over it is computed exactly
from a 2-D convex hull of carry vectors.  The least cycle mean of that graph is a lower
bound on mu.

  §1  THE CARRY CHAIN IS EXACT.  The 2x2 transfer matrices give every correlation of
      x -> x + delta at n = 6 (every delta, every mask pair), against brute force.
  §2  THE LEMMA AND THE BOUND HOLD.  Every non-zero edge of the real mask graph at n = 10
      (three keys; w = 3, 5; default: also n = 12 at w = 7) is an edge of the window graph
      and costs at least its bound.  CONTROL: dropping the hull (the free prefix taken as the
      single vector (1,0)) puts edges below their bound or outside the graph, so a bound
      that was too generous would show.
  §3  NEVER ABOVE MU.  On pinned n = 20 keys with exact mu (12; default 40), the floor is at
      most mu, and it certifies a small share of it.
  §4  WHAT BINDS.  On most keys the least cycle uses steps that stay in the top two
      layers: they never sweep, so their bound is one round with the lower bits free.  With those steps removed
      the floor rises, but stays below the bar: sweeping cycles can wrap after a few rounds,
      so the sweep does not make them pay for the width.
  §5  AT n = 256.  Eight keys from seed 4340 (pinned floors re-derived) at w = 5, with and
      without the top-only steps; default adds w = 7 on four.  Every floor is below 0.865,
      and none grows with n or w enough to approach it.
  §6  WHAT THIS CHANGES.  Prose.

Deterministic, so the verdict cannot flake.  Needs a C compiler (absent means FAIL, the
exact_slope_ladder.py precedent).  Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/v2_sweep_bound.py [--quick]
      --quick : §2 at n = 10, §3 on 12 keys, §5 at w = 5        (~15 s on an aarch64 SBC)
      default : adds n = 12 at w = 7, 40 keys, and w = 7 at n = 256  (~2.5 min)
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
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
CSRC = os.path.join(HERE, "v2_sweep_bound.c")
N20 = os.path.join(HERE, "v2_fail_n20.json")
BAR = 0.865                       # TODO #345: v2's linear bar at n = 256
FAIL = []
EXE = None
THREADS = max(1, min(os.cpu_count() or 1, 8))
SEED256 = 4340
# floor at n = 256, w = 5, for the eight keys of SEED256 (pinned; §5 re-derives them)
PIN256_W5 = [0.146181, 0.212517, 0.129236, 0.246396, 0.295547, 0.176996, 0.036391, 0.247999]
PIN256_SWEEP = [0.219172, 0.342244, 0.179392, 0.524851, 0.295547, 0.308452, 0.247873, 0.378189]
PIN256_W7 = [0.274273, 0.233060, 0.249742, 0.307221]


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
    exe = os.path.join(tempfile.mkdtemp(prefix="v2sweep_"), "v2_sweep_bound")
    r = subprocess.run([cc, "-O3", "-fopenmp", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:                        # no OpenMP: the same code, one thread
        r = subprocess.run([cc, "-O3", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr)
        print("  v2_sweep_bound.c FAILED TO BUILD with a present compiler")
        sys.exit(1)
    EXE = exe


def run(mode, n, d, w, **env):
    e = dict(os.environ)
    e.update({k: str(v) for k, v in env.items()})
    r = subprocess.run([EXE, mode, str(n), "%x" % d, str(w)], capture_output=True, text=True, env=e)
    if r.returncode:
        raise RuntimeError("v2_sweep_bound %s: rc=%d %s" % (mode, r.returncode, r.stderr))
    return r.stdout.strip()


def floor(n, d, w, **env):
    return float(run("floor", n, d, w, **env).split()[1])


def delta(B, n):
    """delta(B) = ROL(B * floor((B+1)/2) mod 2^n, n/4), B + 1 taken mod 2^n (SPEC.md 8.2)."""
    m = (1 << n) - 1
    v = (B * (((B + 1) & m) >> 1)) & m
    r = n // 4
    return ((v << r) | (v >> (n - r))) & m


# ── §1 ──────────────────────────────────────────────────────────────────────────
def Tm(d, a, v):
    s = -1.0 if v else 1.0
    if d == 0:
        return ((0.0 if a else 1.0, 0.0), (s / 2, (-s if a else s) / 2))
    return ((s / 2, (-s if a else s) / 2), (0.0, 0.0 if a else 1.0))


def corr_chain(n, d, g, b):
    p0, p1 = 1.0, 0.0
    for i in range(n):
        M = Tm((d >> i) & 1, ((g ^ b) >> i) & 1, (b >> i) & 1)
        p0, p1 = p0 * M[0][0] + p1 * M[1][0], p0 * M[0][1] + p1 * M[1][1]
    return p0 + p1


def section_1():
    rule("§1  The carry chain is exact")
    n = 6
    N = 1 << n
    bad = 0
    for d in range(N):
        y = [(x + d) & (N - 1) for x in range(N)]
        for b in range(N):
            col = [(-1) ** bin(b & y[x]).count("1") for x in range(N)]
            for g in range(N):
                bf = sum(c if not bin(g & x).count("1") & 1 else -c for x, c in enumerate(col)) / N
                if abs(bf - corr_chain(n, d, g, b)) > 1e-12:
                    bad += 1
    check(bad == 0, "every correlation of x -> x + delta at n = 6 (%d delta x mask-pair entries) is the "
          "product of the 2x2 transfer matrices" % (N ** 3))


# ── §2 ──────────────────────────────────────────────────────────────────────────
def sound(n, d, w, **env):
    out = run("sound", n, d, w, **env)
    f = out.split(": ")[1].split(", ")
    return int(f[0].split()[0]), int(f[1].split()[0]), int(f[2].split()[0]), float(f[3].split()[-1])


def section_2(quick):
    rule("§2  The sweep lemma and the window bound hold on every edge")
    cfgs = [(10, d, w) for d in (0x2d5, 0x1b3, 0x3a9) for w in (3, 5)]
    if not quick:
        cfgs += [(12, 0xb57, 7), (12, 0x6d3, 7)]
    with ThreadPoolExecutor(THREADS) as ex:
        res = list(ex.map(lambda c: sound(*c), cfgs))
    for (n, d, w), (nz, miss, below, sl) in zip(cfgs, res):
        check(nz > 0 and miss == 0 and below == 0 and sl >= -1e-9,
              "n = %d, delta = %x, w = %d: all %d non-zero edges are in the window graph and cost at least "
              "their bound (least slack %.4f)" % (n, d, w, nz, sl))
    nz, miss, below, sl = sound(10, 0x1b3, 5, BAD=1)
    check(miss + below > 0, "CONTROL: without the hull %d edges fall outside the graph and %d below their "
          "bound at n = 10 (least slack %.3f), so a bound that was too generous would show" % (miss, below, sl))


# ── §3 / §4 ─────────────────────────────────────────────────────────────────────
def section_3_4(quick):
    rule("§3  Never above mu, on pinned n = 20 keys")
    rows = json.load(open(N20))["rows"]
    rows = rows[:: max(1, len(rows) // (12 if quick else 40))][: (12 if quick else 40)]
    items = [(delta(r[1], 20), r[3][0]) for r in rows]
    def one(it):
        d, mu = it
        return (mu, floor(20, d, 5, OMP_NUM_THREADS=1), floor(20, d, 5, OMP_NUM_THREADS=1, TOPONLY=1),
                floor(20, d, 5, OMP_NUM_THREADS=1, NOTOP=1))
    with ThreadPoolExecutor(THREADS) as ex:
        res = list(ex.map(one, items))
    gaps = [mu - f for mu, f, _, _ in res]
    share = sum(f / mu for mu, f, _, _ in res) / len(res)
    check(min(gaps) >= -1e-9, "on %d keys with pinned exact mu (n = 20, w = 5) the floor is at most mu "
          "(least gap %.4f); mean floor %.3f against mean mu %.3f, a share of %.2f"
          % (len(res), min(gaps), sum(f for _, f, _, _ in res) / len(res),
             sum(mu for mu, _, _, _ in res) / len(res), share))
    rule("§4  What binds: cycles that never leave the top")
    cons = all(f <= min(t, w) + 2e-6 for _, f, t, w in res)
    top = sum(abs(f - t) < 2e-6 for _, f, t, _ in res)
    swp = sum(abs(f - w) < 2e-6 for _, f, _, w in res)
    check(cons, "on every key the floor is at most both partial floors: the cycles that stay in the "
          "top two layers, and those whose every step back to the top passes a lower layer")
    uses = len(res) - swp
    check(uses > len(res) // 2, "on %d of %d keys the least cycle uses steps that stay in the top two layers "
          "(on %d it is nothing else; on %d the sweeping cycles alone bind) -- such a step never sweeps, so "
          "its bound is one round with the lower bits free" % (uses, len(res), top, swp))
    ws = [w for _, _, _, w in res]
    check(max(ws) < BAR, "even with the top-only steps removed the floor stays below the bar on every key "
          "(largest %.3f, mean %.3f): sweeping cycles wrap after a few rounds, so the sweep does not "
          "charge them for the width" % (max(ws), sum(ws) / len(ws)))


# ── §5 ──────────────────────────────────────────────────────────────────────────
def keys256(cnt):
    rnd = random.Random(SEED256)
    return [delta(rnd.getrandbits(256), 256) for _ in range(cnt)]


def section_5(quick):
    rule("§5  At n = 256")
    K = keys256(8)
    f5 = [floor(256, d, 5) for d in K]
    check(all(abs(a - b) < 2e-6 for a, b in zip(f5, PIN256_W5)),
          "the eight pinned floors at w = 5 re-derive: %s" % " ".join("%.3f" % x for x in f5))
    check(max(f5) < BAR, "every one is below the 0.865 bar (largest %.3f, mean %.3f)"
          % (max(f5), sum(f5) / len(f5)))
    sw = [floor(256, d, 5, NOTOP=1) for d in K]
    check(all(abs(a - b) < 2e-6 for a, b in zip(sw, PIN256_SWEEP)) and max(sw) < BAR,
          "with the top-only steps removed: %s -- below the bar too, and no higher than at n = 20"
          % " ".join("%.3f" % x for x in sw))
    if not quick:
        f7 = [floor(256, d, 7) for d in K[:4]]
        check(all(abs(a - b) < 2e-6 for a, b in zip(f7, PIN256_W7)) and max(f7) < BAR,
              "w = 7 on the first four: %s -- higher, still below the bar"
              % " ".join("%.3f" % x for x in f7))


def section_6():
    rule("§6  What this changes")
    print("""  The sweep lemma is exact, and it makes the window graph a sound bound on every key:
  never above mu, positive, solvable at n = 256 in seconds.  It does not reach the bar.
  What the lemma constrains is the HIGHEST mask bit, and a cycle can keep that bit in the
  top two positions forever; for such a cycle the lemma says nothing about the lower bits,
  which carry the whole carry chain, so the bound collapses to one round with them free.
  Cycles that do sweep wrap after a few rounds.  So the route gives v2's linear axis its
  first nonzero floor at n = 256 (about 0.04-0.31 here; a tenth to a fifth of exact mu
  at n = 20), and it says why a bound driven by the highest bit cannot amortise over the
  width.  No rating moves: HSKE-NL-A2 and `twk` stay conjectured.  TODO #433 (the window
  certificate on the linear axis) is the other route split from #257.""")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    print(__doc__.split("\n\n")[0])
    build()
    section_1()
    section_2(a.quick)
    section_3_4(a.quick)
    section_5(a.quick)
    section_6()
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
