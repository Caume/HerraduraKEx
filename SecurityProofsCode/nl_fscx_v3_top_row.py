#!/usr/bin/env python3
"""nl_fscx_v3_top_row.py — TODO #257 item (3), twentieth to twenty-fourth passes: a floor on
v3's linear slope at n = 256 for EVERY key, from the round's row structure, a sharper one
per key, and three sharper ones for every key -- the last above the 0.8 bar.

§11.87 and §11.89 measured mu exactly at n = 20, 22 and 25, on samples; the only floor at
n = 256 that held for every cycle was §11.34.2's 0.1926.  This pass proves a better one
(v3_top_row.c, read its header).  In the input-mask coordinates every LAT entry is a chain
of 8 x 8 row matrices (state: carry, and the two x bits a row shares with the row below).
Charging each move to its TOPMOST active row gives a structure lemma -- the highest
non-zero row of the mask only stays, falls one row from the row's lowest bit (or wraps
down from the top row), and rises only to the top row -- and a bound per move.  A cycle
is then a stay inside one row or a chain of loops through the top row, and the least
lambda that makes every such loop non-negative is a lower bound on mu.

  §1  THE CHAIN IS EXACT.  Every LAT entry at n = 10 and 12 (default: also a sample at
      n = 15) equals the product of the row matrices.  CONTROL: one flipped delta bit in
      the top row's matrix misses, so a wrong chain would show.
  §2  THE LEMMA AND THE BOUNDS HOLD.  Every non-zero LAT entry at n = 10, 12 (5/7 and
      7/5) and 15 (default: 14, and n = 17 under --full) has a shape the lemma allows
      and weighs at least its bound, plain and with the top row coupled to row 0.
      CONTROL: a bound that assumes carry-in 0 in every row is broken at n = 15.
  §3  NEVER ABOVE mu.  On keys whose exact mu earlier passes pinned (n = 14, 17, 20, 22),
      the floor is at most mu.
  §4  EVERY KEY AT n = 256.  With every row's delta chosen by an adversary, mu >= FLOOR_ALL
      (0.5406), against §11.34.2's 0.1926.  What binds: the top row's stay cycles.
  §5  ONE KEY AT A TIME (coupled).  NKEYS_U uniform and NKEYS_W worst-class keys,
      seeded: the floor per key, and the share at or above the 0.8 bar; re-derived for a
      few keys (quick) or 40 (default).
  §6  TWENTY-FIRST PASS: THE REFINED FLOOR.  A rise from row h now pays for the rows it
      crosses (three block norms -- mean, carry-even, carry-odd -- carried down through
      them), and the top row's stays are also coupled with the row just below it.  §2's
      soundness check and §3's never-above-mu check are repeated for it (with rows of 3 at
      n = 15, so a rise crosses three rows); CONTROLS: keeping only the mean's path, or
      taking the row below the top as inactive, puts entries below the bound.  The same
      keys as §5, refined: the share at or above 0.8, and no key's floor below §5's.
  §7  TWENTY-SECOND PASS: EVERY KEY, COUPLED.  The row-0 coupling depends only on the top
      row's and row 0's deltas, so it is run for each of the 128 x 32 pairs with every
      other row's delta adversarial: the least is FLOOR_ALL2, a floor for every key.  Pinned
      (nl_fscx_v3_top_row_pairs.json); re-derived for the least pair and a few seeded ones;
      every §5 key's floor is at least its own pair's.  WHAT BINDS: a loop descending row by
      row through the 5-bit rows, whose least mean is DESCENT5 (0.7309) -- unchanged when
      each row is also coupled with the row below it.  It is the bound's: on a key with
      that delta in every row the exact mu is at least 1.4 at n = 10 and 20 (v3_ring_cert,
      DELTA), while the refined floor there is 0.777.
  §8  TWENTY-THIRD PASS: PAIR ROWS.  §7's chain lives because the bound lets the row below
      the active one pick a fresh mask at every step.  A pair row tracks that mask: a stay is
      charged to its row and the row below with their actual masks, a descent to the two
      rows it lands on.  Every non-zero LAT entry at n = 15 (rows of 5; default: also rows
      of 3 and a second key) respects the pair costs; CONTROL: taking the row below as
      inactive puts entries below them.  The chain on the pair graph costs PAIRCHAIN[2]
      (1.47) with delta 2 in every row and, default, PAIRCHAIN[-1] (0.911) with every edge's
      deltas adversarial -- above the bar.  The floor stays under every pinned exact mu
      (n = 17; default: also 20, 22).  Every key at n = 256 (`v3_top_row pairsweep`, the
      4096 pairs at once, ~45 min): FLOOR_ALL3 = 0.7473, pinned, re-derived at its pair.
      WHAT BINDS NOW: the top row's own stay cycle, for the top deltas 16, 17, 80 and 81
      (each at 0.7473 coupled with row 0, every other top delta at 0.89 or more).
  §9  TWENTY-FOURTH PASS: THE ROW BELOW THE TOP.  A rise from row 48 into the top row was
      charged as if row 48 were idle; it is now coupled with row 48's own mask (the end of
      its walk in the loop, every v' and every delta of row 48 taken), so the cycle check
      becomes a graph on the top's entry masks.  The top's stays are also coupled with
      row 48 (§6's coupling, its delta adversarial), lazily for the top deltas that need
      it.  Every non-zero LAT entry at n = 14 (7/7; default: also 3/5/7, 3/7/5, 5/5/5)
      respects the costs, and the coupling lifts at least 99% of the rises from the row
      below the top (the rest sit exactly at the old bound); CONTROL:
      counting one ring state of four breaks it.  Never above mu (n = 17; default: also
      20, 22).  (40, 7) rises to RISE_4007 (0.808).  Every key at n = 256: FLOOR_ALL4 =
      0.8099, pinned, re-derived at its pair (104, 25) -- the first every-key floor above
      the 0.8 bar.  --full re-runs (81, 31) and the sweep (~75 min).

  CAVEATS.  The tables are exact; logarithms, shortest walks and the bisection are in
  double precision (to about 1e-9).  The per-key floors are certificates for those keys,
  not a floor for every key above FLOOR_ALL.  The refinements are per key: the coupling
  with the row below depends on two rows' deltas and costs about half a minute per key,
  so FLOOR_ALL (every key, adversarial deltas) is not refined.  §6 cannot see a key
  the sample missed; the 17 uniform and 6 worst-class keys still below 0.8 are the bound's
  shortfall, not measured weak keys (every exact mu measured sits far above).

Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/nl_fscx_v3_top_row.py [--quick | --full | --regenerate]
      --quick      : §1 at n = 10 / 12, §2 at n = 10 / 12 / 15, §3, §4, §5 on 4 keys,
                     §6 on 1 key at n = 256, §7 and §8 on their least pair, §9 at n = 14
                     and n = 17 (~14 min at 8 threads on an aarch64 SBC)
      default      : also §1 at n = 15, §2 at n = 14, §5 on 40 keys, §6 at n = 14 and on 4
                     keys at n = 256, the rest of §7, §8 and §9 (~60 min)
      --full       : also §2 at n = 17, §8's and §9's whole pair sweeps (~3.5 h)
      --regenerate : the §5 and §6 samples' floors (~9 h at 8 threads on an aarch64 SBC:
                     the coupling with the row below is memory-bound)
      --regenerate-pairs : §7's 4096 pair floors (~2.5 h at 8 threads)
"""

import argparse
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
CSRC = os.path.join(HERE, "v3_top_row.c")
PINNED = os.path.join(HERE, "nl_fscx_v3_top_row.json")
FAIL = []
EXE = None
THREADS = max(1, min(os.cpu_count() or 1, 16))
ROWS256 = (5,) * 47 + (7,) * 3
FLOOR_ALL = 0.5405683808            # every key, every row's delta adversarial (§4)
BAR = 0.8                           # the rating conjecture's bar for v3's linear slope
SEED = 25720
NKEYS_U, NKEYS_W = 400, 100
RECORD = {"uniform": 303, "worst": 65}             # keys at or above the bar, the pinned run
RECORD21 = {"uniform": 383, "worst": 94}          # the same, refined (§6)
REFINED = dict(couple=True, jump=True, below=True)
PAIRS = os.path.join(HERE, "nl_fscx_v3_top_row_pairs.json")
FLOOR_ALL2 = 0.7331053885                  # every key, top row coupled with row 0 (§7)
DESCENT5 = 0.7308816926             # the 5-bit descent chain's least mean (§7)
RING = os.path.join(HERE, "v3_ring_cert.c")
FLOOR_ALL3 = 0.7473345674           # every key, pair rows (§8; `v3_top_row pairsweep`, ~45 min)
BIND3 = (81, 31)                    # a (top, row 0) delta pair at FLOOR_ALL3
PAIRCHAIN = {2: 1.4699728614, -1: 0.9110711531}   # §7's chain on the pair graph (delta 2; adversary)
PAIR_N20 = 0.8159370795             # n = 20, delta 2 in every row, pair rows
FLOOR_ALL4 = 0.8098849815           # every key, the rise and the top's stays coupled with row 48
                                    # (§9; `RISE=1 v3_top_row pairsweep`, ~75 min)
BIND4 = (104, 25)                   # a (top, row 0) delta pair at FLOOR_ALL4
RISE_4007 = 0.8081551278            # (40, 7) with the rise coupled (§8: 0.7723)
RISE_8131 = 0.9128125669            # (81, 31) with the rise and the top's stays coupled (§8: 0.7473)
RISE_ENV = {"PAIR": "1", "RISE": "1"}


def rule(t):
    print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78)


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg), flush=True)
    if not ok:
        FAIL.append(msg)


def _load(name):
    spec = importlib.util.spec_from_file_location(name[:-3], os.path.join(HERE, name))
    mod = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, [name]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


RW = _load("nl_fscx_v3_row_windows.py")     # delta(), the pinned exact mu at n = 14 / 17


def build():
    global EXE
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        print("  no C compiler found (gcc/cc/clang): this gate cannot run.")
        sys.exit(1)
    exe = os.path.join(tempfile.mkdtemp(prefix="v3top_"), "v3_top_row")
    r = subprocess.run([cc, "-O3", "-fopenmp", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:                        # no OpenMP: the same code, one thread
        r = subprocess.run([cc, "-O3", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr)
        print("  v3_top_row.c FAILED TO BUILD with a present compiler")
        sys.exit(1)
    EXE = exe


def run(mode, rows, delta=None, couple=False, stride=None, jump=False, below=False, extra=None,
        **ctl):
    env = dict(os.environ, COUPLE="1" if couple else "0", JUMP="1" if jump else "0",
               BELOW="1" if below else "0",
               BADJUMP="1" if ctl.get("badjump") else "0",
               BADBELOW="1" if ctl.get("badbelow") else "0")
    if stride:
        env["STRIDE"] = str(stride)
    env.update(extra or {})
    args = [EXE, mode] + ([] if delta is None else ["%x" % delta]) + [str(L) for L in rows]
    r = subprocess.run(args, capture_output=True, text=True, env=env)
    if r.returncode:
        raise RuntimeError("v3_top_row %s: rc=%d %s" % (mode, r.returncode, r.stderr))
    return r.stdout.strip()


def num(out, key):
    return float(out.split(key)[1].split()[0])


def floor_key(n, B, rows, couple=True, refined=False):
    kw = REFINED if refined else dict(couple=couple)
    return float(run("floor", rows, RW.delta(B, n), **kw).split()[1])


def worst(B):
    return RW.delta(B, 256) % 8 == 5


def draw():
    rng = random.Random(SEED)
    uni = [rng.getrandbits(256) for _ in range(NKEYS_U)]
    wst = []
    while len(wst) < NKEYS_W:
        B = rng.getrandbits(256)
        if worst(B):
            wst.append(B)
    return uni, wst


# ── --regenerate ────────────────────────────────────────────────────────────
def regenerate():
    build()
    uni, wst = draw()
    with ThreadPoolExecutor(THREADS) as ex:
        fu = list(ex.map(lambda B: floor_key(256, B, ROWS256), uni))
        fw = list(ex.map(lambda B: floor_key(256, B, ROWS256), wst))
        ru = list(ex.map(lambda B: floor_key(256, B, ROWS256, refined=True), uni))
        rw = list(ex.map(lambda B: floor_key(256, B, ROWS256, refined=True), wst))
    out = {"what": "v3 linear slope at n = 256: per-key floors from the row structure, top row "
                   "coupled with row 0 (TODO #257 item 3, twentieth pass); 'refined': rises "
                   "charged for the rows they cross, top row also coupled with the row below "
                   "(twenty-first pass)",
           "seed": SEED, "rows": list(ROWS256), "floor_all": FLOOR_ALL, "bar": BAR,
           "uniform": {"%064x" % B: f for B, f in zip(uni, fu)},
           "worst": {"%064x" % B: f for B, f in zip(wst, fw)},
           "refined": {"uniform": {"%064x" % B: f for B, f in zip(uni, ru)},
                       "worst": {"%064x" % B: f for B, f in zip(wst, rw)}}}
    with open(PINNED, "w") as fh:
        json.dump(out, fh, indent=1)
    for name, f in (("uniform", fu), ("worst", fw), ("uniform, refined", ru), ("worst, refined", rw)):
        f = sorted(f)
        print("  %s: %d keys, min %.4f median %.4f max %.4f, %d at or above %.1f"
              % (name, len(f), f[0], f[len(f) // 2], f[-1], sum(x >= BAR for x in f), BAR))
    print("pinned", PINNED)


# ── the gate ────────────────────────────────────────────────────────────────
def section_1(quick):
    rule("§1  The chain of row matrices is exact")
    cases = [(10, 0x1a5, (5, 5), None), (12, 0x5a1, (7, 5), None)]
    if not quick:
        cases.append((15, 0x1abc, (5, 5, 5), 61))
    for n, B, rows, stride in cases:
        out = run("chain", rows, RW.delta(B, n), stride=stride)
        check(num(out, "max |diff| = ") == 0,
              "n = %d, rows %s: %s every LAT entry equals the chain's (%s)"
              % (n, "/".join(map(str, rows)), "a 1-in-%d sample of" % stride if stride else "",
                 out.split(": ")[1]))
    out = run("badchain", (5, 5), RW.delta(0x1a5, 10))
    check(num(out, "max |diff| = ") > 0.5,
          "CONTROL: with one delta bit of the top row flipped the chain misses by %s, so a "
          "wrong chain would show" % out.split("max |diff| = ")[1].split()[0])


def section_2(quick, full):
    rule("§2  The structure lemma and the per-move bounds")
    cases = [(10, 0x1a5, (5, 5)), (12, 0xabc, (5, 7)), (12, 0x5a1, (7, 5)), (15, 0x1abc, (5, 5, 5))]
    if not quick:
        cases.insert(3, (14, 0x2b9c, (7, 7)))
    if full:
        cases.append((17, 0x1abcd, (5, 5, 7)))
    for n, B, rows in cases:
        for couple in (False, True):
            out = run("sound", rows, RW.delta(B, n), couple)
            shape, below = (int(out.split(", ")[k].split()[0]) for k in (1, 2))
            check(shape == 0 and below == 0,
                  "n = %d, rows %s%s: %s non-zero entries, none of a shape the lemma forbids, "
                  "none below its bound" % (n, "/".join(map(str, rows)),
                                            " (top row coupled)" if couple else "",
                                            out.split(": ")[1].split()[0]))
    out = run("unsound", (5, 5, 5), RW.delta(0x1abc, 15))
    below = int(out.split(", ")[2].split()[0])
    check(below > 0, "CONTROL: a bound that assumes carry-in 0 in every row puts %d entries at "
          "n = 15 below it, so an unsound bound would show" % below)


def section_3(quick):
    rule("§3  The floor never exceeds the exact slope")
    P = json.load(open(RW.PINNED))["widths"]
    for n, rows in ((14, (7, 7)), (17, (5, 5, 7))):
        W = P[str(n)]
        keys = sorted(W)[:: max(1, len(W) // (6 if quick else 40))]
        with ThreadPoolExecutor(THREADS) as ex:
            fl = list(ex.map(lambda k: floor_key(n, int(k, 16), rows), keys))
        d = [W[k][0] - f for k, f in zip(keys, fl)]
        check(min(d) >= -1e-9, "n = %d: on %d keys with pinned exact mu, the floor is at most "
              "mu (least gap %.4f)" % (n, len(keys), min(d)))
    for fn, n, rows, grp in (("nl_fscx_v3_n20.json", 20, (5, 5, 5, 5), None),
                             ("nl_fscx_v3_wider.json", 22, (5, 5, 5, 7), "22")):
        Q = json.load(open(os.path.join(HERE, fn)))
        Q = Q[grp] if grp else Q
        items = list(Q["uniform"].items()) + list(Q["worst"].items())
        items = items[:: 4 if quick else 1]
        with ThreadPoolExecutor(THREADS) as ex:
            fl = list(ex.map(lambda kv: floor_key(n, int(kv[0], 16), rows), items))
        d = [v["mu"] - f for (k, v), f in zip(items, fl)]
        check(min(d) >= -1e-9, "n = %d: on %d of the certified keys, the floor is at most mu "
              "(least gap %.4f)" % (n, len(items), min(d)))


def section_4():
    rule("§4  Every key at n = 256")
    out = run("worst", ROWS256)
    f = float(out.split()[1])
    check(abs(f - FLOOR_ALL) < 1e-6 and f > 0.1926,
          "with every row's delta chosen by an adversary, every cycle of the round costs at "
          "least %.4f bits per round, for every key (§11.34.2's floor: 0.1926)" % f)


def section_5(P, nre):
    rule("§5  One key at a time at n = 256 (top row coupled with row 0)")
    uni, wst = draw()
    check(sorted(P["uniform"]) == sorted("%064x" % B for B in uni)
          and sorted(P["worst"]) == sorted("%064x" % B for B in wst),
          "the pinned keys are draw()'s %d uniform and %d worst-class keys, seeded"
          % (NKEYS_U, NKEYS_W))
    for name in ("uniform", "worst"):
        f = sorted(P[name].values())
        hit = sum(x >= BAR for x in f)
        check(f[0] >= FLOOR_ALL - 1e-9 and (RECORD[name] is None or hit == RECORD[name]),
              "%s: %d keys, floors %.4f to %.4f (median %.4f), %d (%.0f%%) certified at or above "
              "the %.1f bar; none below the every-key floor"
              % (name, len(f), f[0], f[-1], f[len(f) // 2], hit, 100.0 * hit / len(f), BAR))
    keys = sorted(P["uniform"].items())[:nre]
    with ThreadPoolExecutor(THREADS) as ex:
        got = list(ex.map(lambda kv: floor_key(256, int(kv[0], 16), ROWS256), keys))
    check(all(abs(g - v) < 1e-9 for g, (k, v) in zip(got, keys)),
          "%d pinned floors re-derived from the key" % len(keys))


def section_6(P, quick, nre):
    rule("§6  Twenty-first pass: rises pay for the rows they cross; the top row meets the row below")
    cases = [(10, 0x1a5, (5, 5)), (12, 0xabc, (5, 7)), (12, 0x5a1, (7, 5)), (15, 0x1abc, (5, 5, 5)),
             (15, 0x1abc, (3, 3, 3, 3, 3))]
    if not quick:
        cases.insert(3, (14, 0x2b9c, (7, 7)))
    for n, B, rows in cases:
        out = run("sound", rows, RW.delta(B, n), **REFINED)
        shape, below = (int(out.split(", ")[k].split()[0]) for k in (1, 2))
        check(shape == 0 and below == 0,
              "n = %d, rows %s, refined: %s non-zero entries, none below its bound"
              % (n, "/".join(map(str, rows)), out.split(": ")[1].split()[0]))
    out = run("sound", (3, 3, 3, 3, 3), RW.delta(0x1abc, 15), badjump=True, **REFINED)
    below = int(out.split(", ")[2].split()[0])
    check(below > 0, "CONTROL: keeping only the mean's path through the crossed rows puts %d "
          "entries at n = 15 (rows of 3) below the bound, so a rise charged too much would show"
          % below)
    out = run("sound", (5, 5), RW.delta(0x1a5, 10), badbelow=True, below=True)
    below = int(out.split(", ")[2].split()[0])
    check(below > 0, "CONTROL: taking the row below the top as inactive puts %d entries at "
          "n = 10 below the bound, so a wrong coupling would show" % below)
    # never above mu: the n = 14 set is two 7-bit rows (the slow coupling), so subsample it
    Pw = json.load(open(RW.PINNED))["widths"]
    # n = 14 is two 7-bit rows, so both couplings are slow there (minutes per key): default only
    for n, rows, k in ((() if quick else ((14, (7, 7), 8),)) + ((17, (5, 5, 7), 12 if quick else 120),)):
        W = Pw[str(n)]
        keys = sorted(W)[:: max(1, len(W) // k)]
        with ThreadPoolExecutor(THREADS) as ex:
            fl = list(ex.map(lambda key: floor_key(n, int(key, 16), rows, refined=True), keys))
        d = [W[key][0] - f for key, f in zip(keys, fl)]
        check(min(d) >= -1e-9, "n = %d: on %d keys with pinned exact mu, the refined floor is at "
              "most mu (least gap %.4f)" % (n, len(keys), min(d)))
    for fn, n, rows, grp in (("nl_fscx_v3_n20.json", 20, (5, 5, 5, 5), None),
                             ("nl_fscx_v3_wider.json", 22, (5, 5, 5, 7), "22")):
        Q = json.load(open(os.path.join(HERE, fn)))
        Q = Q[grp] if grp else Q
        items = list(Q["uniform"].items()) + list(Q["worst"].items())
        items = items[:: 4 if quick else 1]
        with ThreadPoolExecutor(THREADS) as ex:
            fl = list(ex.map(lambda kv: floor_key(n, int(kv[0], 16), rows, refined=True), items))
        d = [v["mu"] - f for (k, v), f in zip(items, fl)]
        check(min(d) >= -1e-9, "n = %d: on %d of the certified keys, the refined floor is at "
              "most mu (least gap %.4f)" % (n, len(items), min(d)))
    R = P["refined"]
    check(sorted(R["uniform"]) == sorted(P["uniform"]) and sorted(R["worst"]) == sorted(P["worst"]),
          "the refined floors are for §5's keys")
    for name in ("uniform", "worst"):
        f = sorted(R[name].values())
        hit = sum(x >= BAR for x in f)
        up = sum(R[name][k] > P[name][k] + 1e-9 for k in R[name])
        check(all(R[name][k] >= P[name][k] - 1e-9 for k in R[name])
              and (RECORD21[name] is None or hit == RECORD21[name]),
              "%s: refined floors %.4f to %.4f (median %.4f), %d (%.0f%%) certified at or above "
              "the %.1f bar (§5: %d); %d keys raised, none lowered"
              % (name, f[0], f[-1], f[len(f) // 2], hit, 100.0 * hit / len(f), BAR,
                 sum(x >= BAR for x in P[name].values()), up))
    keys = sorted(R["uniform"].items(), key=lambda kv: kv[1])[:nre]
    with ThreadPoolExecutor(THREADS) as ex:
        got = list(ex.map(lambda kv: floor_key(256, int(kv[0], 16), ROWS256, refined=True), keys))
    check(all(abs(g - v) < 1e-9 for g, (k, v) in zip(got, keys)),
          "%d pinned refined floor(s), the lowest, re-derived from the key" % len(keys))


def regenerate_pairs():
    build()
    def one(dt):
        out = run("worst", ROWS256, couple=True, extra={"WTOP": str(dt), "W0": "each"})
        return {int(l.split()[2]): float(l.split()[3]) for l in out.splitlines() if l.startswith("PAIR")}
    with ThreadPoolExecutor(THREADS) as ex:
        rows = list(ex.map(one, range(128)))
    out = {"what": "v3 linear slope at n = 256: the floor with the top row's delta dt and row 0's "
                   "delta d0 fixed, the top row coupled with row 0, every other row's delta "
                   "adversarial (TODO #257 item 3, twenty-second pass); pairs[dt][d0]",
           "rows": list(ROWS256),
           "pairs": {str(dt): {str(d0): f for d0, f in sorted(r.items())} for dt, r in enumerate(rows)}}
    with open(PAIRS, "w") as fh:
        json.dump(out, fh, indent=1)
    allf = [(f, dt, d0) for dt, r in enumerate(rows) for d0, f in r.items()]
    f, dt, d0 = min(allf)
    print("  %d pairs, least %.10f at (dt, d0) = (%d, %d)" % (len(allf), f, dt, d0))
    print("pinned", PAIRS)


def ring_exe():
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    exe = os.path.join(tempfile.mkdtemp(prefix="v3ring_"), "v3_ring_cert")
    r = subprocess.run([cc, "-O3", "-o", exe, RING, "-lm", "-lpthread"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr)
        print("  v3_ring_cert.c FAILED TO BUILD with a present compiler")
        sys.exit(1)
    return exe


def section_7(P, quick):
    rule("§7  Twenty-second pass: every key, the top row coupled with row 0")
    Q = json.load(open(PAIRS))["pairs"]
    full = len(Q) == 128 and all(len(Q[str(dt)]) == 32 for dt in range(128))
    allf = sorted((f, int(dt), int(d0)) for dt, r in Q.items() for d0, f in r.items())
    f0, dt0, d00 = allf[0]
    check(full and abs(f0 - FLOOR_ALL2) < 1e-9 and f0 > FLOOR_ALL,
          "all 128 x 32 (top, row 0) delta pairs pinned; the least, at (%d, %d), is %.4f: every "
          "linear cycle of the round costs at least that for EVERY key (§4's floor: %.4f)"
          % (dt0, d00, f0, FLOOR_ALL))
    rng = random.Random(SEED + 22)
    pick = [(dt0, d00)] + ([] if quick else [(rng.randrange(128), rng.randrange(32)) for _ in range(3)])
    def one(p):
        out = run("worst", ROWS256, couple=True, extra={"WTOP": str(p[0]), "W0": str(p[1])})
        return float(out.split()[1])
    with ThreadPoolExecutor(THREADS) as ex:
        got = list(ex.map(one, pick))
    check(all(abs(g - Q[str(a)][str(b)]) < 1e-9 for g, (a, b) in zip(got, pick)),
          "%d pinned pair floor(s) re-derived (the least%s)" % (len(pick), "" if quick else ", and 3 seeded"))
    bad = 0
    for name in ("uniform", "worst"):
        for k, f in P[name].items():
            d = RW.delta(int(k, 16), 256)
            dt, d0 = d >> 249, d & 31
            if f < Q[str(dt)][str(d0)] - 1e-9:
                bad += 1
    check(bad == 0, "every one of §5's 500 per-key floors is at least its own (top, row 0) pair's "
          "every-key value (the adversary's is a relaxation of the key)")
    out = run("descent", ())
    d5 = float([l for l in out.splitlines() if l.startswith("DESCENT L=5")][0].split()[2])
    d7 = float([l for l in out.splitlines() if l.startswith("DESCENT L=7")][0].split()[2])
    check(abs(d5 - DESCENT5) < 1e-9 and d5 <= f0 + 1e-9 and d7 > f0,
          "what binds: the 5-bit rows' descent chain (land, walk to the lowest bit, descend) has "
          "least mean %.4f over their deltas, at most the floor (7-bit rows: %.4f)" % (d5, d7))
    if not quick:
        out = run("descent", (), below=True)
        w = [l for l in out.splitlines() if l.startswith("DESCENT L=5")][0].split()
        b5 = float(w[w.index("delta") - 1])
        check(abs(b5 - d5) < 1e-9, "coupling each 5-bit row with the row below it (its delta "
              "adversarial) leaves the chain at %.4f: that coupling is not the way past it" % b5)
    exe = ring_exe()
    for n, rows, delta in ((10, (5, 5), 0x42),) + (() if quick else ((20, (5, 5, 5, 5), 0x10842),)):
        env = dict(os.environ, DELTA="%x" % delta, LAMBDA="1.4")
        r = subprocess.run([exe, "cert", str(n), "0", str(THREADS)] + [str(x) for x in rows],
                           capture_output=True, text=True, env=env)
        ok = r.returncode == 0 and r.stdout.strip().splitlines()[-1].startswith("OK")
        fl = float(run("floor", rows, delta, **REFINED).split()[1])
        check(ok and fl < 1.4, "n = %d, delta 2 in every row: the exact mu is at least 1.4 "
              "(certified), the refined floor only %.4f -- the chain is the bound's slack, not "
              "the round's" % (n, fl))


def section_8(quick, full):
    rule("§8  Twenty-third pass: pair rows -- the row below keeps its mask")
    for n, B, rows in ((15, 0x1abc, (5, 5, 5)),) + (() if quick else ((15, 0x1abc, (3, 3, 3, 3, 3)),
                                                                     (15, 0x2bcd, (5, 5, 5)))):
        out = run("sound", rows, RW.delta(B, n), couple=True, extra={"PAIR": "1"})
        f = out.split(", ")
        nz, shape, below = int(f[0].split(": ")[1].split()[0]), int(f[1].split()[0]), int(f[2].split()[0])
        check(nz > 0 and shape == 0 and below == 0, "n = %d, rows %s: all %d non-zero entries respect "
              "the pair costs (a stay charged to its row and the row below, a descent to the rows "
              "it lands on), with the actual masks" % (n, "/".join(map(str, rows)), nz))
    out = run("sound", (5, 5, 5), RW.delta(0x1abc, 15), couple=True, extra={"PAIR": "1", "BADPAIR": "1"})
    below = int(out.split(", ")[2].split()[0])
    check(below > 0, "CONTROL: taking the row below as inactive whatever its masks puts %d entries "
          "at n = 15 below the bound, so a pair cost charged too much would show" % below)
    out = run("descent", (2,), extra={"PAIR": "1"})
    c2 = float(out.split()[-1])
    check(abs(c2 - PAIRCHAIN[2]) < 1e-9 and c2 > 1.4 > DESCENT5,
          "§7's descent chain on the pair graph, delta 2 in every row: least mean %.4f (§7: %.4f), "
          "where the exact mu is certified at least 1.4" % (c2, DESCENT5))
    if not quick:
        out = run("descent", (-1,), extra={"PAIR": "1"})
        ca = float(out.split()[-1])
        check(abs(ca - PAIRCHAIN[-1]) < 1e-9 and ca > BAR,
              "the same chain with every edge's deltas chosen by an adversary: %.4f, above the 0.8 bar "
              "-- the chain no longer binds for any key" % ca)
    old = float(run("floor", (5, 5, 5, 5), 0x10842, couple=True).split()[1])
    new = float(run("floor", (5, 5, 5, 5), 0x10842, couple=True, extra={"PAIR": "1"}).split()[1])
    check(abs(new - PAIR_N20) < 1e-9 and old < new < 1.4,
          "n = 20, delta 2 in every row: the floor rises from %.4f to %.4f with pair rows (exact mu "
          ">= 1.4)" % (old, new))
    W = json.load(open(RW.PINNED))["widths"]["17"]
    items = [(17, (5, 5, 7), k, W[k][0]) for k in sorted(W)[:: max(1, len(W) // (12 if quick else 40))]]
    if not quick:
        for fn, n, rows, grp in (("nl_fscx_v3_n20.json", 20, (5, 5, 5, 5), None),
                                 ("nl_fscx_v3_wider.json", 22, (5, 5, 5, 7), "22")):
            Q = json.load(open(os.path.join(HERE, fn)))
            Q = Q[grp] if grp else Q
            items += [(n, rows, k, v["mu"]) for k, v in
                      (list(Q["uniform"].items()) + list(Q["worst"].items()))[::4][:6]]
    def one(it):
        n, rows, k, mu = it
        return mu - float(run("floor", rows, RW.delta(int(k, 16), n), couple=True,
                              extra={"PAIR": "1", "OMP_NUM_THREADS": "1"}).split()[1])
    with ThreadPoolExecutor(THREADS) as ex:
        gaps = list(ex.map(one, items))
    check(min(gaps) >= -1e-9, "on %d keys with pinned exact mu (n = 17%s), the pair floor is at most "
          "mu (least gap %.4f)" % (len(items), "" if quick else ", 20, 22", min(gaps)))
    dt, d0 = BIND3
    f = float(run("worst", ROWS256, couple=True,
                  extra={"PAIR": "1", "WTOP": str(dt), "W0": str(d0)}).split()[1])
    check(abs(f - FLOOR_ALL3) < 1e-9 and FLOOR_ALL3 > FLOOR_ALL2,
          "every key at n = 256: the least of the 4096 (top, row 0) pair floors with pair rows is "
          "%.4f (pinned; §7: %.4f), re-derived at (%d, %d)" % (FLOOR_ALL3, FLOOR_ALL2, dt, d0))
    if full:
        out = run("pairsweep", ROWS256)
        g = float(out.split()[1])
        check(abs(g - FLOOR_ALL3) < 1e-9, "the whole sweep re-run: %.10f" % g)
    if not quick:
        Q = json.load(open(PAIRS))["pairs"]
        f2 = float(run("worst", ROWS256, couple=True, extra={"PAIR": "1", "WTOP": "40", "W0": "7"}).split()[1])
        check(f2 > Q["40"]["7"] + 0.03, "§7's least pair, (40, 7): %.4f with pair rows (§7: %.4f)"
              % (f2, Q["40"]["7"]))


def section_9(quick, full):
    rule("§9  Twenty-fourth pass: the rise from row 48, and the top's stays, coupled with that row")
    cfgs = ((14, 0x2bcd, (7, 7)),) + (() if quick else ((15, 0x1abc, (3, 5, 7)), (15, 0x1abc, (3, 7, 5)),
                                                         (15, 0x1abc, (5, 5, 5))))
    def snd(cfg, extra):
        n, B, rows = cfg
        out = run("sound", rows, RW.delta(B, n), couple=True, below=True, extra=dict(RISE_ENV, **extra))
        l1, l2 = out.splitlines()[:2]
        f = l1.split(", ")
        g = l2.split(": ")[1].split(", ")
        return (int(f[0].split(": ")[1].split()[0]), int(f[1].split()[0]), int(f[2].split()[0]),
                int(g[0]), int(g[1].split()[0]), float(g[2].split()[-1]))
    with ThreadPoolExecutor(min(THREADS, len(cfgs))) as ex:
        res = list(ex.map(lambda c: snd(c, {"OMP_NUM_THREADS": "1"}), cfgs))
    for (n, B, rows), (nz, shape, below, nr, nl, sl) in zip(cfgs, res):
        # a rise whose coupled value merely equals the old bound is not an error, so the
        # check asks that the coupling lift nearly all of them, not every one
        check(nz > 0 and shape == 0 and below == 0 and nr > 0 and nl >= 0.99 * nr and sl >= -1e-9,
              "n = %d, rows %s: all %d non-zero entries respect the costs; the coupling lifts %d of "
              "the %d rises from the row below the top above the old bound, least slack %.4f" %
              (n, "/".join(map(str, rows)), nz, nl, nr, sl))
    nz, shape, below, nr, nl, sl = snd((14, 0x2bcd, (7, 7)), {"BADRISE": "1"})
    check(below > 0, "CONTROL: counting only one of the four ring states in the rise's coupling puts "
          "%d entries at n = 14 below the bound, so a rise charged too much would show" % below)
    W = json.load(open(RW.PINNED))["widths"]["17"]
    items = [(17, (5, 5, 7), k, W[k][0]) for k in sorted(W)[:: max(1, len(W) // (12 if quick else 40))]]
    if not quick:
        for fn, n, rows, grp in (("nl_fscx_v3_n20.json", 20, (5, 5, 5, 5), None),
                                 ("nl_fscx_v3_wider.json", 22, (5, 5, 5, 7), "22")):
            Q = json.load(open(os.path.join(HERE, fn)))
            Q = Q[grp] if grp else Q
            items += [(n, rows, k, v["mu"]) for k, v in
                      (list(Q["uniform"].items()) + list(Q["worst"].items()))[::4][:6]]
    def one(it):
        n, rows, k, mu = it
        return mu - float(run("floor", rows, RW.delta(int(k, 16), n), couple=True,
                              extra=dict(RISE_ENV, BELOWT="99", OMP_NUM_THREADS="1")).split()[1])
    with ThreadPoolExecutor(THREADS) as ex:
        gaps = list(ex.map(one, items))
    check(min(gaps) >= -1e-9, "on %d keys with pinned exact mu (n = 17%s), the floor is at most mu "
          "(least gap %.4f)" % (len(items), "" if quick else ", 20, 22", min(gaps)))
    if not quick:
        f = float(run("worst", ROWS256, couple=True, extra=dict(RISE_ENV, WTOP="40", W0="7")).split()[1])
        check(abs(f - RISE_4007) < 1e-9 and f > BAR,
              "(40, 7), §8's loop through row 48: %.4f with the rise coupled (§8: 0.7723)" % f)
        dt, d0 = BIND4
        f = float(run("worst", ROWS256, couple=True,
                      extra=dict(RISE_ENV, WTOP=str(dt), W0=str(d0), BELOWT="1.6")).split()[1])
        check(abs(f - FLOOR_ALL4) < 1e-9 and FLOOR_ALL4 > BAR,
              "every key at n = 256: the least of the 4096 (top, row 0) pair floors is %.4f (pinned; "
              "§8: %.4f), re-derived at (%d, %d) -- above the 0.8 bar" % (FLOOR_ALL4, FLOOR_ALL3, dt, d0))
    if full:
        f = float(run("worst", ROWS256, couple=True,
                      extra=dict(RISE_ENV, WTOP="81", W0="31", BELOWT="1.6")).split()[1])
        check(abs(f - RISE_8131) < 1e-9, "(81, 31), §8's binding pair: %.4f with the top's stays "
              "coupled too (§8: %.4f)" % (f, FLOOR_ALL3))
        out = run("pairsweep", ROWS256, extra=RISE_ENV)
        g = float(out.split()[1])
        check(abs(g - FLOOR_ALL4) < 1e-9, "the whole sweep re-run: %.10f" % g)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--regenerate", action="store_true")
    ap.add_argument("--regenerate-pairs", action="store_true")
    a = ap.parse_args()
    if a.regenerate_pairs:
        regenerate_pairs()
        return
    if a.regenerate:
        regenerate()
        return
    print(__doc__.split("\n\n")[0])
    build()
    with open(PINNED) as fh:
        P = json.load(fh)
    section_1(a.quick)
    section_2(a.quick, a.full)
    section_3(a.quick)
    section_4()
    section_5(P, 4 if a.quick else 40)
    section_6(P, a.quick, 1 if a.quick else 4)
    section_7(P, a.quick)
    section_8(a.quick, a.full)
    section_9(a.quick, a.full)
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
