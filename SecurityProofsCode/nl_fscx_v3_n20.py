#!/usr/bin/env python3
"""nl_fscx_v3_n20.py — TODO #257 item (3), eighteenth pass: v3's exact linear slope at
n = 20, where the ring has middle rows, against each key's least single-row cycle.

§11.85 proved that a cycle confined to one chi row, two adjacent rows or the wrap window
costs at least 1 bit per round, and §11.86 sampled the 7+7 pair and the 5+5+5 window.
What neither reaches is a cycle across the WHOLE ring: four rows at n = 20.  §11.85.5
compared the exact slope mu with the least single-row cycle at n = 10, 14 and 17, and
named n = 20 (rows 5, 5, 5, 5) as the next width.  v3_round_mmc.c cannot reach it: one
pass of its Walsh columns took over four hours there.  v3_ring_cert.c factors each LAT
entry instead (2x2 carry matrices folded into each chi row), and answers "is mu below
lambda?" with the same streamed certificate, about ten minutes a pass at n = 20 (about
13 seconds a key since the nineteenth pass's block pruning, nl_fscx_v3_wider.py).

  §1  THE FACTORING IS EXACT.  Every one of the 4^n LAT entries equals the Walsh
      transform's, at n = 10, 13 and 14.  CONTROL: at n = 12, where M is singular and
      u = M a is not a bijection, the factoring misses, so the check fires.
  §2  THE HELPER AGREES WITH v3_round_mmc.c.  On keys whose exact mu §11.85 pinned (n =
      14 and 17, including n = 14 keys whose mu undercuts their least single-row
      cycle): OK at mu - 1e-6, and a cycle of mean mu at mu + 1e-6.
  §3  n = 20.  NKEYS_U uniform keys and NKEYS_W keys of the worst LSB class (delta(B) =
      5 mod 8, whose LSB row sits on the 1.4150 ceiling), seeded.  For each, the
      pinned certificate verdicts: the least single-row cycle (recomputed here, exact
      local tables) and whether any cycle of the round undercuts it.  CONTROL: a
      verdict list moved below the row value is counted as an undercut.
  §4  RE-CERTIFY (not in --quick).  Default: §2 at n = 17 too.  --full: one n = 20
      key re-certified from scratch (~13 s at 8 threads with block pruning).

  CAVEATS.  One width, and samples of it.  The certificate is exact up to the floating
  logarithm and potentials, to a 1e-9 tolerance against lambda = row value - 1e-6.

Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/nl_fscx_v3_n20.py [--quick | --full | --regenerate]
      --quick      : §1 at n = 10 / 12, §2 at n = 14, §3 from the pinned file (seconds)
      default      : also §1 at n = 13 / 14 and §2 at n = 17 (~2 min)
      --full       : also §4, one n = 20 key from scratch (~2 min)
      --regenerate : certify the sample, resumable (17-33 min a key at 8 threads before
                     the block pruning, ~8.2 h; about 13 s a key since)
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
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CSRC = os.path.join(HERE, "v3_ring_cert.c")
PINNED = os.path.join(HERE, "nl_fscx_v3_n20.json")
FAIL = []
EXE = None
THREADS = max(1, min(os.cpu_count() or 1, 16))
N = 20
ROWS = (5, 5, 5, 5)
NKEYS_U, NKEYS_W = 12, 12
SEED = 25718 * 100 + 20
TOL = 1e-6
CAP = "3.0"
RECORD = {"uniform": (12, 0), "worst": (12, 0)}    # (keys, undercut) -- the pinned run


def rule(t):
    print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78)


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg), flush=True)
    if not ok:
        FAIL.append(msg)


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


RW = _load("nl_fscx_v3_row_windows.py")      # delta(), row_ceilings(), pinned n = 14 / 17 mu


def build():
    global EXE
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        print("  no C compiler found (gcc/cc/clang): this gate cannot run.")
        sys.exit(1)
    exe = os.path.join(tempfile.mkdtemp(prefix="v3ring_"), "v3_ring_cert")
    r = subprocess.run([cc, "-O3", "-pthread", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr)
        print("  v3_ring_cert.c FAILED TO BUILD with a present compiler")
        sys.exit(1)
    EXE = exe


def run(mode, n, B, rows, lam=None):
    env = dict(os.environ)
    if lam is not None:
        env["LAMBDA"] = repr(lam)
    env["CAP"] = CAP
    r = subprocess.run([EXE, mode, str(n), "%x" % B, str(THREADS)] + [str(L) for L in rows],
                       capture_output=True, text=True, env=env)
    if mode == "check":
        return r.returncode, r.stdout.strip()
    if r.returncode:
        raise RuntimeError("v3_ring_cert %s %d %x: rc=%d %s" % (mode, n, B, r.returncode, r.stderr))
    return r.stdout.split()


def worst(B):
    return RW.delta(B, N) % 8 == 5


def draw():
    uni = random.Random(SEED).sample(range(1, 1 << N), NKEYS_U)
    pool = [B for B in range(1 << N) if worst(B) and B not in set(uni)]
    return uni, random.Random(SEED + 1).sample(pool, NKEYS_W)


def least_row(B):
    return min(RW.row_ceilings(B, N, ROWS))


# ── --regenerate ────────────────────────────────────────────────────────────
def certify(B):
    """[(lambda, verdict, mean)], ending with an OK: mu = the last NEG's mean, or the row value."""
    row, out = least_row(B), []
    lam = row - TOL
    while True:
        f = run("cert", N, B, ROWS, lam)
        out.append([lam, f[0], float(f[1])])
        if f[0] == "OK":
            return row, out
        lam = float(f[1]) - TOL


def regenerate():
    build()
    ck = PINNED + ".partial"
    done = {}
    if os.path.exists(ck):
        with open(ck) as fh:
            done = {int(k, 16): v for k, v in json.load(fh).items()}
    uni, wst = draw()
    for B in uni + wst:
        if B in done:
            continue
        t0 = time.time()
        row, verdicts = certify(B)
        mu = row if len(verdicts) == 1 else verdicts[-2][2]
        done[B] = {"mu": mu, "row": row, "verdicts": verdicts, "seconds": round(time.time() - t0)}
        with open(ck, "w") as fh:
            json.dump({"%x" % k: v for k, v in done.items()}, fh)
        print("  %2d/%d  B = 0x%05x  row %.10f  mu %.10f  (%d certificate%s, %.0f s)"
              % (len(done), len(uni) + len(wst), B, row, mu, len(verdicts),
                 "" if len(verdicts) == 1 else "s", done[B]["seconds"]), flush=True)
    with open(PINNED, "w") as fh:
        json.dump({"what": "v3 linear slope at n = 20, rows 5/5/5/5, against each key's least "
                           "single-row cycle (TODO #257 item 3, eighteenth pass)",
                   "seed": SEED, "n": N, "rows": list(ROWS), "cap": float(CAP), "tol": TOL,
                   "per_key": "mu, least single-row cycle, certificate runs [lambda, OK|NEG, "
                              "mean], seconds",
                   "uniform": {"%x" % B: done[B] for B in uni},
                   "worst": {"%x" % B: done[B] for B in wst}}, fh, indent=1)
    os.remove(ck)
    print("pinned", PINNED)


# ── the gate ────────────────────────────────────────────────────────────────
def section_1(quick):
    rule("§1  The factoring is exact")
    cases = [(10, 0x1a5, (5, 5)), (10, 0x3f7, (5, 5))]
    if not quick:
        cases += [(13, 0x1abc, (5, 5, 3)), (14, 0x2b9c, (7, 7))]
    for n, B, rows in cases:
        rc, out = run("check", n, B, rows)
        check(rc == 0 and "max |diff| = 0 " in out,
              "n = %d, B = 0x%x, rows %s: every one of the %d^2 LAT entries equals the "
              "Walsh transform's" % (n, B, "/".join(map(str, rows)), 1 << n))
    rc, out = run("check", 12, 0xabc, (5, 7))
    check(rc == 1 and "max |diff| = 0 " not in out,
          "CONTROL: at n = 12 (M singular, u = M a not a bijection) the factoring misses "
          "(%s), so a wrong entry would show" % out.split(": ")[1].split(" over")[0])


def section_2(quick):
    rule("§2  The helper agrees with v3_round_mmc.c's exact slopes")
    P = json.load(open(RW.PINNED))["widths"]
    rng = random.Random(SEED)
    for n, rows in ((14, (7, 7)),) + (() if quick else ((17, (5, 5, 7)),)):
        W = {int(k, 16): v for k, v in P[str(n)].items()}
        below = sorted(B for B, v in W.items() if v[0] < min(v[1:]) - 1e-7)
        pick = rng.sample(sorted(W), 3) + (rng.sample(below, 2) if below else [])
        ok = True
        for B in pick:
            mu = W[B][0]
            lo, hi = run("cert", n, B, rows, mu - TOL), run("cert", n, B, rows, mu + TOL)
            ok &= lo[0] == "OK" and hi[0] == "NEG" and abs(float(hi[1]) - mu) < 1e-8
        check(ok, "n = %d: on %d pinned keys (%d of them with mu below the least single-row "
              "cycle) OK at mu - 1e-6 and a cycle of mean mu at mu + 1e-6"
              % (n, len(pick), min(2, len(below))))


def section_3(P):
    rule("§3  n = 20: the exact slope against the least single-row cycle")
    uni, wst = draw()
    check(sorted(int(k, 16) for k in P["uniform"]) == sorted(uni)
          and sorted(int(k, 16) for k in P["worst"]) == sorted(wst),
          "the pinned keys are draw()'s %d uniform and %d worst-class keys, seeded"
          % (NKEYS_U, NKEYS_W))
    check(all(worst(B) for B in wst),
          "every worst-class key has delta(B) = 5 mod 8")

    def classify(rows):
        und = 0
        for v in rows.values():
            last = v["verdicts"][-1]
            assert last[1] == "OK"
            if len(v["verdicts"]) > 1 or v["mu"] < v["row"] - 1e-7:
                und += 1
        return und

    for name, keys in (("uniform", uni), ("worst", wst)):
        rows = P[name]
        rec = all(abs(least_row(int(k, 16)) - v["row"]) < 1e-9 for k, v in rows.items())
        check(rec, "%s: every key's least single-row cycle recomputes from the local "
              "tables" % name)
        okfirst = all(v["verdicts"][0][1] == "OK" and abs(v["verdicts"][0][0] - (v["row"] - TOL)) < 1e-12
                      for v in rows.values())
        und = classify(rows)
        mus = [v["mu"] for v in rows.values()]
        check((len(rows), und) == RECORD[name] and (und > 0 or okfirst),
              "%s: %d keys, %d with a cycle below the least single-row cycle (each key "
              "certified OK at its row value - 1e-6); mu from %.4f to %.4f"
              % (name, len(rows), und, min(mus), max(mus)))
    lows = [v["mu"] for v in P["worst"].values()]
    check(all(abs(m - RW.LW.CEIL5) < 1e-7 for m in lows) if RECORD["worst"][1] == 0 else True,
          "worst class: every key's slope is the 1.4150 ceiling, as at n = 17 (§11.82)")
    fake = json.loads(json.dumps(P["uniform"]))
    k0 = sorted(fake)[0]
    fake[k0]["verdicts"] = [[fake[k0]["row"] - TOL, "NEG", fake[k0]["row"] - 0.01]] + fake[k0]["verdicts"]
    fake[k0]["mu"] = fake[k0]["row"] - 0.01
    check(classify(fake) == RECORD["uniform"][1] + 1,
          "CONTROL: a key whose first certificate reports a cycle below its row value is "
          "counted as an undercut, so one would show")


def section_4(P):
    rule("§4  One n = 20 key, re-certified from scratch")
    k, v = min(P["uniform"].items(), key=lambda kv: kv[1]["seconds"])
    B = int(k, 16)
    f = run("cert", N, B, ROWS, v["row"] - TOL)
    check(f[0] == "OK", "B = 0x%05x: no cycle below its least single-row cycle %.10f - 1e-6"
          % (B, v["row"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--regenerate", action="store_true")
    a = ap.parse_args()
    if a.regenerate:
        regenerate()
        return
    print(__doc__.split("\n\n")[0])
    build()
    with open(PINNED) as fh:
        P = json.load(fh)
    section_1(a.quick)
    section_2(a.quick)
    section_3(P)
    if a.full:
        section_4(P)
    else:
        print("\n  §4 n/a without --full")
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
