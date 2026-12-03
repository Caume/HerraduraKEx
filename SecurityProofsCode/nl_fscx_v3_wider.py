#!/usr/bin/env python3
"""nl_fscx_v3_wider.py — TODO #257 item (3), nineteenth pass: v3's exact linear slope at
n = 22 and n = 25, past the n = 20 sample, against each key's least single-row cycle.

§11.87 certified, on 24 seeded keys at n = 20 (rows 5, 5, 5, 5), that no cycle of the
whole round undercuts the least single-row cycle, at 17 to 33 minutes a key.  That cost
was the reach.  This pass adds BLOCK PRUNING to v3_ring_cert.c: the entries that share
an output mask v and a right-half mask aR are bounded together by mL (|r0| + |r1|), mL
the largest left-half factor, and a block whose bound cannot reach the pass's threshold
(2^-CAP when collecting, min_u 2^pot[u] 2^(-pot[v]-lambda) when looking for violators)
is skipped whole.  An n = 20 key now takes about 13 seconds, an n = 22 key one to two
minutes, an n = 25 key about two hours (8 threads).

  §1  PRUNING IS EXACT.  On keys whose exact mu §11.85 pinned (n = 14; default also n =
      17), at mu - 1e-6 and mu + 1e-6, the pruned and the unpruned helper (NOPRUNE=1)
      print the SAME line: verdict, mean, passes, |G'|, least edge weight, cycle; the
      verdicts are the pinned ones, and the pruning skipped blocks in every pass.
      CONTROL: an unsound threshold (PRUNE_X=8) certifies OK where a cycle of mean mu
      exists, so a pruning that dropped a needed edge would show.
  §2  n = 20 AGAIN.  The eighteenth pass's pinned keys, re-certified OK at their row value
      - 1e-6 with the pruned helper (quick: 2 keys; default: all 24, and a cycle of the
      row's mean at row + 1e-6 on one key).
  §3  n = 22 (rows 5, 5, 5, 7).  NKEYS_U uniform and NKEYS_W worst-class keys (delta(B) = 5
      mod 8), seeded; the pinned verdicts against each key's least single-row cycle,
      recomputed from the local tables.  CONTROL: a verdict list moved below the row
      value is counted as an undercut.  Default: one key's row cycle found at row +
      1e-6; --full: one key re-certified OK from scratch.
  §4  n = 25 (rows 5, 5, 5, 5, 5).  ONE seeded worst-class key, pinned: no cycle below the
      1.4150 ceiling.  --n25 re-certifies it (about two hours).

  CAVEATS.  Samples of two more widths, not a proof at n = 256: the floor for cycles
  across three or more rows there is still §11.85's.  The certificate is exact up to the
  floating logarithm and potentials, to a 1e-9 tolerance against lambda = row - 1e-6.

Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/nl_fscx_v3_wider.py [--quick | --full | --n25 | --regenerate]
      --quick      : §1 at n = 14, §2 on 2 keys, §3 / §4 from the pinned file (~40 s)
      default      : also §1 at n = 17, §2 on all 24 keys, §3's row cycle (~10 min)
      --full       : also one n = 22 key re-certified (~12 min)
      --n25        : also the n = 25 key re-certified (~2 h)
      --regenerate : certify the samples, resumable (~50 min at n = 22, ~2 h at n = 25)
"""

import argparse
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PINNED = os.path.join(HERE, "nl_fscx_v3_wider.json")
FAIL = []


def _load(name):
    import importlib.util
    path = os.path.join(HERE, name)
    spec = importlib.util.spec_from_file_location(name[:-3], path)
    mod = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, [name]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


H = _load("nl_fscx_v3_n20.py")     # build(), run(), the n = 20 pins
RW = H.RW                          # delta(), row_ceilings(), pinned n = 14 / 17 mu
TOL, CAP = H.TOL, H.CAP
WIDTHS = {22: (5, 5, 5, 7), 25: (5, 5, 5, 5, 5)}
NKEYS = {22: (12, 12), 25: (0, 1)}                 # (uniform, worst)
SEED = 25718 * 100 + 22
RECORD = {22: {"uniform": (12, 0), "worst": (12, 0)}, 25: {"worst": (1, 0)}}


def rule(t):
    print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78)


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg), flush=True)
    if not ok:
        FAIL.append(msg)


def cert(n, B, rows, lam, **env):
    """(stdout fields, stderr) of one certificate run, with extra environment."""
    import subprocess
    e = dict(os.environ, LAMBDA=repr(lam), CAP=CAP, NOPRUNE="0", PRUNE_X="1")
    e.update({k: str(v) for k, v in env.items()})
    r = subprocess.run([H.EXE, "cert", str(n), "%x" % B, str(H.THREADS)] + [str(L) for L in rows],
                       capture_output=True, text=True, env=e)
    if r.returncode:
        raise RuntimeError("v3_ring_cert cert %d %x: rc=%d %s" % (n, B, r.returncode, r.stderr))
    return r.stdout.split(), r.stderr


def worst(B, n):
    return RW.delta(B, n) % 8 == 5


def draw(n):
    """Seeded: NKEYS[n] uniform non-zero keys, then worst-class keys by rejection."""
    nu, nw = NKEYS[n]
    rng = random.Random(SEED + n)
    uni = rng.sample(range(1, 1 << n), nu)
    wst = []
    while len(wst) < nw:
        B = rng.randrange(1, 1 << n)
        if worst(B, n) and B not in uni and B not in wst:
            wst.append(B)
    return uni, wst


def least_row(B, n):
    return min(RW.row_ceilings(B, n, WIDTHS[n]))


# ── --regenerate ────────────────────────────────────────────────────────────
def certify(B, n):
    """[(lambda, verdict, mean)], ending with an OK: mu = the last NEG's mean, or the row value."""
    row, out = least_row(B, n), []
    lam = row - TOL
    while True:
        f, _ = cert(n, B, WIDTHS[n], lam)
        out.append([lam, f[0], float(f[1])])
        if f[0] == "OK":
            return row, out
        lam = float(f[1]) - TOL


def regenerate(widths):
    H.build()
    ck = PINNED + ".partial"
    done = {}
    if os.path.exists(ck):
        with open(ck) as fh:
            done = json.load(fh)
    for n in widths:
        uni, wst = draw(n)
        for B in uni + wst:
            key = "%d:%x" % (n, B)
            if key in done:
                continue
            t0 = time.time()
            row, verdicts = certify(B, n)
            mu = row if len(verdicts) == 1 else verdicts[-2][2]
            done[key] = {"mu": mu, "row": row, "verdicts": verdicts,
                         "seconds": round(time.time() - t0)}
            with open(ck, "w") as fh:
                json.dump(done, fh)
            print("  n = %d  B = 0x%07x  row %.10f  mu %.10f  (%d certificate%s, %.0f s)"
                  % (n, B, row, mu, len(verdicts), "" if len(verdicts) == 1 else "s",
                     done[key]["seconds"]), flush=True)
    out = {"what": "v3 linear slope at n = 22 and 25 against each key's least single-row "
                   "cycle (TODO #257 item 3, nineteenth pass)",
           "seed": SEED, "cap": float(CAP), "tol": TOL, "threads": H.THREADS,
           "per_key": "mu, least single-row cycle, certificate runs [lambda, OK|NEG, "
                      "mean], seconds"}
    for n in WIDTHS:
        uni, wst = draw(n)
        out[str(n)] = {"rows": list(WIDTHS[n]),
                       "uniform": {"%x" % B: done["%d:%x" % (n, B)] for B in uni},
                       "worst": {"%x" % B: done["%d:%x" % (n, B)] for B in wst}}
    with open(PINNED, "w") as fh:
        json.dump(out, fh, indent=1)
    os.remove(ck)
    print("pinned", PINNED)


# ── the gate ────────────────────────────────────────────────────────────────
def skipped(err):
    """[(skipped, blocks)] per pass, from the helper's stderr."""
    out = []
    for line in err.splitlines():
        if "blocks skipped" in line:
            a, b = line.split("blocks skipped ")[1].split(" of ")
            out.append((int(a), int(b)))
    return out


def section_1(quick):
    rule("§1  Pruning is exact")
    P = json.load(open(RW.PINNED))["widths"]
    rng = random.Random(SEED)
    for n, rows in ((14, (7, 7)),) + (() if quick else ((17, (5, 5, 7)),)):
        W = {int(k, 16): v for k, v in P[str(n)].items()}
        below = sorted(B for B, v in W.items() if v[0] < min(v[1:]) - 1e-7)
        pick = rng.sample(sorted(W), 3) + (rng.sample(below, 2) if below else [])
        same = right = fired = True
        for B in pick:
            mu = W[B][0]
            for lam, want in ((mu - TOL, "OK"), (mu + TOL, "NEG")):
                fp, ep = cert(n, B, rows, lam)
                fu, eu = cert(n, B, rows, lam, NOPRUNE=1)
                same &= fp == fu
                right &= fp[0] == want and (want == "OK" or abs(float(fp[1]) - mu) < 1e-8)
                sp, su = skipped(ep), skipped(eu)
                fired &= all(s > 0 for s, _ in sp) and all(s == 0 for s, _ in su)
        check(same, "n = %d: on %d pinned keys (%d with mu below the least single-row "
              "cycle), at mu - 1e-6 and mu + 1e-6, the pruned and unpruned helpers print the "
              "same verdict, mean, passes, |G'|, least weight and cycle"
              % (n, len(pick), min(2, len(below))))
        check(right, "n = %d: the verdicts are the pinned slopes' (OK below mu, a cycle of "
              "mean mu above it)" % n)
        check(fired, "n = %d: the pruning skipped blocks in every pass, and NOPRUNE=1 none"
              % n)
    B = 0x1ca9
    mu = P["14"]["%x" % B][0]
    fs, _ = cert(14, B, (7, 7), mu + TOL)
    fx, _ = cert(14, B, (7, 7), mu + TOL, PRUNE_X=8)
    check(fs[0] == "NEG" and fx[0] == "OK",
          "CONTROL: n = 14, B = 0x%x has a cycle of mean %.10f; an unsound threshold "
          "(PRUNE_X=8) certifies OK at mu + 1e-6 (|G'| %s, against %s sound), so a pruning "
          "that dropped a needed edge would show" % (B, mu, fx[3], fs[3]))


def section_2(quick):
    rule("§2  n = 20 again, with the pruned helper")
    P20 = json.load(open(H.PINNED))
    keys = [(name, int(k, 16), v) for name in ("uniform", "worst")
            for k, v in sorted(P20[name].items())]
    if quick:
        keys = [keys[0], keys[-1]]
    t0, ok = time.time(), True
    for name, B, v in keys:
        f, _ = cert(20, B, H.ROWS, v["row"] - TOL)
        ok &= f[0] == "OK"
    check(ok, "%d of the eighteenth pass's n = 20 keys: OK at their row value - 1e-6, as "
          "pinned (%.0f s, %.0f s a key; the eighteenth pass took 17 to 33 min a key)"
          % (len(keys), time.time() - t0, (time.time() - t0) / len(keys)))
    if not quick:
        name, B, v = keys[0]
        f, _ = cert(20, B, H.ROWS, v["row"] + TOL)
        check(f[0] == "NEG" and abs(float(f[1]) - v["row"]) < 1e-8,
              "n = 20, B = 0x%05x: at row + 1e-6 the certificate finds a cycle of the row's "
              "mean %.10f" % (B, v["row"]))


def classify(rows):
    und = 0
    for v in rows.values():
        if v["verdicts"][-1][1] != "OK":
            return None
        if len(v["verdicts"]) > 1 or v["mu"] < v["row"] - 1e-7:
            und += 1
    return und


def pinned_width(P, n):
    uni, wst = draw(n)
    Q = P[str(n)]
    check(Q["rows"] == list(WIDTHS[n])
          and sorted(int(k, 16) for k in Q["uniform"]) == sorted(uni)
          and sorted(int(k, 16) for k in Q["worst"]) == sorted(wst),
          "n = %d: the pinned keys are draw()'s %d uniform and %d worst-class keys, seeded, "
          "rows %s" % (n, len(uni), len(wst), "/".join(map(str, WIDTHS[n]))))
    check(all(worst(B, n) for B in wst), "n = %d: every worst-class key has delta(B) = 5 "
          "mod 8" % n)
    for name in RECORD[n]:
        rows = Q[name]
        rec = all(abs(least_row(int(k, 16), n) - v["row"]) < 1e-9 for k, v in rows.items())
        check(rec, "n = %d %s: every key's least single-row cycle recomputes from the local "
              "tables" % (n, name))
        okfirst = all(v["verdicts"][0][1] == "OK"
                      and abs(v["verdicts"][0][0] - (v["row"] - TOL)) < 1e-12
                      for v in rows.values())
        und = classify(rows)
        mus = [v["mu"] for v in rows.values()]
        check((len(rows), und) == RECORD[n][name] and (und != 0 or okfirst),
              "n = %d %s: %d key%s, %s with a cycle below the least single-row cycle (each "
              "certified OK at its row value - 1e-6); mu from %.4f to %.4f"
              % (n, name, len(rows), "" if len(rows) == 1 else "s", und, min(mus), max(mus)))
    if RECORD[n]["worst"][1] == 0:
        check(all(abs(v["mu"] - RW.LW.CEIL5) < 1e-7 for v in Q["worst"].values()),
              "n = %d worst class: every key's slope is the 1.4150 ceiling, as at n = 17 "
              "and 20" % n)
    return Q


def section_3(P, quick, full):
    rule("§3  n = 22: the exact slope against the least single-row cycle")
    Q = pinned_width(P, 22)
    fake = json.loads(json.dumps(Q["uniform"]))
    k0 = sorted(fake)[0]
    fake[k0]["verdicts"] = ([[fake[k0]["row"] - TOL, "NEG", fake[k0]["row"] - 0.01]]
                            + fake[k0]["verdicts"])
    fake[k0]["mu"] = fake[k0]["row"] - 0.01
    check(classify(fake) == RECORD[22]["uniform"][1] + 1,
          "CONTROL: a key whose first certificate reports a cycle below its row value is "
          "counted as an undercut, so one would show")
    k, v = min(Q["uniform"].items(), key=lambda kv: kv[1]["seconds"])
    B = int(k, 16)
    if quick:
        print("\n  n = 22 re-runs n/a under --quick")
        return
    f, _ = cert(22, B, WIDTHS[22], v["row"] + TOL)
    check(f[0] == "NEG" and abs(float(f[1]) - v["row"]) < 1e-8,
          "n = 22, B = 0x%06x: at row + 1e-6 the certificate finds a cycle of the row's mean "
          "%.10f" % (B, v["row"]))
    if full:
        f, _ = cert(22, B, WIDTHS[22], v["row"] - TOL)
        check(f[0] == "OK", "n = 22, B = 0x%06x re-certified: no cycle below %.10f - 1e-6"
              % (B, v["row"]))
    else:
        print("\n  n = 22 re-certification n/a without --full")


def section_4(P, n25):
    rule("§4  n = 25: one worst-class key")
    Q = pinned_width(P, 25)
    if n25:
        k, v = next(iter(Q["worst"].items()))
        f, _ = cert(25, int(k, 16), WIDTHS[25], v["row"] - TOL)
        check(f[0] == "OK", "n = 25, B = 0x%s re-certified: no cycle below %.10f - 1e-6"
              % (k, v["row"]))
    else:
        print("\n  n = 25 re-certification n/a without --n25")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--n25", action="store_true")
    ap.add_argument("--regenerate", nargs="*", type=int, metavar="N")
    a = ap.parse_args()
    if a.regenerate is not None:
        regenerate(a.regenerate or sorted(WIDTHS))
        return
    print(__doc__.split("\n\n")[0])
    H.build()
    with open(PINNED) as fh:
        P = json.load(fh)
    section_1(a.quick)
    section_2(a.quick)
    section_3(P, a.quick, a.full or a.n25)
    section_4(P, a.n25)
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
