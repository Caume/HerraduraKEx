#!/usr/bin/env python3
"""nl_fscx_v3_wide_windows.py — TODO #257 item (3), seventeenth pass: v3's linear cycles
in the 7+7 window and in three-row windows, certified without storing the graph.

§11.85 (nl_fscx_v3_row_windows.py) showed that a linear cycle confined to one chi row,
two adjacent rows (5+5, 5+7) or the wrap window costs at least 1 bit per round, for every
carry law and so at every width.  It left two shapes open: the 7+7 pair (16384 nodes, too
large for its dense helper) and every window of three or more rows.  This pass checks
the 7+7 pair and the 5+5+5 window with a new helper, v3_window_cert.c, which never holds
the graph: it keeps the cheap edges, solves Bellman-Ford on them, and certifies the
resulting potential against EVERY edge in a streamed pass (v3_round_mmc.c's method).  It
ends with a cycle below LAMBDA (NEG) or a potential proving there is none (OK).  In BOX
mode every |corr| is an exact integer count over the window's local inputs.

  §1  THE HELPER.  v3_window_cert.c agrees with v3_row_window.c (dense, Karp) on 5+5
      windows and the wrap window: under the box and under real carry laws, OK just
      below each exact cycle mean and a cycle just above it.

  §2  THE 7+7 PAIR, every carry law.  64 random window-deltas: no cycle below 1 - 1e-6,
      and at 1 + 1e-6 a cycle of mean exactly 1.  The floor is 1.0, as for every shape
      §11.85 checked.

  §3  THE 5+5+5 WINDOW, every carry law.  16 random window-deltas: the same.  This is
      the first three-row window checked.

  §4  n = 256.  For real keys, with each window's exact carry law, no cycle undercuts the
      key's least single-row cycle (§11.85's n256 data): the 7+7 pair (rows 47-48) on 200
      keys, a 5+5+5 window on 32 keys.  CONTROL: 1e-6 above the window's own rows'
      least, the same check reports a cycle.

  CAVEATS.  §2 and §3 are SAMPLES of window-deltas (16384 and 32768 exist), not every
  class, so they are evidence, not a proof at every width.  §4 is a sample of keys and,
  for 5+5+5, of positions.  The 5+5+7, 5+7+7 and three-row wrap windows (17 bits and
  more) and windows of four rows are not checked.  Log2 and the potentials are doubles,
  absorbed by a 1e-9 tolerance against LAMBDA = 1 - 1e-6.

Needs a C compiler (v3_window_cert.c and v3_row_window.c ARE the gate).
Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/nl_fscx_v3_wide_windows.py [--quick | --full]
      --quick : one re-solve per section, the rest from the pinned file   (~2 min)
      default : 8 classes / keys per section                              (~8 min)
      --full  : every pinned class and key                 (~2 h at 8 threads)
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

HERE = os.path.dirname(os.path.abspath(__file__))
CSRC = os.path.join(HERE, "v3_window_cert.c")
PINNED = os.path.join(HERE, "nl_fscx_v3_wide_windows.json")
FAIL = []
EXE = None
THREADS = max(1, min(os.cpu_count() or 1, 16))
TOL = 1e-6
LAM = 1 - TOL

# ── the record, from the --full run ─────────────────────────────────────────
RECORD = {
    "box77": (64, 64),          # classes sampled, classes with no cycle below 1 - 1e-6
    "box555": (16, 16),
    "real77": (200, 0),         # keys, keys whose 7+7 window undercuts their least row
    "real555": (32, 0),
    "seed": 25718,              # random.Random(seed): 64 7+7 classes, then 16 5+5+5
}


def rule(t):
    print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78)


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg))
    if not ok:
        FAIL.append(msg)
    return ok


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


RW = _load("nl_fscx_v3_row_windows.py")      # delta, carry_law, wrap_law, keys256, row helper


def build():
    global EXE
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        print("  no C compiler found (gcc/cc/clang): this gate cannot run.")
        print("  install one, e.g.  sudo apt-get install -y gcc")
        sys.exit(1)
    exe = os.path.join(tempfile.mkdtemp(prefix="v3wc_"), "v3_window_cert")
    r = subprocess.run([cc, "-O3", "-pthread", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr)
        print("  v3_window_cert.c FAILED TO BUILD with a present compiler")
        sys.exit(1)
    EXE = exe
    RW.build()


def cert(args, law, lam):
    """(verdict, mean): NEG with a cycle's mean, or OK with lam."""
    env = dict(os.environ, LAMBDA="%.12f" % lam)
    env.pop("CAP", None)
    r = subprocess.run([EXE] + [str(a) for a in args], input=" ".join("%.17g" % x for x in law),
                       capture_output=True, text=True, env=env)
    if r.returncode:
        raise RuntimeError("v3_window_cert %s: %s" % (args, r.stderr))
    t = r.stdout.split()
    return t[0], float(t[1])


def win(dW, rows, box):
    return ["win", "%x" % dW, int(box), THREADS] + list(rows)


def law4(d, p):
    """q[a | b<<1] = P(c_p = 1 | x'_{p-1} = a, x'_p = b) from the joint carry law."""
    st = RW.carry_law(d, p)
    return [4 * st.get((1, a, b), 0) for b in (0, 1) for a in (0, 1)]


def classes():
    rng = random.Random(RECORD["seed"])
    return rng.sample(range(1 << 14), RECORD["box77"][0]), rng.sample(range(1 << 15), RECORD["box555"][0])


def pick(xs, k, seed):
    xs = list(xs)
    return xs if k >= len(xs) else random.Random(seed).sample(xs, k)


# ── §1 ──────────────────────────────────────────────────────────────────────
def section_1():
    rule("§1  The certified helper against the dense one (v3_row_window.c, Karp)")
    rng = random.Random(4171)
    agree, n = 0, 0
    for c in rng.sample(range(1024), 3):
        for box in (True, False):
            law = [0.0] * 4 if box else [rng.uniform(0, 1) for _ in range(4)]
            mu = float(RW.first(RW.helper(RW.win_args(c, (5, 5), box), law)))
            lo = cert(win(c, (5, 5), box), law, mu - TOL)
            hi = cert(win(c, (5, 5), box), law, mu + TOL)
            n += 1
            agree += lo[0] == "OK" and hi[0] == "NEG" and abs(hi[1] - mu) < 1e-6 + 1e-9
    check(agree == n, "5+5: %d of %d (class, law) pairs -- OK at mu - 1e-6, a cycle at mu + 1e-6 "
          "whose mean is mu (box and real laws)" % (agree, n))
    agree, n = 0, 0
    for _ in range(2):
        dB, dT = rng.randrange(32), rng.randrange(32)       # a 5-bit top row: same code path,
        law = [rng.uniform(0, 1) for _ in range(32)]        # and Karp on 1024 nodes, not 4096
        mu = float(RW.first(RW.helper(RW.wrap_args(dB, dT, LT=5), law)))
        args = ["wrap", "%x" % dB, "%x" % dT, 0, THREADS, 5, 5]
        lo, hi = cert(args, law, mu - TOL), cert(args, law, mu + TOL)
        n += 1
        agree += lo[0] == "OK" and hi[0] == "NEG"
    check(agree == n, "the wrap window (5-bit top row + LSB row): %d of %d random laws bracketed the "
          "same way" % (agree, n))


# ── §2, §3 ──────────────────────────────────────────────────────────────────
def section_box(P, key, rows, cls, k, title):
    rule(title)
    rec, (ns, nok) = P[key], RECORD[key]
    ok = sum(1 for c in cls if rec["%x" % c] == "OK")
    check(len(cls) == ns and len(rec) == ns and ok == nok,
          "pinned: %d random window-deltas (seed %d), no cycle below 1 - 1e-6 in %d"
          % (ns, RECORD["seed"], ok))
    idx = pick(cls, k, 9)
    got = [cert(win(c, rows, True), [0] * 4, LAM)[0] for c in idx]
    bad = [c for c, g in zip(idx, got) if g != rec["%x" % c]]
    check(not bad, "re-solved: %d classes reproduce %s" % (len(idx), ["%x" % c for c in bad[:3]] or ""))
    v, m = cert(win(idx[0], rows, True), [0] * 4, 1 + TOL)
    check(v == "NEG" and abs(m - 1) < 1e-9,
          "CONTROL: class %x at 1 + 1e-6 reports a cycle, of mean %.12f: the floor is exactly 1" % (idx[0], m))


# ── §4 ──────────────────────────────────────────────────────────────────────
def where555(i):
    return 5 * (1 + i % 44)                  # rows (1 + i mod 44) .. +2, all 5-rows


def section_4(P, k):
    rule("§4  n = 256: the 7+7 pair and a 5+5+5 window on real keys, with exact carry laws")
    keys, n256 = RW.keys256(), RW.json.load(open(RW.PINNED))["n256"]

    def real(i, p, rows, lam):
        d = RW.delta(keys[i], 256)
        return cert(win((d >> p) & ((1 << sum(rows)) - 1), rows, False), law4(d, p), lam)[0]

    for key, p_of, rows, kk in (("real77", lambda i: 235, (7, 7), k),
                                ("real555", where555, (5, 5, 5), max(1, k // 4))):
        rec, (nk, nund) = P[key], RECORD[key]
        und = sum(1 for v in rec.values() if v != "OK")
        check(len(rec) == nk and und == nund,
              "pinned %s: %d keys, %d undercut their least single-row cycle" % (key, nk, und))
        idx = pick(range(nk), kk, 10)
        bad = [i for i in idx if real(i, p_of(i), rows, n256[i][0] - TOL) != rec[str(i)]]
        check(not bad, "re-solved %s: %d keys reproduce %s" % (key, len(idx), bad[:3] or ""))
    # CONTROL: the 7+7 window's own rows' least + 1e-6 must report a cycle
    i = 0
    ce = RW.row_ceilings(keys[i], 256, RW.ROWS256)
    v = real(i, 235, (7, 7), min(ce[47], ce[48]) + TOL)
    check(v == "NEG", "CONTROL: key 0's 7+7 window, 1e-6 above its own rows' least (%.6f), "
          "reports a cycle, so an undercut would show" % min(ce[47], ce[48]))


def section_5():
    rule("§5  What this changes")
    print("""
  The 7+7 pair and the 5+5+5 window have floor exactly 1 bit per round under every carry
  law, on every sampled window-delta -- the value every shape §11.85 checked has.  At
  n = 256, neither undercuts any sampled key's least single-row cycle.  Item (3)'s open
  question narrows to the shapes not checked: 5+5+7, 5+7+7, three-row wraps and windows
  of four or more rows -- and the sampled classes of §2 and §3.  The ceiling (1.4150,
  1.77x) stands.  No rating moves.""")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--full", action="store_true")
    a = ap.parse_args()
    print(__doc__.split("\n\n")[0])
    build()
    with open(PINNED) as fh:
        P = json.load(fh)
    k = 10 ** 6 if a.full else (1 if a.quick else 8)
    c77, c555 = classes()
    section_1()
    section_box(P, "box77", (7, 7), c77, k,
                "§2  The 7+7 pair under every carry law (the box), on sampled window-deltas")
    section_box(P, "box555", (5, 5, 5), c555, k if not a.full else 10 ** 6,
                "§3  The 5+5+5 window under every carry law, on sampled window-deltas")
    section_4(P, k)
    section_5()
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
