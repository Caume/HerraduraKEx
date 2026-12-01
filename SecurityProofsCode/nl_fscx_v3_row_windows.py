#!/usr/bin/env python3
"""nl_fscx_v3_row_windows.py — TODO #257 item (3), sixteenth pass: v3's linear cycles,
row by row and window by window, exactly at n = 256.

§11.53 proved that masks inside the LSB chi row see no carry, so their LAT entries -- and
the row's least cycle mean, 1.4150 at delta(B) = 5 mod 8 -- are the same at every width.
That is a CEILING on the worst key's linear slope.  The open question (the floor) is
whether a cycle through rows that DO receive a carry undercuts it as n grows.  This pass
extends the lemma to every row and every contiguous window of rows.

  THE LEMMA.  The round is x -> chi(M(x ^ B) + delta), x' = x ^ B, y = M x'.  For masks
  inside rows [p, p+W) with p + W <= n - 2, v.T(x) reads s = (y_W + delta_W + c_p) mod
  2^W.  y_W reads x' bits p-1 .. p+W; the carry c_p reads x' bits n-1, 0 .. p.  They
  share only x'_{p-1}, x'_p, so the LAT entry is a function of delta_W and of the four
  numbers q(a, b) = P(c_p = 1 | x'_{p-1} = a, x'_p = b), which a carry recursion over
  delta's bits 0 .. p-1 gives exactly.  The top row and the WRAP window (top row + LSB
  row) have the same shape with a 16- / 32-entry law.  Every such entry is AFFINE in q.

  §1  LOCALITY.  The local tables equal the full-width LAT exactly at n = 17 (rows 5, 5,
      7): a carry-receiving row, the top row, the two LSB rows as one window, and the
      wrap window.  CONTROL: the same row with the carry law dropped does not match.

  §2  THE BOX FLOORS (any width, any key, any carry law).  Edge by edge, the largest
      |corr| over EVERY q in the box is closed-form (an affine function's extremes), so
      the least cycle mean of those weights is a floor on every carry law at once.  A
      single 5- or 7-row: exactly 1.0 for every row-delta.  Two adjacent rows (5+5 over
      1024 deltas, 5+7 over 4096) and the wrap window (4096 deltas): no cycle below
      1 - 1e-6.  So a cycle confined to one row, two adjacent rows or the wrap window
      costs at least 1 bit per round -- above v3's 0.8 bar -- although the round's 0.875
      correlation (§11.34.2's 0.1926 floor) lives inside those windows.  CONTROL: each
      check reports a cycle at 1 + 1e-6.

  §3  THE BOTTOM WINDOW.  The two LSB rows get no carry (q = 0), so their window's
      value, like §11.53's row, is exact at every width.  Over all 1024 classes its least
      is 1.4150 again: the second row adds no cheaper cycle, and the ceiling stands.

  §4  n = 256.  2000 real keys, every one of the 50 rows' exact cycle (single rows), and
      the wrap window checked against each key's single-row least.  No single-row cycle
      is below 1.4150 in 100,000; 256 keys sit on it (11 through the second row, whose
      carry is exactly 0 when delta's low 5 bits are), and the wrap window undercuts none.

  §5  THE MEASURED WIDTHS.  Exact mu (v3_round_mmc.c, certified) against the least
      single-row cycle: n = 10 (all keys), n = 14 (§11.53's 2048), n = 17 (§11.53's 24
      and §11.82's 96).  Where the ring has only two rows, each the other's wrap
      neighbour, multi-row cycles undercut (766 of 1024, 134 of 2048); at n = 17 none
      of 120 does.  No key exceeds its least single-row cycle (that would be a bug).

  CAVEATS.  The box floors are computed in double precision against 1 - 1e-6, not in
  exact arithmetic.  The single-row and bottom-window values are exact cycle means of a
  finite table.  Cycles spanning three or more rows, and the 7+7 window, are NOT covered:
  the floor for them is still §11.34.2's 0.1926.  §4 and §5 are samples.

Needs a C compiler (v3_round_mmc.c and v3_row_window.c ARE the gate).
Exits non-zero if a finding stops reproducing.

Run:  python3 SecurityProofsCode/nl_fscx_v3_row_windows.py [--quick | --full | --regenerate]
      --quick      : samples of every section, the rest from the pinned file  (~2 min)
      default      : also 50 n = 256 keys, and one re-solved mu per width     (~6 min)
      --full       : every box class, all 2000 n = 256 keys   (~4 h at 8 threads)
      --regenerate : rebuild the pinned file (n = 14 and 17 solves; ~5 h)
"""

import argparse
import importlib.util
import json
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
from multiprocessing.pool import ThreadPool

HERE = os.path.dirname(os.path.abspath(__file__))
CSRC = os.path.join(HERE, "v3_row_window.c")
PINNED = os.path.join(HERE, "nl_fscx_v3_row_windows.json")
WORST17 = os.path.join(HERE, "nl_fscx_v3_worst_class_n17.json")
FAIL = []
EXE = None
THREADS = max(1, min(os.cpu_count() or 1, 64))
TOL = 1e-6                                   # Bellman-Ford margin on the box floors
ROWS256 = (5,) * 47 + (7,) * 3               # herradura.h: 5-rows from bit 0, then 7-rows
SEEDS256, PER_SEED = (11, 12, 13, 14), 500   # random.Random(s).getrandbits(256)

# ── the record, from the --regenerate / --full runs ─────────────────────────
RECORD = {
    "box_row": {5: 32, 7: 128},              # row-deltas whose box floor is exactly 1.0
    "box_win": {(5, 5): 1024, (5, 7): 4096, "wrap": 4096},   # classes with no cycle < 1
    "bottom_least": 1.4150374993,            # §3, attained at delta = 5 mod 8 classes
    "bottom_at_least": 132,                  # of 1024
    "n256": (2000, 256, 0, 0),               # keys, keys on 1.4150, rows below, wrap undercuts
    "widths": {10: (1024, 258, 766), 14: (2048, 1914, 134), 17: (120, 120, 0)},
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


LW = _load("nl_fscx_v3_linear_width.py")   # build(), solve(), sample_keys(), CEIL5, BAR_LIN
CEIL5 = LW.CEIL5


def build():
    global EXE
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        print("  no C compiler found (gcc/cc/clang): this gate cannot run.")
        print("  install one, e.g.  sudo apt-get install -y gcc")
        sys.exit(1)
    exe = os.path.join(tempfile.mkdtemp(prefix="v3rw_"), "v3_row_window")
    r = subprocess.run([cc, "-O2", "-o", exe, CSRC, "-lm"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr)
        print("  v3_row_window.c FAILED TO BUILD with a present compiler")
        sys.exit(1)
    EXE = exe
    LW.build()


# ── the round and its local models ──────────────────────────────────────────
def delta(B, n):
    M = (1 << n) - 1
    t = (B * (((B + 1) & M) >> 1)) & M
    k = n // 4
    return ((t << k) | (t >> (n - k))) & M


def chi_row(x, L):
    o = 0
    for i in range(L):
        o |= (((x >> i) & 1) ^ ((1 - ((x >> ((i + 1) % L)) & 1)) & ((x >> ((i + 2) % L)) & 1))) << i
    return o


def fwht(a):
    h, n = 1, len(a)
    while h < n:
        for i in range(0, n, 2 * h):
            for j in range(i, i + h):
                a[j], a[j + h] = a[j] + a[j + h], a[j] - a[j + h]
        h *= 2


def _step(st, d, fresh=True, e=None):
    """One carry position: state (c, x'_{i-1}, x'_i) -> (c', x'_i, x'_{i+1})."""
    out = {}
    for key, pr in st.items():
        c, a, b = key[:3]
        for x in ((0, 1) if fresh else (e,)):
            y = a ^ b ^ x
            c2 = (y & d) | (y & c) | (d & c)
            k = (c2, b, x) + key[3:]
            out[k] = out.get(k, 0) + (pr / 2 if fresh else pr)
    return out


def carry_law(dl, p):
    """{(c_p, x'_{p-1}, x'_p): prob} with x' uniform; c_0 = 0."""
    st = {(0, a, b): 0.25 for a in (0, 1) for b in (0, 1)}
    for i in range(p):
        st = _step(st, (dl >> i) & 1)
    return st


def carry_law_top(dl, p):
    """Top row [p, n): {(c_p, x'_{p-1}, x'_p, x'_{n-1}, x'_0): prob}, p >= 2."""
    st = {(0, a, b, a, b): 0.25 for a in (0, 1) for b in (0, 1)}
    for i in range(p):
        st = _step(st, (dl >> i) & 1)
    return st


def wrap_law(dl, Q, P):
    """q[c_Q | x'_{Q-1}<<1 | x'_Q<<2 | x'_{P-1}<<3 | x'_P<<4] = P(c_P = 1 | them)."""
    law = [0.0] * 32
    for cQ in (0, 1):
        for a in (0, 1):
            for b in (0, 1):
                st = {(cQ, a, b): 1.0}
                for i in range(Q, P - 2):
                    st = _step(st, (dl >> i) & 1)
                for e in (0, 1):
                    for f in (0, 1):
                        s2 = _step(_step(st, (dl >> (P - 2)) & 1, False, e), (dl >> (P - 1)) & 1, False, f)
                        law[cQ | a << 1 | b << 2 | e << 3 | f << 4] = sum(pr for k, pr in s2.items() if k[0])
    return law


def row_lat(L, dR, weight):
    """|corr| col[v][u] for masks in one row; weight(c, xp) = P of carry c and local bits."""
    N = 1 << L
    terms = {}
    for z in range(1 << (L + 2)):
        xp = [(z >> k) & 1 for k in range(L + 2)]
        yR = sum((xp[j] ^ xp[j + 1] ^ xp[j + 2]) << j for j in range(L))
        for c in (0, 1):
            pr = weight(c, xp)
            if pr:
                terms.setdefault((z >> 1) & (N - 1), []).append((chi_row((yR + dR + c) % N, L), pr))
    col = [None] * N
    for v in range(1, N):
        g = [0.0] * N
        for xR, lst in terms.items():
            g[xR] = sum(-pr if bin(v & o).count("1") & 1 else pr for o, pr in lst)
        fwht(g)
        col[v] = [abs(t) for t in g]
    return col


def mmc(col, N):
    """Karp minimum mean cycle, nodes 1..N-1, edge u -> v weight -log2 col[v][u]."""
    preds = {v: [(u, -math.log2(col[v][u])) for u in range(1, N) if col[v][u] > 1e-15]
             for v in range(1, N)}
    INF, m = float("inf"), N - 1
    D = [[0.0 if v else INF for v in range(N)]]
    for _ in range(m):
        Dp = D[-1]
        D.append([INF] + [min((Dp[u] + w for u, w in preds[v]), default=INF) for v in range(1, N)])
    best = INF
    for v in range(1, N):
        if D[m][v] < INF:
            best = min(best, max((D[m][v] - D[k][v]) / (m - k) for k in range(m) if D[k][v] < INF))
    return best


def row_cols(B, n, rows):
    """[(p, L, col)] for every row: exact local tables."""
    d, out, p = delta(B, n), [], 0
    for L in rows:
        dR = (d >> p) & ((1 << L) - 1)
        if p + L <= n - 2:
            law = carry_law(d, p)
            col = row_lat(L, dR, lambda c, xp, law=law, L=L: law.get((c, xp[0], xp[1]), 0) / (1 << L))
        elif p + L == n and p >= 2:
            law = carry_law_top(d, p)
            col = row_lat(L, dR, lambda c, xp, law=law, L=L:
                          law.get((c, xp[0], xp[1], xp[L], xp[L + 1]), 0) / (1 << (L - 2)))
        else:
            raise ValueError("row [%d, %d) has no local model at n = %d" % (p, p + L, n))
        out.append((p, L, col))
        p += L
    return out


def row_ceilings(B, n, rows):
    return [mmc(col, 1 << L) for _, L, col in row_cols(B, n, rows)]


def full_col(n, rows, B, v):
    """|corr(u.x, v.T(x))| for every u, from the whole round (the oracle)."""
    d, M = delta(B, n), (1 << n) - 1
    par = [0] * (1 << n)
    for x in range(1 << n):
        xb = x ^ B
        y = (xb ^ ((xb << 1 | xb >> (n - 1)) & M) ^ ((xb >> 1 | xb << (n - 1)) & M)) + d
        s, out, off = y & M, 0, 0
        for L in rows:
            out |= chi_row((s >> off) & ((1 << L) - 1), L) << off
            off += L
        par[x] = -1 if bin(v & out).count("1") & 1 else 1
    fwht(par)
    return [abs(t) / (1 << n) for t in par]


def helper(args, law, lam=None, dump=None):
    env = dict(os.environ)
    env.pop("LAMBDA", None)
    env.pop("DUMPV", None)
    if lam is not None:
        env["LAMBDA"] = "%.12f" % lam
    if dump is not None:
        env["DUMPV"] = str(dump)
    r = subprocess.run([EXE] + [str(a) for a in args], input=" ".join("%.17g" % x for x in law),
                       capture_output=True, text=True, env=env)
    if r.returncode:
        raise RuntimeError("v3_row_window %s: %s" % (args, r.stderr))
    return r.stdout


def win_args(dW, rows, box=False):
    return ["win", "%x" % dW, int(box)] + list(rows)


def wrap_args(dB, dT, box=False, LT=7, brows=(5,)):
    return ["wrap", "%x" % dB, "%x" % dT, int(box), LT] + list(brows)


def first(out):
    return out.split()[0]


def pmap(f, xs):
    with ThreadPool(THREADS) as pool:
        return pool.map(f, xs)


# ── §1 ──────────────────────────────────────────────────────────────────────
def section_1(nmask):
    rule("§1  Locality: the local tables ARE the full-width LAT (n = 17, rows 5, 5, 7)")
    n, rows, rng = 17, (5, 5, 7), random.Random(2571)
    keys = rng.sample(range(1 << n), 2)
    worst = {"row p = 5 (carry law)": 0.0, "top row p = 10": 0.0,
             "LSB window, bits 0..9": 0.0, "wrap window, bits 0..4 + 10..16": 0.0}
    ctl = 0.0
    for B in keys:
        d, cols = delta(B, n), row_cols(B, n, rows)
        for v in rng.sample(range(1, 32), nmask):            # second row
            fc = full_col(n, rows, B, v << 5)
            worst["row p = 5 (carry law)"] = max(worst["row p = 5 (carry law)"],
                                                 max(abs(fc[u << 5] - cols[1][2][v][u]) for u in range(1, 32)))
            nocarry = row_lat(5, (d >> 5) & 31, lambda c, xp: (c == 0) / 32.0)
            ctl = max(ctl, max(abs(fc[u << 5] - nocarry[v][u]) for u in range(1, 32)))
        for v in rng.sample(range(1, 128), nmask):           # top row
            fc = full_col(n, rows, B, v << 10)
            worst["top row p = 10"] = max(worst["top row p = 10"],
                                          max(abs(fc[u << 10] - cols[2][2][v][u]) for u in range(1, 128)))
        for v in rng.sample(range(1, 1024), nmask):          # the two LSB rows
            fc = full_col(n, rows, B, v)
            loc = parse_dump(helper(win_args(d & 1023, (5, 5)), [0, 0, 0, 0], dump=v))
            worst["LSB window, bits 0..9"] = max(worst["LSB window, bits 0..9"],
                                                 max(abs(fc[u] - loc[u]) for u in range(1, 1024)))
        law = wrap_law(d, 5, 10)
        for v in rng.sample(range(1, 4096), nmask):          # wrap
            fc = full_col(n, rows, B, (v & 31) | ((v >> 5) << 10))
            loc = parse_dump(helper(wrap_args(d & 31, d >> 10), law, dump=v))
            worst["wrap window, bits 0..4 + 10..16"] = max(
                worst["wrap window, bits 0..4 + 10..16"],
                max(abs(fc[(u & 31) | ((u >> 5) << 10)] - loc[u]) for u in range(1, 4096)))
    for what, w in worst.items():
        check(w < 1e-9, "%s: local = full to %.1e (%d keys x %d masks)" % (what, w, len(keys), nmask))
    check(ctl > 0.01, "CONTROL: the same row with its carry dropped misses by %.3f, so the "
          "carry law is what the match rests on" % ctl)


def parse_dump(out):
    return {int(l.split()[1]): float(l.split()[2]) for l in out.splitlines() if l.startswith("C ")}


# ── §2 ──────────────────────────────────────────────────────────────────────
def section_2(full):
    rule("§2  The box floors: every carry law at once, any width, any key")
    for L in (5, 7):
        vals = pmap(lambda dR: float(first(helper(win_args(dR, (L,), True), [0] * 4))), range(1 << L))
        on = sum(1 for x in vals if abs(x - 1.0) < 1e-9)
        check(on == RECORD["box_row"][L] == (1 << L),
              "a single %d-row: the box floor is exactly 1.0 for %d of %d row-deltas "
              "(least %.10f)" % (L, on, 1 << L, min(vals)))
    rng = random.Random(25716)
    cases = [((5, 5), 1 << 10, 24), ((5, 7), 1 << 12, 3), ("wrap", 1 << 12, 2)]
    for shape, total, quick_n in cases:
        classes = list(range(total)) if full else rng.sample(range(total), quick_n)

        def args(c, shape=shape):
            if shape == "wrap":
                return wrap_args(c & 31, c >> 5, True), [0] * 32
            return win_args(c, shape, True), [0] * 4
        res = pmap(lambda c: first(helper(*args(c), lam=1 - TOL)), classes)
        ok = sum(1 for r in res if r == "OK")
        name = "the wrap window (top 7-row + LSB 5-row)" if shape == "wrap" else "rows %d+%d" % shape
        check(ok == len(classes), "%s: no cycle below 1 - 1e-6 in %d of %d classes checked%s"
              % (name, ok, len(classes), "" if full else " (record, --full: %d of %d)"
                 % (RECORD["box_win"][shape], total)))
        ctl = first(helper(*args(classes[0]), lam=1 + TOL))
        check(ctl == "NEG", "CONTROL: %s, class %d, reports a cycle below 1 + 1e-6" % (name, classes[0]))


# ── §3 ──────────────────────────────────────────────────────────────────────
def section_3(P, full):
    rule("§3  The bottom window: the two LSB rows, no carry, exact at every width")
    vals = P["bottom_window"]
    least = min(vals)
    at = [c for c, x in enumerate(vals) if abs(x - least) < 1e-9]
    check(abs(least - RECORD["bottom_least"]) < 1e-9 and len(at) == RECORD["bottom_at_least"],
          "pinned: least over all 1024 classes %.10f = the LSB-row ceiling, at %d classes"
          % (least, len(at)))
    check(sum(1 for c in at if c % 8 == 5) == 128,
          "all 128 classes with delta = 5 mod 8 reach it (the LSB row's own cycle); "
          "%d others do too" % (len(at) - 128))
    redo = range(1024) if full else [5, 0x1b5, 0x2a7, 0x3ff]
    got = pmap(lambda c: float(first(helper(win_args(c, (5, 5)), [0] * 4))), redo)
    check(all(abs(g - vals[c]) < 1e-9 for g, c in zip(got, redo)),
          "re-solved: %d classes reproduce the pinned values" % len(got))
    check(first(helper(win_args(5, (5, 5)), [0] * 4, lam=least + TOL)) == "NEG"
          and first(helper(win_args(5, (5, 5)), [0] * 4, lam=least - TOL)) == "OK",
          "CONTROL: class 5 reports a cycle below %.4f + 1e-6 and none below - 1e-6" % least)


# ── §4 ──────────────────────────────────────────────────────────────────────
def keys256():
    out = []
    for s in SEEDS256:
        rng = random.Random(s)
        out += [rng.getrandbits(256) for _ in range(PER_SEED)]
    return out


def solve256(B):
    """(least single-row cycle, its row index, wrap-window verdict at least - 1e-6)."""
    ce = row_ceilings(B, 256, ROWS256)
    lo = min(ce)
    d = delta(B, 256)
    v = first(helper(wrap_args(d & 31, d >> 249), wrap_law(d, 5, 249), lam=lo - TOL))
    return [round(lo, 10), first_at(ce, lo), v == "OK"], ce


def first_at(ce, lo):
    return next(i for i, x in enumerate(ce) if x < lo + 1e-9)


def section_4(P, nkeys):
    rule("§4  n = 256: every row's exact cycle, and the wrap window, on 2000 real keys")
    rec = P["n256"]
    keys = keys256()
    nk, n_on, n_below, n_wrap = RECORD["n256"]
    lo = [r[0] for r in rec]
    check(len(rec) == len(keys) == nk, "pinned: %d keys, seeds %s x %d" % (nk, SEEDS256, PER_SEED))
    check(min(lo) >= CEIL5 - 1e-9 and sum(1 for x in lo if x < CEIL5 - 1e-9) == n_below,
          "no key's least single-row cycle is below %.4f (least %.10f)" % (CEIL5, min(lo)))
    on = sum(1 for x in lo if abs(x - CEIL5) < 1e-9)
    lsb = sum(1 for r in rec if abs(r[0] - CEIL5) < 1e-9 and r[1] == 0)
    row1 = [i for i, r in enumerate(rec) if abs(r[0] - CEIL5) < 1e-9 and r[1] != 0]
    zero = all(rec[i][1] == 1 for i in row1) and \
        all(delta(keys[i], 256) & 31 == 0 for i in row1)
    check(on == n_on and zero, "%d keys (%.1f%%) have a row ON 1.4150 -- %d through the LSB row, "
          "%d through the second row, all with delta's low 5 bits zero (no carry into it)"
          % (on, 100.0 * on / nk, lsb, on - lsb))
    und = sum(1 for r in rec if not r[2])
    check(und == n_wrap, "the wrap window undercuts no key's least single-row cycle (%d of %d)"
          % (und, nk))
    check(min(lo) >= LW.BAR_LIN, "every least single-row cycle clears 0.8 (%.2fx)" % (min(lo) / LW.BAR_LIN))
    idx = list(range(len(keys))) if nkeys >= len(keys) else \
        sorted(set([lo.index(min(lo))] + random.Random(25717).sample(range(len(keys)), nkeys - 1)))
    got = pmap(lambda i: solve256(keys[i])[0], idx)
    bad = [i for i, g in zip(idx, got) if abs(g[0] - rec[i][0]) > 1e-8 or g[1] != rec[i][1] or g[2] != rec[i][2]]
    check(not bad, "re-solved: %d keys reproduce (rows and wrap verdict)%s" % (len(idx), bad[:3] or ""))
    B = keys[idx[0]]
    d, ce = delta(B, 256), row_ceilings(B, 256, ROWS256)
    inside = min(ce[0], ce[-1])                  # the wrap window holds rows 0 and 49
    ctl = first(helper(wrap_args(d & 31, d >> 249), wrap_law(d, 5, 249), lam=inside + TOL))
    check(ctl == "NEG", "CONTROL: key %d's wrap window reports a cycle below its own rows' "
          "least + 1e-6, so an undercut would show" % idx[0])


# ── §5 ──────────────────────────────────────────────────────────────────────
WROWS = {10: (5, 5), 14: (7, 7), 17: (5, 5, 7)}


def widths_rows(P):
    out = {}
    for n in (10, 14, 17):
        out[n] = {int(k, 16): v for k, v in P["widths"][str(n)].items()}
    return out


def section_5(P, resolve):
    rule("§5  The measured widths: exact mu against the least single-row cycle")
    W = widths_rows(P)
    with open(WORST17) as fh:
        w17 = {int(k, 16): v[0] for k, v in json.load(fh)["keys"].items()}
    check(all(abs(W[17][B][0] - mu) < 1e-9 for B, mu in w17.items()),
          "n = 17's 96 worst-class keys carry §11.82's pinned slopes")
    check(set(W[17]) == set(w17) | set(LW.sample_keys(17)) and set(W[14]) == set(LW.sample_keys(14))
          and len(W[10]) == 1024, "the keys are §11.53's samples, §11.82's 96, and all of n = 10")
    for n in (10, 14, 17):
        rows = W[n]
        eq = sum(1 for v in rows.values() if abs(v[0] - min(v[1:])) < 1e-7)
        below = sum(1 for v in rows.values() if v[0] < min(v[1:]) - 1e-7)
        above = sum(1 for v in rows.values() if v[0] > min(v[1:]) + 1e-7)
        check((len(rows), eq, below) == RECORD["widths"][n] and above == 0,
              "n = %2d (rows %s): %4d keys, mu = least single-row cycle for %4d, below it "
              "for %3d, above for %d" % (n, WROWS[n], len(rows), eq, below, above))
    rng = random.Random(25718)
    for n in (10, 14, 17):
        pick = rng.sample(sorted(W[n]), 2)
        ok = all(all(abs(a - b) < 1e-8 for a, b in zip(row_ceilings(B, n, WROWS[n]), W[n][B][1:]))
                 for B in pick)
        check(ok, "n = %d: the row cycles of 2 pinned keys recompute" % n)
        if resolve:
            B = pick[0]
            check(abs(LW.solve(n, B, 1)[0] - W[n][B][0]) < 1e-9,
                  "n = %d: B = 0x%x's mu re-solves (v3_round_mmc.c)" % (n, B))


def section_6():
    rule("§6  What this changes")
    print("""
  Proven, at every width: a cycle inside one chi row, two adjacent rows or the wrap
  window costs at least 1 bit per round, for every key and every carry law.  So a
  linear cycle below 1 bit per round -- and below v3's 0.8 bar -- must span three or
  more rows, or the 7+7 pair.  Exact at n = 256: every key's single-row cycles, none
  below 1.4150 on 2000 keys, and the wrap window undercutting none of them.  At the
  solvable widths the undercutting cycles are those of a ring with only two rows; at
  n = 17, mu is the least single-row cycle for every one of 120 keys.  The ceiling
  (1.4150, 1.77x) stands; the floor is still open for cycles across three or more
  rows.  No rating moves.""")


# ── --regenerate ────────────────────────────────────────────────────────────
def regenerate():
    build()
    print("bottom window: 1024 classes")
    bottom = pmap(lambda c: round(float(first(helper(win_args(c, (5, 5)), [0] * 4))), 10), range(1024))
    print("n = 256: %d keys" % (len(SEEDS256) * PER_SEED))
    n256 = pmap(lambda B: solve256(B)[0], keys256())
    with open(WORST17) as fh:
        w17 = {int(k, 16): v[0] for k, v in json.load(fh)["keys"].items()}
    widths = {}
    for n in (10, 14, 17):
        keys = range(1 << n) if n == 10 else LW.sample_keys(n)
        known = w17 if n == 17 else {}
        rows = {}
        for B in list(keys) + list(known):
            mu = known[B] if B in known else LW.solve(n, B, 1)[0]
            rows["%x" % B] = [mu] + [round(x, 10) for x in row_ceilings(B, n, WROWS[n])]
            print("  n = %d  %d/%d" % (n, len(rows), len(keys) + len(known)), flush=True)
        widths[str(n)] = rows
    with open(PINNED, "w") as fh:
        json.dump({"what": "TODO #257 item (3), sixteenth pass: v3 linear cycles by row window",
                   "bottom_window": bottom,
                   "n256": n256,
                   "n256_format": "[least single-row cycle, its row index, wrap window OK]",
                   "widths": widths,
                   "widths_format": "B hex -> [exact mu, single-row cycle of each row]"}, fh)
    print("pinned", PINNED)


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
    section_1(1 if a.quick else 2)
    section_2(a.full)
    section_3(P, a.full)
    section_4(P, 2000 if a.full else (2 if a.quick else 50))
    section_5(P, not a.quick)
    section_6()
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) did not reproduce ***" % len(FAIL))
        sys.exit(1)
    print("*** OK: every finding reproduced ***")


if __name__ == "__main__":
    main()
