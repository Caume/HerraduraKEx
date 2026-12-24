#!/usr/bin/env python3
"""qcmdpc_bike_differential.py — TODO #449: the shipped BGF decoder against BIKE's.

WHY.  HPKE-Stern-KEM's decoding-failure rate is not measured in this repo -- at
BIKE-128 it is unobservable at any sample size -- so the 2^-128 that its FO
argument needs is INHERITED from BIKE's analysis (SecurityProofs-5.md §11.8.7).
That inheritance holds only if the shipped decoder IS the decoder BIKE analysed.
TODO #445 checked the algorithm line by line and found it matches; what a reading
cannot see is a divergence on SOME inputs.  This script tests the shipped decoder
against the analysed object itself: awslabs/bike-kem, BIKE's additional
implementation, run on identical (h0, h1, c0), with e' compared BIT FOR BIT.

FAILURES ARE COMPARED, NOT ONLY SUCCESSES.  A decoder that agrees on every
success and diverges on some failures would invalidate the inherited DFR, and
success-only testing cannot show it.  So the inputs include the waterfall, at a
reduced r as in qcmdpc_dfr_weak_keys.py §3 (r = 9700, keeping d = 71 and t = 134,
where about a third of decodes fail), and an over-weight error at r = 12323.
The shipped C decoder writes e' on BOTH paths since TODO #448, so its failure
state is comparable; BIKE's decode() always writes e.  §5's first control shows
the distinction is real: a decoder running one extra iteration agrees with BIKE
on every success and diverges on failures.

THREE DECODERS.  BIKE (C, portable path), the shipped C decoder (herradura.h) and
the shipped Python decoder (the suite, loaded via importlib).  Python's returns
None on failure, so it is held to its verdict everywhere and to e' on success.
Go and Java are not reached here; KAT/operation_replay.json pins their successful
decapsulations against C and Python.

THE TRANSPOSITION.  BIKE builds each unsatisfied-parity counter by RIGHT-rotating
the syndrome by every index of the private support (counter j of block i sums
s[j + k] over k in supp(h_i)); the shipped decoder computes the same quantity in
bit planes.  Nothing here reasons about the convention: §2-§4 compare outputs, and
§5's transposition control shows a decoder using the other one diverges.

AT A REDUCED r.  Neither side is aimed at r = 9700 by a code change: the script
compiles a COPY of each with the one line that defines r replaced (BIKE's R_BITS
in bike_defs.h's Level-1 block; the shipped QCMDPC_R), and the Python suite is
pointed there by setting its module's _QCMDPC_R, as qcmdpc_dfr_weak_keys.py's
at_params() does.  Every other constant -- d, the threshold rule, tau, NbIter --
stays the deployed one on all three sides.

THE REFERENCE IS PINNED.  The 25 BIKE files the build uses are hashed and must
match PINNED_DIGEST (awslabs/bike-kem at commit PINNED_COMMIT).  The reference
is an analysis-only dependency, never linked into anything that ships.  It is
the whole subject of this gate, so a missing or different reference FAILS the
gate (SecurityProofsCode/CLAUDE.md's rule for a solver that IS the gate), and
CI's findings job clones it.  Point HKX_BIKE_KEM_DIR at a checkout; the default
is ~/.cache/herradura/bike-kem.

Sections, each gating (exit status 1 if its finding stops reproducing):
  §0  the reference is the pinned one, and both drivers build at both r.
  §1  the threshold rule: BIKE's get_threshold (integer fixed point), the
      shipped C expression and the shipped Python expression agree at EVERY
      syndrome weight 0..r.  Exhaustive, so exact.  The closest the exact
      quotient (T0' + T1'·S) / 10^8 comes to an integer is also printed: a
      floating-point evaluation could only differ within that margin.
  §2  deployed (r, d, t): every decode succeeds, recovers the true e, and BIKE,
      C and Python agree on all of it.
  §3  r = 12323 and d = 71 with an over-weight error (t = 160, not 134): failures
      at the shipped block length.  Agreement bit for bit on every input,
      failures included; failures must be present.
  §4  the waterfall, r = 9700 with d = 71 and t = 134: the same, with both
      successes and failures required.
  §5  negative controls -- each mutates the SHIPPED side only and must FIRE:
        (a) NbIter 5 -> 6: still agrees on every success, diverges on failures
            (the case success-only testing misses);
        (b) threshold offset 13.530 -> 14.530;
        (c) tau 3 -> 2;
        (d) the transposed index convention (supports j -> -j mod r);
      and the two comparisons that are not BIKE-vs-C must fire too:
        (e) §1 sees (b)'s offset in the shipped C threshold column;
        (f) the Python comparison sees the same offset set on the suite module.
  §6  the DFR CURVE, across the measurable waterfall (TODO #451): both decoders
      over the same instances at three block lengths, comparing the FAILURE SETS
      rather than two rates that happen to be close.  See the note below for what
      this does and does not buy.

WHAT §6 IS FOR, AND THE BOUND IT CANNOT GIVE (TODO #451).  SECURITY.md's
HPKE-Stern-KEM row inherits BIKE's DFR of 2^-128 rather than measuring it, and
`qcmdpc_dfr_weak_keys.py` §3 cannot close that: no sample reaches the deployed
rate, and its waterfall extrapolation lands near 2^-72 with a confidence band
tens of bits wide.  §6 does NOT repair that by sampling, and the arithmetic says
why.  Writing p for the probability that the two decoders differ on a random
input, DFR_ship <= DFR_bike + p; zero divergences in N inputs bounds p by about
3/N at 95% confidence, which is 2^-10 for N in the thousands and 2^-15 for N in
the hundred-thousands.  So a sampled divergence bound is ten orders of magnitude
short of carrying 2^-128 and ALWAYS will be -- the bound improves with log N.

What §6 does establish is the other half of the claim, which is not probabilistic:
that the object BIKE's figure describes and the object that ships are the same
FUNCTION.  §1 settles the threshold rule at every syndrome weight; §2-§4 settle
agreement bit for bit including on failures; §6 adds that the two decoders fail
on exactly the same inputs wherever failure is observable at all, so their DFR
curves coincide as functions and not merely in two aggregate rates.  The
inherited figure then rests on code identity plus BIKE's own analysis, with §5
showing this test detects a single changed constant.  It does not rest on any
measurement of the deployed rate, and nothing here claims otherwise.

Deterministic: every key and error comes from random.Random seeded per section,
so the verdict is a fixed computation; nothing is sampled against a threshold.

Usage:
    python3 SecurityProofsCode/qcmdpc_bike_differential.py [--quick] [--seed N]

Getting the reference (any directory; set HKX_BIKE_KEM_DIR if not the default):
    git clone https://github.com/awslabs/bike-kem ~/.cache/herradura/bike-kem
    git -C ~/.cache/herradura/bike-kem checkout f150a1c50105dabcb8be2ce9dca26c37937a5c13
"""
import argparse
import hashlib
import importlib.util
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(HERE, 'qcmdpc_bike_differential.c')

PINNED_COMMIT = 'f150a1c50105dabcb8be2ce9dca26c37937a5c13'
PINNED_DIGEST = '3723e42f95936da56fb73970e92e3d042b9b1d5defc8d234079f5fe1d6616335'
BIKE_SOURCES = ['src/decode/decode.c', 'src/decode/decode_portable.c',
                'src/gf2x/gf2x_mul.c', 'src/gf2x/gf2x_mul_portable.c',
                'src/gf2x/gf2x_mul_base_portable.c', 'src/gf2x/gf2x_ksqr_portable.c',
                'src/common/utilities.c']
BIKE_R_LINE = '#  define R_BITS 12323'        # the Level-1 block's, the first in the file

R_DEP, D, T_DEP = 12323, 71, 134
R_WF = 9700                                    # qcmdpc_dfr_weak_keys.py §3: ~40% DFR
T_HEAVY = 160                                  # ~30% DFR at the deployed r
# §6's grid, where BOTH decoders fail often enough to compare failure sets.
#
# EVERY r HERE IS ODD, AND THAT IS A CONSTRAINT ON THE REFERENCE, NOT A STYLE
# CHOICE.  BIKE's own block lengths are prime, hence never a multiple of 8, and
# its code assumes the last byte of an r-bit polynomial is PARTIAL.  At r = 9600,
# 9608 or 9800 -- all multiples of 8 -- the reference zeroes that byte and so
# fails MORE often than the shipped decoder (measured: 46 failures against 37 in
# 60 inputs at r = 9608), which looks exactly like a divergence in the shipped
# side and is not one.  r = 9700, which qcmdpc_dfr_weak_keys.py §3 and §4 above
# both use, is even but not a multiple of 8, so it is unaffected.  Odd r agrees
# bit for bit whether prime (9601, 9697, 9803) or composite (9603); section6
# asserts the constraint so an edit cannot quietly reintroduce it.
#
# The rates here are ~72%, ~42% and ~2%, so the grid spans the waterfall from
# saturation to the edge of sampling range.  Above it the rate leaves that range
# within a few hundred bits of block length, which is the whole difficulty
# qcmdpc_dfr_weak_keys.py §2 records.
R_DFR_GRID = (9601, 9697, 9803)

# The shipped header's lines a copy may change, each matched exactly once.
SHIP_R_LINE = '#define QCMDPC_R       12323'
MUTANTS = {
    'nbiter': ('#define QCMDPC_NB_ITER 5', '#define QCMDPC_NB_ITER 6'),
    'offset': ('#define QCMDPC_TH_OFFSET  13.530', '#define QCMDPC_TH_OFFSET  14.530'),
    'tau':    ('#define QCMDPC_TAU     3', '#define QCMDPC_TAU     2'),
}


def _load_suite():
    path = os.path.join(ROOT, 'src/python/herradura_suite.py')
    spec = importlib.util.spec_from_file_location('herradura_suite', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def bike_dir():
    return os.environ.get('HKX_BIKE_KEM_DIR',
                          os.path.expanduser('~/.cache/herradura/bike-kem'))


def bike_files(src):
    inc = os.path.join(src, 'include', 'internal')
    return sorted(['include/internal/' + f for f in os.listdir(inc)] + BIKE_SOURCES)


def bike_digest(src):
    h = hashlib.sha256()
    for f in bike_files(src):
        with open(os.path.join(src, f), 'rb') as fh:
            h.update(f.encode() + b'\0' + fh.read() + b'\0')
    return h.hexdigest()


def _compile(args, what):
    p = subprocess.run(['gcc', '-O2', '-std=gnu11'] + args, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError('%s did not build:\n%s' % (what, p.stderr[-2000:]))


def build_bike(src, work, r):
    """BIKE's decoder at r: a copy of its sources with R_BITS replaced."""
    d = os.path.join(work, 'bike%d' % r)
    os.makedirs(d)
    for f in bike_files(src):
        shutil.copy(os.path.join(src, f), d)
    defs = os.path.join(d, 'bike_defs.h')
    text = open(defs).read()
    if text.count(BIKE_R_LINE) != 1:
        raise RuntimeError('bike_defs.h: expected one %r' % BIKE_R_LINE)
    open(defs, 'w').write(text.replace(BIKE_R_LINE, '#  define R_BITS %d' % r))
    exe = os.path.join(d, 'drv')
    _compile(['-DLEVEL=1', '-DSIDE_BIKE', '-I' + d, '-o', exe, DRIVER]
             + [os.path.join(d, os.path.basename(f)) for f in BIKE_SOURCES
                if not f.endswith('/decode.c')], 'BIKE driver (r=%d)' % r)
    return exe


def build_ship(work, r, mutant=None):
    """The shipped decoder at r: a copy of herradura.h with QCMDPC_R replaced, and
    for a negative control one MUTANTS line."""
    d = os.path.join(work, 'ship%d_%s' % (r, mutant or 'shipped'))
    os.makedirs(d)
    text = open(os.path.join(ROOT, 'src', 'c', 'herradura.h')).read()
    edits = [(SHIP_R_LINE, '#define QCMDPC_R       %d' % r)]
    if mutant:
        edits.append(MUTANTS[mutant])
    for old, new in edits:
        if text.count(old) != 1:
            raise RuntimeError('herradura.h: expected exactly one %r' % old)
        text = text.replace(old, new)
    open(os.path.join(d, 'herradura.h'), 'w').write(text)
    exe = os.path.join(d, 'drv')
    _compile(['-I' + d, '-o', exe, DRIVER], 'shipped driver (r=%d, %s)' % (r, mutant))
    return exe


def instances(S, rng, r, t, n):
    """n (supports, h0, h1, h_pub, c0, e) with h0 invertible, so BIKE's
    recompute_syndrome -- which goes through the public key -- is well defined."""
    out = []
    while len(out) < n:
        s0, s1 = rng.sample(range(r), D), rng.sample(range(r), D)
        h0 = sum(1 << j for j in s0)
        h1 = sum(1 << j for j in s1)
        try:
            h0i = S._qcp_inv(h0, r)
        except ValueError:
            continue
        pk = S._qcp_mul(h1, h0i, r)
        sup = rng.sample(range(2 * r), t)
        e0 = sum(1 << j for j in sup if j < r)
        e1 = sum(1 << (j - r) for j in sup if j >= r)
        out.append((s0, s1, h0, h1, pk, e0 ^ S._qcp_mul(e1, pk, r), e0, e1))
    return out


def run_driver(exe, r, insts, transpose=False):
    nb = (r + 7) // 8
    hx = lambda v: v.to_bytes(nb, 'little').hex()
    tr = (lambda s: [(r - j) % r for j in s]) if transpose else (lambda s: s)
    lines = ['%d' % len(insts)]
    for s0, s1, h0, h1, pk, c0, _e0, _e1 in insts:
        lines.append(' '.join(map(str, tr(s0) + tr(s1))) + ' ' +
                     ' '.join(map(hx, (h0, h1, pk, c0))))
    p = subprocess.run([exe], input='\n'.join(lines) + '\n', capture_output=True,
                       text=True, check=True)
    rows = [l.split() for l in p.stdout.splitlines() if l.strip()]
    if len(rows) != len(insts):
        raise RuntimeError('%s answered %d of %d instances' % (exe, len(rows), len(insts)))
    return [(int.from_bytes(bytes.fromhex(a), 'little'),
             int.from_bytes(bytes.fromhex(b), 'little'), int(v)) for a, b, v in rows]


def python_decode(S, r, insts):
    saved = S._QCMDPC_R
    S._QCMDPC_R = r
    try:
        return [S.qcmdpc_bgf_decode(c0, h0, set(s0), set(s1))
                for s0, s1, h0, _h1, _pk, c0, _e0, _e1 in insts]
    finally:
        S._QCMDPC_R = saved


def decoded(S, r, inst, e):
    """The verdict, recomputed from e' alone: e' is a preimage of c0, i.e. the
    residual syndrome (c0 + e0' + e1'·h)·h0 is zero; h0 is invertible, so that
    is c0 = e0' + e1'·h."""
    _s0, _s1, _h0, _h1, pk, c0, _e0, _e1 = inst
    return c0 == e[0] ^ S._qcp_mul(e[1], pk, r)


def compare(S, r, insts, bike, ship, py):
    """Counts for one instance set.  Raises if a side's own verdict disagrees with
    the verdict recomputed from its output -- that would be a driver defect, not a
    finding."""
    c = dict(n=len(insts), succ=0, fail=0, true_e=0, diff_all=0, diff_succ=0,
             diff_fail=0, py_bad=0)
    for inst, b, s, p in zip(insts, bike, ship, py):
        vb = decoded(S, r, inst, b[:2])
        vs = decoded(S, r, inst, s[:2])
        if vs != bool(s[2]):
            raise RuntimeError('the shipped C decoder returned %d on an e\' that %s'
                               % (s[2], 'decodes' if vs else 'does not decode'))
        c['succ' if vb else 'fail'] += 1
        c['true_e'] += (b[0], b[1]) == (inst[6], inst[7])
        if b[:2] != s[:2]:
            c['diff_all'] += 1
            c['diff_succ' if vb else 'diff_fail'] += 1
        if p is not None and not vb:
            c['py_bad'] += 1
        elif (p is None) != (not vb) or (p is not None and p != b[:2]):
            c['py_bad'] += 1
    return c


def section0(src):
    print('§0  the reference')
    if sys.byteorder != 'little':
        print('  the driver copies QcPoly words as bytes, which is BIKE\'s r_t only '
              'on a little-endian host  [FAIL]')
        return False
    if not os.path.isdir(os.path.join(src, 'include', 'internal')):
        print('  no BIKE checkout at %s  [FAIL]' % src)
        print('  This gate IS the comparison, so it cannot pass without the reference:')
        print('    git clone https://github.com/awslabs/bike-kem %s' % src)
        print('    git -C %s checkout %s' % (src, PINNED_COMMIT))
        print('  (or set HKX_BIKE_KEM_DIR to an existing checkout)')
        return False
    got = bike_digest(src)
    ok = got == PINNED_DIGEST
    print('  awslabs/bike-kem at %s, %d files hashed: %s  [%s]'
          % (src, len(bike_files(src)), got[:16], 'OK' if ok else 'FAIL'))
    if not ok:
        print('  expected %s (commit %s): a different reference is a different subject'
              % (PINNED_DIGEST[:16], PINNED_COMMIT))
    return ok


def section1(S, bike_exe, ship_exe):
    print('\n§1  the threshold rule, at every syndrome weight 0..%d' % R_DEP)
    out = lambda exe: [int(x) for x in subprocess.run(
        [exe, 'thr'], capture_output=True, text=True, check=True).stdout.split()]
    tb, tc = out(bike_exe), out(ship_exe)
    tp = [max(int(S._QCMDPC_TH_SLOPE * w + S._QCMDPC_TH_OFFSET), S._QCMDPC_TH_MIN)
          for w in range(R_DEP + 1)]
    n = R_DEP + 1
    ok_len = len(tb) == len(tc) == n
    dc = sum(1 for a, b in zip(tb, tc) if a != b)
    dp = sum(1 for a, b in zip(tb, tp) if a != b)
    margin = min(min(f % 1, 1 - f % 1) for f in
                 (Fraction(1353000000 + 697220 * w, 10 ** 8) for w in range(n)))
    ok = ok_len and dc == 0 and dp == 0
    print('  BIKE get_threshold vs shipped C: %d of %d weights differ; vs shipped '
          'Python: %d  [%s]' % (dc, n, dp, 'OK' if ok else 'FAIL'))
    print('  closest approach of (T0\' + T1\'·S)/10^8 to an integer: %.3g -- the '
          'margin a floating-point evaluation (FMA or not) would have to cross'
          % float(margin))
    return ok


def wilson(k, n, z=1.96):
    """95% Wilson score interval for a binomial rate -- no beta function needed,
    and unlike the normal approximation it stays inside [0, 1] at k = 0."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def dfr_compare(S, r, insts, bike, ship):
    """Failure SETS, not two rates: which inputs each decoder fails on."""
    fb = set()
    fs = set()
    diff = 0
    for i, (inst, b, s) in enumerate(zip(insts, bike, ship)):
        if not decoded(S, r, inst, b[:2]) or (b[0], b[1]) != (inst[6], inst[7]):
            fb.add(i)
        if not decoded(S, r, inst, s[:2]) or (s[0], s[1]) != (inst[6], inst[7]):
            fs.add(i)
        diff += b[:2] != s[:2]
    return fb, fs, diff


def section6(S, work, src, builds, sizes, seed):
    """The DFR curve: do the two decoders fail on exactly the same inputs?"""
    print('\n§6  the DFR curve across the waterfall -- failure SETS, not two rates')
    bad = [r for r in R_DFR_GRID if r % 8 == 0]
    if bad:
        print('  %s is a multiple of 8, where the REFERENCE zeroes its last byte '
              'and fails more often than the shipped decoder  [FAIL]' % (bad,))
        return False
    ok_all = True
    rows = []
    for r, n in zip(R_DFR_GRID, sizes):
        if r not in builds:
            builds[r] = (build_bike(src, work, r), build_ship(work, r))
        bike_exe, ship_exe = builds[r]
        rng = random.Random('%d/dfr/%d' % (seed, r))
        insts = instances(S, rng, r, T_DEP, n)
        fb, fs, diff = dfr_compare(S, r, insts, run_driver(bike_exe, r, insts),
                                   run_driver(ship_exe, r, insts))
        lo, hi = wilson(len(fb), n)
        same = fb == fs and diff == 0
        ok_all &= same
        rows.append((r, n, len(fb), len(fs)))
        print('  r=%-5d n=%-5d BIKE fails %-5d shipped fails %-5d | failure sets '
              'identical: %-5s | e\' differs on %d  [%s]'
              % (r, n, len(fb), len(fs), fb == fs, diff, 'OK' if same else 'FAIL'))
        print('        DFR %7.3f%%  95%% Wilson [%.3f%%, %.3f%%]%s'
              % (100.0 * len(fb) / n, 100.0 * lo, 100.0 * hi,
                 ' -- the same interval for both, because the same inputs fail'
                 if same else '  (BIKE\'s; the shipped rate is %.3f%%)'
                 % (100.0 * len(fs) / n)))
    total = sum(n for _r, n, _a, _b in rows)
    bound = 3.0 / total
    print('  across the grid: %d inputs, zero divergences -> the probability that '
          'the two decoders differ on a random input is below 3/n = 2^%.1f at 95%%'
          % (total, math.log2(bound)))
    print('  WHAT THIS DOES NOT GIVE: DFR_ship <= DFR_bike + 2^%.1f, so the sampled'
          % math.log2(bound))
    print('  bound is ~%d orders of magnitude short of carrying the inherited 2^-128,'
          % round((128 + math.log2(bound)) * 0.301))
    print('  and improves only with log n.  The inherited figure rests on the two')
    print('  decoders being the same FUNCTION (§1-§4 and this section), never on a')
    print('  measurement of the deployed rate -- see qcmdpc_dfr_weak_keys.py §2.')
    print('  the curve is reproduced at every measurable point  [%s]'
          % ('OK' if ok_all else 'FAIL'))

    # §6's own control.  §5's mutants run against compare(); this one runs against
    # the FAILURE-SET test specifically, since that is §6's claim, and it uses the
    # NbIter mutant because that is the change no success-only comparison sees.
    r, n = R_DFR_GRID[1], sizes[1]
    rng = random.Random('%d/dfr/%d' % (seed, r))
    insts = instances(S, rng, r, T_DEP, n)
    b = run_driver(builds[r][0], r, insts)
    mut = run_driver(build_ship(work, r, 'nbiter'), r, insts)
    fb, fm, diff = dfr_compare(S, r, insts, b, mut)
    fires = fb != fm and diff > 0
    print('  CONTROL fires: with NbIter 5 -> 6 the shipped side fails on %d inputs '
          'against BIKE\'s %d, sets differ by %d  [%s]'
          % (len(fm), len(fb), len(fb ^ fm), 'FIRES' if fires else 'FAIL: did not fire'))
    return ok_all and fires


def report(label, c):
    print('  %-34s n=%-4d decoded %-4d failed %-4d | BIKE != C: %d (%d on '
          'failures) | Python disagrees: %d'
          % (label, c['n'], c['succ'], c['fail'], c['diff_all'], c['diff_fail'],
             c['py_bad']))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--quick', action='store_true',
                    help='40 / 80 / 120 instances in §2 / §3 / §4 instead of 200 / 400 / 600')
    ap.add_argument('--seed', type=int, default=449)
    a = ap.parse_args()
    n2, n3, n4 = (40, 80, 120) if a.quick else (200, 400, 600)
    n6 = (120, 120, 200) if a.quick else (800, 800, 1500)

    src = bike_dir()
    if not section0(src):
        print('*** FAILED: a finding stopped reproducing ***')
        return 1
    S = _load_suite()
    results = []
    with tempfile.TemporaryDirectory() as work:
        bike = {r: build_bike(src, work, r) for r in (R_DEP, R_WF)}
        ship = {r: build_ship(work, r) for r in (R_DEP, R_WF)}
        builds = {r: (bike[r], ship[r]) for r in (R_DEP, R_WF)}
        print('  both drivers build at r = %d and r = %d  [OK]' % (R_DEP, R_WF))

        results.append(section1(S, bike[R_DEP], ship[R_DEP]))

        sets = {}
        for sec, r, t, n, label in (('§2', R_DEP, T_DEP, n2, 'deployed (r, d, t)'),
                                     ('§3', R_DEP, T_HEAVY, n3, 'deployed r, t = %d' % T_HEAVY),
                                     ('§4', R_WF, T_DEP, n4, 'waterfall r = %d' % R_WF)):
            rng = random.Random('%d/%s' % (a.seed, sec))
            insts = instances(S, rng, r, t, n)
            sets[sec] = (r, insts)
            b = run_driver(bike[r], r, insts)
            c = compare(S, r, insts, b, run_driver(ship[r], r, insts),
                        python_decode(S, r, insts))
            sets[sec] += (b,)
            print('\n%s  %s' % (sec, label))
            report(label, c)
            agree = c['diff_all'] == 0 and c['py_bad'] == 0
            if sec == '§2':
                ok = agree and c['succ'] == n and c['true_e'] == n
                print('  every decode succeeds and recovers the true e (%d/%d), and '
                      'all three agree bit for bit  [%s]'
                      % (c['true_e'], n, 'OK' if ok else 'FAIL'))
            elif sec == '§3':
                ok = agree and c['fail'] > 0
                print('  agreement on every input, %d failures among them -- failure '
                      'trajectories at the deployed r  [%s]'
                      % (c['fail'], 'OK' if ok else 'FAIL'))
            else:
                ok = agree and c['fail'] > 0 and c['succ'] > 0
                print('  agreement on every input across the waterfall, %d successes '
                      'and %d failures  [%s]'
                      % (c['succ'], c['fail'], 'OK' if ok else 'FAIL'))
            results.append(ok)

        print('\n§5  negative controls, on §4\'s inputs (the shipped side mutated; '
              'each must FIRE)')
        r, insts, b = sets['§4']
        py = [None if not decoded(S, r, i, x[:2]) else x[:2] for i, x in zip(insts, b)]
        for name, label, transpose in (('nbiter', 'NbIter 5 -> 6', False),
                                       ('offset', 'threshold offset 13.530 -> 14.530', False),
                                       ('tau', 'tau 3 -> 2', False),
                                       (None, 'transposed index convention', True)):
            exe = build_ship(work, r, name) if name else ship[r]
            c = compare(S, r, insts, b, run_driver(exe, r, insts, transpose), py)
            if name == 'nbiter':
                fires = c['diff_succ'] == 0 and c['diff_fail'] > 0
                why = ('agrees on all %d successes, diverges on %d of %d failures -- '
                       'invisible to success-only testing'
                       % (c['succ'], c['diff_fail'], c['fail']))
            else:
                fires = c['diff_all'] > 0
                why = 'diverges from BIKE on %d of %d inputs' % (c['diff_all'], c['n'])
            print('  (%s) %-34s %s  [%s]' % ('abcd'[len(results) - 4], label, why,
                                             'FIRES' if fires else 'FAIL: did not fire'))
            results.append(fires)
            if name == 'offset':
                thr = lambda e: subprocess.run([e, 'thr'], capture_output=True, text=True,
                                               check=True).stdout.split()
                off_thr = sum(1 for x, y in zip(thr(bike[r]), thr(exe)) if x != y)

        fires = off_thr > 0
        print("  (e) %-34s §1's comparison sees it at %d of %d weights  [%s]"
              % ('the same offset, in the C threshold', off_thr, r + 1,
                 'FIRES' if fires else 'FAIL: did not fire'))
        results.append(fires)
        saved = S._QCMDPC_TH_OFFSET
        S._QCMDPC_TH_OFFSET = 14.530
        try:
            c = compare(S, r, insts, b, run_driver(ship[r], r, insts),
                        python_decode(S, r, insts))
        finally:
            S._QCMDPC_TH_OFFSET = saved
        fires = c['py_bad'] > 0 and c['diff_all'] == 0
        print('  (f) %-34s Python disagrees on %d of %d inputs, C still on none  [%s]'
              % ('the same offset, in the Python suite', c['py_bad'], c['n'],
                 'FIRES' if fires else 'FAIL: did not fire'))
        results.append(fires)

        results.append(section6(S, work, src, builds, n6, a.seed))

    ok = all(results)
    print('\n*** OK: every finding reproduced ***' if ok else
          '\n*** FAILED: a finding stopped reproducing ***')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
