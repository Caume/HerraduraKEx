#!/usr/bin/env python3
"""hpkst_nonce_reuse.py — TODO #461: two HPKS-T partial signatures under one
nonce reveal the signer's private key, and threshold-respond now consumes its
nonce so the CLI cannot produce them.

THE FINDING.  An HPKS-T signer j holds a private key a_j and, per signing
session, a nonce pair (k_j1, k_j2) (written by `threshold-commit --nonce-out`;
two nonces since v24.0.0, TODO #466 -- MuSig2).  `threshold-respond` answers
the coordinator's challenge e with
    s_j = (k_j1 + b * k_j2 - a_j * mu_j * e) mod ord,    ord = 2^n - 1,
mu_j being the MuSig coefficient of j's key in the sorted member list and b the
session's nonce coefficient HFSCX-256-DS(0x34, C_agg || R1 || R2 || msg).
Three unknowns (k_j1, k_j2, a_j), so THREE answers under one nonce pair to
three messages (each with its own b_i and e_i) give a solvable system.
Differencing removes k_j1; eliminating k_j2 leaves
    A * a_j = B   (mod ord),
    A = -mu_j * [(b1 - b3)(e1 - e2) - (b1 - b2)(e1 - e3)],
    B = (b1 - b3)(s1 - s2) - (b1 - b2)(s1 - s3).
With g = gcd(A, ord), a_j is determined mod ord/g, and g candidates remain; g
is almost always small (2^256 - 1 has no prime factor below 3).  Until v24.0.0
the nonce was one scalar and TWO answers sufficed (s1 - s2 = a_j*mu_j*(e2 - e1)).  Each candidate is checked against
C_j = g^a_j, so the recovery is exact, not statistical.  Until v22.2.4 the
nonce file survived `threshold-respond` and every CLI accepted it again, so
an honest signer asked to sign twice (two messages, or a coordinator retrying)
handed over a_j -- which is an ordinary `hpks` / `hpks-nl` key, so its
single-party HPKS signatures fall with it.  No group computation is needed:
this is independent of the ~2^36.5 Pohlig–Hellman recovery SECURITY.md's
HPKS-T row already cites, and would stand on a strong group.

WHAT THIS SCRIPT CHECKS, all against the SHIPPED suite and CLI:
  §1  the finding: for `--trials` random signers, three challenges answered from
      one nonce pair recover a_j EXACTLY.  The verdict is exact: every trial whose
      candidate count g is at most 2^16 must recover the key; a trial with a
      larger g (none expected) is reported as ambiguous, never as a pass.
  §2  negative control: the same equations applied to three answers under
      three DIFFERENT nonce pairs must never return a_j -- so §1's recovery is
      the reused nonce's doing, not a solver that always "succeeds".
  §3  same-challenge control: two answers to the SAME challenge from one nonce
      are identical (A = 0, nothing to solve).  This is why the tests/cli
      byte-identity checks, which give every CLI a copy of one nonce for one
      challenge, reveal nothing.
  §4  the fix (Python CLI): the first `threshold-respond` is accepted
      (accept-control) and leaves the consumed marker; a second, under a
      second challenge, is refused and writes no partial.  The four-CLI matrix
      is tests/cli/test_threshold_nonce_burn.sh; this is the gate's own check
      that the shipped fix still holds.

Exits non-zero if any section fails.

Usage:
    python3 SecurityProofsCode/hpkst_nonce_reuse.py [--quick | --full] [--trials N]

Runtime: about 20 s with --quick (8 trials) on an aarch64 SBC: each trial
runs about two dozen pure-Python 256-bit GF exponentiations.
"""
import argparse
import importlib.util
import math
import os
import shutil
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MAX_CANDIDATES = 1 << 16
_MARKER = b'HERRADURA HPKST NONCE CONSUMED\n'


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = _load('herradura_suite', os.path.join(_ROOT, 'src/python/herradura_suite.py'))
N, ORD, POLY = S.KEYBITS, S.ORD, S.GF_POLY[S.KEYBITS]


def _keypair():
    a = S.BitArray.random(N).uint % ORD or 1
    return a, S.BitArray(N, S.gf_pow(S.GF_GEN, a, POLY, N))


def _partial(a, mu, k, b, e):
    """The shipped respond's arithmetic (cmd_threshold_respond / hpkst_sign):
    k = (k_j1, k_j2), b the session's nonce coefficient (TODO #466)."""
    return (k[0] + b * k[1] - a * mu * e) % ORD


def _msg(msg_bytes):
    return S.BitArray(N, int.from_bytes(S.hfscx_256(msg_bytes), 'big'))


def _recover(s, b, e, mu, pub):
    """Solve the three answers s_i = k1 + b_i*k2 - x*mu*e_i for x mod ORD;
    return (x or None, g)."""
    A = -mu * ((b[0] - b[2]) * (e[0] - e[1]) - (b[0] - b[1]) * (e[0] - e[2])) % ORD
    B = ((b[0] - b[2]) * (s[0] - s[1]) - (b[0] - b[1]) * (s[0] - s[2])) % ORD
    if A == 0:
        return None, 0
    g = math.gcd(A, ORD)
    if B % g:
        return None, g
    m = ORD // g
    x0 = (B // g) * pow(A // g, -1, m) % m
    if g > _MAX_CANDIDATES:
        return None, g
    for t in range(g):
        x = (x0 + t * m) % ORD
        if S.gf_pow(S.GF_GEN, x, POLY, N) == pub.uint:
            return x, g
    return None, g


def _nonce():
    return (S.BitArray.random(N).uint % ORD, S.BitArray.random(N).uint % ORD)


def _session(pub_j, pub_o, k_j, k_o, msg_bytes):
    """One honest two-signer session (MuSig2, TODO #466): j's mu, b and e."""
    C_agg, coeffs = S.hpkst_aggregate_pubkeys([pub_j, pub_o])
    g = lambda x: S.gf_pow(S.GF_GEN, x, POLY, N)
    R1 = S.gf_mul(g(k_j[0]), g(k_o[0]), POLY, N)
    R2 = S.gf_mul(g(k_j[1]), g(k_o[1]), POLY, N)
    msg = _msg(msg_bytes)
    b = S.hpkst_nonce_coeff(C_agg, S.BitArray(N, R1), S.BitArray(N, R2), msg).uint
    R = S.gf_mul(R1, S.gf_pow(R2, b, POLY, N), POLY, N)
    return coeffs[0], b, S.hpks_nl_challenge(S.BitArray(N, R), msg).uint


def section1_2_3(trials):
    ok = True
    rec = amb = 0
    neg_hits = 0
    same_identical = 0
    msgs = (b'pay 1', b'pay 1000000', b'pay 42')
    for t in range(trials):
        a, pub = _keypair()
        _, pub_o = _keypair()
        k, k_o = _nonce(), _nonce()
        mu = b = e = s = None
        bs, es, ss = [], [], []
        for m in msgs:
            mu, b, e = _session(pub, pub_o, k, k_o, m + b' -- trial %d' % t)
            bs.append(b); es.append(e); ss.append(_partial(a, mu, k, b, e))
        x, g = _recover(ss, bs, es, mu, pub)
        if g > _MAX_CANDIDATES or g == 0:
            amb += 1
        elif x == a % ORD or (x is not None and S.gf_pow(S.GF_GEN, x, POLY, N) == pub.uint):
            rec += 1
        else:
            print(f"  [FAIL] §1 trial {t}: {g} candidate(s), none is the key")
            ok = False
        # §2: the same three messages, each answered under a FRESH nonce pair.
        nb, ne, ns = [], [], []
        for m in msgs:
            kf, kof = _nonce(), _nonce()
            _mu, bf, ef = _session(pub, pub_o, kf, kof, m + b' -- trial %d' % t)
            nb.append(bf); ne.append(ef); ns.append(_partial(a, mu, kf, bf, ef))
        xb, _ = _recover(ns, nb, ne, mu, pub)
        if xb is not None:
            neg_hits += 1
        # §3: the same challenge answered twice from one nonce pair.
        if _partial(a, mu, k, bs[0], es[0]) == ss[0]:
            same_identical += 1
    decided = trials - amb
    if decided == 0:
        print("  [FAIL] §1: every trial was ambiguous (n/a is not a pass)")
        ok = False
    elif rec == decided:
        print(f"  [PASS] §1 one nonce pair, three challenges: private key recovered exactly in "
              f"{rec}/{decided} decided trials ({amb} ambiguous)")
    else:
        ok = False
    if neg_hits == 0:
        print(f"  [PASS] §2 negative control: three DIFFERENT nonce pairs recover nothing "
              f"(0/{trials})")
    else:
        print(f"  [FAIL] §2 negative control returned the key in {neg_hits}/{trials} trials")
        ok = False
    if same_identical == trials:
        print(f"  [PASS] §3 one nonce, the same challenge: identical partials, nothing to "
              f"solve ({trials}/{trials})")
    else:
        print(f"  [FAIL] §3 same-challenge partials differed in {trials - same_identical} trials")
        ok = False
    return ok


def section4():
    cli = [sys.executable, os.path.join(_ROOT, 'src', 'python', 'herradura_cli.py')]
    d = tempfile.mkdtemp(prefix='hpkst_nonce_')
    try:
        def run(*a):
            return subprocess.run(cli + list(a), capture_output=True, text=True,
                                  stdin=subprocess.DEVNULL, cwd=d)
        for k in ('ka', 'kb'):
            if run('genpkey', '--algo', 'hpks', '--out', f'{k}.pem').returncode:
                print("  [FAIL] §4 setup: genpkey failed"); return False
        run('threshold-commit', '--key', 'ka.pem', '--commit-out', 'ca.pem', '--nonce-out', 'na.pem')
        run('threshold-commit', '--key', 'kb.pem', '--commit-out', 'cb.pem', '--nonce-out', 'nb.pem')
        for i, m in ((1, b'pay 1'), (2, b'pay 1000000')):
            with open(os.path.join(d, f'm{i}'), 'wb') as f:
                f.write(m)
            run('threshold-aggregate', '--commits', 'ca.pem', 'cb.pem', '--in', f'm{i}',
                '--out', f'ag{i}.pem')
        resp = lambda i: run('threshold-respond', '--key', 'ka.pem', '--commits', 'ca.pem', 'cb.pem',
                             '--aggregate', f'ag{i}.pem', '--nonce', 'na.pem', '--in', f'm{i}',
                             '--out', f'p{i}.pem')
        r1 = resp(1)
        if r1.returncode or not os.path.getsize(os.path.join(d, 'p1.pem')):
            print(f"  [FAIL] §4 accept-control: first respond refused: {r1.stderr.strip()}")
            return False
        with open(os.path.join(d, 'na.pem'), 'rb') as f:
            if f.read() != _MARKER:
                print("  [FAIL] §4 first respond left the nonce file unconsumed")
                return False
        r2 = resp(2)
        if r2.returncode == 0 or os.path.exists(os.path.join(d, 'p2.pem')) \
                or 'already consumed' not in r2.stderr:
            print(f"  [FAIL] §4 second respond on the same nonce was not refused "
                  f"(rc={r2.returncode}): {r2.stderr.strip()}")
            return False
        print("  [PASS] §4 shipped Python CLI: first respond accepted and consumes the nonce; "
              "a second is refused with no partial")
        return True
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--quick', action='store_true', help='8 trials (default)')
    ap.add_argument('--full', action='store_true', help='64 trials')
    ap.add_argument('--trials', type=int, default=None)
    args = ap.parse_args()
    trials = args.trials or (64 if args.full else 8)
    print(f"hpkst_nonce_reuse.py (TODO #461): n = {N}, {trials} trials")
    ok = section1_2_3(trials)
    ok = section4() and ok
    print("*** OK: nonce reuse recovers the key; the shipped respond consumes its nonce ***"
          if ok else "*** FAILED ***")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
