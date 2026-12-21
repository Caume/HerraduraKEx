#!/usr/bin/env python3
"""hpkst_nonce_reuse.py — TODO #461: two HPKS-T partial signatures under one
nonce reveal the signer's private key, and threshold-respond now consumes its
nonce so the CLI cannot produce them.

THE FINDING.  An HPKS-T signer j holds a private key a_j and, per signing
session, a nonce k_j (written by `threshold-commit --nonce-out`).
`threshold-respond` answers the coordinator's challenge e with
    s_j = (k_j - a_j * mu_j * e) mod ord,    ord = 2^n - 1,
mu_j being the MuSig coefficient of j's key in the sorted member list.  Two
answers under the same k_j and two challenges e1 != e2 give
    s_1 - s_2 = a_j * mu_j * (e2 - e1)   (mod ord),
one linear equation in a_j.  With A = mu_j * (e2 - e1) and g = gcd(A, ord),
a_j is determined mod ord/g, and g candidates remain; g is almost always 1
(2^256 - 1 has no prime factor below 3).  Each candidate is checked against
C_j = g^a_j, so the recovery is exact, not statistical.  Until v22.2.4 the
nonce file survived `threshold-respond` and every CLI accepted it again, so
an honest signer asked to sign twice (two messages, or a coordinator retrying)
handed over a_j -- which is an ordinary `hpks` / `hpks-nl` key, so its
single-party HPKS signatures fall with it.  No group computation is needed:
this is independent of the ~2^36.5 Pohlig–Hellman recovery SECURITY.md's
HPKS-T row already cites, and would stand on a strong group.

WHAT THIS SCRIPT CHECKS, all against the SHIPPED suite and CLI:
  §1  the finding: for `--trials` random signers, two challenges answered from
      one nonce recover a_j EXACTLY.  The verdict is exact: every trial whose
      candidate count g is at most 2^16 must recover the key; a trial with a
      larger g (none expected) is reported as ambiguous, never as a pass.
  §2  negative control: the same equation applied to two answers under two
      DIFFERENT nonces must never return a_j -- so §1's recovery is the
      reused nonce's doing, not a solver that always "succeeds".
  §3  same-challenge control: two answers to the SAME challenge from one nonce
      are identical (A = 0, nothing to solve).  This is why the CliTest
      byte-identity checks, which give every CLI a copy of one nonce for one
      challenge, reveal nothing.
  §4  the fix (Python CLI): the first `threshold-respond` is accepted
      (accept-control) and leaves the consumed marker; a second, under a
      second challenge, is refused and writes no partial.  The four-CLI matrix
      is CliTest/test_threshold_nonce_burn.sh; this is the gate's own check
      that the shipped fix still holds.

Exits non-zero if any section fails.

Usage:
    python3 SecurityProofsCode/hpkst_nonce_reuse.py [--quick | --full] [--trials N]

Runtime: about 65 s with --quick (8 trials) on an aarch64 SBC: each trial
runs about a dozen pure-Python 256-bit GF exponentiations.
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


S = _load('herradura_suite', os.path.join(_ROOT, 'Herradura cryptographic suite.py'))
N, ORD, POLY = S.KEYBITS, S.ORD, S.GF_POLY[S.KEYBITS]


def _keypair():
    a = S.BitArray.random(N).uint % ORD or 1
    return a, S.BitArray(N, S.gf_pow(S.GF_GEN, a, POLY, N))


def _partial(a, mu, k, e):
    """The shipped respond's arithmetic (cmd_threshold_respond / hpkst_sign)."""
    return (k - a * mu * e) % ORD


def _challenge(R, msg_bytes):
    msg = S.BitArray(N, int.from_bytes(S.hfscx_256(msg_bytes), 'big'))
    return S.hpks_nl_challenge(S.BitArray(N, R), msg).uint


def _recover(s1, s2, e1, e2, mu, pub):
    """Solve s1 - s2 = x * mu * (e2 - e1) mod ORD; return (x or None, g)."""
    A, B = mu * (e2 - e1) % ORD, (s1 - s2) % ORD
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


def _session(a_j, pub_j, pub_o, k_j, k_o):
    """One honest session's R for a two-signer group, and j's mu."""
    _, coeffs = S.hpkst_aggregate_pubkeys([pub_j, pub_o])
    R = S.gf_mul(S.gf_pow(S.GF_GEN, k_j, POLY, N), S.gf_pow(S.GF_GEN, k_o, POLY, N), POLY, N)
    return R, coeffs[0]


def section1_2_3(trials):
    ok = True
    rec = amb = 0
    neg_hits = 0
    same_identical = 0
    for t in range(trials):
        a, pub = _keypair()
        _, pub_o = _keypair()
        k = S.BitArray.random(N).uint % ORD
        k_o = S.BitArray.random(N).uint % ORD
        R, mu = _session(a, pub, pub_o, k, k_o)
        e1 = _challenge(R, b'pay 1 -- trial %d' % t)
        e2 = _challenge(R, b'pay 1000000 -- trial %d' % t)
        s1, s2 = _partial(a, mu, k, e1), _partial(a, mu, k, e2)
        x, g = _recover(s1, s2, e1, e2, mu, pub)
        if g > _MAX_CANDIDATES or g == 0:
            amb += 1
        elif x == a % ORD or (x is not None and S.gf_pow(S.GF_GEN, x, POLY, N) == pub.uint):
            rec += 1
        else:
            print(f"  [FAIL] §1 trial {t}: {g} candidate(s), none is the key")
            ok = False
        # §2: a second session with a FRESH nonce (and so a fresh R, e).
        k2 = S.BitArray.random(N).uint % ORD
        R2, _ = _session(a, pub, pub_o, k2, k_o)
        e2b = _challenge(R2, b'pay 1000000 -- trial %d' % t)
        s2b = _partial(a, mu, k2, e2b)
        xb, _ = _recover(s1, s2b, e1, e2b, mu, pub)
        if xb is not None:
            neg_hits += 1
        # §3: the same challenge answered twice from one nonce.
        if _partial(a, mu, k, e1) == s1:
            same_identical += 1
    decided = trials - amb
    if decided == 0:
        print("  [FAIL] §1: every trial was ambiguous (n/a is not a pass)")
        ok = False
    elif rec == decided:
        print(f"  [PASS] §1 one nonce, two challenges: private key recovered exactly in "
              f"{rec}/{decided} decided trials ({amb} ambiguous)")
    else:
        ok = False
    if neg_hits == 0:
        print(f"  [PASS] §2 negative control: two DIFFERENT nonces recover nothing "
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
    cli = [sys.executable, os.path.join(_ROOT, 'HerraduraCli', 'herradura.py')]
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
