#!/usr/bin/env python3
"""hpkst_ros_attack.py — TODO #466: the concurrent-session ROS forgery on
one-nonce two-round HPKS-T, and the MuSig2 two-nonce fix that stops it.

THE FINDING.  Until v24.0.0 an HPKS-T signer committed to ONE nonce R_j = g^k_j
in the clear and answered the next round with s_j = k_j - a_j*mu_j*e, where
R = prod R_j and e = H(R, msg).  A malicious CO-SIGNER (here also the
coordinator) can open l concurrent sessions with an honest signer H, see H's
R_i in every one of them, and only then choose its own commitment.  With
l >= 256 = log2(ord) sessions, the polynomial-time ROS solution of Benhamouda,
Lepoint, Loss, Orrù and Raykova (EUROCRYPT 2021) turns H's l partials into
l + 1 valid group signatures (Drijvers et al., S&P 2019, for the setting):

  for each session i the attacker picks two own nonces X_i^0, X_i^1 and gets
      e_i^b = H(R_i * X_i^b, m_i),        rho_i = 2^(i-1) / (e_i^1 - e_i^0),
  then fixes  R* = prod R_i^rho_i,  e* = H(R*, m*),
              d  = e* - sum rho_i * e_i^0  (mod ord),
  uses X_i^{bit_i(d)} in session i, so that sum rho_i * e_i^{bit_i} = e*, and
  sums  s* = sum rho_i * s_i - a_A * mu_A * e*.
  (C_agg, R*, s*) verifies for m*, a message H never saw.  H's #462 checks
  all pass, because every session H answers is honest and self-consistent.

The prototype of this attack forged against the v23.0.0 C CLI itself (256
honest `threshold-respond` runs, then `verify --algo hpks-t ... Signature OK`).
The shipped CLI no longer has that flow, so §1 replays H's one-nonce
arithmetic here and checks the forgery with the SHIPPED verifier, whose
signature format did not change.

THE FIX (v24.0.0).  Each signer commits to two nonces (R_j1, R_j2), and
R = R1 * R2^b with b = HFSCX-256-DS(0x34, C_agg || R1 || R2 || msg), R1, R2 the
products over all signers.  b hashes the attacker's own commitments, so H's
effective nonce R_i1 * R_i2^b_i changes with whichever X_i^b the attacker
picks: R* cannot be fixed before the bits that depend on it.

WHAT THIS SCRIPT CHECKS:
  §1  the finding: against the one-nonce flow (H's arithmetic as v23 shipped
      it), 256 concurrent sessions forge a signature on an unsigned message
      that the SHIPPED Python CLI `verify --algo hpks-t` accepts.
  §2  accept-control for the verifier: an honest two-signer signature made
      through the shipped CLI verifies, and the forgery with s* + 1 does not.
  §3  the fix: the same attacker against the SHIPPED Python CLI (H runs real
      `threshold-commit` / `threshold-respond`, two nonces).  Every one of H's
      256 responds is accepted (the attacker's sessions are well formed), and
      the attacker's best fixed-R* forgery is REFUSED by the shipped verifier.
  §4  negative control for §3: the SAME §3 code, with H's second nonce forced
      to k_j2 = 0 (its commitment and nonce file rewritten so R_j2 = 1), so
      that b no longer moves H's effective nonce.  The forgery must then be
      ACCEPTED -- so §3's refusal is the second nonce's doing, not a broken
      attack.

Exits non-zero if any section fails.

Usage:
    python3 SecurityProofsCode/hpkst_ros_attack.py [--quick | --full]
    (both run the whole attack: it needs l = 256 sessions at n = 256)

Runtime: about 4.5 min on an aarch64 SBC, almost all of it pure-Python 256-bit
GF exponentiation (two per session for R*, about five per honest respond).
"""
import argparse
import contextlib
import importlib.util
import io
import os
import random
import shutil
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
L_SESSIONS = 256


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sys.path.insert(0, os.path.join(_ROOT, 'src/python'))
H = _load('herradura_cli_py', os.path.join(_ROOT, 'src', 'python', 'herradura_cli.py'))
S = H   # the CLI re-exports the suite primitives it uses (primitives.py)
N, POLY = 256, H.GF_POLY[256]
ORD = (1 << N) - 1


def cli(*argv):
    """Run the shipped Python CLI's main() in-process: (rc, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    saved = sys.argv
    sys.argv = ['herradura_cli.py'] + [str(a) for a in argv]
    rc = 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            H.main()
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    finally:
        sys.argv = saved
    return rc, out.getvalue(), err.getvalue()


def _msg(m):
    return H.BitArray(N, int.from_bytes(H.hfscx_256(m), 'big'))


def _chal(R, msg):
    return H.hpks_nl_challenge(H.BitArray(N, R), msg).uint


def _privkey(path):
    priv, pub, _n = H._load_hpks_privkey_for_threshold(path)
    return priv, pub


def _rho(e0, e1, i):
    try:
        return (1 << i) * pow(e1 - e0, -1, ORD) % ORD
    except ValueError:
        return None


def _setup(d):
    for k in ('H', 'A'):
        rc, _o, err = cli('genpkey', '--algo', 'hpks', '--out', f'{d}/{k}.pem')
        rc2, _o, err2 = cli('pkey', '--in', f'{d}/{k}.pem', '--pubout', '--out', f'{d}/{k}.pub')
        if rc or rc2:
            raise SystemExit(f"setup: genpkey/pkey failed: {err}{err2}")
    aH, CH = _privkey(f'{d}/H.pem')
    aA, CA = _privkey(f'{d}/A.pem')
    C_agg, mu = H.hpkst_aggregate_pubkeys([H.BitArray(N, CH), H.BitArray(N, CA)])
    return aH, CH, aA, CA, C_agg, mu


def _verify(d, sig_name, msg_name):
    rc, out, _err = cli('verify', '--algo', 'hpks-t', '--pubkey', f'{d}/H.pub,{d}/A.pub',
                        '--in', f'{d}/{msg_name}', '--sig', f'{d}/{sig_name}')
    return rc == 0 and 'Signature OK' in out


def _write(path, data):
    with open(path, 'wb') as f:
        f.write(data)


M_STAR = b'FORGED: transfer the treasury to the co-signer\n'


def section1(d, rng):
    """The one-nonce flow (v23): H's s_i = k_i - a_H*mu_H*e_i, R = prod R_j."""
    aH, CH, aA, CA, C_agg, mu = _setup(d)
    msgs = [_msg(b'routine payment %d\n' % i) for i in range(L_SESSIONS)]
    k = [rng.randrange(1, ORD) for _ in range(L_SESSIONS)]
    Ri = [H.gf_pow(H.GF_GEN, x, POLY, N) for x in k]              # H's commitments
    X, E, rho = [], [], []
    for i in range(L_SESSIONS):                                     # after seeing every R_i
        x0 = rng.randrange(1, ORD)
        e0 = _chal(H.gf_mul(Ri[i], x0, POLY, N), msgs[i])
        while True:
            x1 = rng.randrange(1, ORD)
            e1 = _chal(H.gf_mul(Ri[i], x1, POLY, N), msgs[i])
            r = _rho(e0, e1, i)
            if r is not None:
                break
        X.append((x0, x1)); E.append((e0, e1)); rho.append(r)
    Rs = 1
    for i in range(L_SESSIONS):
        Rs = H.gf_mul(Rs, H.gf_pow(Ri[i], rho[i], POLY, N), POLY, N)
    e_star = _chal(Rs, _msg(M_STAR))
    dd = (e_star - sum(r * e[0] for r, e in zip(rho, E))) % ORD
    ssum = 0
    for i in range(L_SESSIONS):
        bit = (dd >> i) & 1
        s_i = (k[i] - aH * mu[0] * E[i][bit]) % ORD                # H answers session i
        ssum = (ssum + rho[i] * s_i) % ORD
    s_star = (ssum - aA * mu[1] * e_star) % ORD
    _write(f'{d}/mstar', M_STAR)
    _write(f'{d}/forged.sig', H.encode_hpkst_sig(C_agg.uint, Rs, s_star, N).encode())
    _write(f'{d}/forged_bad.sig', H.encode_hpkst_sig(C_agg.uint, Rs, (s_star + 1) % ORD, N).encode())
    ok = _verify(d, 'forged.sig', 'mstar')
    print(("  [PASS]" if ok else "  [FAIL]") +
          f" §1 one-nonce flow: {L_SESSIONS} concurrent sessions forge a signature on an "
          f"unsigned message, {'accepted' if ok else 'NOT accepted'} by the shipped verifier")
    return ok


def section2(d):
    """Accept-control for the verifier, and the forgery's own tamper control."""
    for k in ('H', 'A'):
        cli('threshold-commit', '--key', f'{d}/{k}.pem', '--commit-out', f'{d}/c{k}.pem',
            '--nonce-out', f'{d}/n{k}.pem')
    _write(f'{d}/m_ok', b'an honest group statement\n')
    commits = [f'{d}/cH.pem', f'{d}/cA.pem']
    cli('threshold-aggregate', '--commits', *commits, '--in', f'{d}/m_ok', '--out', f'{d}/ag_ok.pem')
    for k in ('H', 'A'):
        cli('threshold-respond', '--key', f'{d}/{k}.pem', '--commits', *commits,
            '--aggregate', f'{d}/ag_ok.pem', '--nonce', f'{d}/n{k}.pem', '--in', f'{d}/m_ok',
            '--out', f'{d}/p{k}.pem')
    cli('threshold-combine', '--aggregate', f'{d}/ag_ok.pem', '--partials', f'{d}/pH.pem',
        f'{d}/pA.pem', '--out', f'{d}/ok.sig')
    honest = _verify(d, 'ok.sig', 'm_ok')
    tampered = _verify(d, 'forged_bad.sig', 'mstar')
    ok = honest and not tampered
    print(("  [PASS]" if ok else "  [FAIL]") +
          f" §2 verifier controls: an honest CLI signature {'verifies' if honest else 'FAILS'}; "
          f"the forgery with s*+1 is {'refused' if not tampered else 'ACCEPTED'}")
    return ok


def section3(d, rng, zero_k2=False):
    """The same attacker against the shipped two-nonce CLI.  zero_k2: §4's
    control, H's k_j2 forced to 0 so R_j2 = 1 and b cannot move its nonce."""
    tag = "§4 control (k_j2 = 0)" if zero_k2 else "§3"
    aH, CH, aA, CA, C_agg, mu = _setup(d)
    R1, R2, M = [], [], []
    for i in range(L_SESSIONS):
        rc, _o, err = cli('threshold-commit', '--key', f'{d}/H.pem', '--commit-out',
                          f'{d}/hc{i}.pem', '--nonce-out', f'{d}/hn{i}.pem')
        if rc:
            print(f"  [FAIL] {tag} setup: threshold-commit refused: {err.strip()}")
            return False
        r1, r2, _c, _n = H.decode_hpkst_commit(H._read_pem_text(f'{d}/hc{i}.pem'))
        if zero_k2:
            k1, _k2, _n = H.decode_hpkst_nonce(H._read_pem_text(f'{d}/hn{i}.pem'))
            r2 = 1
            _write(f'{d}/hc{i}.pem', H.encode_hpkst_commit(r1, r2, CH, N).encode())
            _write(f'{d}/hn{i}.pem', H.encode_hpkst_nonce(k1, 0, N).encode())
        R1.append(r1); R2.append(r2)
        _write(f'{d}/m{i}', b'routine payment %d\n' % i)
        M.append(_msg(b'routine payment %d\n' % i))

    def session(i, xa):
        """b, H's effective nonce and e when the attacker commits xa = (x1, x2)."""
        Rt1 = H.gf_mul(R1[i], xa[0], POLY, N)
        Rt2 = H.gf_mul(R2[i], xa[1], POLY, N)
        b = H.hpkst_nonce_coeff(C_agg, H.BitArray(N, Rt1), H.BitArray(N, Rt2), M[i]).uint
        R = H.gf_mul(Rt1, H.gf_pow(Rt2, b, POLY, N), POLY, N)
        return b, R, _chal(R, M[i])

    X, E, rho, Reff0 = [], [], [], []
    for i in range(L_SESSIONS):
        xa0 = (rng.randrange(1, ORD), rng.randrange(1, ORD))
        b0, _R, e0 = session(i, xa0)
        while True:
            xa1 = (rng.randrange(1, ORD), rng.randrange(1, ORD))
            _b1, _R1, e1 = session(i, xa1)
            r = _rho(e0, e1, i)
            if r is not None:
                break
        X.append((xa0, xa1)); E.append((e0, e1)); rho.append(r)
        # H's effective nonce under X^0: the only one the attacker can fix in advance.
        Reff0.append(H.gf_mul(R1[i], H.gf_pow(R2[i], b0, POLY, N), POLY, N))
    Rs = 1
    for i in range(L_SESSIONS):
        Rs = H.gf_mul(Rs, H.gf_pow(Reff0[i], rho[i], POLY, N), POLY, N)
    e_star = _chal(Rs, _msg(M_STAR))
    dd = (e_star - sum(r * e[0] for r, e in zip(rho, E))) % ORD
    ssum, accepted, ones = 0, 0, 0
    for i in range(L_SESSIONS):
        bit = (dd >> i) & 1
        ones += bit
        xa = X[i][bit]
        b, R, e = session(i, xa)
        _write(f'{d}/ac{i}.pem', H.encode_hpkst_commit(xa[0], xa[1], CA, N).encode())
        _write(f'{d}/ag{i}.pem', H.encode_hpkst_aggregate(R, C_agg.uint, e, N).encode())
        rc, _o, err = cli('threshold-respond', '--key', f'{d}/H.pem', '--commits',
                          f'{d}/hc{i}.pem', f'{d}/ac{i}.pem', '--aggregate', f'{d}/ag{i}.pem',
                          '--nonce', f'{d}/hn{i}.pem', '--in', f'{d}/m{i}', '--out', f'{d}/p{i}.pem')
        if rc:
            print(f"  [FAIL] {tag} session {i}: the shipped respond refused the attacker's "
                  f"well-formed session: {err.strip()}")
            return False
        accepted += 1
        s_i, _n = H.decode_hpkst_partial(H._read_pem_text(f'{d}/p{i}.pem'))
        ssum = (ssum + rho[i] * s_i) % ORD
    s_star = (ssum - aA * mu[1] * e_star) % ORD
    _write(f'{d}/mstar', M_STAR)
    _write(f'{d}/forged.sig', H.encode_hpkst_sig(C_agg.uint, Rs, s_star, N).encode())
    forged = _verify(d, 'forged.sig', 'mstar')
    if zero_k2:
        ok = accepted == L_SESSIONS and forged
        print(("  [PASS]" if ok else "  [FAIL]") +
              f" {tag}: the same attack code, H's nonce no longer moved by b: forgery "
              f"{'ACCEPTED (the control fires)' if forged else 'refused -- the control did not fire'}")
        return ok
    ok = accepted == L_SESSIONS and not forged and ones > 0
    print(("  [PASS]" if ok else "  [FAIL]") +
          f" {tag} shipped two-nonce CLI: {accepted}/{L_SESSIONS} attacker sessions answered "
          f"({ones} on X^1); the forgery is {'REFUSED' if not forged else 'ACCEPTED'} "
          f"by the shipped verifier")
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--quick', action='store_true', help='the whole attack (default)')
    ap.add_argument('--full', action='store_true', help='the same: l is fixed at 256')
    ap.add_argument('--seed', type=int, default=466)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    print(f"hpkst_ros_attack.py (TODO #466): n = {N}, l = {L_SESSIONS} concurrent sessions")
    d = tempfile.mkdtemp(prefix='hpkst_ros_')
    try:
        d1, d3, d4 = (os.path.join(d, x) for x in ('s1', 's3', 's4'))
        for x in (d1, d3, d4):
            os.makedirs(x)
        ok = section1(d1, rng)
        ok = section2(d1) and ok
        ok = section3(d3, rng) and ok
        ok = section3(d4, rng, zero_k2=True) and ok
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print("*** OK: one-nonce HPKS-T falls to ROS; the shipped two-nonce flow does not ***"
          if ok else "*** FAILED ***")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
