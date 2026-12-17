#!/usr/bin/env python3
"""rnl_key_reuse.py — TODO #456: a reused long-lived HKEX-RNL private key is
recovered from the reconciliation hint in two handshakes.

THE FINDING.  HKEX-RNL's responder holds a private key `s_B`, reads the peer's
`C_A` out of a PUBLIC KEY PEM, and publishes
    hint[i] = floor((8*K_poly[i] + q/4) / q) mod 4,   K_poly = s_B * lift(C_A),
two bits for each of n/2 coefficients (`_encode_rnl_response`), of which only
key_bits/2 = 128 are ever reconciled into a key.  `C_A` is PEER-SUPPLIED, so the
attacker chooses the polynomial the long-lived secret is multiplied by, and the
hint is a 2-bit readout of each product coefficient.

Pick `C_A` with one coefficient at 3p/8 — lifting to A ≈ 3q/8, an ODD eighth of
q, so that A·(+1) and A·(-1) land in buckets that differ mod 4 — and ones
elsewhere.  Then hint[i] is a direct readout of s_B's coefficient: the n/4
filler coefficients lift to 16 each and perturb the product by 16*T, T a sum of
n/4 coefficients of s_B (standard deviation 181 at n = 1024), against a margin
of about q/32 = 2048 to the nearest bucket boundary.  One handshake reads the
n/2 coefficients the hint covers; a second, with the large coefficient moved to
x^(n/2), reads the rest through the negacyclic wrap.  No lattice work and no
failed handshakes.

HOW OFTEN A READ IS WRONG (TODO #456).  The n/4 terms of T are distinct
coefficients of s_B, none of them the one being read, so over the key draw T is
EXACTLY CBD(n/4) = Bin(n/2, 1/2) - n/4 and independent of the read coefficient.
`misread_probability` sums that distribution over the T for which some value of
the read coefficient lands in the wrong bucket, as an exact rational:
    n = 256    0          (|T| <= 64 cannot reach the threshold of 128)
    n = 512    2^-258.0
    n = 1024   2^-101.7   (2.5e-31 per read)
so the readouts at n = 256, which include every CLI run in §7, cannot fail at
all.  TODO #451 first bounded this with Hoeffding (2.6e-14 per read at n = 1024,
and a non-zero 5.4e-56 at n = 256); that was loose by 17 orders of magnitude.
§8 tests the model the figure rests on, read by read.

Both of the responder's guards pass.  `rnl_validate_pub` and
`rnl_validate_m_blind` test non-sparseness (>= n/4 non-zero) and coefficient
range (>= p/4), and this `C_A` satisfies both -- they are substitution guards,
as their own docstrings say, not structure guards.

WHY THIS IS A FINDING AND NOT A USAGE NOTE.  `genpkey --algo hkex-rnl` writes a
private key FILE, `kex` consumes it with `--our`, and no document in the repo
requires it to be single-use: SECURITY.md's HKEX-RNL row names two protocol-level
caveats (the unauthenticated hint, and `m_blind`'s dependence on the initiator's
RNG) and says nothing about key lifetime.  So the shipped, documented usage is
the vulnerable one.  TODO #451 asked for exactly this analysis and predicted its
shape, citing the signal-leakage literature on key reuse in reconciliation-based
RLWE; the measured answer is stronger than leakage -- it is key recovery.

WHAT THIS SCRIPT DOES NOT ESTABLISH.  (1) That the Ring-LWR problem is weakened:
it is not -- this is a protocol fact about publishing a reconciliation signal
computed with a long-lived secret on attacker-chosen input, and an EPHEMERAL
responder key is untouched by it.  (2) That an honest-looking uniform `C_A`
leaks recoverably over many sessions -- that needs lattice work this script does
not do, and §5's control measures only the chance level of the readout itself.
(3) That tightening `rnl_validate_pub` would fix it: this `C_A` is easy to spot,
but nothing here bounds a stealthier one.

Sections, each gating (exit status 1 if its finding stops reproducing):
  §1  accept-control: an HONEST exchange agrees.  Without it a responder that
      refused every peer, or a broken `_rnl_agree`, would pass §3 and §4.
  §2  both responder guards accept the crafted C_A and an honest m_A.
  §3  one handshake recovers exactly the n/2 coefficients the hint covers.
  §4  two handshakes recover the whole private key, every coefficient.
  §5  CONTROL, shown to fire: run the SAME readout against an honest uniform
      C_A.  It must drop to the chance level of the 3-value table, which is what
      shows §3/§4 come from the crafted structure and not from the mapping.
  §6  the deployed n = 1024 and a second width n = 256, so the finding is not a
      property of one ring size.  `--quick` runs both; until TODO #456 it ran
      256 and 512, so CI never attacked the deployed ring.
  §7  ENFORCEMENT (v22.0.0): the CLI no longer HAS the key this attack needs.
      TODO #456 removed the responder's `--our` -- its private key is sampled
      per handshake -- so this section checks the removal holds: an
      accept-control first (the responder step completes with no --our), then
      the refusal by name, then that the crafted C_A's two readouts no longer
      describe one secret.  Until v22.0.0 it drove the attack itself and
      recovered the whole key through the C, Go and Python CLIs.  Reported n/a
      when no CLI is built.
  §8  the readout MODEL, per read (TODO #456): for every coefficient read,
      rebuild K_poly[i] from s_B directly -- A*s_B[i-j] plus the fillers, with
      the negacyclic sign written out, not through `_rnl_poly_mul` -- and
      require the predicted readout to equal the recovered one, right or wrong.
      At the real filler (lift 16) every read is predicted correct.  At a
      STRESSED filler (lift 192) misreads are common and every one must be
      predicted, which is what makes the agreement non-vacuous.  CONTROL,
      shown to fire: the same model with the negacyclic sign dropped must
      disagree on some read.  The stressed misread rate is printed beside the
      exact figure for information only: reads under one key share s_B and
      are strongly correlated, so one key's rate is not a binomial sample.

Runtime: under 1 s at either setting.
"""
import argparse
import importlib.util
import math
import os
import random
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_suite():
    return _load('herradura_suite', os.path.join(_ROOT, 'Herradura cryptographic suite.py'))


def _load_cli():
    return _load('herradura_cli_py', os.path.join(_ROOT, 'HerraduraCli', 'herradura.py'))


# ── the attacker's two pieces: a crafted C_A, and the hint -> s table ───────
def craft_C(S, n, j, seed=0, filler=1):
    """C_A over Z_p: one coefficient at 3p/8 at position j, ones elsewhere.

    3p/8 rather than p/2 or p/4 because the hint is read mod 4: the bucket of
    A·(+1) and the bucket of A·(-1) are b and 8-b, which differ mod 4 only for
    ODD b.  3p/8 gives b = 3, so {0, +1, -1} land in three distinct values.
    The fillers exist only to clear `rnl_validate_pub`'s non-zero count.
    """
    rng = random.Random(seed)
    c = [0] * n
    for k in rng.sample([x for x in range(n) if x != j], max(1, n // 4)):
        c[k] = filler
    c[j] = 3 * S.RNLP // 8
    return c


def readout_table(S, a_p=None):
    """hint value -> secret coefficient, derived from the lift rather than pinned."""
    q, p = S.RNLQ, S.RNLP
    a_p = a_p if a_p is not None else 3 * p // 8
    A = (a_p * q + p // 2) // p % q
    tbl = {}
    for v in (0, 1, -1):
        c = (A * v) % q
        tbl[((8 * c + q // 4) // q) % 4] = v
    return tbl


def recover(S, n, hint, j, tbl):
    """Map one response's hint back to private-key coefficients."""
    out = {}
    for i, h in enumerate(hint):
        idx = (i - j) % n
        sign = -1 if (i - j) % (2 * n) >= n else 1
        if h in tbl:
            out[idx] = (sign * tbl[h]) % S.RNLQ
    return out


def _agree_hint(S, s_B, C_A, n):
    """What the responder publishes: `_encode_rnl_response` sends hint[:n//2]."""
    key_bits = min(S.KEYBITS, n)
    _, hint = S._rnl_agree(s_B, C_A, S.RNLQ, S.RNLP, S.RNLPP, n, key_bits)
    return hint[:n // 2]


# ── the failure rate, exactly ──────────────────────────────────────────────
def _lift1(S, c):
    q, p = S.RNLQ, S.RNLP
    return (c * q + p // 2) // p % q


def _bucket(S, c):
    q = S.RNLQ
    return ((8 * (c % q) + q // 4) // q) % 4


def _misreads(S, n, filler, t):
    """The values v of the read coefficient that a filler sum T = t misreads."""
    A, L, tbl = _lift1(S, 3 * S.RNLP // 8), _lift1(S, filler), readout_table(S)
    return [v for v in (0, 1, -1) if tbl.get(_bucket(S, A * v + L * t)) != v]


def misread_probability(S, n, filler=1):
    """Exact P(one read is wrong) over the key draw, as (numerator, denominator).

    T = sum of m = n/4 CBD(1) coefficients = a - m with a ~ Bin(2m, 1/2); the
    read coefficient v is CBD(1) too, P(0) = 2/4 and P(+1) = P(-1) = 1/4, and
    independent of T because the fillers never sit at the read position.
    """
    m = max(1, n // 4)
    weight = {0: 2, 1: 1, -1: 1}
    bad = 0
    for a in range(2 * m + 1):
        bad += math.comb(2 * m, a) * sum(weight[v] for v in _misreads(S, n, filler, a - m))
    return bad, 4 * 2 ** (2 * m)


def misread_threshold(S, n, filler=1):
    """Smallest |T| that misreads some value, or None if no reachable T does."""
    m = max(1, n // 4)
    hits = [abs(t) for t in range(-m, m + 1) if _misreads(S, n, filler, t)]
    return min(hits) if hits else None


def _log2_frac(num, den):
    return math.log2(num) - math.log2(den) if num else float('-inf')


# ── §8 the readout model, read by read ─────────────────────────────────────
def _centered(S, x):
    q = S.RNLQ
    x %= q
    return x - q if x > q // 2 else x


def model_check(S, n, filler, negacyclic=True):
    """Predict every read from s_B directly; return (agree, total, misreads).

    K_poly[i] = sum_k lift(C_A)[k] * s_B[i-k], with the wrapped terms negated
    (x^n = -1).  `negacyclic=False` drops that sign: the §8 control.
    """
    q, p, eta = S.RNLQ, S.RNLP, S.RNLB
    tbl = readout_table(S)
    m_blind = S._rnl_rand_poly(n, q)
    s_B, _ = S._rnl_keygen(m_blind, n, q, p, eta)
    sc = [_centered(S, x) for x in s_B]
    agree = total = misreads = 0
    for qi, j in enumerate((0, n // 2)):
        C_A = craft_C(S, n, j, seed=qi, filler=filler)
        lifted = S._rnl_lift(C_A, p, q)
        nz = [k for k in range(n) if lifted[k]]
        got = recover(S, n, _agree_hint(S, s_B, C_A, n), j, tbl)
        for i in range(n // 2):
            K = 0
            for k in nz:
                d = i - k
                sg = 1
                if d < 0:
                    d += n
                    sg = -1 if negacyclic else 1
                K += sg * lifted[k] * sc[d]
            idx = (i - j) % n
            pred = recover(S, n, [_bucket(S, K)], 0, tbl).get(0)
            sign = -1 if (i - j) % (2 * n) >= n else 1
            pred = None if pred is None else (sign * _centered(S, pred)) % q
            pred_ok = pred == s_B[idx]
            got_ok = got.get(idx) == s_B[idx]
            agree += pred_ok == got_ok
            misreads += not got_ok
            total += 1
    return agree, total, misreads


# ── §1 accept-control ──────────────────────────────────────────────────────
def section1(S, n):
    """An honest exchange must agree, or §3/§4 prove nothing."""
    q, p, eta = S.RNLQ, S.RNLP, S.RNLB
    key_bits = min(S.KEYBITS, n)
    m_blind = S._rnl_rand_poly(n, q)
    s_A, C_A = S._rnl_keygen(m_blind, n, q, p, eta)
    s_B, C_B = S._rnl_keygen(m_blind, n, q, p, eta)
    K_B, hint = S._rnl_agree(s_B, C_A, q, p, S.RNLPP, n, key_bits)
    K_A = S._rnl_agree(s_A, C_B, q, p, S.RNLPP, n, key_bits, hint)
    return K_A.uint == K_B.uint


# ── the attack, at one ring size ───────────────────────────────────────────
def attack(S, n, seed):
    """Return (guards_ok, after_one, after_two, total, s_B, tbl)."""
    q, p, eta = S.RNLQ, S.RNLP, S.RNLB
    rng = random.Random(seed)
    m_blind = S._rnl_rand_poly(n, q)              # honest m_blind
    s_B, _ = S._rnl_keygen(m_blind, n, q, p, eta)  # Bob's LONG-LIVED key
    tbl = readout_table(S)

    guards = []
    got = {}
    after_one = None
    for qi, j in enumerate((0, n // 2)):
        C_A = craft_C(S, n, j, seed=seed + qi)
        guards.append(bool(S.rnl_validate_pub(C_A)) and
                      bool(S.rnl_validate_m_blind(m_blind, q)))
        hint = _agree_hint(S, s_B, C_A, n)
        got.update(recover(S, n, hint, j, tbl))
        if qi == 0:
            after_one = sum(1 for i, v in got.items() if v == s_B[i])
    after_two = sum(1 for i in range(n) if got.get(i) == s_B[i])
    return all(guards), after_one, after_two, len(s_B), s_B, tbl


# ── §5 control: the same readout against an honest C_A ─────────────────────
def control(S, n, seed):
    """An honest uniform C_A must drop the readout to chance level."""
    q, p, eta = S.RNLQ, S.RNLP, S.RNLB
    m_blind = S._rnl_rand_poly(n, q)
    s_B, _ = S._rnl_keygen(m_blind, n, q, p, eta)
    s_A, C_A = S._rnl_keygen(m_blind, n, q, p, eta)   # a GENUINE peer public value
    tbl = readout_table(S)
    got = {}
    for j in (0, n // 2):
        got.update(recover(S, n, _agree_hint(S, s_B, C_A, n), j, tbl))
    hit = sum(1 for i, v in got.items() if v == s_B[i])
    return hit, len(got)


# ── §7 the shipped CLI wire ────────────────────────────────────────────────
def _cli_candidates():
    c = []
    for rel, argv in (('HerraduraCli/herradura_cli', None),
                      ('HerraduraCli/herradura_cli_go', None)):
        path = os.path.join(_ROOT, rel)
        if os.path.exists(path):
            c.append((os.path.basename(rel), [path]))
    py = os.path.join(_ROOT, 'HerraduraCli', 'herradura.py')
    if os.path.exists(py):
        c.append(('herradura.py', [sys.executable, py]))
    return c


def section7(S, n, seed, tmpdir):
    """ENFORCEMENT (v22.0.0): the CLI has no responder key left to attack.

    Until v22.0.0 this section drove the attack itself -- a crafted PUBLIC KEY
    PEM through `kex --algo hkex-rnl --our bob.key`, reading the hint back out
    of the RESPONSE PEM -- and recovered the whole key through the C, Go and
    Python CLIs.  TODO #456 removed the responder's `--our`: its private key is
    sampled per handshake, so the stored key the attack needed does not exist.
    What is left to check is that the removal holds, which is the same contract
    CliTest/test_rnl_responder_ephemeral.sh and rnl_uniform_differential.py's
    section 7 assert, from the side of the script that found the problem:

      (a) accept-control FIRST -- the responder step still completes with NO
          --our, and the initiator agrees.  Without it, a CLI that refused
          every responder call would pass (b);
      (b) the refusal fires -- --our on the responder step exits non-zero and
          names TODO #456, rather than being ignored;
      (c) the crafted C_A of sections 3 and 4, fed to that no---our responder
          step, yields a hint that does NOT read a second response's key: each
          handshake answers with a fresh s_B, so the two queries the attack
          needs no longer describe one secret.  This is the finding's own
          negative, measured rather than assumed.
    """
    H = _load_cli()
    q = S.RNLQ
    tbl = readout_table(S)
    results = []
    for name, argv in _cli_candidates():
        keyfile = os.path.join(tmpdir, 'alice_%s.key' % name)
        r = subprocess.run(argv + ['genpkey', '--algo', 'hkex-rnl', '--bits', str(n),
                                   '--out', keyfile], capture_output=True, text=True)
        if r.returncode != 0:
            results.append((name, None, 'genpkey failed: %s'
                            % (r.stdout or r.stderr).strip()[:60]))
            continue
        _, m_A, n_key, n_a = H._decode_rnl_privkey(H._decode_privkey(keyfile)[1])
        pubs, resps = [], []
        for qi, j in enumerate((0, n_key // 2)):
            pub = os.path.join(tmpdir, 'att_%s_%d.pub' % (name, j))
            open(pub, 'w').write(H._encode_rnl_pubkey(
                craft_C(S, n_key, j, seed=seed + qi), m_A, n_key, n_a))
            pubs.append(pub)

        # (a) accept-control: the responder step runs with no --our.
        ok_a = True
        for qi, pub in enumerate(pubs):
            resp = os.path.join(tmpdir, 'resp_%s_%d.pem' % (name, qi))
            r = subprocess.run(argv + ['kex', '--algo', 'hkex-rnl',
                                       '--their', pub, '--out', resp],
                               capture_output=True, text=True)
            ok_a = ok_a and r.returncode == 0
            resps.append(resp)
        if not ok_a:
            results.append((name, False, 'accept-control FAILED: the responder '
                            'step would not answer the crafted C_A at all'))
            continue

        # (b) --our on the responder step is refused, by name.
        r = subprocess.run(argv + ['kex', '--algo', 'hkex-rnl', '--our', keyfile,
                                   '--their', pubs[0], '--out',
                                   os.path.join(tmpdir, 'x_%s.pem' % name)],
                           capture_output=True, text=True)
        ok_b = r.returncode != 0 and 'TODO #456' in (r.stdout + r.stderr)

        # (c) the two readouts no longer describe one secret.  Each response
        # carries its own s_B, so the recovered halves are mutually
        # inconsistent: the C_B each response publishes is round_p(m_A * s_B),
        # and a shared s_B would make the two identical in the overlap.
        got = {}
        for qi, (j, resp) in enumerate(zip((0, n_key // 2), resps)):
            _, C_B, hint, _, _ = H._decode_rnl_response(resp)
            got.update(recover(S, n_key, hint, j, tbl))
        # Reconstruct what a REUSED key would have had to be, and check that it
        # reproduces neither response's public value.  (The real s_B of each
        # handshake is never written anywhere, which is the point.)
        cand = [got.get(i, 0) for i in range(n_key)]
        matches = 0
        for resp in resps:
            _, C_B, _, _, _ = H._decode_rnl_response(resp)
            if H._rnl_derive_C(m_A, cand, n_key) == C_B:
                matches += 1
        ok_c = matches == 0

        results.append((name, ok_a and ok_b and ok_c,
                        'accept-control %s, --our refused %s, recovered '
                        'candidate matches neither response\'s C_B %s'
                        % (ok_a, ok_b, ok_c)))
    return results


def run(S, widths, seed, do_cli, tmpdir):
    oks = []
    print("Deployed ring: n=%d q=%d p=%d eta=%d; key_bits=%d, hint coefficients "
          "published=%d" % (S.RNLN, S.RNLQ, S.RNLP, S.RNLB,
                            min(S.KEYBITS, S.RNLN), S.RNLN // 2))
    print("Seed %d\n" % seed)

    ok1 = section1(S, S.RNLN)
    print("§1 accept-control: an honest HKEX-RNL exchange agrees  [%s]"
          % ("OK" if ok1 else "FAIL"))
    oks.append(ok1)

    for n in widths:
        guards, one, two, total, s_B, tbl = attack(S, n, seed)
        print("\n  n = %d" % n)
        print("  §2 both responder guards accept the crafted C_A and the honest "
              "m_A: %s  [%s]" % (guards, "OK" if guards else "FAIL"))
        ok3 = one == n // 2
        print("  §3 ONE handshake recovers %d/%d coefficients exactly (the hint "
              "covers n/2 = %d)  [%s]" % (one, total, n // 2, "OK" if ok3 else "FAIL"))
        ok4 = two == total
        print("  §4 TWO handshakes recover %d/%d coefficients exactly -- the whole "
              "long-lived private key  [%s]" % (two, total, "OK" if ok4 else "FAIL"))
        print("  §4 hint -> secret coefficient table, derived: %s" % tbl)
        hit, read = control(S, n, seed)
        # Chance level: the table has three entries over four hint values, and a
        # genuine C_A spreads K_poly uniformly, so a hit is a coincidence.  The
        # finding is that this is FAR below §4, not that it is any exact figure.
        ok5 = read > 0 and hit < total // 2
        print("  §5 CONTROL fires: the same readout against a GENUINE peer C_A "
              "recovers %d/%d of the coefficients it reads -- chance level, so "
              "§3/§4 come from the crafted structure  [%s]"
              % (hit, read, "OK" if ok5 else "FAIL"))
        num, den = misread_probability(S, n)
        thr = misread_threshold(S, n)
        rate = ("2^%.1f" % _log2_frac(num, den)) if num else "0 (exact)"
        reach = ("a read fails only if |T| >= %d" % thr) if thr is not None else (
                "no reachable filler sum |T| <= n/4 = %d misreads" % (n // 4))
        print("  §5 exact P(a read is wrong) over the key draw: %s per read; %s"
              % (rate, reach))
        oks += [guards, ok3, ok4, ok5]

    print("\n§6 widths exercised: %s  [%s]"
          % (list(widths), "OK" if len(widths) >= 2 else "FAIL"))
    oks.append(len(widths) >= 2)

    if do_cli:
        print("\n§7 ENFORCEMENT -- the shipped CLI holds no responder key "
              "(v22.0.0):")
        res = section7(S, 256, seed, tmpdir)
        if not res:
            print("   n/a -- no CLI found; not scored as a pass")
        for name, exact, detail in res:
            if exact is None:
                print("   %-22s n/a -- %s" % (name, detail))
            else:
                print("   %-22s %s  [%s]"
                      % (name, detail, "OK" if exact else "FAIL"))
                oks.append(exact)
    else:
        print("\n§7 enforcement: n/a (--no-cli); not scored as a pass")

    print("\n§8 readout model, per read (TODO #456):")
    n8 = S.RNLN
    ag, tot, mis = model_check(S, n8, filler=1)
    ok8a = ag == tot and mis == 0
    print("  real filler (lift 16): %d/%d reads match the model, %d misreads -- "
          "the recovery is exact  [%s]" % (ag, tot, mis, "OK" if ok8a else "FAIL"))
    num, den = misread_probability(S, n8, filler=12)
    ags, tots, miss = model_check(S, n8, filler=12)
    ok8b = ags == tots and miss > 0
    print("  stressed filler (lift 192): %d/%d reads match the model, %d of them "
          "misreads the model predicted; exact P=2^%.1f (one-key rate %.1f%%, "
          "correlated, informational)  [%s]"
          % (ags, tots, miss, _log2_frac(num, den), 100.0 * miss / tots,
             "OK" if ok8b else "FAIL"))
    agc, totc, _ = model_check(S, n8, filler=12, negacyclic=False)
    ok8c = agc < totc
    print("  CONTROL fires: dropping the negacyclic sign makes the model disagree "
          "on %d/%d reads  [%s]" % (totc - agc, totc, "OK" if ok8c else "FAIL"))
    oks += [ok8a, ok8b, ok8c]

    return all(oks)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--quick', action='store_true',
                    help='no effect on widths (both run under 1 s); kept for the '
                         'findings runner')
    ap.add_argument('--seed', type=int, default=456)
    ap.add_argument('--no-cli', action='store_true', help='skip §7')
    a = ap.parse_args()
    S = _load_suite()
    widths = [256, S.RNLN]
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        ok = run(S, widths, a.seed, not a.no_cli, td)
    print("\n*** OK: every finding reproduced ***" if ok else
          "\n*** FAILED: a finding stopped reproducing ***")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
