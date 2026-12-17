"""rnl_uniform_differential.py -- TODO #456: an honest-looking UNIFORM C_A
recovers a reused HKEX-RNL private key, and the shipped CLIs no longer hold one.

THE QUESTION THIS SETTLES.  rnl_key_reuse.py reads a reused responder key with a
CRAFTED C_A -- one coefficient at 3p/8, ones elsewhere -- which is trivially
screenable, so TODO #451 left open whether screening `C_A` for structure could be
the fix, and whether an honest-looking uniform C_A leaks "recoverably over many
sessions" at all.  The answer is stronger than leakage over many sessions: with
C_A's that are each INDIVIDUALLY UNIFORM over Z_p^n, every coefficient of the key
is READ in THREE handshakes, with no lattice work.

THE MECHANISM.  The crafted attack needs a large coefficient and tiny fillers so
that hint[i] reads one secret coefficient; that structure is visible in ONE ring
element.  But the readout only needs the DIFFERENCE of two queries to be
structured:

    C0  uniform over Z_p^n
    C1 = C0 + (3p/8)*x^k  mod p          (uniform too: a shift of a uniform)

    K_t = s_B * lift(C_t),   so   K_1[i] - K_0[i] = +-L * s_B[(i-k) mod n]

with L = the lift gap ~ 3q/8 and the sign from the negacyclic wrap.  Because
3q/8 is an ODD eighth of q, the published eighth-bucket index
hint[i] = floor((8*K[i] + q/4)/q) mod 4 shifts by exactly 3 for s = +1, by 1
(= -3 mod 4) for s = -1, and not at all for s = 0 -- INDEPENDENTLY of the unknown
base value K_0[i].  So the difference of two hints is a direct ternary readout
while each individual C_A stays a uniform ring element.  Queries: C0,
C0 + (3p/8)x^0, C0 + (3p/8)x^(n/2); the first delta reads the n/2 coefficients
the hint covers, the second reads the rest through the wrap.

WHERE A READING CAN BE WRONG.  q is odd, so 3q/8 is not an integer and no delta
makes the bucket shift exact: 8*lift(3p/8) misses 3q by a band of 3, and a
reading is wrong exactly when (8*K_0[i] + q/4) mod q lands in that band and the
coefficient is non-zero -- 2.3e-05 per reading (`boundary_rate`).  That event
depends on the BASE product K_0[i] alone, so a second odd-eighth delta off the
same base repeats it rather than catching it; only an independent base gives an
independent reading.  Three handshakes therefore read the whole key and are
right about all of it some 97% of the time per key, and the gate votes THREE
independent bases (nine handshakes) so that its own verdict is exact to about
1.6e-06 per width rather than flaking at 3%.  The attack's cost is three
handshakes; the gate's nine buy the gate's determinism, not the attacker's.

WHAT IT MEANS FOR THE REMEDIATION.  Screening C_A is not merely unproven, it is
unavailable: a guard sees one ring element at a time, and every element here is
uniform (SS2 measures it).  Narrowing the hint only multiplies the query count.
So the fix is to hold no long-lived responder key at all, which is what v22.0.0
did -- the responder never needed one, since C_B = round_p(m_A * s_B) is derived
from ALICE's m_blind.  SS7 holds the shipped CLIs to that.

WHAT THIS DOES NOT ESTABLISH.  (1) That Ring-LWR is weakened: it is not.  This is
a protocol fact about publishing a reconciliation signal computed with a
long-lived secret on attacker-chosen input, and an EPHEMERAL responder key -- now
the only kind the CLIs have -- is untouched.  (2) The PASSIVE question: an
attacker who only OBSERVES honest sessions, choosing nothing, still needs
lattice or belief-propagation work nobody has done here.  SS5's control measures
the chance level of the readout, not that.  The attacker here is active, which is
exactly the setting the shipped `kex --our <key file>` used to offer.

Sections, each gating (exit status 1 if its finding stops reproducing):
  SS1 accept-control: an honest HKEX-RNL exchange agrees.  Without it a broken
      _rnl_agree would pass SS3 and both controls.
  SS2 every C_A passes rnl_validate_pub AND is statistically indistinguishable
      from a genuine rounded public key: a chi-square over Z_p octants, against
      the same statistic on a genuine C = round_p(m*s) and on the CRAFTED C_A,
      which must FAIL it by orders of magnitude.  That contrast is the point.
  SS3 the recovery, at n = 256 and at the deployed n = 1024: every coefficient
      of a reused s_B, by majority over three independent bases, with each
      base's own three-handshake count printed beside the rate.
  SS4 CONTROL, shown to fire: delta = p/2, an EVEN eighth.  Its bucket table
      collapses to a single entry -- the three values of s stop being separated
      -- and the readout drops to chance.  This is what shows the recovery comes
      from the ODD-eighth difference and not from the mapping.
  SS5 CONTROL, shown to fire: the same readout over hints from two INDEPENDENT
      uniform C_A's, i.e. with no structured difference, must drop to chance.
  SS6 the boundary-misread MODEL, measured: a SINGLE base over several keys at
      the deployed n, its wrong readings counted against the predicted rate.
      The bound is that Binomial's 1e-9 upper tail, not a fixed number, so a
      model wrong by an order of magnitude fails.  The model's one assumption
      is that K_0[i] is uniform over Z_q for a uniform C0, which is what this
      section measures.
  SS7 ENFORCEMENT (v22.0.0): every built CLI refuses `--our` on the responder
      step, naming TODO #456, and -- accept-control FIRST -- still completes a
      handshake without one, with a different C_B each time.  A CLI that refused
      every responder call would otherwise pass the refusal check.

Runtime: under 10 s, CLIs included.
"""
import argparse
import importlib.util
import math
import os
import random
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_suite():
    return _load('herradura_suite',
                 os.path.join(_ROOT, 'Herradura cryptographic suite.py'))


# ── the queries ────────────────────────────────────────────────────────────
def uniform_C(S, n, rng):
    """A uniform ring element over Z_p -- what an honest rounded public key
    looks like (round_p(m·s) for uniform m is uniform-ish over Z_p^n)."""
    return [rng.randrange(S.RNLP) for _ in range(n)]


def shifted_C(S, C0, k, d):
    """C0 + d·x^k mod p.  A shift of a uniform coefficient is uniform."""
    C = list(C0)
    C[k] = (C[k] + d) % S.RNLP
    return C


def _agree_hint(S, s_B, C_A, n):
    """Exactly what the responder publishes: hint[:n//2]."""
    key_bits = min(S.KEYBITS, n)
    _, hint = S._rnl_agree(s_B, C_A, S.RNLQ, S.RNLP, S.RNLPP, n, key_bits)
    return hint[:n // 2]


def diff_table(S, L):
    """bucket-difference -> ternary value, derived from the actual lift gap L."""
    q = S.RNLQ
    tbl = {}
    for v in (0, 1, -1):
        shift = ((8 * ((L * v) % q) + q // 2) // q) % 4   # nearest eighth
        tbl[shift] = v
    return tbl


def differential_recover(S, s_B, n, C0, d, k, rng_seed=0):
    """One (base, shifted) query pair -> {index: coefficient mod q}."""
    q = S.RNLQ
    C1 = shifted_C(S, C0, k, d)
    L = (S._rnl_lift(C1, S.RNLP, q)[k] - S._rnl_lift(C0, S.RNLP, q)[k]) % q
    tbl = diff_table(S, L)
    h0 = _agree_hint(S, s_B, C0, n)
    h1 = _agree_hint(S, s_B, C1, n)
    out = {}
    for i in range(len(h0)):
        dv = (h1[i] - h0[i]) % 4
        if dv not in tbl:
            continue
        idx = (i - k) % n
        sign = -1 if (i - k) % (2 * n) >= n else 1
        out[idx] = (sign * tbl[dv]) % q
    return out, C1, L, tbl


# ── §2 uniformity ──────────────────────────────────────────────────────────
def octant_chisq(S, C):
    """Chi-square of a Z_p coefficient vector against uniform, 8 bins."""
    n, p = len(C), S.RNLP
    obs = [0] * 8
    for c in C:
        obs[min(7, (8 * c) // p)] += 1
    exp = n / 8.0
    return sum((o - exp) ** 2 / exp for o in obs)



# ── §7 the shipped CLI wire ────────────────────────────────────────────────
def _load_cli():
    return _load('herradura_cli_py',
                 os.path.join(_ROOT, 'HerraduraCli', 'herradura.py'))


def _cli_candidates():
    import sys as _s
    c = []
    for rel in ('HerraduraCli/herradura_cli', 'HerraduraCli/herradura_cli_go'):
        path = os.path.join(_ROOT, rel)
        if os.path.exists(path):
            c.append((os.path.basename(rel), [path]))
    py = os.path.join(_ROOT, 'HerraduraCli', 'herradura.py')
    if os.path.exists(py):
        c.append(('herradura.py', [_s.executable, py]))
    return c


def section7(S, seed, tmpdir, bits=256):
    """ENFORCEMENT (v22.0.0): the responder step holds no key to attack.

    Per CLI, in this order: an accept-control FIRST (a responder step with no
    --our completes and the initiator agrees), then the refusal (--our there
    exits non-zero and names TODO #456), then freshness on the wire (two
    responses to the SAME public key differ, so s_B is sampled per handshake).
    Without the accept-control, a CLI that refused every responder call would
    pass the refusal check.  CliTest/test_rnl_responder_ephemeral.sh asserts the
    same contract; this keeps the finding and its remediation in one place.
    """
    import subprocess
    H = _load_cli()
    out = []
    for name, argv in _cli_candidates():
        key = os.path.join(tmpdir, 'alice_%s.key' % name)
        pub = os.path.join(tmpdir, 'alice_%s.pub' % name)
        r = subprocess.run(argv + ['genpkey', '--algo', 'hkex-rnl', '--bits',
                                   str(bits), '--out', key],
                           capture_output=True, text=True)
        if r.returncode != 0:
            out.append((name, None, 'genpkey: %s'
                        % (r.stdout or r.stderr).strip()[:60]))
            continue
        subprocess.run(argv + ['pkey', '--in', key, '--pubout', '--out', pub],
                       capture_output=True, text=True)

        # (a) accept-control: the responder step runs with no --our at all.
        r1 = os.path.join(tmpdir, 'resp1_%s.pem' % name)
        r2 = os.path.join(tmpdir, 'resp2_%s.pem' % name)
        a = subprocess.run(argv + ['kex', '--algo', 'hkex-rnl', '--their', pub,
                                   '--out', r1], capture_output=True, text=True)
        if a.returncode != 0:
            out.append((name, False, 'accept-control FAILED: %s'
                        % (a.stdout or a.stderr).strip()[:60]))
            continue
        sess = os.path.join(tmpdir, 'sess_%s.pem' % name)
        b = subprocess.run(argv + ['kex', '--algo', 'hkex-rnl', '--our', key,
                                   '--their', r1, '--out', sess],
                           capture_output=True, text=True)
        agreed = b.returncode == 0 and H._decode_session_key(sess)[0] == \
            H._decode_session_key(r1)[0]

        # (b) the refusal, by name.
        c = subprocess.run(argv + ['kex', '--algo', 'hkex-rnl', '--our', key,
                                   '--their', pub, '--out',
                                   os.path.join(tmpdir, 'x_%s.pem' % name)],
                           capture_output=True, text=True)
        refused = c.returncode != 0 and 'TODO #456' in (c.stdout + c.stderr)

        # (c) freshness: nothing is carried between handshakes.
        subprocess.run(argv + ['kex', '--algo', 'hkex-rnl', '--their', pub,
                               '--out', r2], capture_output=True, text=True)
        fresh = (open(r1).read() != open(r2).read())

        ok = agreed and refused and fresh
        out.append((name, ok, 'accept-control+agreement %s, --our refused %s, '
                    'fresh C_B per handshake %s'
                    % (agreed, refused, fresh)))
    return out



# ── sections ───────────────────────────────────────────────────────────────
def section1(S, n):
    q, p, eta = S.RNLQ, S.RNLP, S.RNLB
    key_bits = min(S.KEYBITS, n)
    m = S._rnl_rand_poly(n, q)
    s_A, C_A = S._rnl_keygen(m, n, q, p, eta)
    s_B, C_B = S._rnl_keygen(m, n, q, p, eta)
    K_B, hint = S._rnl_agree(s_B, C_A, q, p, S.RNLPP, n, key_bits)
    K_A = S._rnl_agree(s_A, C_B, q, p, S.RNLPP, n, key_bits, hint)
    return K_A.uint == K_B.uint


def attack(S, n, seed, d=None, bases=1):
    """Return (recovered, s_B, Cs, L, tbl, singles).

    `bases` independent uniform C0's, each with its two shifted queries; a
    coefficient's value is the MAJORITY of its readings.  One base reads every
    coefficient in three handshakes, but a reading is wrong when the base
    product K_0[i] happens to sit within `boundary_band` of a bucket boundary
    (`boundary_rate` below), and that event depends on K_0[i] alone -- so a
    second ODD-eighth delta off the SAME base repeats it rather than catching
    it, and only an independent base gives an independent reading.  `singles`
    is each base's own exact-recovery count, for the rate report.
    """
    q, p, eta = S.RNLQ, S.RNLP, S.RNLB
    rng = random.Random(seed)
    d = (3 * p // 8) if d is None else d
    m = S._rnl_rand_poly(n, q)
    s_B, _ = S._rnl_keygen(m, n, q, p, eta)     # Bob's LONG-LIVED key
    votes, Cs, L, tbl, singles = {}, [], None, None, []
    for b in range(bases):
        C0 = uniform_C(S, n, rng)
        Cs.append(C0)
        one = {}
        for k in (0, n // 2):
            g, C1, L, tbl = differential_recover(S, s_B, n, C0, d, k)
            one.update(g)
            Cs.append(C1)
        for i, v in one.items():
            votes.setdefault(i, []).append(v)
        singles.append(sum(1 for i in range(n) if one.get(i) == s_B[i]))
    got = {i: max(set(vs), key=vs.count) for i, vs in votes.items()}
    return got, s_B, Cs, L, tbl, singles


# Three independent bases: one is enough to READ every coefficient, three make
# the gate's verdict exact to 1e-6 (see boundary_rate and SS3).
BASES = 3


def _binom_tail(n, p, k):
    """P(X >= k) for X ~ Binomial(n, p), summed exactly from the top terms."""
    return sum(math.comb(n, j) * p ** j * (1 - p) ** (n - j)
               for j in range(k, min(n, k + 40) + 1))


def boundary_band(S, d=None):
    """|8*lift(d) - 3q|: how far 8*lift(d) misses the exact eighth 3q.

    q is odd, so 3q/8 is not an integer and no delta can make the bucket shift
    exact.  A reading is wrong only when (8*K_0[i] + q/4) mod q lands in that
    band -- the one place where floor((8(K_0+L v) + q/4)/q) is not
    floor((8 K_0 + q/4)/q) + 3v.
    """
    q, p = S.RNLQ, S.RNLP
    d = (3 * p // 8) if d is None else d
    return abs(8 * ((d * q + p // 2) // p) - 3 * q)


def boundary_rate(S, d=None):
    """P(one reading is wrong), and P(a majority of three is wrong).

    MODEL: K_0[i] = (s_B * lift(C0))[i] for a uniform C0 is taken uniform over
    Z_q, which SS6 measures rather than assumes.  A reading is wrong when the
    band is hit AND the coefficient is non-zero (s = 0 shifts nothing, so it
    cannot be misread), and s is CBD(1), so P(s != 0) = 1/2.  Across
    INDEPENDENT bases the band events are independent, so a majority of three
    is wrong at 3p^2(1-p) + p^3.
    """
    p1 = 0.5 * boundary_band(S, d) / S.RNLQ
    return p1, 3 * p1 * p1 * (1 - p1) + p1 ** 3


def unrelated_pairs(S, n, seed):
    """§5 CONTROL: the same differential readout over hints from two
    INDEPENDENT uniform C_A's -- no structured difference between them."""
    q, p, eta = S.RNLQ, S.RNLP, S.RNLB
    rng = random.Random(seed)
    m = S._rnl_rand_poly(n, q)
    s_B, _ = S._rnl_keygen(m, n, q, p, eta)
    tbl = diff_table(S, (3 * p // 8 * q + p // 2) // p % q)
    got = {}
    for k in (0, n // 2):
        h0 = _agree_hint(S, s_B, uniform_C(S, n, rng), n)
        h1 = _agree_hint(S, s_B, uniform_C(S, n, rng), n)
        for i in range(len(h0)):
            dv = (h1[i] - h0[i]) % 4
            if dv in tbl:
                sign = -1 if (i - k) % (2 * n) >= n else 1
                got[(i - k) % n] = (sign * tbl[dv]) % q
    return got, s_B


def run(S, widths, seed, keys):
    oks = []
    print("Deployed ring: n=%d q=%d p=%d eta=%d; hint coefficients published=%d"
          % (S.RNLN, S.RNLQ, S.RNLP, S.RNLB, S.RNLN // 2))
    print("Seed %d\n" % seed)

    ok1 = section1(S, S.RNLN)
    print("§1 accept-control: an honest HKEX-RNL exchange agrees  [%s]"
          % ("OK" if ok1 else "FAIL"))
    oks.append(ok1)

    for n in widths:
        print("\n  n = %d" % n)
        got, s_B, Cs, L, tbl, singles = attack(S, n, seed, bases=BASES)
        print("  lift gap L = %d = %.4f·q (an odd eighth); bucket-difference "
              "table %s" % (L, L / S.RNLQ, tbl))

        # §2 guards + uniformity
        guards = all(bool(S.rnl_validate_pub(C)) for C in Cs)
        cs = [octant_chisq(S, C) for C in Cs]
        m = S._rnl_rand_poly(n, S.RNLQ)
        _, C_gen = S._rnl_keygen(m, n, S.RNLQ, S.RNLP, S.RNLB)
        cs_gen = octant_chisq(S, C_gen)
        crafted = [0] * n
        for kk in random.Random(0).sample(range(1, n), max(1, n // 4)):
            crafted[kk] = 1
        crafted[0] = 3 * S.RNLP // 8
        cs_craft = octant_chisq(S, crafted)
        # 7 df, upper 1% point 18.48
        ok2 = guards and max(cs) < 18.48 and cs_craft > 100
        print("  §2 every C_A passes rnl_validate_pub: %s" % guards)
        print("     octant chi-square (7 df, 1%% point 18.48): queries %s, "
              "genuine key %.1f, CRAFTED C_A %.0f  [%s]"
              % (["%.1f" % c for c in cs], cs_gen, cs_craft,
                 "OK" if ok2 else "FAIL"))

        # §3 recovery.  The verdict follows the statistic: ONE base reads every
        # coefficient in three handshakes but is wrong at `p1` per reading (the
        # q/8-boundary event, §6), so requiring all n from one base would fail
        # about 3% of runs at these widths.  The gate therefore votes three
        # independent bases, which is wrong at 3*p1^2 per coefficient.
        hit = sum(1 for i in range(n) if got.get(i) == s_B[i])
        ok3 = hit == n
        p1, pmaj = boundary_rate(S)
        print("  §3 %d handshakes (%d bases x [1 base + 2 shifted]) recover "
              "%d/%d coefficients exactly  [%s]"
              % (3 * BASES, BASES, hit, n, "OK" if ok3 else "FAIL"))
        print("     one base alone recovers %s of %d -- three handshakes are "
              "enough per base; a reading is wrong at %.1e (q/8 boundary), a "
              "majority of %d at %.1e, so this verdict fails at %.1e per width"
              % ('/'.join(str(x) for x in singles), n, p1, BASES, pmaj,
                 pmaj * n))

        # §4 control: even-eighth delta
        g4, s4, _, L4, t4, _ = attack(S, n, seed + 1, d=S.RNLP // 2)
        hit4 = sum(1 for i in range(n) if g4.get(i) == s4[i])
        ok4 = len(t4) < 3 and hit4 < n // 2
        print("  §4 CONTROL fires: delta = p/2 (L = %.4f·q, an EVEN eighth) "
              "collapses the table to %s -- the three values of s are no longer "
              "separated, and the readout recovers %d/%d  [%s]"
              % (L4 / S.RNLQ, t4, hit4, n, "OK" if ok4 else "FAIL"))

        # §5 control: hints from two INDEPENDENT uniform C_A's
        g5, s5 = unrelated_pairs(S, n, seed + 2)
        hit5 = sum(1 for i in range(n) if g5.get(i) == s5[i])
        ok5 = hit5 < n // 2
        print("  §5 CONTROL fires: differencing hints from two INDEPENDENT "
              "uniform C_A's recovers %d/%d -- chance  [%s]"
              % (hit5, n, "OK" if ok5 else "FAIL"))

        oks += [ok2, ok3, ok4, ok5]

    # §6 boundary misreads over several keys at the deployed n
    n6 = S.RNLN
    q = S.RNLQ
    band = boundary_band(S)
    p1, _ = boundary_rate(S)
    tot = bad = 0
    for t in range(keys):
        got, s_B, _, _, _, _ = attack(S, n6, seed + 100 + t)   # ONE base
        bad += sum(1 for i in range(n6) if got.get(i) != s_B[i])
        tot += n6
    # The model, not a fresh fixed number: the count is Binomial(tot, p1) and
    # the bound is its 1e-9 upper tail, so a run that reproduces the rate passes
    # and a model that is wrong by an order of magnitude does not.
    lim = 0
    while _binom_tail(tot, p1, lim + 1) > 1e-9:
        lim += 1
    ok6 = bad <= lim
    print("\n§6 SINGLE-BASE boundary misreads at n=%d over %d keys: %d/%d "
          "readings wrong, against %.1e per reading predicted (band %d of q, "
          "expected %.2f, allowed %d at the 1e-9 tail)  [%s]"
          % (n6, keys, bad, tot, p1, band, p1 * tot, lim,
             "OK" if ok6 else "FAIL"))
    oks.append(ok6)
    print("\n§7 ENFORCEMENT -- the shipped CLIs hold no responder key (v22.0.0):")
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        res = section7(S, seed, td)
        if not res:
            print("   n/a -- no CLI found; not scored as a pass")
        for name, ok7, detail in res:
            if ok7 is None:
                print("   %-22s n/a -- %s" % (name, detail))
            else:
                print("   %-22s %s  [%s]" % (name, detail, "OK" if ok7 else "FAIL"))
                oks.append(ok7)
    return all(oks)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--quick', action='store_true',
                    help='fewer keys in \u00a76 (the recovery itself is exact, so '
                         'the widths and every control run either way)')
    ap.add_argument('--seed', type=int, default=456)
    ap.add_argument('--keys', type=int, default=3)
    a = ap.parse_args()
    S = _load_suite()
    ok = run(S, [256, S.RNLN], a.seed, 1 if a.quick else a.keys)
    print("\n*** OK: the uniform-C_A recovery reproduces and the CLIs hold no "
          "responder key ***" if ok else
          "\n*** FAILED: a finding or its enforcement stopped reproducing ***")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
