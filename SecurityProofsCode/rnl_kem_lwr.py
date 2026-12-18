#!/usr/bin/env python3
"""
rnl_kem_lwr.py -- a Saber-style LWR KEM on HKEX-RNL's ring (TODO #455, §11.99).

TODO #455 asks whether the ring HKEX-RNL already deploys -- n = 1024, q = 65537,
p = 4096, CBD(1) secrets, about 206 classical Core-SVP bits -- can carry a KEM in
the style of Saber, reusing that analysis instead of adding a problem family.  It
set six questions and this script answers the four that are computations.  The
other two (the hybrid, and the cost of shipping) are argued in §11.99 from what
sections 4 and 6 here measure.

  §1  The construction, and exactly which terms its decryption error is made of
  §2  The rounding error's EXACT distribution, over every residue of a prime q
  §3  The failure rate: a rigorous upper bound over a (p, T) grid, and the choice
  §4  Hardness: does the ciphertext's second LWR sample move Core-SVP?
  §5  The FO hashes: the HFSCX-256-DS tags this analysis proposed, and shipped
  §6  Sizes, against ML-KEM-1024 and against the deployed key exchange
  §7  Correctness end to end: the scheme implemented over the SHIPPED ring

The headline is section 3.  HKEX-RNL holds p at 4096 deliberately -- the suite's
own comment says lowering it "buys security bits but costs DFR (p=1024 -> ~1
failure in 1500)".  That cost is a property of PEIKERT RECONCILIATION, which
extracts two bits from a cross-rounding, and not of the ring.  One-bit encryption
against a q/4 threshold is far coarser, so the KEM clears 2^-128 at p = 1024 with
about 2^180 to spare -- the modulus the key exchange had to refuse.  Lower p is
also MORE lattice work, so the KEM lands at 241 classical bits where the key
exchange has 206, with a public key and ciphertext both SMALLER than ML-KEM-1024.

Everything here is deterministic except §7, which draws keys; §7's verdict is an
accept-control plus a control that must fire, not a measured rate.  The bound in
§3 is an upper bound by construction (Chernoff over the exact MGF), which is the
direction an FO proof needs: it may overstate the failure rate, never understate.

Runtime: about 1 min (§2 walks all 65537 residues per modulus; §4 runs the
pinned lattice estimator).  --fast cuts §7's trials.
"""

import argparse
import importlib.util
import math
import os
import re
import sys
from collections import Counter

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)

# The message length and the message-carrying coefficient count are the same
# thing here: one bit per coefficient, KEYBITS of them.
KEYBITS = 256
FO_BAR  = -128.0          # the FO proof's requirement on log2(DFR)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rule(title):
    print("\n" + "=" * 78)
    print("  " + title)
    print("=" * 78)


# --------------------------------------------------------------------------
# §2  The rounding error, exactly.
# --------------------------------------------------------------------------

def eps_dist(q, p):
    """Exact law of lift(round(y)) - y for y uniform over Z_q.

    Both maps are the SHIPPED ones: _rnl_round is (c*p + q//2)//q % p and
    _rnl_lift is (c*q + p//2)//p % q.  q is prime, so q/p is not an integer and
    the error is NOT uniform on a window -- it has a few atoms of unequal mass.
    Walking all q residues gets the law exactly rather than modelling it.
    """
    c = Counter()
    for y in range(q):
        r = (y * p + q // 2) // q % p
        l = (r * q + p // 2) // p % q
        d = (l - y) % q
        if d > q // 2:
            d -= q
        c[d] += 1
    return {k: v / q for k, v in c.items()}


def product_term_dist(eps):
    """Law of one product term eps * c, with c ~ CBD(1) on {-1, 0, +1}.

    CBD(1) puts 1/2 on 0 and 1/4 on each of +-1, so half the terms vanish.
    """
    t = Counter()
    for e, pe in eps.items():
        t[0] += pe * 0.5
        t[e] += pe * 0.25
        t[-e] += pe * 0.25
    return dict(t)


def moments(d):
    mean = sum(p * t for t, p in d.items())
    var = sum(p * t * t for t, p in d.items()) - mean * mean
    return mean, var


# --------------------------------------------------------------------------
# §3  The failure bound.
# --------------------------------------------------------------------------

def log_mgf(d, lam):
    """log E[e^{lam*T}], by log-sum-exp so a large lam*t cannot overflow."""
    xs = [(lam * t, p) for t, p in d.items() if p > 0]
    mx = max(x for x, _ in xs)
    return mx + math.log(sum(p * math.exp(x - mx) for x, p in xs))


def chernoff_log2(parts, tau):
    """Upper bound on log2 P(|S| >= tau) for S a sum of independent terms.

    `parts` is a list of (law, count).  Every law here is symmetric, so the two
    tails are equal and the union bound costs exactly one bit.  f is convex in
    lam, so a ternary search finds the optimum.
    """
    def f(lam):
        return sum(c * log_mgf(d, lam) for d, c in parts) - lam * tau

    lo, hi = 1e-12, 1.0
    for _ in range(400):
        a = lo + (hi - lo) / 3.0
        b = hi - (hi - lo) / 3.0
        if f(a) < f(b):
            hi = b
        else:
            lo = a
    return (math.log(2.0) + f((lo + hi) / 2.0)) / math.log(2.0)


def dfr_log2(q, n, p, T):
    """log2 of an upper bound on the whole-ciphertext decapsulation failure rate.

    The error on a message coefficient is

        D = (e_b * s' - e_u * s)[k] + e_T[k]

    where e_b, e_u are the key's and ciphertext's rounding errors (law from §2 at
    modulus p), s, s' are CBD(1), and e_T is the compression error on v (law from
    §2 at modulus T).  The ring product contributes 2n product terms to each
    coefficient; the negacyclic wrap only flips signs, and every law is symmetric,
    so it does not change the sum's law.  Decoding a coefficient fails when
    |D| >= q/4.  A union bound over the KEYBITS message coefficients gives the
    ciphertext rate.
    """
    per = product_term_dist(eps_dist(q, p))
    comp = eps_dist(q, T)
    coeff = chernoff_log2([(per, 2 * n), (comp, 1)], q / 4.0)
    return coeff + math.log2(KEYBITS), coeff


# --------------------------------------------------------------------------
# §5  Tags.
# --------------------------------------------------------------------------

# Every HFSCX-256-DS tag in use BEFORE the KEM shipped (v22.0.1), as
# qcmdpc_fo_hash.py's EXPECTED_TAGS recorded it (TODO #450).  0x02-0x03 are
# reserved by hfscx_256_ds's docstring with no call site; 0x10-0x11 retired with
# TODO #450's key derivation and are never reused.  The KEM took 0x16-0x19 in
# v22.1.0 (TODO #455); qcmdpc_fo_hash.py now holds those tags to it, so this
# section checks the other direction: that what shipped is what was proposed.
TAGS_IN_USE = {0x01, 0x05, 0x06, 0x12, 0x13, 0x14, 0x15,
               0x20, 0x21, 0x22, 0x23, 0x30, 0x31, 0x32, 0x33}
TAGS_RESERVED = {0x02, 0x03}
TAGS_RETIRED = {0x10, 0x11}
PROPOSED = {"G (m -> (Kbar, r))": 0x16,
            "H (public values)": 0x17,
            "K (session key)": 0x18,
            "A (the a expander)": 0x19}
SHIPPED_NAME = {"G (m -> (Kbar, r))": "_RNL_KEM_DS_G",
                "H (public values)": "_RNL_KEM_DS_H",
                "K (session key)": "_RNL_KEM_DS_K",
                "A (the a expander)": "_RNL_KEM_DS_X"}


# --------------------------------------------------------------------------
# §7  The scheme, over the shipped ring.
# --------------------------------------------------------------------------

def _round(poly, q, p):
    return [(c * p + q // 2) // q % p for c in poly]


def _lift(poly, p, q):
    return [(c * q + p // 2) // p % q for c in poly]


def _draw_uniform(rng, n, q):
    """Uniform R_q from an EXPLICIT seed, so §7's verdict is reproducible.

    The suite's _rnl_rand_poly reads /dev/urandom, which would make this gate
    sample afresh every run.  TODO #300's rule prefers a verdict that does not
    move, so the draws come from random.Random here -- the arithmetic under test
    is still the suite's own.
    """
    return [rng.randrange(q) for _ in range(n)]


def _draw_cbd1(rng, n, q):
    """CBD(1) from an explicit seed: a - b for two fair bits, as _rnl_cbd_poly."""
    return [(rng.getrandbits(1) - rng.getrandbits(1)) % q for _ in range(n)]


def scheme_roundtrip(S, n, q, p, T, msg_bits, rng):
    """One encaps/decaps over the SHIPPED ring arithmetic.  Returns the number
    of message coefficients that decoded wrongly."""
    a = _draw_uniform(rng, n, q)
    s = _draw_cbd1(rng, n, q)
    b = _round(S._rnl_poly_mul(a, s, q, n), q, p)

    s2 = _draw_cbd1(rng, n, q)
    u = _round(S._rnl_poly_mul(a, s2, q, n), q, p)
    w = S._rnl_poly_mul(_lift(b, p, q), s2, q, n)
    half = (q + 1) // 2
    enc = [(w[i] + (half if (i < len(msg_bits) and msg_bits[i]) else 0)) % q
           for i in range(n)]
    v = _round(enc[:KEYBITS], q, T)

    w2 = S._rnl_poly_mul(_lift(u, p, q), s, q, n)
    vl = _lift(v, T, q)
    bad = 0
    for i in range(KEYBITS):
        x = (vl[i] - w2[i]) % q
        if x > q // 2:
            x -= q
        bit = 0 if abs(x) < q // 4 else 1
        if bit != msg_bits[i]:
            bad += 1
    return bad


# --------------------------------------------------------------------------

def section1(q, n):
    rule("1  The construction, and where its decryption error comes from")
    print(f"""
  Saber's shape, on HKEX-RNL's ring R = Z[x]/(x^{n} + 1) mod q = {q}:

    KeyGen    s  <- CBD(1)^n                       a <- expand(seed)
              b  =  round_p(a * s)                 pk = (seed, b)   sk = s
    Encaps    s' <- CBD(1)^n   deterministically from r = G(m)
              u  =  round_p(a * s')
              v  =  round_T( lift(b) * s' + encode(m) )[0 : {KEYBITS}]
    Decaps    x  =  lift(v) - lift(u) * s          m' = decode(x)

  encode puts one message bit per coefficient at scale (q+1)/2, and decode reads
  it back by distance: the bit is 0 when the centered residue is inside q/4.

  Why that threshold is the whole story.  Write lift(b) = a*s + e_b and
  lift(u) = a*s' + e_u.  The encapsulator holds (a*s + e_b)*s' and the
  decapsulator holds (a*s' + e_u)*s.  The shared term a*s*s' cancels, leaving

      D  =  e_b * s' - e_u * s  +  e_T

  with e_T the compression error on v.  Nothing else survives: no secret-times-
  secret term, no q-dependent bias.  So the failure rate is a statement about
  three rounding errors and two CBD(1) secrets, and section 3 computes it.

  This is the same cancellation HKEX-RNL relies on.  What differs is what is
  done with D.  The key exchange RECONCILES: it publishes a 2-bit cross-rounding
  hint per coefficient and needs D to stay inside an eighth of q.  A KEM
  ENCRYPTS: it needs D inside a quarter of q, and publishes no hint at all.
  That is a factor of two in the tolerance and, as section 3 shows, the
  difference between needing p = 4096 and affording p = 1024.
""")


def section2(q, moduli):
    rule("2  The rounding error, exactly, over a prime modulus")
    print(f"""
  q = {q} is prime, so q/p is never an integer and the rounding error is not
  uniform on a window.  Walking all {q} residues gets its law exactly.
""")
    print("    %-8s %-10s %-12s %-12s %s" % ("p", "q/p", "support", "variance",
                                             "atoms (mass)"))
    out = {}
    for p in moduli:
        d = eps_dist(q, p)
        _, var = moments(d)
        lo, hi = min(d), max(d)
        atoms = len(d)
        out[p] = d
        print("    %-8d %-10.4f [%+d, %+d]%s %-12.2f %d" %
              (p, q / p, lo, hi, " " * max(1, 12 - len(f"[{lo:+d}, {hi:+d}]")),
               var, atoms))
    print(f"""
  The support is [-q/2p, +q/2p] rounded outward, as expected, and the variance
  tracks (q/p)^2/12 to within a percent.  The atoms are NOT equal-mass -- that is
  the prime modulus showing through -- which is why section 3 convolves the
  measured law rather than a uniform one.
""")
    return out


def section3(q, n, grid):
    rule("3  The failure rate, bounded -- and the modulus the KEM can afford")
    print(f"""
  D is a sum of 2n = {2 * n} independent product terms plus one compression
  error.  Section 2 has each law exactly, so Chernoff over the exact moment
  generating function gives a rigorous UPPER bound on P(|D| >= q/4) -- the
  direction an FO proof needs.  A union bound over the {KEYBITS} message
  coefficients gives the ciphertext rate.

  The bar is 2^{int(FO_BAR)}.
""")
    print("    %-7s %-6s %-16s %-16s %s" %
          ("p", "T", "log2 per-coeff", "log2 ciphertext", "clears 2^-128?"))
    results = {}
    for p, T in grid:
        tot, coeff = dfr_log2(q, n, p, T)
        results[(p, T)] = tot
        print("    %-7d %-6d %-16.1f %-16.1f %s" %
              (p, T, coeff, tot, "yes" if tot < FO_BAR else "NO"))
    print(f"""
  Reading it.  p = 512 fails at every compression level, so p = 1024 is the
  SMALLEST power of two the construction supports -- and it clears the bar by
  about {abs(results[(1024, 8)] - FO_BAR):.0f} orders of magnitude in log2, not by a whisker.  Raising p
  past 1024 buys nothing a KEM can use: the rate is already astronomically
  below the bar and the only effect is a bigger ciphertext and LESS lattice
  work (section 4).

  Against the key exchange.  The suite holds HKEX-RNL at p = 4096 with the
  comment that p = 1024 costs "~1 failure in 1500".  Both statements are true at
  once, and that is the point of this section: at p = 1024 the same ring, the
  same secrets and the same arithmetic give a reconciled key exchange a
  percent-scale failure rate and a one-bit KEM a rate below 2^-300.  The
  binding constraint was never the ring.  It was reconciliation.
""")
    return results


def section4(q, n, lat):
    rule("4  Hardness: the ciphertext's second sample, and the lower modulus")
    print("""
  TODO #455 asks whether the existing Core-SVP estimate still applies when the
  ciphertext adds a second LWR sample under a fresh secret.  The estimator is
  this repo's own (lattice-estimator needs SageMath); it is pinned to six
  published figures before use, Saber above all, since Saber is the only
  standardisation-track LWR scheme and so the only published check on the
  rounding-error translation this whole section rests on.
""")
    print("    %-24s %-8s %-12s %-12s %s" %
          ("pinned target", "beta", "classical", "published", "delta"))
    worst = 0.0
    for name, nn, qq, ss, se, pub in lat.validation_targets():
        b, _ = lat.primal_usvp(nn, qq, ss, se, nn)
        got = 0.292 * b
        worst = max(worst, abs(got - pub))
        print("    %-24s %-8d %-12.1f %-12d %+.1f" % (name, b, got, pub, got - pub))
    print(f"\n    worst deviation {worst:.1f} bits (the script's own pin is 1.5)\n")

    sd_s = math.sqrt(0.5)                       # CBD(1) standard deviation
    print("    %-8s %-10s %-8s %-12s %-12s %s" %
          ("p", "samples", "beta", "classical", "quantum", "dual"))
    rows = {}
    for p in (4096, 1024):
        se = lat.lwr_sigma(q, p)
        for label, mmax in (("m = n", n), ("m = 2n", 2 * n)):
            b, _ = lat.primal_usvp(n, q, sd_s, se, mmax)
            dd = lat.dual(n, q, sd_s, se, mmax)
            rows[(p, label)] = b
            print("    %-8d %-10s %-8d %-12.1f %-12.1f %s" %
                  (p, label, b, 0.292 * b, 0.265 * b,
                   ("%.1f" % dd[0]) if dd else "> beta_max"))
    print(f"""
  Two answers.

  (a) The second sample does not move the binding attack.  beta is identical at
  m = n and m = 2n, at both moduli, because the primal attack's optimal
  embedding already uses fewer than n samples -- handing it n more changes which
  samples it may choose, not how many it wants.  The dual attack does get
  cheaper with 2n samples, and stays far more expensive than the primal, so it
  is not binding either way.  The existing estimate therefore TRANSFERS: it does
  not have to be redone for the KEM's extra sample.

  (b) The lower modulus raises it.  For LWR the relative noise is set by p
  alone, so p = 1024 is about {0.292 * (rows[(1024, 'm = n')] - rows[(4096, 'm = n')]):.0f} classical bits MORE work than the deployed
  p = 4096, not less.  Section 3 chose p = 1024 on correctness grounds; it is
  also the more conservative choice on hardness.  The KEM therefore sits at
  about {0.292 * rows[(1024, 'm = n')]:.0f} classical / {0.265 * rows[(1024, 'm = n')]:.0f} quantum Core-SVP bits against HKEX-RNL's
  {0.292 * rows[(4096, 'm = n')]:.0f} / {0.265 * rows[(4096, 'm = n')]:.0f}.

  What this does NOT settle: both figures come from the same in-repo estimator
  on the same ring, so the KEM inherits every caveat SecurityProofs-4.md already
  records about that estimate -- including that it is not externally reviewed.
  Reusing the ring means reusing its uncertainty, which is the honest form of
  "reuses that analysis".
""")
    return rows


def section5(suite):
    rule("5  The FO hashes: tags, following TODO #450")
    taken = TAGS_IN_USE | TAGS_RESERVED | TAGS_RETIRED
    print("""
  An FO transform with implicit rejection needs three unkeyed functions the
  adversary queries on chosen inputs, plus the expander that makes encapsulation
  deterministic.  TODO #450 settled the shape for the code-based KEM; this is
  the same shape over different inputs.
""")
    print("    %-26s %-8s %-28s %s" % ("function", "tag", "free before v22.1.0?", "shipped as"))
    clashes = []
    for name, tag in sorted(PROPOSED.items(), key=lambda kv: kv[1]):
        free = tag not in taken
        got = getattr(suite, SHIPPED_NAME[name], None)
        if not free or got != tag:
            clashes.append((name, tag, got))
        print("    %-26s 0x%02x     %-28s %s" % (
            name, tag, "yes" if free else "NO -- CLASH",
            "%s = 0x%02x" % (SHIPPED_NAME[name], got) if got is not None else "MISSING"))
    print(f"""
    in use then {' '.join('0x%02x' % t for t in sorted(TAGS_IN_USE))}
    reserved    {' '.join('0x%02x' % t for t in sorted(TAGS_RESERVED))}
    retired     {' '.join('0x%02x' % t for t in sorted(TAGS_RETIRED))} (never reused)

  Why an expander is REQUIRED here, not optional.  The FO transform re-encrypts
  on decapsulation and compares, so s' must be a deterministic function of m.
  HKEX-RNL samples its secrets straight from the OS; a KEM cannot.  This is the
  one piece of machinery the KEM needs that the key exchange does not, and it is
  the reason TODO #453's seed expansion -- cancelled as an optional wire saving --
  would be mandatory here.

  It is cheaper than it looks.  The suite already ships a counter-mode
  HFSCX-256 expander producing uniform Z_q draws over THIS q, with the
  rejection rule the ring needs: _HcredTape, used by HCRED.  It is not
  domain-separated (it prefixes a literal, not a DS tag), so the KEM would need
  its own tagged variant, but the construction and its sampling argument already
  exist and are exercised.
""")
    return clashes


def section6(n, choice):
    rule("6  Sizes")
    p, T = choice
    bu, bv = int(math.log2(p)), int(math.log2(T))
    pk = 32 + n * bu // 8
    ct = n * bu // 8 + KEYBITS * bv // 8
    print(f"""
  At the chosen (p, T) = ({p}, {T}), bit-packed:

    public key    32 (seed) + {n} * {bu} bits  = {pk} B
    ciphertext    {n} * {bu} bits + {KEYBITS} * {bv} bits = {ct} B

  For comparison:

    ML-KEM-1024                       pk 1568 B    ct 1568 B
    this KEM at (p, T) = ({p}, {T})      pk {pk} B    ct {ct} B
    HKEX-RNL, deployed key exchange   initiator 6176 B    responder 2208 B

  So the KEM is smaller than ML-KEM-1024 on both, and about a quarter of the key
  exchange's initiator message.  Most of that gap is not the KEM's cleverness: it
  is that HKEX-RNL sends m_blind in full, which is what TODO #453 was about.
  Unpacked at 2 bytes a coefficient the figures become {32 + n * 2} B and
  {n * 2 + KEYBITS} B, still under the key exchange.
""")
    return pk, ct


def section7(S, q, n, choice, trials):
    rule("7  Correctness, over the shipped ring")
    p, T = choice
    import random
    rng = random.Random(455)
    print(f"""
  Section 3 bounds a rate no sample can observe, so this section does the other
  job: it shows the scheme as described in section 1 actually round-trips over
  the suite's own arithmetic, and that the test can fail.
""")
    bad = 0
    for _ in range(trials):
        msg = [rng.getrandbits(1) for _ in range(KEYBITS)]
        bad += scheme_roundtrip(S, n, q, p, T, msg, rng)
    print(f"    accept-control: {trials} encaps/decaps at (p, T) = ({p}, {T}) "
          f"-> {bad} wrong coefficients out of {trials * KEYBITS}")

    # Control: a modulus section 3 says is far too coarse must BREAK decoding.
    ctl_p, ctl_T = 16, 4
    ctl_bad = 0
    ctl_trials = max(2, trials // 4)
    for _ in range(ctl_trials):
        msg = [rng.getrandbits(1) for _ in range(KEYBITS)]
        ctl_bad += scheme_roundtrip(S, n, q, ctl_p, ctl_T, msg, rng)
    ctl_rate = ctl_bad / float(ctl_trials * KEYBITS)
    ctl_bound, _ = dfr_log2(q, n, ctl_p, ctl_T)
    print(f"    control:        {ctl_trials} at the deliberately coarse "
          f"(p, T) = ({ctl_p}, {ctl_T}) -> {ctl_bad} wrong "
          f"({ctl_rate:.3f} per coefficient); its own bound exceeds 1 "
          f"(2^{ctl_bound:+.0f}), i.e. vacuous, which is the point")
    print(f"""
  The control fires: at (p, {ctl_T}) with p = {ctl_p} the rounding error is
  comparable to the q/4 threshold and decoding degrades to noise, so a passing
  accept-control is evidence about the construction and not about a test that
  cannot fail.
""")
    return bad, ctl_bad


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fast", action="store_true", help="fewer §7 trials")
    ap.add_argument("--quick", action="store_true", help="alias for --fast")
    args = ap.parse_args()
    fast = args.fast or args.quick

    S = load("suite", os.path.join(_ROOT, "Herradura cryptographic suite.py"))
    lat = load("lat", os.path.join(_HERE, "hkex_rnl_lattice_2026.py"))

    q, n = S.RNLQ, S.RNLN
    print(__doc__.strip().split("\n")[0])
    print(f"\nring: n = {n}, q = {q}, secrets CBD({S.RNLB}); "
          f"deployed key-exchange p = {S.RNLP}, pp = {S.RNLPP}")

    section1(q, n)
    section2(q, (512, 1024, 2048, 4096))
    grid = [(p, T) for p in (512, 1024, 2048, 4096) for T in (8, 16, 32)]
    dfr = section3(q, n, grid)
    CHOICE = (1024, 8)
    rows = section4(q, n, lat)
    clashes = section5(S)
    section6(n, CHOICE)
    bad, ctl_bad = section7(S, q, n, CHOICE, 3 if fast else 12)

    rule("Verdict")
    checks = []

    chosen = dfr[CHOICE]
    checks.append(("the chosen (p, T) = (1024, 8) clears the FO bar",
                   chosen < FO_BAR, f"log2 DFR <= {chosen:.1f}, bar {FO_BAR:.0f}"))
    checks.append(("p = 512 does NOT clear it -- the bar can fire",
                   all(dfr[(512, T)] > FO_BAR for T in (8, 16, 32)),
                   "p=512: " + ", ".join(f"T={T} -> {dfr[(512, T)]:.1f}"
                                         for T in (8, 16, 32))))
    checks.append(("every p >= 1024 clears it at every T",
                   all(v < FO_BAR for (p, _), v in dfr.items() if p >= 1024),
                   "worst case among them "
                   f"{max(v for (p, _), v in dfr.items() if p >= 1024):.1f}"))
    same = (rows[(4096, "m = n")] == rows[(4096, "m = 2n")]
            and rows[(1024, "m = n")] == rows[(1024, "m = 2n")])
    checks.append(("the ciphertext's second sample does not lower beta", same,
                   f"beta {rows[(4096, 'm = n')]} at p=4096 and "
                   f"{rows[(1024, 'm = n')]} at p=1024, both sample counts"))
    checks.append(("p = 1024 is at least as hard as the deployed p = 4096",
                   rows[(1024, "m = n")] >= rows[(4096, "m = n")],
                   f"{0.292 * rows[(1024, 'm = n')]:.1f} vs "
                   f"{0.292 * rows[(4096, 'm = n')]:.1f} classical bits"))
    checks.append(("the proposed FO tags were free and are the ones the KEM shipped with",
                   not clashes, "0x16-0x19" if not clashes else str(clashes)))
    checks.append(("the scheme round-trips over the shipped ring", bad == 0,
                   f"{bad} wrong coefficients"))
    checks.append(("§7's control fires", ctl_bad > 0,
                   f"{ctl_bad} wrong coefficients at the coarse modulus"))

    ok = True
    for name, passed, detail in checks:
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}\n         {detail}")
        ok &= passed

    print(f"""
  TODO #455's four computable questions, answered: the construction's error is
  three rounding terms (§1); its failure rate at (p, T) = (1024, 8) is below
  2^{chosen:.0f} against a 2^-128 bar (§3); the extra ciphertext sample leaves
  Core-SVP where it was and the lower modulus raises it to about
  {0.292 * rows[(1024, 'm = n')]:.0f} classical bits (§4); and the FO hashes fit the suite's tag
  space with an expander it already has a working shape for (§5).  The ring
  carries a KEM.  Whether to SHIP one is the maintainer's decision, and
  §11.99 states what it would cost.
""")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
