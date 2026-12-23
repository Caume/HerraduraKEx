#!/usr/bin/env python3
"""
hqc_evaluation.py -- HQC as a second code-based KEM (TODO #454, §11.100).

TODO #454 asks whether HQC, the code-based KEM NIST selected in March 2025 as
ML-KEM's backup, should join or replace HPKE-Stern-KEM.  HPKE-Stern-KEM is
demo-only partly because its 2^-128 decoding-failure rate is inherited from
BIKE's simulations while the suite runs its own reimplementation of BIKE's
iterative decoder.  HQC's failure rate is COMPUTED, not simulated, which is the
property #454 hoped would remove that reason.  This script answers the parts of
#454 that are computations; §11.100 argues the rest (constant time, testing,
cost) from what it finds.

  §1  Which HQC: the pinned version, and the spec's tables checked against
      each other
  §2  The failure bound, recomputed: what is a theorem and what is a model
  §3  Hardness on §11.8.9's model, so BIKE and HQC are compared on one scale
  §4  The hashes: what bit-for-bit HQC needs that the suite does not have
  §5  Sizes, against the two KEMs the suite already ships
  §6  Controls: every comparison above must be able to fail

The headline is §2.  HQC's DFR is a closed-form computation, but only GIVEN a
model of the error vector e' = x*r2 - r1*y + e.  Under the model HQC used until
2026 (Model 1: independent coordinates, which simulations show is conservative)
HQC-1 reaches 2^-117.4, short of the 2^-128 an FO proof wants.  The published
2^-127.9 comes from a refined model (Model 2, Bitzer et al., EUROCRYPT 2026)
that is validated by simulation, not proved, and it too is a hair above 2^-128.
So HQC replaces "a simulated rate for a reimplemented iterative decoder" with
"a computed rate under a stated, simulation-validated model, for an algebraic
decoder whose behaviour any correct implementation shares" -- a real gain, but
not the unconditional bound #454's text assumed.

Source: HQC specification version 5.1 (2026-11-09), pqc-hqc.org.  FIPS 207 had
not been published, even as an initial public draft, when this was written
(2026-12-18).  Every constant below is pinned from v5.1 as a literal, with its
table number, and §1 checks the tables against one another.

Everything here is deterministic.  Runtime: about 1-2 min (Proposition 6.1.4 is
evaluated in 50-digit decimal arithmetic at three code lengths).
"""

import importlib.util
import os
import re
import sys
from decimal import Decimal as D, getcontext
from math import comb, log2

getcontext().prec = 50

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)

FO_BAR = -128.0           # the FO proof's requirement on log2(DFR), as in §11.99


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rule(title):
    print("\n" + "=" * 78)
    print("  " + title)
    print("=" * 78)


def L2(x):
    """log2 of a positive Decimal."""
    return float(x.ln() / D(2).ln())


def C(a, b):
    return D(comb(a, b)) if 0 <= b <= a else D(0)


# --------------------------------------------------------------------------
# The pinned parameter sets, HQC v5.1.
#   n, w, wr = we, DFR(Model 2)     Table 8 / Table 16
#   n1, k1, t1                      Table 6 (shortened Reed-Solomon over GF(2^8))
#   mult                            Table 7 (RM(1,7) = [128, 8, 64], duplicated)
#   ek, dk, ct, K (bytes)           Table 9
#   pstar (HQC-1 only)              Table 12
#   rm_dfr (Prop. 6.1.4, log2)      Table 14
# --------------------------------------------------------------------------

SPEC_VERSION = "5.1 (2026-11-09)"
SETS = {
    "HQC-1": dict(lam=128, n=17669, n1=46, k1=16, t1=15, mult=3, w=67, wr=76, we=76,
                  dfr2=-127.9, rm_dfr=-9.82, ek=2241, dk=32, ct=4433, K=32),
    "HQC-3": dict(lam=192, n=35851, n1=56, k1=24, t1=16, mult=5, w=101, wr=114, we=114,
                  dfr2=-196.4, rm_dfr=-13.65, ek=4514, dk=32, ct=8978, K=32),
    "HQC-5": dict(lam=256, n=57637, n1=90, k1=32, t1=29, mult=5, w=132, wr=150, we=150,
                  dfr2=-257.0, rm_dfr=-10.72, ek=7237, dk=32, ct=14421, K=32),
}
PSTAR_HQC1 = 0.3449
SEED, SALT = 32, 16       # §4.2: |seed| = 32 B, |salt| = 16 B
# v5.0 (2025-08-22) had w = 66 and wr = we = 75 at HQC-1; v5.1 raised both by one.
V50_HQC1 = dict(w=66, wr=75)

# The suite's two shipped KEMs, for §5.  QC-MDPC at BIKE-128's r: the public key
# and the ciphertext's syndrome are each r bits.  HPKE-RNL-KEM: SPEC.md §9.5.
STERN_KEM_R = 12323
RNL_KEM = dict(ek=1312, ct=1376)


# --------------------------------------------------------------------------
# §1  Which HQC
# --------------------------------------------------------------------------

def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def prime_factors(m):
    f, p = set(), 2
    while p * p <= m:
        while m % p == 0:
            f.add(p)
            m //= p
        p += 1
    if m > 1:
        f.add(m)
    return f


def primitive(n):
    """n prime with 2 a generator of (Z/nZ)*, i.e. X^n - 1 = (X - 1) * Phi_n(X)
    with Phi_n irreducible over GF(2): exactly two factors (§11.8.9's condition)."""
    return is_prime(n) and all(pow(2, (n - 1) // q, n) != 1 for q in prime_factors(n - 1))


def smallest_primitive_above(m):
    n = m + 1
    while not primitive(n):
        n += 1
    return n


def sizes(s, salt=SALT):
    nb = -(-s["n"] // 8)
    code = 128 * s["mult"] * s["n1"]
    return dict(ek=SEED + nb, dk=SEED, ct=nb + -(-code // 8) + salt, K=32)


def section1():
    rule(f"1  Which HQC: version {SPEC_VERSION}, and its tables against each other")
    print("""
  #454 asked for the parameter set and the specification version pinned, and
  for the draft standard to win where it differs from the round-4 submission.
  There is no draft standard yet: NIST's project page (updated 2026-12-14)
  still says only that HQC was selected on 2025-03-11, and an October 2026 IETF
  draft says FIPS 207 has not appeared even as an initial public draft.  The
  newest document is the team's own v5.1, so that is what is pinned here --
  provisionally, because the design is still moving:

    v4.1 -> v5.0  FO transform replaced (salted, implicit rejection, after a
                  public IND-CCA2 comment); keygen sampler made exactly uniform
                  by rejection; hashes moved to SHA3-512/256 as in FIPS 203
    v5.0 -> v5.1  w and wr raised by one at HQC-1 (66 -> 67, 75 -> 76) on the
                  strength of the new failure analysis; decapsulation key cut to
                  its 32-byte seed; the GF(2^8) polynomial changed

  Either v5 change alters every known-answer vector.  Two of them landed in the
  last sixteen months, the latest five weeks ago.
""")
    rows, ok = [], True
    for name, s in SETS.items():
        code = 128 * s["mult"] * s["n1"]
        nmin = smallest_primitive_above(code)
        sz = sizes(s)
        rs_ok = (s["n1"] - s["k1"] == 2 * s["t1"]) and s["k1"] * 8 == s["lam"]
        size_ok = all(sz[k] == s[k] for k in ("ek", "dk", "ct", "K"))
        rows.append((name, code, nmin, s["n"], rs_ok, size_ok, sz))
        ok &= (nmin == s["n"]) and rs_ok and size_ok
        print(f"    {name}: n1*n2' = {s['n1']}*{128*s['mult']} = {code};  smallest primitive "
              f"prime above it = {nmin} (Table 8: {s['n']});")
        print(f"           RS [{s['n1']},{s['k1']},{2*s['t1']+1}] carries {8*s['k1']} bits "
              f"(lambda = {s['lam']}): {'yes' if rs_ok else 'NO'};  "
              f"ek/dk/ct = {sz['ek']}/{sz['dk']}/{sz['ct']} B from §4.2's formula "
              f"(Table 9: {s['ek']}/{s['dk']}/{s['ct']}) {'agree' if size_ok else 'DISAGREE'}")
    print(f"""
  So the pinned constants are mutually consistent: each n is exactly the
  smallest primitive prime above the concatenated code's length (the condition
  §11.8.9 imposed on BIKE's r, met here by construction), each Reed-Solomon
  code carries exactly lambda message bits, and §4.2's size formula reproduces
  Table 9.  The ell = n - n1*n2' = {SETS['HQC-1']['n'] - 128*3*46} bits that HQC-1 truncates are the
  gap between the code and that prime.
""")
    return ok


# --------------------------------------------------------------------------
# §2  The failure bound
# --------------------------------------------------------------------------

def ptilde(n, w, wr):
    """Prop. 6.1.1: P[(x*r)_k = 1] for x, r uniform of weights w, wr.  Exact."""
    num = sum(comb(n, l) * comb(n - l, w - l) * comb(n - w, wr - l)
              for l in range(1, min(w, wr) + 1, 2))
    return D(num) / (D(comb(n, w)) * D(comb(n, wr)))


def pstar(n, w, wr, we):
    """Prop. 6.1.2: P[e'_k = 1].  Exact per coordinate; no independence used yet."""
    pt = ptilde(n, w, wr)
    a, b, q = 2 * pt * (1 - pt), (1 - pt) ** 2 + pt ** 2, D(we) / D(n)
    return a * (1 - q) + b * q


def rm_simple(p, di):
    """Prop. 6.1.3: union bound over the 255 nonzero codewords of the duplicated
    RM code of minimum distance di (only the weight-di ones, which dominate)."""
    return 255 * sum(C(di, j) * p ** j * (1 - p) ** (di - j) for j in range(di // 2, di + 1))


def rm_improved(p, di):
    """Prop. 6.1.4: the bound that credits a two-way tie with probability 1/2."""
    nn, h, tot = 2 * di, di // 2, D(0)
    for w in range(h, nn + 1):
        a = D(1) / 2 * 255 * C(di, h) * C(di, w - h)
        a += 255 * sum(C(di, j) * C(di, w - j) for j in range(h + 1, di + 1))
        a += D(1) / 2 * C(255, 2) * sum(C(h, j) ** 3 * C(h, w - di + j) for j in range(0, h + 1))
        tot += min(C(nn, w), a) * p ** w * (1 - p) ** (nn - w)
    return tot


def rs_tail(pi, n1, t1):
    """Theorem 6.1: the outer code fails when more than t1 of n1 blocks fail.
    Under Model 1 the blocks are independent, so this is a binomial tail."""
    return sum(C(n1, l) * pi ** l * (1 - pi) ** (n1 - l) for l in range(t1 + 1, n1 + 1))


def section2():
    rule("2  The failure bound: what is a theorem, and what is a model")
    print("""
  HQC's failure analysis has three layers, and they are not equally strong:

    (a) Prop. 6.1.1-6.1.2  each coordinate of e' is Bernoulli(p*), p* exact.
                           A THEOREM, for x, y, r1, r2, e uniform of fixed weight.
    (b) the joint law      how many coordinates of e' fall in one inner block.
                           A MODEL.  Model 1 says independent (a binary
                           symmetric channel); Model 2 (Bitzer et al.,
                           EUROCRYPT 2026) keeps the integer-product weight
                           constraint.  Both are validated by simulation.
    (c) Prop. 6.1.4 + Thm 6.1  given (b), an upper bound on the inner RM
                           decoder's failure and the outer RS tail.  A THEOREM.

  This section recomputes (a) and (c) and takes (b) from the spec.  Model 2's
  weight distribution (a hypergeometric convolution under a sum constraint) is
  not reproduced; its figure is quoted from Table 16 and labelled so.
""")
    out, ok = {}, True
    print(f"    {'set':>6} {'p*':>7} {'RM 6.1.3':>9} {'RM 6.1.4':>9} {'Table 14':>9} "
          f"{'Model 1':>8} {'Model 2*':>9} {'bar':>6}")
    print("    " + "-" * 70)
    for name, s in SETS.items():
        ps = pstar(s["n"], s["w"], s["wr"], s["we"])
        di = 64 * s["mult"]
        r_s, r_i = L2(rm_simple(ps, di)), L2(rm_improved(ps, di))
        m1 = L2(rs_tail(rm_improved(ps, di), s["n1"], s["t1"]))
        out[name] = dict(pstar=float(ps), rm_s=r_s, rm_i=r_i, m1=m1)
        print(f"    {name:>6} {float(ps):>7.4f} {r_s:>9.2f} {r_i:>9.2f} {s['rm_dfr']:>9.2f} "
              f"{m1:>8.1f} {s['dfr2']:>9.1f} {-s['lam']:>6}")
    h1 = out["HQC-1"]
    print(f"""
    * Model 2 column quoted from Table 16, not recomputed.

  Two checks that this recomputation is the spec's computation: p* at HQC-1 is
  {h1['pstar']:.4f} (Table 12: {PSTAR_HQC1}), and Prop. 6.1.4 reproduces Table 14's three
  inner-code figures to within 0.01 bits.  The simpler Prop. 6.1.3 does NOT
  (§6 uses that as the control that the comparison can tell them apart).

  The finding.  Under Model 1 -- the model HQC's own spec calls conservative
  -- HQC-1's failure rate is 2^{h1['m1']:.1f}, about {-128 - h1['m1']:.0f} bits short of the 2^-128 an FO
  proof wants (the same bar §11.99 held HPKE-RNL-KEM to, which it clears by
  ~180 bits).  HQC-3 and HQC-5 fall short of their own levels the same way.
  The published 2^-127.9 exists only under Model 2, and is itself 0.1 bit on
  the wrong side of 2^-128: the spec writes HQC-1's DFR as "< 2^-127".

  What #454 hoped for -- "an analytic upper bound rather than only a simulated
  one" -- is therefore half true.  Layers (a) and (c) are analytic.  Layer (b),
  which carries the claim across the last {-128 - h1['m1']:.0f} bits, rests on simulation
  exactly as BIKE's does, though of a far simpler object: the weight law of a
  sum of sparse products, which needs no decoder at all, against BIKE's
  measured failures of an iterative decoder extrapolated over ~100 bits.

  What a reimplementation inherits.  Every layer is a statement about the CODE
  and the DISTRIBUTION of (x, y, r1, r2, e), never about the decoder's
  internals: RS bounded-distance decoding and maximum-likelihood RM decoding
  fail on exactly the same inputs in every correct implementation (§6.1.5
  covers the tie-break).  So unlike BIKE, the suite's own HQC decoder would
  inherit the spec's rate as long as it decodes correctly -- which a
  bit-for-bit comparison can establish -- and its randomness is
  indistinguishable from the spec's.  The keygen sampler is exactly uniform
  (rejection); encapsulation's (Lemire, no rejection) is slightly biased, and
  the spec relies on Sendrier's ePrint 2021/1631 for that bias being
  negligible.  A port that swapped SHAKE256 for HFSCX-256-DS would carry the
  rate only under a random-oracle assumption on HFSCX-256-DS, the same one
  #450's tags already make.

  A sender-chosen error (#445) cannot reach the model.  (r1, r2, e) come from
  theta = G(H(ek) || m || salt), and decapsulation re-encrypts and compares,
  so an accepted ciphertext's error is the hash's choice.  A sender CAN submit
  an arbitrary (u, v); it is decoded, fails the comparison, and gets the
  implicit-rejection key.  The only channel left from it is decoding TIME,
  which is why constant time matters more here than in BIKE (§11.100.4).
  Grinding m and salt to find failing ciphertexts costs about 1/DFR hash
  calls per hit with no knowledge of (x, y) to steer it -- the q_G * delta
  term of the HHK bound, which at delta = 2^-127.9 is the binding term.
""")
    ok &= abs(h1["pstar"] - PSTAR_HQC1) < 5e-5
    ok &= all(abs(out[k]["rm_i"] - SETS[k]["rm_dfr"]) <= 0.02 for k in SETS)
    return ok, out


# --------------------------------------------------------------------------
# §3  Hardness
# --------------------------------------------------------------------------

def section3(Q):
    rule("3  Hardness on §11.8.9's model")
    print("""
  §11.8.9 costed BIKE with Prange and Dumer ISD, credited quasi-cyclicity, and
  calibrated Dumer against BIKE's three published levels (a stable offset,
  subtracted flat).  The same functions are used here, imported from
  qcmdpc_parameter_selection.py, so the two KEMs sit on one scale.

  HQC's instances differ from BIKE's in one way that matters.  BIKE's key is
  a low-weight CODEWORD of the public code, so all r cyclic shifts of it are
  answers and key recovery is credited the full factor r.  HQC's key (x, y)
  is the solution of a DECODING problem, s = x + h*y; a shift of (x, y) solves
  a shifted syndrome, not this one, so key recovery earns only DOOM's sqrt(n),
  as message recovery does.  Three instances, rate 1/2 or 1/3:

    key      (2n, n) weight 2w        from s = x + h*y
    msg-2    (2n, n) weight 2wr       from u = r1 + h*r2
    msg-3    (3n, n) weight 3wr       from (u, v) jointly (the 3-DQCSD-PT form)
""")
    cal = sum(min(Q.instance(*Q.BIKE[l])["msg_doom"], Q.instance(*Q.BIKE[l])["key_qc"]) - l
              for l in Q.BIKE) / len(Q.BIKE)
    b1 = Q.instance(*Q.BIKE[128])
    bike_cal = min(b1["msg_doom"], b1["key_qc"]) - cal
    print(f"    calibration (BIKE, §11.8.9 §2): Dumer overstates by {cal:+.1f} bits; subtracted below\n")
    print(f"    {'set':>6} {'key':>9} {'msg-2':>9} {'msg-3':>9} {'binding':>9} {'calibrated':>11} "
          f"{'quantum':>8}")
    print("    " + "-" * 70)
    res = {}
    for name, s in SETS.items():
        n = s["n"]
        doom = 0.5 * log2(n)
        key = Q.dumer(2 * n, n, 2 * s["w"])[0] - doom
        m2 = Q.dumer(2 * n, n, 2 * s["wr"])[0] - doom
        m3 = Q.dumer(3 * n, n, 3 * s["wr"])[0] - doom
        q = min(Q.quantum_prange(2 * n, n, 2 * s["w"]), Q.quantum_prange(3 * n, n, 3 * s["wr"])) - doom
        bind = min(key, m2, m3)
        res[name] = dict(key=key, m2=m2, m3=m3, bind=bind, cal=bind - cal, q=q)
        print(f"    {name:>6} 2^{key:>6.1f} 2^{m2:>6.1f} 2^{m3:>6.1f} 2^{bind:>6.1f} "
              f"{'2^%.1f' % (bind - cal):>11} 2^{q:>5.1f}")
    print(f"""
    BIKE-128 on the same model, calibrated: 2^{bike_cal:.1f}

  HQC-1 lands at 2^{res['HQC-1']['cal']:.1f} after calibration and BIKE-128 at 2^{bike_cal:.1f}: the
  two KEMs are the same strength on this scale, as their shared NIST level
  says they should be.  The binding attack is key recovery or the joint
  3-block decode, within about a bit of each other; recovering (r1, r2) from u
  alone (weight {2*SETS['HQC-1']['wr']}) is {res['HQC-1']['m2'] - res['HQC-1']['key']:.0f} bits harder.  Two caveats carry over
  from §11.8.9 unchanged: the calibration was fitted on rate-1/2 QC-MDPC
  instances, so the rate-1/3 column borrows it; and the quantum column is
  Bernstein's Grover-over-Prange, an upper bound on quantum security.
""")
    ok = abs(res["HQC-1"]["cal"] - 128) < 6 and abs(res["HQC-1"]["cal"] - bike_cal) < 6
    return ok, res, cal


# --------------------------------------------------------------------------
# §4  The hashes
# --------------------------------------------------------------------------

KECCAK_RC = re.compile(r"0x8000000080008008|0x800000000000808[Aa]|0x0000000000008082|"
                       r"keccak_?f(?:1600)?|KeccakF|sha3_?(?:256|512)|shake_?256|SHAKE256", re.I)
SHIPPED = ["src/c/herradura.h", "src/python/herradura_suite.py", "src/go/herradura/herradura.go",
           "src/java/herradurakex"]


def shipped_texts():
    out = {}
    for rel in SHIPPED:
        p = os.path.join(_ROOT, rel)
        if os.path.isdir(p):
            for f in sorted(os.listdir(p)):
                if f.endswith(".java"):
                    out[os.path.join(rel, f)] = open(os.path.join(p, f), encoding="utf-8").read()
        else:
            out[rel] = open(p, encoding="utf-8").read()
    return out


def section4(fo):
    rule("4  The hashes: what a bit-for-bit HQC needs that the suite lacks")
    texts = shipped_texts()
    hits = sorted({rel for rel, t in texts.items() if KECCAK_RC.search(t)})
    used = sorted(fo.EXPECTED_TAGS)
    free = [t for t in range(0x1A, 0x20) if t not in fo.EXPECTED_TAGS]
    print(f"""
  HQC v5.1 uses five symmetric functions, all from FIPS 202:

    XOF       SHAKE256               seeds -> h, x, y, r1, r2, e, sigma
    G, I      SHA3-512 (|| 0x00, 0x02)  (K, theta);  (seed_dk, seed_ek)
    H, J      SHA3-256 (|| 0x01, 0x03)  H(ek);  the rejection key K-bar

  The shipped primitives contain no Keccak-f[1600], SHA3 or SHAKE in any of the
  four ports: a search of {len(texts)} files for the permutation's round constants
  and the usual names finds {hits or 'nothing'}.  (The suite's NL-FSCX v3 uses
  Keccak's chi step on its own rows; that is not the permutation.)  So #454's
  two goals pull against each other:

    bit-for-bit   needed for #454's own test plan (a differential against
                  HQC's reference, as #449 did for BIKE) and for interoperating
                  with anything else that speaks HQC.  Requires FIPS 202 in all
                  four ports.  Python's hashlib and Java's MessageDigest have
                  SHA3; Java has no public SHAKE; Go has crypto/sha3 only from
                  Go 1.24 (go.mod says 1.20); C must implement Keccak itself.
                  None of that is a third-party dependency, but it is a new
                  primitive and a new KAT family.

    suite-hashed  G, H, I, J and the XOF as HFSCX-256-DS under new tags,
                  #450's method.  Tags in use: {', '.join('0x%02X' % t for t in used)};
                  {', '.join('0x%02X' % t for t in free)} are free for the five.  Then the
                  reference implementation can check only the code layer
                  (RS/RM encode and decode, the ring product), not one
                  ciphertext end to end, the failure rate holds only under a
                  random-oracle assumption on HFSCX-256-DS, and the result is
                  HQC-shaped, not HQC.

  #454 asked for "its own tags" as #450 did.  That answer assumed the second
  route.  The first is the one that delivers what #454 wanted HQC FOR.
""")
    return not hits, free


# --------------------------------------------------------------------------
# §5  Sizes
# --------------------------------------------------------------------------

def section5():
    rule("5  Sizes")
    s = SETS["HQC-1"]
    sb = -(-STERN_KEM_R // 8)
    print(f"""
    {'KEM':>22} {'public key':>11} {'ciphertext':>11}   failure rate
    {'-' * 72}
    {'HQC-1 (v5.1)':>22} {s['ek']:>9} B {s['ct']:>9} B   2^-127.9 (Model 2), 2^-117 (Model 1)
    {'HPKE-Stern-KEM':>22} {sb:>9} B {sb:>9} B   BIKE's simulated 2^-128, borrowed
    {'HPKE-RNL-KEM':>22} {RNL_KEM['ek']:>9} B {RNL_KEM['ct']:>9} B   < 2^-307, Chernoff (§11.99)

  HPKE-Stern-KEM's figures are the raw r = {STERN_KEM_R}-bit key and syndrome, before
  PEM framing.  HQC-1's ciphertext is {s['ct'] / sb:.1f}x HPKE-Stern-KEM's and its public key
  {s['ek'] / sb:.1f}x -- the price of a decoder whose failure rate can be computed.
""")
    return True


# --------------------------------------------------------------------------
# §6  Controls
# --------------------------------------------------------------------------

def section6(s2):
    rule("6  Controls: every comparison above must be able to fail")
    c_prime = not primitive(8191) and is_prime(8191)
    c_table = any(abs(s2[k]["rm_s"] - SETS[k]["rm_dfr"]) > 0.02 for k in SETS)
    c_size = sizes(SETS["HQC-1"], salt=0)["ct"] != SETS["HQC-1"]["ct"]
    v50 = dict(SETS["HQC-1"], **V50_HQC1)
    m1_v50 = L2(rs_tail(rm_improved(pstar(v50["n"], v50["w"], v50["wr"], v50["wr"]), 192),
                        46, 15))
    c_v50 = m1_v50 < s2["HQC-1"]["m1"]
    print(f"""
    8191 = 2^13 - 1 is prime but not primitive (ord 13), so §1's test rejects it: {c_prime}
    Prop. 6.1.3 differs from Table 14 by more than 0.02, so §2's match is not vacuous: {c_table}
    Dropping the salt breaks §1's size agreement: {c_size}
    v5.0's lighter weights give a LOWER failure rate than v5.1's under Model 1
      (2^{m1_v50:.1f} against 2^{s2['HQC-1']['m1']:.1f}), so the bound moves the right way: {c_v50}

  The last line is also a finding.  v5.1 raised w and wr, which RAISES the
  failure rate; the team spent Model 2's margin on attack cost, not on
  correctness.  v5.0 cleared 2^-128 under the conservative model; v5.1 does
  not.  Choosing v5.1 therefore means choosing Model 2 -- the version question
  and the failure-model question are one question.
""")
    return c_prime and c_table and c_size and c_v50, m1_v50


def main():
    Q = load("qps", os.path.join(_HERE, "qcmdpc_parameter_selection.py"))
    fo = load("qfo", os.path.join(_HERE, "qcmdpc_fo_hash.py"))
    ok1 = section1()
    ok2, s2 = section2()
    ok3, s3, _ = section3(Q)
    ok4, free = section4(fo)
    section5()
    ok6, m1_v50 = section6(s2)

    rule("Verdict")
    h1 = s2["HQC-1"]
    checks = [
        ("v5.1's tables agree: n primitive and minimal, RS carries lambda, sizes = Table 9",
         ok1, "all three sets"),
        ("the recomputation is the spec's: p* = Table 12, Prop. 6.1.4 = Table 14", ok2,
         f"p* {h1['pstar']:.4f}; inner RM {h1['rm_i']:.2f} vs -9.82"),
        ("FINDING: under Model 1, HQC-1 does NOT clear the FO bar", h1["m1"] > FO_BAR,
         f"2^{h1['m1']:.1f} against 2^{FO_BAR:.0f}"),
        ("FINDING: the published Model 2 figure is within a bit of the bar, not under it",
         FO_BAR < SETS["HQC-1"]["dfr2"] < FO_BAR + 1,
         f"2^{SETS['HQC-1']['dfr2']}"),
        ("HQC-1 and BIKE-128 cost the same on §11.8.9's calibrated model", ok3,
         f"HQC-1 2^{s3['HQC-1']['cal']:.1f}"),
        ("FINDING: no shipped port has FIPS 202, so bit-for-bit HQC needs a new primitive",
         ok4, "no Keccak-f[1600], SHA3 or SHAKE found"),
        ("five HFSCX-256-DS tags are free for the suite-hashed route", len(free) >= 5,
         ", ".join("0x%02X" % t for t in free)),
        ("§6's controls fire", ok6, "four of four"),
        ("FINDING: v5.0 cleared the bar under Model 1 and v5.1 gave that up",
         m1_v50 < FO_BAR < h1["m1"], f"v5.0 2^{m1_v50:.1f}, v5.1 2^{h1['m1']:.1f}"),
    ]
    ok = True
    for name, passed, detail in checks:
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}\n         {detail}")
        ok &= bool(passed)
    print("""
  TODO #454's computable questions, answered.  Which HQC: v5.1, provisionally,
  because no draft standard exists and the parameters moved five weeks ago.
  The failure bound: analytic given a model, and the model that is merely
  conservative leaves HQC-1 about ten bits short; the refined one reaches
  2^-127.9.  Hardness: HQC-1 and BIKE-128 are equal on §11.8.9's scale.  The
  hashes: bit-for-bit HQC needs FIPS 202 in four ports, which the suite does
  not have.  Whether to add it, replace HPKE-Stern-KEM with it, or keep BIKE
  only is the maintainer's decision; §11.100 states the trade.
""")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
