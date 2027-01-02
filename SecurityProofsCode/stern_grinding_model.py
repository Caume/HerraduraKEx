#!/usr/bin/env python3
"""TODO #496 / #500: does grinding the Fiat-Shamir challenge add w bits against a forger?

ePrint 2026/1625 proposes "grinding": the signer searches a counter until w
bits of a hash are zero, and the challenges are derived from that hash.  A
forger then pays 2^w hash evaluations for every challenge vector it gets to
try, so R = ceil((128 - w) / log2(3/2)) rounds keep 128 bits: 192 instead of
219 at w = 16.  That is the paper's argument; this script tests it before
anything relies on it, with the SHIPPED Stern-F signer and verifier where the
sizes allow and a random-oracle model where they do not.  TODO #496 ran §1-§2
against a prototype spliced into the signer; since v26.0.0 (TODO #500) the
suite grinds w = _STERN_GRIND_BITS = 8 bits itself (SPEC.md §11), so §1-§2
now test the SHIPPED construction.

SECTIONS (each a verdict; what did not run is reported n/a):

  §1  A real forger.  A cheating prover with NO private key (a random weight-t
      vector in place of e) prepares each round to answer two of the three
      challenges, grinds each commitment set as the shipped signer does, and
      re-rolls one round until the challenges avoid every unanswerable one.
      The SHIPPED hpks_stern_f_verify accepts its signature at R = 6 (n = 64);
      it rejects the same signature on another message (control).  So the
      cheat in §2-§3 is a real forgery, not a model.

  §2  The shipped grinding, at n = 64:
        work(S, g) = HFSCX-256-DS(0x35, 0x00 || S || g_be32), top w bits zero
        seed(S, g) = HFSCX-256-DS(0x35, 0x01 || S || g_be32), the chain's start
      Checks at the shipped w = 8: an honest signature verifies
      (accept-control); the same signature with a counter that misses the w
      zero bits is refused, and so is one with a DIFFERENT counter that passes
      the work (its seed gives other challenges).  Then the forger's cost: at
      R = 4 with the suite's w set to 4 for speed (the one knob this section
      turns), the §1 forger's mean work-hash count matches (3/2)^R * 2^w
      within its 99.9% sampling interval.

  §3  The claim, measured.  Forger cost per forgery, in hash evaluations, for
      R in {4, 6} and w in {0, 2, 4, 6}, in the random-oracle model (SHA-256
      stands in for the oracle; the argument is generic):
        - CORRECT design, challenges derived from g: cost / (3/2)^R must grow
          as 2^w (each measured ratio within its 99.9% interval of 2^w);
        - FLAWED design, the counter only proves work and the challenges come
          from the seed alone: the forger wins first and grinds once, so cost is
          (3/2)^R + 2^w, NOT the product (each within its interval of the sum).
          This control must FIRE: at R = 6,
          w = 6 the flawed cost must fall far below the correct one.
      So grinding adds w bits only if the counter feeds the challenges.

  §4  What it would cost and save (printed, no verdict): R(w) and signature size
      for w = 0, 8, 16, 24, and the honest signer's expected 2^w extra hashes at
      the C hash rate measured on the reference host (see SecurityProofs-5.md
      §11.8.8; the rate is host-specific and not measured here).

Exit status: non-zero if any section fails.  --quick: fewer trials in §3.

Usage: python3 SecurityProofsCode/stern_grinding_model.py [--quick]
"""
import argparse
import hashlib
import importlib.util
import math
import os
import random
import sys
import warnings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
Z = 3.29            # 99.9% two-sided interval: the verdicts are fixed outcomes, and a
                    # wide interval keeps a future change of seed from reading as a finding


def load_suite():
    """The SHIPPED Python suite, not a copy (TODO #416's rule)."""
    spec = importlib.util.spec_from_file_location(
        "herradura_suite", os.path.join(ROOT, "src/python/herradura_suite.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Report:
    def __init__(self):
        self.fails, self.passes = [], 0

    def check(self, ok, what):
        print("  [%s] %s" % ("PASS" if ok else "FAIL", what), flush=True)
        if ok:
            self.passes += 1
        else:
            self.fails.append(what)
        return ok


# ---------------------------------------------------------------------------
# A cheating Stern prover (no private key), built on the shipped primitives
# ---------------------------------------------------------------------------

class Cheater:
    """Each round answers the two challenges other than `bad[i]` (1 or 2):
      bad = 1: c0 = H(pi, H*y ^ s)  -> b = 0 and b = 2 verify, b = 1 cannot;
      bad = 2: c0 = H(pi, H*r)      -> b = 0 and b = 1 verify, b = 2 cannot;
    with y = r ^ f, f a random weight-t vector that is NOT the key."""

    def __init__(self, hs, rng, seed, syn, n, rounds):
        self.hs, self.rng, self.n, self.R = hs, rng, n, rounds
        self.seed, self.syn = seed, syn
        self.t = max(2, n // 16)
        self.H = hs._stern_build_H(seed.uint, n, n // 2)
        f = 0
        for i in rng.sample(range(n), self.t):
            f |= 1 << i
        self.f = f
        self.rounds = [self.fresh_round() for _ in range(rounds)]

    def fresh_round(self):
        hs, n = self.hs, self.n
        BA = hs.BitArray
        r = self.rng.getrandbits(n)
        y = r ^ self.f
        pi_seed = BA(n, self.rng.getrandbits(n))
        perm = hs._stern_gen_perm(pi_seed, n)
        sr, sy = hs._stern_apply_perm(perm, r, n), hs._stern_apply_perm(perm, y, n)
        bad = self.rng.choice((1, 2))
        inner = (hs._stern_syndrome_H(self.H, y) ^ self.syn) if bad == 1 \
            else hs._stern_syndrome_H(self.H, r)
        c = (hs._stern_hash(n, pi_seed, BA(n, inner), ds=1),
             hs._stern_hash(n, BA(n, sr), ds=2),
             hs._stern_hash(n, BA(n, sy), ds=3))
        return dict(r=r, y=y, pi=pi_seed, sr=sr, sy=sy, bad=bad, c=c)

    def seed_of(self, msg):
        """The shipped verifier's grinding input S: _stern_hash(n, msg, commits)."""
        flat = [msg]
        for rd in self.rounds:
            flat += list(rd["c"])
        return self.hs._stern_hash(self.n, *flat)

    def grind(self, S):
        """Grind S as the shipped signer does; returns (counter, chain start,
        work hashes spent)."""
        hs, g = self.hs, 0
        while not hs._stern_grind_ok(S.bytes, g):
            g += 1
        st = hs.BitArray(self.n, int.from_bytes(hs._stern_grind_seed(S.bytes, g), "big")
                         >> (256 - self.n))
        return g, st, g + 1

    def chain(self, st):
        hs, out = self.hs, []
        for i in range(self.R):
            st = hs.nl_fscx_v1(st, hs.BitArray(self.n, i))
            out.append((st.uint & 0xFFFFFFFF) % 3)
        return out

    def wins(self, chs):
        return all(b != rd["bad"] for b, rd in zip(chs, self.rounds))

    def reroll(self):
        k = self.rng.randrange(self.R)
        self.rounds[k] = self.fresh_round()

    def signature(self, chs):
        resp = []
        for b, rd in zip(chs, self.rounds):
            if b == 0:
                resp.append((rd["sr"], rd["sy"]))
            elif b == 1:
                resp.append((rd["pi"], rd["r"]))
            else:
                resp.append((rd["pi"], rd["y"]))
        return ([rd["c"] for rd in self.rounds], chs, resp, self.g)


# ---------------------------------------------------------------------------

def det_key(hs, rng, n):
    """A Stern key drawn from a seeded rng, so every verdict below is a fixed
    outcome rather than a fresh sample (TODO #299's rule)."""
    seed = hs.BitArray(n, rng.getrandbits(n))
    e = 0
    for i in rng.sample(range(n), max(2, n // 16)):
        e |= 1 << i
    H = hs._stern_build_H(seed.uint, n, n // 2)
    return seed, e, hs._stern_syndrome_H(H, e)


def section1(hs, rep):
    print("\n§1  a forger with no private key, against the shipped verifier (n = 64, R = 6)")
    n, R = 64, 6
    rng = random.Random(4961)
    seed, e, syn = det_key(hs, rng, n)
    BA = hs.BitArray
    msg = BA(n, rng.getrandbits(n))
    ch = Cheater(hs, rng, seed, syn, n, R)
    rep.check(ch.f != e and hs._stern_syndrome_H(ch.H, ch.f) != syn,
              "the forger's weight-t vector is not a key (its syndrome differs)")
    tries = 1
    while True:
        ch.g, st, _ = ch.grind(ch.seed_of(msg))
        chs = ch.chain(st)
        if ch.wins(chs):
            break
        ch.reroll()
        tries += 1
    sig = ch.signature(chs)
    print("      forged after %d challenge vectors ((3/2)^6 = %.1f expected)" % (tries, 1.5 ** R))
    rep.check(hs.hpks_stern_f_verify(msg, sig, seed, syn, n=n),
              "the shipped hpks_stern_f_verify accepts the forgery")
    msg2 = BA(n, msg.uint ^ 1)
    rep.check(not hs.hpks_stern_f_verify(msg2, sig, seed, syn, n=n),
              "control fires: the same signature on another message is refused")


def section2(hs, rep, forgeries):
    n = 64
    print("\n§2  the shipped grinding (n = %d, w = %d shipped)" % (n, hs._STERN_GRIND_BITS))
    rng = random.Random(4962)
    seed, e, syn = det_key(hs, rng, n)
    BA = hs.BitArray
    msg = BA(n, rng.getrandbits(n))
    rep.check(hs._STERN_GRIND_BITS == 8, "the suite grinds w = 8 bits (TODO #500)")
    sig = hs.hpks_stern_f_sign(msg, e, seed, syn, n=n, rounds=4)
    ctr = sig[3]
    rep.check(hs.hpks_stern_f_verify(msg, sig, seed, syn, n=n),
              "accept-control: an honest signature verifies (counter %d)" % ctr)
    S = hs._stern_hash(n, msg, *[c for c3 in sig[0] for c in c3]).bytes
    bad = next(c for c in range(ctr + 1, ctr + 100000) if not hs._stern_grind_ok(S, c))
    rep.check(not hs.hpks_stern_f_verify(msg, sig[:3] + (bad,), seed, syn, n=n),
              "a counter without the w zero bits is refused")
    other = next(c for c in range(ctr + 1, ctr + 100000) if hs._stern_grind_ok(S, c))
    rep.check(not hs.hpks_stern_f_verify(msg, sig[:3] + (other,), seed, syn, n=n),
              "another counter that passes the work is refused: the challenges follow the counter")

    R, w = 4, 4
    saved = hs._STERN_GRIND_BITS
    hs._STERN_GRIND_BITS = w                # the one knob: a cheaper w, for speed
    try:
        counts = []
        for k in range(forgeries):
            ch = Cheater(hs, rng, seed, syn, n, R)
            hashes = 0
            while True:
                ch.g, st, spent = ch.grind(ch.seed_of(msg))
                hashes += spent
                chs = ch.chain(st)
                if ch.wins(chs):
                    break
                ch.reroll()
            counts.append(hashes)
            if k == 0:
                rep.check(hs.hpks_stern_f_verify(msg, ch.signature(chs), seed, syn, n=n),
                          "the §1 forger, made to grind, still forges (grinding is not soundness)")
    finally:
        hs._STERN_GRIND_BITS = saved
    mean = sum(counts) / len(counts)
    sd = (sum((c - mean) ** 2 for c in counts) / (len(counts) - 1)) ** 0.5
    th = 1.5 ** R * 2 ** w
    half = Z * sd / math.sqrt(len(counts))
    print("      R = %d, w = %d, %d forgeries: mean %.1f work hashes, 99.9%% CI [%.1f, %.1f];"
          " (3/2)^R*2^w = %.1f" % (R, w, len(counts), mean, mean - half, mean + half, th))
    rep.check(mean - half <= th <= mean + half,
              "the forger's measured cost matches (3/2)^R * 2^w in the shipped code path")


def ro(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def model_forgery(rng, R, w, correct):
    """Hash evaluations for one forgery in the random-oracle model.  The forger
    fixes its unanswerable challenge per round; a challenge vector wins with
    probability (2/3)^R.  Every oracle call counts one."""
    bad = [rng.randrange(3) for _ in range(R)]
    hashes = 0
    nonce = 0

    def chal(d):
        return [d[i] % 3 for i in range(R)]

    while True:
        nonce += 1
        seed = ro(b"S", rng.getrandbits(64).to_bytes(8, "big"), nonce.to_bytes(8, "big"))
        hashes += 1                         # the commitment-set hash
        if correct:
            ctr = 0
            while True:
                hashes += 1
                g = ro(b"G", seed, ctr.to_bytes(8, "big"))
                if w == 0 or int.from_bytes(g[:4], "big") >> (32 - w) == 0:
                    break
                ctr += 1
            if all(b != x for b, x in zip(chal(g[4:]), bad)):
                return hashes
        else:
            if all(b != x for b, x in zip(chal(seed), bad)):
                ctr = 0                     # won; now prove the work once
                while True:
                    hashes += 1
                    g = ro(b"G", seed, ctr.to_bytes(8, "big"))
                    if w == 0 or int.from_bytes(g[:4], "big") >> (32 - w) == 0:
                        return hashes
                    ctr += 1


def section3(rep, trials):
    print("\n§3  forger cost in the random-oracle model, %d forgeries a cell" % trials)
    print("      R  w |  correct: cost/(3/2)^R [99.9% CI]  vs 2^w+1 |  flawed: cost/(3/2)^R [99.9% CI] vs 1+2^w/(3/2)^R")
    rng = random.Random(4963)
    all_ok, flaw_ok, fired = True, True, None
    for R in (4, 6):
        base = 1.5 ** R
        for w in (0, 2, 4, 6):
            cc = [model_forgery(rng, R, w, True) for _ in range(trials)]
            cf = [model_forgery(rng, R, w, False) for _ in range(trials)]
            m = sum(cc) / trials
            sd = (sum((c - m) ** 2 for c in cc) / (trials - 1)) ** 0.5
            half = Z * sd / math.sqrt(trials)
            # the commitment-set hash adds (3/2)^R; grinding costs 2^w each
            expect = base * (2 ** w + 1)
            ok = m - half <= expect <= m + half
            all_ok &= ok
            mf = sum(cf) / trials
            sdf = (sum((c - mf) ** 2 for c in cf) / (trials - 1)) ** 0.5
            hf = Z * sdf / math.sqrt(trials)
            okf = mf - hf <= base + 2 ** w <= mf + hf
            flaw_ok &= okf
            print("     %2d %2d |  %7.2f [%7.2f, %7.2f] vs %3d  %s |  %6.2f [%6.2f, %6.2f] vs %6.2f  %s"
                  % (R, w, m / base, (m - half) / base, (m + half) / base, 2 ** w + 1,
                     "ok" if ok else "OUT", mf / base, (mf - hf) / base, (mf + hf) / base,
                     1 + 2 ** w / base, "ok" if okf else "OUT"))
            if R == 6 and w == 6:
                fired = mf < 0.25 * m
    print("      (the correct column counts one commitment hash per try as well, so it"
          " follows 2^w + 1)")
    rep.check(all_ok, "correct design: every cost is within its interval of (3/2)^R * (2^w + 1)")
    rep.check(flaw_ok, "flawed design: every cost is within its interval of (3/2)^R + 2^w, the SUM")
    rep.check(bool(fired),
              "control fires: with the counter outside the challenges, R = 6, w = 6 costs"
              " under a quarter of the correct design")


def section4():
    print("\n§4  what it costs and saves (no verdict; TODO #500 adopted w = 8)")
    C_US = 14.8          # HFSCX-256-DS per call, C, reference host (SecurityProofs-5.md §11.8.8)
    SIGN_S = 0.13        # C CLI sign at R = 219, short form, same host
    print("      w |   R  | size vs R=219 | honest signer: 2^w hashes in C")
    for w in (0, 8, 16, 24):
        R = math.ceil((128 - w) / math.log2(1.5))
        extra = (2 ** w) * C_US / 1e6
        print("     %2d | %4d |     %5.1f%%     | %10.4f s  (%.2fx a %.2f s signature)"
              % (w, R, 100 * (R / 219 - 1), extra, extra / SIGN_S, SIGN_S))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    warnings.simplefilter("ignore", RuntimeWarning)   # reduced rounds, on purpose
    hs = load_suite()
    rep = Report()
    section1(hs, rep)
    section2(hs, rep, 40 if a.quick else 120)
    section3(rep, 1500 if a.quick else 6000)
    section4()
    print("\n*** %s: %d passed, %d failed ***"
          % ("OK" if not rep.fails else "FAILED", rep.passes, len(rep.fails)))
    for f in rep.fails:
        print("  failed: " + f)
    return 1 if rep.fails else 0


if __name__ == "__main__":
    sys.exit(main())
