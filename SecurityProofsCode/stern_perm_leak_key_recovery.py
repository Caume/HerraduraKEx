#!/usr/bin/env python3
"""TODO #495: what one leaked Fisher-Yates permutation costs a Stern signer.

ePrint 2026/2658 reports a practical single-trace power-analysis recovery of a
software Fisher-Yates shuffle (on its own target, an ML-DSA shuffler).  Every
Stern-F round draws its permutation sigma with a Fisher-Yates shuffle
(`_stern_gen_perm`; the long form and HPKS-Ring go through the same generator).
Whether OUR shuffle leaks the same way cannot be measured here: there is no
power setup, so the leak is cited as the paper's reported result.  The
CONSEQUENCE is ours to prove, and this script proves it with the SHIPPED
signers:

  A round with challenge b = 0 publishes sigma(r) and sigma(y), y = e XOR r.
  An attacker who also learns that round's sigma inverts both and gets
  e = r XOR y, the private key.  One leaked permutation in one b = 0 round is a
  key recovery; which rounds have b = 0 is public, in the signature.

SECTIONS (each a verdict; what did not run is reported n/a):

  §1  HPKS-Stern-F, short form, at n = 64 and n = 256, 219 rounds.
  §2  the long form, at n = 512 (and N = 2304 without --quick).
  §3  HPKS-Ring, k = 3 members, at n = 64 and n = 256: the same inversion of
      the round's (tau, pi_1..pi_k) gives the signer's key AND which member
      signed, so it also ends the ring's anonymity.

  In each: the shipped signer runs with its Fisher-Yates generator wrapped to
  RECORD the permutations it outputs (the leak model: the shuffle's output, as
  2026/2658 recovers it), and nothing else.  Then, from the signature, the
  public key and ONE recorded permutation of ONE b = 0 round:
    - accept-control: the signature verifies, so recording changed nothing;
    - the recovered vector equals the private key and has its syndrome;
    - forgery: the recovered key signs a NEW message that verifies;
    - control (must fire): the same inversion with another round's
      permutation gives a weight-t vector whose syndrome is NOT the public key,
      and the key check rejects it.  So the check is not vacuous, and the
      weight alone proves nothing.

C, Go and Java run the same generator bit for bit (KAT/operation_replay.json
pins Stern rounds in all four); they are not run here.

Exit status: non-zero if any section fails.  --quick: skip N = 2304.

Usage: python3 SecurityProofsCode/stern_perm_leak_key_recovery.py [--quick]
"""
import argparse
import importlib.util
import os
import sys
import warnings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUNDS = 219            # the CLIs' production round count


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


class PermTap:
    """Wrap the suite's Fisher-Yates generator; record every permutation it
    returns, in call order.  The returned list is a copy, so the signer is
    unaffected."""

    def __init__(self, hs):
        self.hs, self.perms = hs, []

    def __enter__(self):
        self.orig = self.hs._stern_gen_perm

        def tap(pi_seed, N):
            p = self.orig(pi_seed, N)
            self.perms.append(list(p))
            return p
        self.hs._stern_gen_perm = tap
        return self

    def __exit__(self, *a):
        self.hs._stern_gen_perm = self.orig


def invert(perm, v, N):
    """v = sigma(x), with x[i] -> position perm[i]; return x."""
    x = 0
    for i in range(N):
        if (v >> perm[i]) & 1:
            x |= 1 << i
    return x


def wt(x):
    return bin(x).count("1")


def other_b0(chs, i):
    return next(k for k, b in enumerate(chs) if b == 0 and k != i)


# ---------------------------------------------------------------------------

def short_form(hs, rep, n):
    t = max(2, n // 16)
    seed, e, syn = hs.stern_f_keygen(n)
    H = hs._stern_build_H(seed.uint, n, n // 2)
    msg = hs.BitArray(n, int.from_bytes(os.urandom(n // 8), "big"))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with PermTap(hs) as tap:
            sig = hs.hpks_stern_f_sign(msg, e, seed, syn, n, rounds=ROUNDS)
    commits, chs, resps, _grind = sig
    rep.check(len(tap.perms) == ROUNDS and hs.hpks_stern_f_verify(msg, sig, seed, syn, n),
              "n=%d accept-control: the signature verifies; %d permutations recorded" % (n, len(tap.perms)))
    i = chs.index(0)
    sr, sy = resps[i]
    rec = invert(tap.perms[i], sr, n) ^ invert(tap.perms[i], sy, n)
    rep.check(rec == e and hs._stern_syndrome_H(H, rec) == syn,
              "n=%d: round %d's permutation gives e (weight %d, syndrome matches)" % (n, i, wt(rec)))
    msg2 = hs.BitArray(n, msg.uint ^ 1)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        forged = hs.hpks_stern_f_sign(msg2, rec, seed, syn, n, rounds=ROUNDS)
    rep.check(hs.hpks_stern_f_verify(msg2, forged, seed, syn, n),
              "n=%d forgery: the recovered key signs a new message that verifies" % n)
    k = other_b0(chs, i)
    bad = invert(tap.perms[k], sr, n) ^ invert(tap.perms[k], sy, n)
    rep.check(wt(bad) == t and bad != e and hs._stern_syndrome_H(H, bad) != syn,
              "n=%d control fires: round %d's permutation gives weight %d but the wrong syndrome" % (n, k, wt(bad)))


def long_form(hs, rep, n):
    t = n // 16
    seed, e, syn = hs.stern_l_keygen(n)
    H = hs._sternl_build_H(seed, n)
    msg = hs.BitArray(256, int.from_bytes(os.urandom(32), "big"))
    with PermTap(hs) as tap:
        sig = hs.hpks_stern_l_sign(msg, e, seed, n, rounds=ROUNDS)
    commits, chs, resps, _grind = sig
    rep.check(len(tap.perms) == ROUNDS and hs.hpks_stern_l_verify(msg, sig, seed, syn, n),
              "N=%d accept-control: the signature verifies; %d permutations recorded" % (n, len(tap.perms)))
    i = chs.index(0)
    sr, sy = resps[i]
    rec = invert(tap.perms[i], sr, n) ^ invert(tap.perms[i], sy, n)
    rep.check(rec == e and hs._stern_syndrome_H(H, rec) == syn,
              "N=%d: round %d's permutation gives e (weight %d, syndrome matches)" % (n, i, wt(rec)))
    msg2 = hs.BitArray(256, msg.uint ^ 1)
    forged = hs.hpks_stern_l_sign(msg2, rec, seed, n, rounds=ROUNDS)
    rep.check(hs.hpks_stern_l_verify(msg2, forged, seed, syn, n),
              "N=%d forgery: the recovered key signs a new message that verifies" % n)
    k = other_b0(chs, i)
    bad = invert(tap.perms[k], sr, n) ^ invert(tap.perms[k], sy, n)
    rep.check(wt(bad) == t and bad != e and hs._stern_syndrome_H(H, bad) != syn,
              "N=%d control fires: round %d's permutation gives weight %d but the wrong syndrome" % (n, k, wt(bad)))


def ring(hs, rep, n, k=3):
    keys = [hs.stern_f_keygen(n) for _ in range(k)]
    pub = [(sd, sy) for sd, _, sy in keys]
    j = k - 1
    e = keys[j][1]
    R = hs._Ring(pub, n)
    msg = os.urandom(32)
    with PermTap(hs) as tap:
        sig = hs.hpks_stern_ring_sign(msg, e, j, pub, n, rounds=ROUNDS)
    rep.check(len(tap.perms) == ROUNDS * (k + 1) and hs.hpks_stern_ring_verify(msg, sig, pub, n, rounds=ROUNDS),
              "ring n=%d k=%d accept-control: the signature verifies; %d permutations recorded"
              % (n, k, len(tap.perms)))
    # Parse the signature as the verifier does: only public data.
    # D, then the 4-byte grinding counter (TODO #500); the challenges come
    # from the grinding seed of (D, counter).
    chs = hs._ring_challenges(hs._stern_grind_seed(sig[:32], int.from_bytes(sig[32:36], "big")), ROUNDS)
    vl, pos, opened = R.vlen(), 36, {}
    for r_i, b in enumerate(chs):
        pos += 96
        if b == 0:
            opened[r_i] = (R.vdec(sig[pos:pos + vl]), R.vdec(sig[pos + vl:pos + 2 * vl]))
            pos += 2 * vl
        else:
            pos += vl

    def recover(r_i, u, v):
        """Pi = (tau, pi_1..pi_k) is the round's k + 1 recorded permutations."""
        tau = tap.perms[r_i * (k + 1)]
        pis = tap.perms[r_i * (k + 1) + 1:(r_i + 1) * (k + 1)]
        blocks = [invert(pis[b], u[0][tau[b]] ^ v[0][tau[b]], n) for b in range(k)]
        ind = 0
        for b in range(k):
            if ((u[1] ^ v[1]) >> tau[b]) & 1:
                ind |= 1 << b
        return blocks, ind

    i = min(opened)
    blocks, ind = recover(i, *opened[i])
    pos_j = R.position[j]
    who = ind.bit_length() - 1
    rep.check(ind == 1 << pos_j and blocks[pos_j] == e and
              all(x == 0 for b, x in enumerate(blocks) if b != pos_j) and
              hs._stern_syndrome_H(R.H[who], blocks[who]) == R.syns[who],
              "ring n=%d: round %d's permutations give e AND the signer (canonical member %d)" % (n, i, who))
    signer = next(o for o, p in R.position.items() if p == who)
    msg2 = bytes([msg[0] ^ 1]) + msg[1:]
    forged = hs.hpks_stern_ring_sign(msg2, blocks[who], signer, pub, n, rounds=ROUNDS)
    rep.check(hs.hpks_stern_ring_verify(msg2, forged, pub, n, rounds=ROUNDS),
              "ring n=%d forgery: the recovered key ring-signs a new message that verifies" % n)
    o = next(r for r in sorted(opened) if r != i)
    u, v = opened[i]
    # The control: round i's opening under round o's permutations.
    tau = tap.perms[o * (k + 1)]
    pis = tap.perms[o * (k + 1) + 1:(o + 1) * (k + 1)]
    bad_blocks = [invert(pis[b], u[0][tau[b]] ^ v[0][tau[b]], n) for b in range(k)]
    bad_ind = sum(1 << b for b in range(k) if ((u[1] ^ v[1]) >> tau[b]) & 1)
    bw = bad_ind.bit_length() - 1
    ok = (bad_ind != 0 and bad_ind & (bad_ind - 1) == 0 and
          hs._stern_syndrome_H(R.H[bw], bad_blocks[bw]) != R.syns[bw])
    rep.check(ok, "ring n=%d control fires: round %d's permutations give a well-formed vector "
                  "with the wrong syndrome" % (n, o))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    hs = load_suite()
    rep = Report()
    print("§1 HPKS-Stern-F, short form")
    for n in (64, 256):
        short_form(hs, rep, n)
    print("§2 long form")
    for n in ((512,) if a.quick else (512, 2304)):
        long_form(hs, rep, n)
    if a.quick:
        print("  [n/a] N=2304 skipped under --quick")
    print("§3 HPKS-Ring")
    for n in (64, 256):
        ring(hs, rep, n)
    if rep.fails:
        print("*** FAILED: %d of %d checks ***" % (len(rep.fails), rep.passes + len(rep.fails)))
        return 1
    print("*** OK: %d checks: one leaked permutation of one b = 0 round gives the "
          "Stern private key ***" % rep.passes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
