#!/usr/bin/env python3
"""qcmdpc_chosen_error.py — TODO #445 / #447: the HPKE-Stern-KEM sender no longer
chooses its error.

THE FINDING THIS SCRIPT WAS WRITTEN FOR (TODO #445).  Until v21.0.0 HPKE-Stern-KEM
was a DETERMINISTIC Niederreiter KEM: the ciphertext was the syndrome of the error
e = (e0, e1), the session key was HFSCX-256-DS(0x10, e0 || e1 || syn), and
decapsulation checked only that the decoder succeeded and that wt(e') = t.  The
SENDER picked e, so the Fujisaki-Okamoto correctness term was the WORST case over
e, and that worst case is 1 for every key: the private key (h0, h1) gives a
codeword c = (h1, h0) of weight 2d = 142, and so does every cyclic shift x^j·c.
An e made of t = 134 of c's 142 positions has the same syndrome as its weight-8
complement, the BGF decoder converges to the light one, and decapsulation fails.

WHAT CHANGED (TODO #447).  The KEM now uses BIKE's transform: the sender draws m,
derives e = H(m), and sends (c0, c1) = (e0 + e1·h_pub, m XOR L(e)); decapsulation
accepts only if the decoder succeeds AND H(m') = e' for m' = c1 XOR L(e').  The
sender chooses m, not e.  To send a particular e it needs an m with H(m) = e, a
preimage of the random oracle H.  So the correctness term is BIKE's average over
random e again, plus the search an adversary can run over m (q_H · δ in the
standard bound), not the worst case over e.

WHAT THIS SCRIPT ESTABLISHES NOW.  That a sender-chosen e is no longer a valid
ciphertext: it decapsulates to the implicit-rejection key K(z, c), never to the
key K(m, c) the sender would derive.  That holds for #445's codeword error, which
the decoder cannot decode correctly, AND for a random decodable error, which the
decoder recovers exactly -- the case the pre-#447 weight check ACCEPTED.  The
second is the one that shows the H(m') = e' check is what rejects, and its control
re-runs the pre-#447 rule to show it would still accept.

WHAT IT DOES NOT ESTABLISH.  That H is a random oracle (SecurityProofs-5.md
§11.8.12's named conjecture), or that BIKE's average-case DFR carries over to this
reimplementation of BIKE's decoder (SecurityProofs-5.md §11.8.7; TODO #449's
qcmdpc_bike_differential.py tests the decoder against BIKE's own, not the DFR).

Sections, each gating (exit status 1 if its finding stops reproducing):
  §1  accept-control: honest encapsulations decapsulate to the sender's key.
      Without it a decapsulator that rejects everything would pass §2.
  §2  a sender-chosen e is rejected onto K(z, c):
        (a) #445's error inside a shifted private codeword (the decoder still
            returns weight 2d - t on it, so the old finding is intact underneath);
        (b) a random decodable weight-t error, which the decoder recovers
            EXACTLY.  CONTROL: the pre-#447 rule -- decoder success and
            wt(e') = t -- accepts (b) for every key, so the H(m') = e' check is
            what rejects it.
  §3  the chosen c0 is still well formed: weight exactly t, syndrome computed
      from the PUBLIC key only.  The attacker can still send it; it no longer
      buys a key.

Deterministic: every key, m and error is drawn from random.Random(--seed), and the
suite's keygen/encap take explicit seeds, so the verdict is a fixed computation.

Usage:
    python3 SecurityProofsCode/qcmdpc_chosen_error.py [--quick] [--keys N] [--seed N]
"""
import argparse
import importlib.util
import os
import random
import sys

_SUITE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..',
                           'Herradura cryptographic suite.py')


def _load_suite():
    spec = importlib.util.spec_from_file_location('herradura_suite', _SUITE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _wt(x):
    return bin(x).count('1')


def codeword_error(S, sup0, sup1, rng):
    """#445's choice: t positions of the codeword x^j·(h1, h0)."""
    r, t = S._QCMDPC_R, S._QCMDPC_T
    j = rng.randrange(r)
    cw = [(0, (p + j) % r) for p in sup1] + [(1, (p + j) % r) for p in sup0]
    pick = rng.sample(cw, t)
    return (sum(1 << p for b, p in pick if b == 0),
            {p for b, p in pick if b == 1})


def random_error(S, rng):
    """A uniformly random weight-t error -- decodable, but not H(anything known)."""
    r, t = S._QCMDPC_R, S._QCMDPC_T
    pick = rng.sample(range(2 * r), t)
    return (sum(1 << p for p in pick if p < r),
            {p - r for p in pick if p >= r})


def craft(S, h_pub, e0, sup_e1, m):
    """The ciphertext a sender holding (e, m) would send, and the key it expects."""
    r = S._QCMDPC_R
    e1 = sum(1 << p for p in sup_e1)
    c0 = e0 ^ S._qcp_mul_sparse(h_pub, sup_e1, r)
    c1 = bytes(a ^ b for a, b in zip(m, S._qcmdpc_fo_l(e0, e1)))
    return e1, c0, c1, S._qcmdpc_fo_k(m, c0, c1)


def pre447_accepts(S, c0, sup0, sup1, h0):
    """The pre-#447 rule: accept iff the decoder succeeds and wt(e') = t."""
    res = S.qcmdpc_bgf_decode(c0, h0, sup0, sup1)
    return res is not None and _wt(res[0]) + _wt(res[1]) == S._QCMDPC_T


def run(S, keys, seed):
    rng = random.Random(seed)
    r, d, t = S._QCMDPC_R, S._QCMDPC_D, S._QCMDPC_T
    mask = S._QCMDPC_MASK
    honest = cw_rej = rnd_rej = rnd_exact = ctrl_acc = well_formed = 0
    decoded = []
    for _ in range(keys):
        sup0, sup1, h0, _h1, h_pub = S.qcmdpc_keygen(rng.getrandbits(256) & mask)
        c0, c1, k_send = S.qcmdpc_encap(h_pub, rng.getrandbits(256) & mask)
        honest += S.qcmdpc_decap_bgf(c0, c1, sup0, sup1, h0) == k_send
        z = S._qcmdpc_z_seed(sup0, sup1)

        # (a) #445's codeword error.
        m = rng.getrandbits(256).to_bytes(32, 'big')
        e0, s1 = codeword_error(S, sup0, sup1, rng)
        e1, g0, g1, k_want = craft(S, h_pub, e0, s1, m)
        well_formed += (_wt(e0) + _wt(e1) == t and
                        e0 ^ S._qcp_mul(e1, h_pub, r) == g0)
        k_got = S.qcmdpc_decap_bgf(g0, g1, sup0, sup1, h0)
        cw_rej += k_got != k_want and k_got == S._qcmdpc_fo_k(z, g0, g1)
        res = S.qcmdpc_bgf_decode(g0, h0, sup0, sup1)
        decoded.append(None if res is None else _wt(res[0]) + _wt(res[1]))

        # (b) a random decodable error.
        m = rng.getrandbits(256).to_bytes(32, 'big')
        e0, s1 = random_error(S, rng)
        e1, g0, g1, k_want = craft(S, h_pub, e0, s1, m)
        k_got = S.qcmdpc_decap_bgf(g0, g1, sup0, sup1, h0)
        rnd_rej += k_got != k_want and k_got == S._qcmdpc_fo_k(z, g0, g1)
        rnd_exact += S.qcmdpc_bgf_decode(g0, h0, sup0, sup1) == (e0, e1)
        ctrl_acc += pre447_accepts(S, g0, sup0, sup1, h0)

    print("Parameters: r=%d d=%d t=%d; %d keys, seed %d" % (r, d, t, keys, seed))
    ok1 = honest == keys
    print("§1 accept-control: honest encapsulations agree %d/%d  [%s]"
          % (honest, keys, "OK" if ok1 else "FAIL"))
    ok2a = cw_rej == keys and all(w == 2 * d - t for w in decoded)
    print("§2a #445's codeword error is rejected onto K(z, c) %d/%d; decoder returns "
          "weight %s (expected %d)  [%s]"
          % (cw_rej, keys, sorted(set(decoded), key=lambda w: (w is None, w)),
             2 * d - t, "OK" if ok2a else "FAIL"))
    ok2b = rnd_rej == keys and rnd_exact == keys
    print("§2b a random decodable error is rejected onto K(z, c) %d/%d, though the "
          "decoder recovers it exactly %d/%d  [%s]"
          % (rnd_rej, keys, rnd_exact, keys, "OK" if ok2b else "FAIL"))
    ok2c = ctrl_acc == keys
    print("§2b CONTROL fires: the pre-#447 rule (decoder success, wt = t) accepts it "
          "%d/%d, so H(m') = e' is what rejects  [%s]"
          % (ctrl_acc, keys, "OK" if ok2c else "FAIL"))
    ok3 = well_formed == keys
    print("§3 the chosen c0 is well formed (weight t, public-key syndrome) %d/%d  [%s]"
          % (well_formed, keys, "OK" if ok3 else "FAIL"))
    return ok1 and ok2a and ok2b and ok2c and ok3


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--quick', action='store_true', help='5 keys instead of 20')
    ap.add_argument('--keys', type=int, default=None)
    ap.add_argument('--seed', type=int, default=445)
    a = ap.parse_args()
    keys = a.keys if a.keys is not None else (5 if a.quick else 20)
    ok = run(_load_suite(), keys, a.seed)
    print("*** OK: every finding reproduced ***" if ok else
          "*** FAILED: a finding stopped reproducing ***")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
