#!/usr/bin/env python3
"""qcmdpc_chosen_error.py — TODO #445: the HPKE-Stern-KEM sender chooses its error.

WHAT THIS SCRIPT ESTABLISHES.  HPKE-Stern-KEM is a DETERMINISTIC Niederreiter KEM:
the ciphertext is the syndrome of the error e = (e0, e1), the session key is
HFSCX-256-DS(0x10, e0 || e1 || syn), and decapsulation checks only that the
decoder succeeded and that wt(e') = t.  Nothing ties e to a hash of anything, so
the SENDER picks e -- any weight-t vector at all -- and holds the key it should
produce.  BIKE does not work that way: it draws e = H(m) for a random m carried in
the ciphertext, and its Fujisaki-Okamoto proof needs the decoding failure rate
AVERAGED over random e.  That average is the 2^-128 figure HPKE-Stern-KEM inherits
(SECURITY.md, SecurityProofs-5.md §11.8.7).  For a deterministic scheme in which
the sender picks e, the FO theorem's correctness term is the WORST case over e.

This script shows that worst case is 1, for every key.  The private key (h0, h1)
gives a codeword c = (h1, h0) of weight 2d = 142, because
h1·h0 + h0·h1 = 0, and so does every cyclic shift x^j·c.  Choose e as t = 134
of c's 142 positions: e and its complement c ^ e (weight 2d - t = 8) have the
same syndrome, the BGF decoder converges to the light one, the weight check
rejects it, and the receiver derives the implicit-rejection key while the sender
holds HFSCX-256-DS(0x10, e0 || e1 || syn).  The two sides disagree, always.

WHAT IT DOES NOT ESTABLISH.  The attacker does not know (h0, h1), so this is not
an attack: it is the reason no IND-CCA2 proof is available for the shipped
construction, independently of whether BIKE's average-case DFR carries over.
A key-blind attacker who wants failures searches for weight-t errors correlated
with the private key's distance spectrum -- the GJS reaction attack of §11.8.7,
which §11.8.7's §5 measures at a reachable substitute instance.  Implicit
rejection hides the failure from the protocol but not from a sender who knows
which key it should share and can see whether the session works.

Sections, each gating (exit status 1 if its finding stops reproducing):
  §1  accept-control: honest encapsulations decapsulate to the sender's key.
      Without it a decapsulator that disagrees on everything would pass §2.
  §2  chosen error inside a shifted private codeword: the sender's key and the
      receiver's key differ for every key, and the decoder returns weight 2d - t.
  §3  the chosen error is a well-formed ciphertext: weight exactly t, syndrome
      computed from the PUBLIC key only, so decapsulation's checks cannot see it.

Deterministic: every key and error is drawn from random.Random(--seed), and the
suite's keygen/encap take explicit seeds, so the verdict is a fixed computation.
If a change derives e from a hash (BIKE's construction), §2 stops reproducing and
this script fails on purpose: SecurityProofs-5.md §11.8.11 and SECURITY.md's row
then need rewriting, which is exactly what the failure is for.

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


def chosen_error(S, sup0, sup1, h_pub, rng):
    """A weight-t error inside the codeword x^j·(h1, h0), and its syndrome
    computed from the PUBLIC key alone, as a sender would."""
    r, t = S._QCMDPC_R, S._QCMDPC_T
    j = rng.randrange(r)
    cw = [(0, (p + j) % r) for p in sup1] + [(1, (p + j) % r) for p in sup0]
    pick = rng.sample(cw, t)
    e0 = sum(1 << p for b, p in pick if b == 0)
    sup_e1 = {p for b, p in pick if b == 1}
    e1 = sum(1 << p for p in sup_e1)
    syn = e0 ^ S._qcp_mul_sparse(h_pub, sup_e1, r)
    return e0, e1, syn


def run(S, keys, seed):
    rng = random.Random(seed)
    r, d, t = S._QCMDPC_R, S._QCMDPC_D, S._QCMDPC_T
    mask = S._QCMDPC_MASK
    honest_agree = chosen_mismatch = well_formed = 0
    decoded = []
    for _ in range(keys):
        sup0, sup1, h0, _h1, h_pub = S.qcmdpc_keygen(rng.getrandbits(256) & mask)
        syn, k_send = S.qcmdpc_encap(h_pub, rng.getrandbits(256) & mask)
        honest_agree += S.qcmdpc_decap_bgf(syn, sup0, sup1, h0) == k_send

        e0, e1, syn = chosen_error(S, sup0, sup1, h_pub, rng)
        well_formed += (_wt(e0) + _wt(e1) == t and
                        e0 ^ S._qcp_mul(e1, h_pub, r) == syn)
        k_send = S._qcmdpc_kem_key(e0, e1, syn)
        chosen_mismatch += S.qcmdpc_decap_bgf(syn, sup0, sup1, h0) != k_send
        res = S.qcmdpc_bgf_decode(syn, h0, sup0, sup1)
        decoded.append(None if res is None else _wt(res[0]) + _wt(res[1]))

    print("Parameters: r=%d d=%d t=%d; %d keys, seed %d" % (r, d, t, keys, seed))
    ok1 = honest_agree == keys
    print("§1 accept-control: honest encapsulations agree %d/%d  [%s]"
          % (honest_agree, keys, "OK" if ok1 else "FAIL"))
    ok2 = chosen_mismatch == keys and all(w == 2 * d - t for w in decoded)
    print("§2 chosen error in x^j·(h1,h0): keys differ %d/%d; decoded weights %s "
          "(expected %d)  [%s]" % (chosen_mismatch, keys, sorted(set(decoded),
          key=lambda w: (w is None, w)), 2 * d - t, "OK" if ok2 else "FAIL"))
    ok3 = well_formed == keys
    print("§3 chosen error is well formed (weight t, public-key syndrome) %d/%d  [%s]"
          % (well_formed, keys, "OK" if ok3 else "FAIL"))
    return ok1 and ok2 and ok3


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
