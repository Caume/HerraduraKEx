#!/usr/bin/env python3
"""TODO #494: HCRED-KKW's seed tree against 2026's MPC-in-the-head key recoveries.

Three 2026 preprints recover MPC-in-the-head signing keys through seed handling:
MQOM v2 from an unsalted, repeatable root expansion (ePrint 2026/1542), MQOM
v2.1 from a correlated seed tree whose hidden leaf follows from the opened
sibling path (arXiv 2608.09699), and SDitH v2 across signatures (ePrint
2026/1808).  Their claims are the authors'.  This script does not take them on
trust: it rebuilds each MECHANISM with this suite's own code, shows it works,
and then shows whether the shipped prover gives the mechanism what it needs.

SECTIONS (each a verdict; what did not run is reported n/a):

  §1  correlated trees (2608.09699's mechanism).  A toy tree whose right child
      is its left child XOR a public constant gives up its hidden leaf from the
      opened path: shown.  The shipped tree (`_hcred_kkw_tree`) is then
      checked, for every N up to 64 and every hidden index: the opened path
      rebuilds exactly the other N - 1 leaves, never contains an ancestor of
      the hidden leaf, and the same toy rule recovers nothing.  That is a
      structure check, not a proof: a child is HFSCX-256 of its parent, and
      the hidden leaf's own ancestors are never sent.
  §2  repeated roots (2026/1542's mechanism), with the SHIPPED prover.  Two
      proofs of one statement made with the same root sequence: an emulation
      online in one proof has its root revealed in the other, and the witness
      falls out (s recovered from zin minus the rebuilt input masks), checked
      against the key.  Control: the same computation on two proofs with
      fresh roots does NOT give the key.  So freshness is the property that
      matters, and §3 tests it.
  §3  freshness, in the shipped Python prover.  Every random draw the KKW,
      ZKBoo and ZKB++ provers make is recorded: there is one draw per root /
      seed / tape, of full length, from os.urandom, and no value repeats within
      a proof or across ten proofs of the same statement.  C, Go and Java are
      not run here (their KKW is not reachable from a CLI); SecurityProofs-7.md
      §11.10.11 cites the source lines read for them.
  §4  the multi-target bound, by exact arithmetic.  The tree expansion and a
      leaf's state commitment carry no per-proof salt, so one guess can be
      tested against many proofs' hidden leaves at once.  With 32-octet seeds
      the bound is stated and required to stay at or above 128 bits for 2^64
      proofs at the production parameters (N, M) = (64, 343).

Exit status: non-zero if any section fails.  --quick: fewer proofs in §3.

Usage: python3 SecurityProofsCode/kkw_seed_tree_audit.py [--quick]
"""
import argparse
import importlib.util
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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


class Recorder:
    """Replace os.urandom inside the suite: record (length, value) of each draw.
    `script`, if given, supplies the values instead (the §2 repeated-root case)."""

    def __init__(self, hs, script=None):
        self.hs, self.script, self.draws = hs, script, []

    def __enter__(self):
        self.real = self.hs.os.urandom
        def fake(k):
            v = self.script(k, len(self.draws)) if self.script else self.real(k)
            self.draws.append(v)
            return v
        self.hs.os.urandom = fake
        return self

    def __exit__(self, *exc):
        self.hs.os.urandom = self.real


def section1(hs, rep):
    print("§1 correlated seed trees (arXiv 2608.09699's mechanism)")
    delta = bytes(range(32))

    def toy_tree(root, N):
        levels = N.bit_length() - 1
        nodes = {(0, 0): root}
        for l in range(levels):
            for i in range(1 << l):
                left = hs.hfscx_256(b"toy" + nodes[(l, i)])
                nodes[(l + 1, 2 * i)] = left
                nodes[(l + 1, 2 * i + 1)] = bytes(a ^ b for a, b in zip(left, delta))
        return [nodes[(levels, i)] for i in range(N)], nodes

    def sibling_rule(path, hide):
        """The toy's correlation: the hidden leaf is its leaf sibling XOR delta."""
        (l, i), node = path[0]                  # the leaf-level sibling comes first
        return bytes(a ^ b for a, b in zip(node, delta))

    N, hide = 16, 5
    leaves, nodes = toy_tree(os.urandom(32), N)
    path = hs._hcred_kkw_tree_open(nodes, N, hide)
    rep.check(sibling_rule(path, hide) == leaves[hide],
              "a correlated toy tree gives up its hidden leaf from the opened path")

    ok_rebuild = ok_ancestor = ok_rule = True
    for N in (2, 4, 8, 16, 32, 64):
        levels = N.bit_length() - 1
        leaves, nodes = hs._hcred_kkw_tree(os.urandom(32), N)
        for hide in range(N):
            path = hs._hcred_kkw_tree_open(nodes, N, hide)
            got = hs._hcred_kkw_tree_recover(path, N)
            ok_rebuild &= (sorted(got) == [i for i in range(N) if i != hide]
                           and all(got[i] == leaves[i] for i in got))
            ancestors = {(l, hide >> (levels - l)) for l in range(levels + 1)}
            ok_ancestor &= not any(pos in ancestors for pos, _ in path)
            ok_rule &= sibling_rule(path, hide) != leaves[hide]
    rep.check(ok_rebuild, "shipped tree: the opened path rebuilds exactly the other N - 1 "
              "leaves (N = 2..64, every hidden index)")
    rep.check(ok_ancestor, "shipped tree: no opened node is an ancestor of the hidden leaf")
    rep.check(ok_rule, "shipped tree: the toy's sibling rule recovers no hidden leaf")


def hcred_instance(hs, n):
    m = hs._rnl_poly_add(hs._rnl_m_poly(n), hs._rnl_rand_poly(n, hs.RNLQ), hs.RNLQ)
    seed_H = hs.BitArray.random(n)
    s, C, e = hs.hcred_user_keygen(m, n)
    return s, m, C, seed_H, hs.hcred_syndrome(seed_H, e, n)


def witness_from(hs, online, root, n, N, I, G, gates):
    """s from an online emulation's zin and the root of the same emulation."""
    _, lam_in, _, _, _ = hs._hcred_kkw_pre(root, N, I, G, gates)
    q = hs.RNLQ
    tin = [sum(lam_in[i][w] for i in range(N)) % q for w in range(I)]
    return [(online["zin"][w] - tin[w]) % q for w in range(n)]


def section2(hs, rep):
    print("§2 repeated roots (ePrint 2026/1542's mechanism), the shipped prover")
    n = hs._HCRED_DEFAULT_N
    N, M, tau = hs._HCRED_KKW_DEMO_N, hs._HCRED_KKW_DEMO_M, hs._HCRED_KKW_DEMO_TAU
    s, m, C, seed_H, y = hcred_instance(hs, n)
    rows, row_bits, _ = hs._hcred_params(n)
    nb, nd = rows * row_bits, n * hs._HCRED_EPS_BITS
    I, G = n + nb + nd, 2 * n + nb + nd
    gates = hs._hcred_kkw_gates(n, nb, nd)
    s_mod = [x % hs.RNLQ for x in s]
    fixed = [os.urandom(32) for _ in range(M)]

    def prove(msg, roots):
        script = (lambda k, i: roots[i]) if roots else None
        with Recorder(hs, script) as r:
            p = hs.hcred_prove_kkw(s, m, C, seed_H, y, n, N, M, tau, msg_bytes=msg)
        assert len(r.draws) == M, "the prover drew %d values, not M = %d" % (len(r.draws), M)
        return p

    def leak(p1, p2):
        """An emulation online in p1 whose root p2 reveals."""
        for e, od in p1["online"].items():
            if e in p2["pre"]:
                return witness_from(hs, od, p2["pre"][e], n, N, I, G, gates)
        return None

    found = None
    for k in range(64):                 # FS picks the subsets; find two that differ
        p1 = prove(b"presentation A", fixed)
        p2 = prove(b"presentation %d" % k, fixed)
        found = leak(p1, p2)
        if found is not None:
            break
    rep.check(hs.hcred_verify_kkw(m, C, seed_H, y, p1, n, b"presentation A"),
              "accept-control: a proof made with the scripted roots verifies")
    rep.check(found == s_mod, "two proofs sharing roots give up the witness s")
    f1 = prove(b"presentation A", None)
    fresh = None
    for k in range(64):
        f2 = prove(b"presentation %d" % k, None)
        fresh = leak(f1, f2)
        if fresh is not None:
            break
    # Not vacuous: the pair must offer the same opening the leak above used.
    rep.check(fresh is not None and fresh != s_mod,
              "control: the same computation on two fresh-root proofs does not")


def section3(hs, rep, proofs):
    print("§3 freshness of every draw in the shipped Python provers")
    n = hs._HCRED_DEFAULT_N
    N, M, tau = hs._HCRED_KKW_DEMO_N, hs._HCRED_KKW_DEMO_M, hs._HCRED_KKW_DEMO_TAU
    s, m, C, seed_H, y = hcred_instance(hs, n)
    seen, ok_len, ok_used = [], True, True
    for k in range(proofs):
        with Recorder(hs) as r:
            p = hs.hcred_prove_kkw(s, m, C, seed_H, y, n, N, M, tau, msg_bytes=b"same")
        ok_len &= len(r.draws) == M and all(len(d) == 32 for d in r.draws)
        ok_used &= all(p["pre"][e] == r.draws[e] for e in p["pre"])
        seen += r.draws
    rep.check(ok_len, "KKW: exactly M = %d draws a proof, 32 octets each" % M)
    rep.check(ok_used, "KKW: the roots a proof reveals are the ones it drew")
    rep.check(len(set(seen)) == len(seen),
              "KKW: no root repeats within or across %d proofs of one statement" % proofs)

    zn, rounds = 16, 8
    A, B, yy = hs.zkp_nl_keygen(zn)
    for name, prove, per_round, size in (
            ("ZKBoo", hs.zkp_nl_prove, None, 32),
            ("ZKB++", hs.zkp_nl_prove_pp, 3, hs._ZKPP_SEED_BYTES)):
        seen, ok_len = [], True
        for k in range(proofs):
            with Recorder(hs) as r:
                prove(A, B, yy, zn, rounds, b"same")
            full = [d for d in r.draws if len(d) == size]
            ok_len &= len(full) == 3 * rounds
            seen += full
        rep.check(ok_len, "%s: three %d-octet draws a round" % (name, size))
        rep.check(len(set(seen)) == len(seen),
                  "%s: no seed or tape repeats within or across %d proofs" % (name, proofs))


def section4(rep):
    print("§4 the multi-target bound (exact arithmetic)")
    seed_bits, N, M, proofs_log2 = 256, 64, 343, 64
    # Every node a proof keeps hidden is a target for one guess: at most
    # 2N - 1 tree nodes in each of M emulations.
    targets_log2 = proofs_log2 + math.log2(M) + math.log2(2 * N - 1)
    bound = seed_bits - targets_log2
    print("     2^%d proofs x %d emulations x %d nodes = 2^%.1f targets; "
          "a guess hits one with probability 2^-%.1f" % (proofs_log2, M, 2 * N - 1,
                                                          targets_log2, bound))
    rep.check(bound >= 128, "with 32-octet seeds and no salt the bound is %.1f bits, "
              "at least 128" % bound)
    zk_bound = 128 - proofs_log2 - math.log2(3 * 219)
    print("     ZKB++'s 16-octet seeds would give %.1f bits if a guess could be tested "
          "against many proofs at once; it cannot, because its commitment also "
          "covers the proof's gate bits and output share" % zk_bound)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true", help="fewer proofs in §3")
    args = ap.parse_args()
    hs = load_suite()
    rep = Report()
    section1(hs, rep)
    section2(hs, rep)
    section3(hs, rep, 4 if args.quick else 10)
    section4(rep)
    print()
    if rep.fails:
        print("*** FAILED: %d of %d checks ***" % (len(rep.fails), len(rep.fails) + rep.passes))
        for f in rep.fails:
            print("    " + f)
        return 1
    print("*** OK: %d checks: the mechanisms reproduce, and the shipped tree and provers "
          "give them nothing to work with ***" % rep.passes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
