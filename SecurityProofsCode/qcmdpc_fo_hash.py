#!/usr/bin/env python3
"""qcmdpc_fo_hash.py — TODO #450: the hashes under HPKE-Stern-KEM's FO transform.

WHAT THIS SCRIPT ESTABLISHES.  TODO #447 (v21.0.0) moved HPKE-Stern-KEM onto BIKE's
transform: the sender draws m, derives its error e = H(m), and sends
c = (c0, c1) = (e0 + e1·h_pub, m XOR L(e0, e1)) with K = K(m, c).  H, L and K are
then queried unkeyed on inputs the adversary chooses, and the FO proof models them
as random oracles.  TODO #450 picks them, from the suite's own hash:

    H(m)    = the shipped weight-t sampler over 2r positions, fed by the stream
              block_i = HFSCX-256-DS(0x13, m || i_be32), i = 0, 1, ...
    L(e)    = HFSCX-256-DS(0x14, e0 || e1)
    K(x, c) = HFSCX-256-DS(0x15, x || c0 || c1),  x = m' on success, z on rejection

with e0, e1, c0 as r-bit little-endian byte strings (the shipped _qcmdpc_kem_key
layout), m, z and c1 as 32 bytes, z = HFSCX-256-DS(0x12, h0 || h1) unchanged.
Decapsulation accepts iff the decoder succeeds AND H(m') = e', where
m' = c1 XOR L(e').  Decoder success is the re-encryption identity on c0 (the
shipped decap's rigidity argument), so the pair is FO's full re-encryption check.

Sections, each gating (exit status 1 if its finding stops reproducing):
  §1  THE RETIRED CANDIDATE.  Keeping today's sampler as H, at n/4 or at 3n/4
      rounds, hands the attacker v1's B: block_i = v1(ROL(m^i, n/8), m^i, rounds).
      For B in {0, 2^255} v1's round is affine with a nilpotent linear part
      (SecurityProofs-10.md §11.75.1), so m = 0 gives an all-zero block at both
      round counts, and at 192 rounds m = 2^255 gives a block that does not
      depend on A.  These are CONTROLS: they must reproduce.  The chosen hash
      puts m in HFSCX-256's message input, whose v1 B is the MMO chaining value;
      the bare IV is outside the four affine values, checked exactly.
  §2  THE TAGS.  Every HFSCX-256-DS call in all four ports, found by parsing, its
      tag resolved to a value.  0x13-0x15 belong to these three hashes: no site
      outside the QC-MDPC KEM may use them.  0x10 and 0x11, the pre-#447
      session-key tags, are retired and must not reappear.  The set of tags in use is held
      to a table in BOTH directions.  CONTROLS: a stray 0x14 call and a stray
      0x13 constant injected into a copy of herradura.h are both caught.
  §3  H IS A WEIGHT-t SAMPLER WHOSE SUPPORTS LOOK IDEAL.  Every H(m) has weight
      exactly t over 2r positions; distinct m give distinct e.  Positions, folded
      to 64 buckets, against an ideal sampler on a two-sample chi-square held to
      six times its degrees of freedom (SecurityProofs-5.md §11.8.9 check iii's
      criterion).  Run at the deployed 2r and at two other moduli (the retired
      r = 523 and BIKE-192's r = 24659).  CONTROL: a sampler confined to the low
      half of the range fails the same criterion.
  §4  THE TRANSFORM, AS SHIPPED (re-pointed by TODO #447).  The suite's
      qcmdpc_encap equals this file's reference construction on the same m, byte
      for byte (c0, c1, K).  Accept-control: honest encapsulations decapsulate to
      the sender's key under the SHIPPED qcmdpc_decap_bgf.  A sender who picks e
      itself (decodable, weight t) instead of deriving it from m is REJECTED by
      it, and so is #445's chosen error inside a shifted private codeword: both
      land on K(z, c).  CONTROL: the reference with the H(m') = e' check removed
      accepts the self-chosen error, so the check is what rejects it.

What it does NOT establish: that HFSCX-256-DS is a random oracle.  That is the
named conjecture in SecurityProofs-5.md §11.8.12, resting on §11.75's trail floors
(>= 336 bits one-block, >= 384 for differing chaining values, 192 rounds).  The
compression counts this prints are exact; nothing here is a timing.

Deterministic: every key, m and error comes from random.Random(--seed), so the
verdict is a fixed computation.  qcmdpc_chosen_error.py holds the same rejection
to the shipped code from #445's side.

Usage:
    python3 SecurityProofsCode/qcmdpc_fo_hash.py [--quick] [--seed N]
"""
import argparse
import glob
import importlib.util
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FAIL = []

DS_H, DS_L, DS_K = 0x13, 0x14, 0x15
FO_TAGS = {DS_H, DS_L, DS_K}


def rule(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)


def check(cond, what):
    print("  [%s] %s" % ("PASS" if cond else "FAIL", what))
    if not cond:
        FAIL.append(what)
    return cond


def _load_suite():
    spec = importlib.util.spec_from_file_location(
        'herradura_suite', os.path.join(ROOT, 'src/python/herradura_suite.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _wt(x):
    return bin(x).count('1')


# ═══════════════════════════════════════════════════════════════════════════
# The reference construction
# ═══════════════════════════════════════════════════════════════════════════
class HStream:
    """block_i = HFSCX-256-DS(0x13, m || i_be32), served through the SHIPPED
    sampler's draw rule (_QcMdpcPrf.word / uniform_idx / sparse_support): only the
    refill differs, so H inherits the sampler TODO #277 sized and fixed."""

    def __init__(self, S, m):
        self.S, self.m, self.ctr, self.buf, self.pos = S, m, 0, b"", 0

    def word(self, nbytes):
        if self.pos + nbytes > len(self.buf):
            self.buf = self.S.hfscx_256_ds(DS_H, self.m + self.ctr.to_bytes(4, 'big'))
            self.ctr += 1
            self.pos = 0
        w = int.from_bytes(self.buf[self.pos:self.pos + nbytes], 'big')
        self.pos += nbytes
        return w

    uniform_idx = None      # bound below to the shipped methods
    sparse_support = None


def _bind_sampler(S):
    HStream.uniform_idx = S._QcMdpcPrf.uniform_idx
    HStream.sparse_support = S._QcMdpcPrf.sparse_support


def H(S, m, r, t):
    """(e0, e1, blocks used) for a 32-byte m."""
    st = HStream(S, m)
    sup = st.sparse_support(2 * r, t)
    e0 = sum(1 << j for j in sup if j < r)
    e1 = sum(1 << (j - r) for j in sup if j >= r)
    return e0, e1, st.ctr


def _rb(r):
    return (r + 7) // 8


def L(S, e0, e1, r):
    return S.hfscx_256_ds(DS_L, e0.to_bytes(_rb(r), 'little') + e1.to_bytes(_rb(r), 'little'))


def K(S, x, c0, c1, r):
    return S.hfscx_256_ds(DS_K, x + c0.to_bytes(_rb(r), 'little') + c1)


def _xor(a, b):
    return bytes(p ^ q for p, q in zip(a, b))


def encap_with_m(S, h_pub, m):
    r, t = S._QCMDPC_R, S._QCMDPC_T
    e0, e1, _ = H(S, m, r, t)
    sup_e1 = {j for j in range(r) if (e1 >> j) & 1}
    c0 = e0 ^ S._qcp_mul_sparse(h_pub, sup_e1, r)
    c1 = _xor(m, L(S, e0, e1, r))
    return (c0, c1), K(S, m, c0, c1, r)


def decap(S, c, sup0, sup1, h0, check_h=True):
    r, t = S._QCMDPC_R, S._QCMDPC_T
    c0, c1 = c
    z = S._qcmdpc_z_seed(sup0, sup1)
    res = S.qcmdpc_bgf_decode(c0, h0, sup0, sup1)
    if res is not None:
        e0, e1 = res
        m2 = _xor(c1, L(S, e0, e1, r))
        if not check_h:
            return K(S, m2, c0, c1, r), True
        g0, g1, _ = H(S, m2, r, t)
        if (g0, g1) == (e0, e1):
            return K(S, m2, c0, c1, r), True
    return K(S, z, c0, c1, r), False


def compressions(nbytes_in):
    """Exact HFSCX-256 compression count for an input of nbytes_in bytes plus
    the one-byte tag: 0x80-padded to a 32-byte multiple, then the length block."""
    n = nbytes_in + 1
    return (n + 1 + 31) // 32 + 1


# ═══════════════════════════════════════════════════════════════════════════
# §1 — the retired candidate
# ═══════════════════════════════════════════════════════════════════════════
def section_1(S):
    rule("§1  The retired candidate: today's sampler as H lets the attacker set v1's B")
    BA, KB = S.BitArray, S.KEYBITS

    def block(seed, steps):
        x = BA(KB, seed)
        return S.nl_fscx_revolve_v1(x.rotated(KB // 8), x, steps).uint

    check(S._qcprf_refill(0, 0) == bytes(32),
          "the SHIPPED sampler at n/4 = 64: m = 0 gives block_0 = 0^256 exactly")
    check(block(0, 3 * KB // 4) == 0,
          "candidate (a), the same sampler at 3n/4 = 192: m = 0 gives block_0 = 0^256")
    rng = random.Random(4501)
    top = 1 << (KB - 1)
    outs = {S.nl_fscx_revolve_v1(BA(KB, rng.getrandbits(KB)), BA(KB, top), 3 * KB // 4).uint
            for _ in range(4)}
    check(len(outs) == 1 and outs == {block(top, 3 * KB // 4)},
          "at 192 rounds B = 2^255 makes v1 ignore A: 4 random A give one output, the "
          "one m = 2^255 yields (block_0 is predictable without evaluating it)")
    outs64 = {S.nl_fscx_revolve_v1(BA(KB, rng.getrandbits(KB)), BA(KB, top), KB // 4).uint
              for _ in range(4)}
    check(len(outs64) == 4,
          "control on the control: at 64 < n/2 rounds the same B does NOT collapse "
          "(4 random A, %d outputs)" % len(outs64))

    iv = int.from_bytes(S._HFSCX256_IV_BYTES, 'big')
    W = {0, 1 << (KB - 2), 1 << (KB - 1), 3 << (KB - 2)}
    check(iv not in W,
          "HFSCX-256's bare IV is not one of the four affine B values "
          "{0, 2^254, 2^255, 3·2^254}; the FO hashes use the bare IV only")
    z0 = S.hfscx_256_ds(DS_H, bytes(32) + bytes(4))
    zt = S.hfscx_256_ds(DS_H, top.to_bytes(32, 'big') + bytes(4))
    check(z0 != bytes(32) and zt != bytes(32) and z0 != zt,
          "the chosen H's block_0 at m = 0 and m = 2^255 is neither zero nor shared")


# ═══════════════════════════════════════════════════════════════════════════
# §2 — the tag census
# ═══════════════════════════════════════════════════════════════════════════
CENSUS_FILES = (["src/c/herradura.h", "src/go/herradura/herradura.go",
                 "src/python/herradura_suite.py", "src/c/herradura_suite.c",
                 "src/go/herradura_suite.go",
                 "src/c/herradura_cli.c", "src/go/cli/herradura_cli.go",
                 "src/python/herradura_cli.py", "src/python/primitives.py",
                 "tests/suite/herradura_tests.py", "tests/suite/herradura_tests.c",
                 "tests/suite/herradura_tests.go"] +
                sorted(os.path.relpath(p, ROOT) for p in
                       glob.glob(os.path.join(ROOT, "src/java/herradurakex/*.java"))))

CALL_RE = re.compile(r"\b(?:_?hfscx_256_ds|Hfscx256DS|Hfscx256\.hashDs|hashDs)\(\s*([^,()]+?)\s*,")
CONST_RES = [
    re.compile(r"^\s*#define\s+(\w+)\s+(0x[0-9A-Fa-f]+)\b", re.M),               # C
    re.compile(r"^\s*(?:const\s+)?(\w+)\s*(?::\s*\w+\s*)?=\s*(0x[0-9A-Fa-f]+)\b", re.M),  # Go/Py
    re.compile(r"\b(?:static|final)\b[^=;\n]*?\b(\w+)\s*=\s*(0x[0-9A-Fa-f]+)\s*;"),      # Java
]
PARAMETRIC = {"ds", "uint8_t ds", "int ds", "byte ds", "ds byte", "ds: int"}  # the definitions themselves
QC_NAME = re.compile(r"qc_?mdpc", re.I)

# Every HFSCX-256-DS tag in use, by value (TODO #450).  0x02 and 0x03 are
# reserved by hfscx_256_ds's own docstring but have no call site.
# 0x16-0x19 are HPKE-RNL-KEM's G, H, KDF and expander (TODO #455, v22.1.0),
# held to that KEM by the second exclusivity check in section_2.  0x34 is
# HPKS-T's MuSig2 nonce coefficient b (TODO #466, v24.0.0).  0x35 is the
# Stern-F / HPKS-Ring / HCRED grinding work and seed hashes (TODO #500, v26.0.0).
EXPECTED_TAGS = {0x01, 0x05, 0x06, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                 0x20, 0x21, 0x22, 0x23, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35}
RKEM_TAGS = {0x16, 0x17, 0x18, 0x19}
RKEM_NAME = re.compile(r"rnl_?kem", re.I)


def _strip_comments(text, rel):
    if rel.endswith(".py"):
        return re.sub(r"#[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group().count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def census(texts):
    """-> (uses: list of (file, name-or-literal, value)), unresolved names."""
    consts = {}
    for rel, text in texts.items():
        for rx in CONST_RES:
            for name, val in rx.findall(text):
                v = int(val, 16)
                if v <= 0xFF:
                    consts.setdefault(name, set()).add(v)
    uses, unresolved = [], []
    for rel, text in texts.items():
        for arg in CALL_RE.findall(text):
            arg = arg.strip()
            if arg in PARAMETRIC:
                continue
            if re.fullmatch(r"(?:\(byte\)\s*)?0x[0-9A-Fa-f]+", arg):
                uses.append((rel, arg, int(arg.split("0x")[1], 16)))
                continue
            name = arg.split(".")[-1]
            if name in consts:
                for v in consts[name]:
                    uses.append((rel, name, v))
            else:
                unresolved.append((rel, arg))
    # Parametric callers (fpe/twk) receive DS-named constants; count those too.
    for name, vals in consts.items():
        if re.search(r"(?:^|_)DS(?:_|$)|Ds[A-Z]|DS$|Ds$", name):
            for v in vals:
                uses.append(("<constant>", name, v))
    return uses, unresolved


def fo_violations(uses):
    return [(f, n, hex(v)) for f, n, v in uses if v in FO_TAGS and not QC_NAME.search(n)]


def rkem_violations(uses):
    return [(f, n, hex(v)) for f, n, v in uses if v in RKEM_TAGS and not RKEM_NAME.search(n)]


def section_2():
    rule("§2  The tags: 0x13-0x15 are H, L, K and nothing else, across all four ports")
    texts = {}
    for rel in CENSUS_FILES:
        with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
            texts[rel] = _strip_comments(fh.read(), rel)
    uses, unresolved = census(texts)
    calls = [u for u in uses if u[0] != "<constant>"]
    print("  %d HFSCX-256-DS call sites resolved over %d files" % (len(calls), len(texts)))
    check(not unresolved, "every call site's tag resolves to a value (unresolved: %s)"
          % (unresolved or "none"))
    seen = {v for _, _, v in uses}
    print("  tags in use: %s" % ", ".join("0x%02x" % v for v in sorted(seen)))
    check(seen == EXPECTED_TAGS,
          "the set of tags in use matches the table in both directions "
          "(new: %s, gone: %s)" % (sorted(hex(v) for v in seen - EXPECTED_TAGS) or "none",
                                   sorted(hex(v) for v in EXPECTED_TAGS - seen) or "none"))
    check(not fo_violations(uses),
          "no site outside the QC-MDPC KEM uses 0x13, 0x14 or 0x15 (%s)"
          % (fo_violations(uses) or "none"))
    check(not rkem_violations(uses),
          "no site outside HPKE-RNL-KEM uses 0x16-0x19 (TODO #455) (%s)"
          % (rkem_violations(uses) or "none"))
    t3 = dict(texts)
    t3["src/c/herradura.h"] = texts["src/c/herradura.h"] + "\n#define FOO_DS 0x17\n"
    check(bool(rkem_violations(census(t3)[0])),
          "CONTROL fires: a stray #define FOO_DS 0x17 in a copy of herradura.h is caught")

    # CONTROLS: each injection must be caught.
    for label, inject in (("a stray hfscx_256_ds(0x14, ...) call",
                           "\nstatic void f(void){ hfscx_256_ds(0x14, b, 1, NULL, o); }\n"),
                          ("a stray #define FOO_DS 0x13 constant",
                           "\n#define FOO_DS 0x13\n")):
        t2 = dict(texts)
        t2["src/c/herradura.h"] = texts["src/c/herradura.h"] + inject
        u2, _ = census(t2)
        check(bool(fo_violations(u2)), "CONTROL fires: %s in a copy of herradura.h is caught"
              % label)


# ═══════════════════════════════════════════════════════════════════════════
# §3 — H's supports
# ═══════════════════════════════════════════════════════════════════════════
def chi2_two_sample(a, b):
    na, nb = sum(a), sum(b)
    ka, kb = (nb / na) ** 0.5, (na / nb) ** 0.5
    return sum((ka * x - kb * y) ** 2 / (x + y) for x, y in zip(a, b) if x + y)


def section_3(S, rng, n_draws):
    rule("§3  H(m) is a weight-t sampler whose supports look ideal")
    BUCKETS = 64
    for r, t, label in ((S._QCMDPC_R, S._QCMDPC_T, "deployed BIKE-128, r = 12323, t = 134"),
                        (523, 18, "retired toy set, r = 523, t = 18"),
                        (24659, 199, "BIKE-192, r = 24659, t = 199")):
        n = 2 * r
        got, ideal, low = [0] * BUCKETS, [0] * BUCKETS, [0] * BUCKETS
        weights_ok, es, blocks = True, set(), []
        for _ in range(n_draws):
            m = rng.getrandbits(256).to_bytes(32, 'big')
            e0, e1, nblk = H(S, m, r, t)
            blocks.append(nblk)
            weights_ok &= _wt(e0) + _wt(e1) == t and e0 < (1 << r) and e1 < (1 << r)
            es.add((e0, e1))
            for j in range(r):
                if (e0 >> j) & 1:
                    got[j * BUCKETS // n] += 1
                if (e1 >> j) & 1:
                    got[(j + r) * BUCKETS // n] += 1
            for j in rng.sample(range(n), t):
                ideal[j * BUCKETS // n] += 1
            for j in rng.sample(range(n // 2), t):
                low[j * BUCKETS // n] += 1
        crit = 6 * (BUCKETS - 1)
        x2 = chi2_two_sample(got, ideal)
        x2c = chi2_two_sample(low, ideal)
        print("  %s: %d draws, blocks per H mean %.2f (min %d, max %d)"
              % (label, n_draws, sum(blocks) / len(blocks), min(blocks), max(blocks)))
        check(weights_ok and len(es) == n_draws,
              "every H(m) has weight exactly t over 2r positions; %d distinct m gave "
              "%d distinct e" % (n_draws, len(es)))
        check(x2 <= crit, "positions vs ideal: two-sample chi2 = %.3f <= %d (6 x df)"
              % (x2, crit))
        check(x2c > crit, "CONTROL fires: a sampler confined to [0, r) gives chi2 = %.1f > %d"
              % (x2c, crit))


# ═══════════════════════════════════════════════════════════════════════════
# §4 — the transform on the shipped keygen and decoder
# ═══════════════════════════════════════════════════════════════════════════
def _shipped(S, c, sup0, sup1, h0):
    """The SHIPPED decapsulation, as bytes, plus whether it took the accept path
    (it never says; this re-derives the rejection key and compares)."""
    c0, c1 = c
    k = S.qcmdpc_decap_bgf(c0, c1, sup0, sup1, h0).to_bytes(32, 'big')
    return k, k != K(S, S._qcmdpc_z_seed(sup0, sup1), c0, c1, S._QCMDPC_R)


def section_4(S, rng, keys):
    rule("§4  The transform, as shipped (qcmdpc_encap / qcmdpc_decap_bgf)")
    r, d, t = S._QCMDPC_R, S._QCMDPC_D, S._QCMDPC_T
    mask = S._QCMDPC_MASK
    honest = picked_rej = cw_rej = picked_ctrl_acc = ref_eq = 0
    for _ in range(keys):
        sup0, sup1, h0, h1, h_pub = S.qcmdpc_keygen(rng.getrandbits(256) & mask)
        seed = rng.getrandbits(256) & mask
        prf = S._QcMdpcPrf(seed)
        m = b''.join(prf.word(4).to_bytes(4, 'big') for _ in range(8))
        c, k_send = encap_with_m(S, h_pub, m)
        s0, s1, sk = S.qcmdpc_encap(h_pub, seed)
        ref_eq += (s0, s1, sk.to_bytes(32, 'big')) == (c[0], c[1], k_send)
        k_recv, ok = _shipped(S, c, sup0, sup1, h0)
        honest += ok and k_recv == k_send

        # A sender who picks e itself: random weight t, so it decodes.
        sup = rng.sample(range(2 * r), t)
        e0 = sum(1 << j for j in sup if j < r)
        sup_e1 = {j - r for j in sup if j >= r}
        e1 = sum(1 << j for j in sup_e1)
        c0 = e0 ^ S._qcp_mul_sparse(h_pub, sup_e1, r)
        c = (c0, _xor(m, L(S, e0, e1, r)))
        z = S._qcmdpc_z_seed(sup0, sup1)
        k_recv, ok = _shipped(S, c, sup0, sup1, h0)
        picked_rej += (not ok) and k_recv == K(S, z, c0, c[1], r) and k_recv != K(S, m, c0, c[1], r)
        k_ctrl, ok_ctrl = decap(S, c, sup0, sup1, h0, check_h=False)
        picked_ctrl_acc += ok_ctrl and k_ctrl == K(S, m, c0, c[1], r)

        # #445's chosen error inside x^j·(h1, h0).
        j = rng.randrange(r)
        cw = [(0, (p + j) % r) for p in sup1] + [(1, (p + j) % r) for p in sup0]
        pick = rng.sample(cw, t)
        f0 = sum(1 << p for b, p in pick if b == 0)
        sf1 = {p for b, p in pick if b == 1}
        f1 = sum(1 << p for p in sf1)
        g0 = f0 ^ S._qcp_mul_sparse(h_pub, sf1, r)
        c = (g0, _xor(m, L(S, f0, f1, r)))
        k_recv, ok = _shipped(S, c, sup0, sup1, h0)
        cw_rej += (not ok) and k_recv == K(S, z, g0, c[1], r)
    print("  r=%d d=%d t=%d, %d keys" % (r, d, t, keys))
    check(ref_eq == keys, "the shipped qcmdpc_encap equals the reference on the same m "
          "(c0, c1, K) %d/%d" % (ref_eq, keys))
    check(honest == keys, "accept-control: honest encapsulations decapsulate to the "
          "sender's key %d/%d" % (honest, keys))
    check(picked_rej == keys, "a sender-picked decodable e (not H(m)) is rejected onto "
          "K(z, c) %d/%d" % (picked_rej, keys))
    check(cw_rej == keys, "#445's chosen error in x^j·(h1, h0) is rejected onto K(z, c) "
          "%d/%d" % (cw_rej, keys))
    check(picked_ctrl_acc == keys, "CONTROL fires: without the H(m') = e' check the "
          "sender-picked e is ACCEPTED %d/%d, so the check is what rejects it"
          % (picked_ctrl_acc, keys))

    rb = _rb(r)
    rows = [("H, per 32-byte block (m || ctr)", 36),
            ("L (e0 || e1)", 2 * rb),
            ("K (x || c0 || c1)", 32 + rb + 32),
            ("pre-#447 K (e0 || e1 || syn)", 3 * rb),
            ("pre-#447 rejection key (z || syn)", 32 + rb)]
    print("  HFSCX-256 compressions per call (exact, from the padding rule):")
    for name, n in rows:
        print("    %-36s %5d bytes in  %4d compressions" % (name, n + 1, compressions(n)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--quick', action='store_true', help='fewer draws and keys')
    ap.add_argument('--seed', type=int, default=450)
    a = ap.parse_args()
    S = _load_suite()
    _bind_sampler(S)
    rng = random.Random(a.seed)
    section_1(S)
    section_2()
    section_3(S, rng, 40 if a.quick else 150)
    section_4(S, rng, 2 if a.quick else 5)
    print()
    if FAIL:
        print("*** FAILED: %d finding(s) stopped reproducing ***" % len(FAIL))
        for f in FAIL:
            print("  - " + f)
        return 1
    print("*** OK: every finding reproduced ***")
    return 0


if __name__ == '__main__':
    sys.exit(main())
