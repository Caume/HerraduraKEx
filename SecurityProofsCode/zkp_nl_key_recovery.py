#!/usr/bin/env python3
"""TODO #493: the ZKP-NL private key falls to a SAT solver from the public key.

An `hpks-zkp-nl` key (signed with `nl-zkboo` / `nl-zkbpp`) is A private and
(B, y) public, with y = F_1(A, B): ONE step of NL-FSCX v1
(SecurityProofs-7.md §11.10.3).  This script hands that equation, bit for bit,
to z3 and asks for any A' with F_1(A', B) = y.  Any such A' signs under the
public key: the ZKBoo proof shows knowledge of SOME preimage, not of the A the
key was made with.  So the finding is a universal forgery that the round count
does not touch.

It was tested, not taken from a paper.  ePrint 2026/2235 (null-branch witness
attacks on in-the-head signatures) prompted the question "is an honest public
key's witness hard to find?", and this script is the answer for ZKP-NL.

SECTIONS (each a verdict; a section that did not run is reported n/a):

  §1  accept-controls.  An honest key's A satisfies F_1, and an honest ZKBoo
      proof verifies.  A NEGATIVE control: A ^ 1 does not satisfy F_1 and a
      proof made from it does not verify, so the checks below can fail.
  §2  the solver's z3 model of F_1 is the shipped function: on random inputs
      at every tested width the model and `zkp_nl_f1` / `nl_fscx_v1` agree.  A
      model of the wrong function could "solve" anything.
  §3  key recovery from the PUBLIC key alone, at every CLI width class
      (n = 8, 16, 32, 64; the CLI's maximum is 64) and at n = 256 through the
      BitArray `nl_fscx_v1`.  Every answer is CHECKED with the shipped
      function; a solver answer is never trusted.  A `y` with no preimage must
      come back unsat, and is constructed exhaustively at n = 8.
  §4  the forgery, end to end, through the CLIs: a key from the Python CLI at
      n = 64; its PUBLIC key read back; A' solved; a private-key PEM written
      with A'; a signature made with it at the default 219 rounds, by
      `nl-zkboo` and `nl-zkbpp`; and that signature verified against the
      ORIGINAL public key by every CLI that is built (bin/herradura_<lang>).
      The Python CLI needs no build, so §4 always runs; C, Go and Java are n/a
      when not built (in CI's findings job, which builds none of them).
  §5  information only, NOT a verdict: how many steps of F_1 the solver still
      inverts in a few seconds.  A timeout is a statement about z3, not a
      security level, and is printed as such.

Exit status: non-zero if any of §1–§4 fails, or if z3 is missing (it IS the
gate; see SecurityProofsCode/CLAUDE.md).  --quick runs fewer trials per width.

Usage: python3 SecurityProofsCode/zkp_nl_key_recovery.py [--quick]
"""
import argparse
import base64
import importlib.util
import os
import subprocess
import sys
import tempfile
import time

try:
    import z3
except ImportError:  # pragma: no cover
    z3 = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOLVER_TIMEOUT_MS = 60_000      # §3/§4; the observed maximum is about 0.2 s
PROBE_TIMEOUT_MS = 5_000        # §5 only


def load_suite():
    """The SHIPPED Python suite, not a copy (TODO #416's rule)."""
    spec = importlib.util.spec_from_file_location(
        "herradura_suite", os.path.join(ROOT, "src/python/herradura_suite.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def model_f1(a, b, n):
    """F_1 as z3 bit-vectors: FSCX(a, b) ^ ROL((a + b) mod 2^n, n/4)."""
    t = a ^ b
    lin = t ^ z3.RotateLeft(t, 1) ^ z3.RotateRight(t, 1)
    return lin ^ z3.RotateLeft(a + b, n // 4)


def shipped_f1(hs, a, b, n):
    """The shipped function at width n: zkp_nl_f1 below 16 bits (BITARRAY.md §2
    puts the BitArray's floor there), nl_fscx_v1 on BitArrays above 64."""
    if n <= 64:
        return hs.zkp_nl_f1(a, b, n)
    return hs.nl_fscx_v1(hs.BitArray(n, a), hs.BitArray(n, b)).uint


def solve(n, b, y, steps=1, timeout_ms=SOLVER_TIMEOUT_MS):
    """(status, A' or None, seconds) for F_1^steps(A', b) = y."""
    a = z3.BitVec("a", n)
    x = a
    for _ in range(steps):
        x = model_f1(x, z3.BitVecVal(b, n), n)
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(x == z3.BitVecVal(y, n))
    t0 = time.time()
    r = s.check()
    dt = time.time() - t0
    if r == z3.sat:
        return "sat", s.model()[a].as_long(), dt
    return ("unsat" if r == z3.unsat else "unknown"), None, dt


class Report:
    def __init__(self):
        self.fails, self.passes, self.na = [], 0, []

    def check(self, ok, what):
        print("  [%s] %s" % ("PASS" if ok else "FAIL", what), flush=True)
        if ok:
            self.passes += 1
        else:
            self.fails.append(what)
        return ok

    def skip(self, what):
        print("  [n/a ] %s" % what, flush=True)
        self.na.append(what)


def rand(n):
    return int.from_bytes(os.urandom((n + 7) // 8), "big") & ((1 << n) - 1)


def section1(hs, rep):
    print("§1 accept- and negative controls")
    n, rounds, msg = 16, 8, b"control"
    A, B, y = hs.zkp_nl_keygen(n)
    rep.check(hs.zkp_nl_f1(A, B, n) == y, "an honest key's A satisfies F_1")
    proof = hs.zkp_nl_prove(A, B, y, n, rounds, msg)
    rep.check(hs.zkp_nl_verify(B, y, n, rounds, msg, proof),
              "an honest ZKBoo proof verifies")
    bad = A ^ 1
    rep.check(hs.zkp_nl_f1(bad, B, n) != y, "negative: A ^ 1 does not satisfy F_1")
    bad_proof = hs.zkp_nl_prove(bad, B, y, n, rounds, msg)
    rep.check(not hs.zkp_nl_verify(B, y, n, rounds, msg, bad_proof),
              "negative: a proof made from A ^ 1 does not verify")


def section2(hs, rep, widths, samples):
    print("§2 the z3 model is the shipped function")
    for n in widths:
        a, b = z3.BitVecs("a b", n)
        f = model_f1(a, b, n)
        agree = True
        for _ in range(samples):
            av, bv = rand(n), rand(n)
            got = z3.simplify(z3.substitute(f, (a, z3.BitVecVal(av, n)),
                                            (b, z3.BitVecVal(bv, n)))).as_long()
            agree &= got == shipped_f1(hs, av, bv, n)
        rep.check(agree, "n = %d: model == shipped F_1 on %d random inputs" % (n, samples))


def section3(hs, rep, widths, trials):
    print("§3 key recovery from (B, y) alone; every answer checked")
    for n in widths:
        solved, worst = 0, 0.0
        for _ in range(trials):
            A, B = rand(n), rand(n)
            y = shipped_f1(hs, A, B, n)
            st, a2, dt = solve(n, B, y)
            worst = max(worst, dt)
            solved += st == "sat" and shipped_f1(hs, a2, B, n) == y
        rep.check(solved == trials,
                  "n = %d: %d of %d keys recovered and verified (slowest %.2f s)"
                  % (n, solved, trials, worst))
    # A y outside F_1's image must not be "solved".  Built exhaustively at
    # n = 8, where F_1(., B) is not a bijection (SecurityProofs-4.md).
    n = 8
    for B in range(256):
        image = {hs.zkp_nl_f1(a, B, n) for a in range(256)}
        missing = sorted(set(range(256)) - image)
        if missing:
            break
    st, _, _ = solve(n, B, missing[0])
    rep.check(st == "unsat", "negative: n = 8, B = %d, y = %d has no preimage, "
              "and the solver says unsat (it said %s)" % (B, missing[0], st))


def section4(hs, rep):
    print("§4 forgery end to end: CLI key, public key only, forged PEM, every CLI")
    py = [sys.executable, os.path.join(ROOT, "src/python/herradura_cli.py")]
    clis = {"py": py}
    for lang in ("c", "go", "java"):
        path = os.path.join(ROOT, "bin", "herradura_" + lang)
        if lang == "java":
            ok = os.path.exists(os.path.join(ROOT, "bin/java/herradurakex/HerraduraCli.class"))
        else:
            ok = os.access(path, os.X_OK)
        if ok:
            clis[lang] = [path]

    def run(cmd, *args):
        return subprocess.run(cmd + list(args), capture_output=True, text=True,
                              timeout=600)

    def pem_body(path):
        lines = open(path).read().split("\n")
        return base64.b64decode("".join(l for l in lines if l and not l.startswith("-----")))

    with tempfile.TemporaryDirectory() as d:
        key, pub, msg = (os.path.join(d, f) for f in ("key.pem", "pub.pem", "msg.txt"))
        with open(msg, "w") as f:
            f.write("signed by someone who never held the key\n")
        if not rep.check(run(py, "genpkey", "--algo", "hpks-zkp-nl", "--bits", "64",
                             "--out", key).returncode == 0
                         and run(py, "pkey", "--in", key, "--pubout", "--out",
                                 pub).returncode == 0,
                         "the Python CLI made a 64-bit key and its public key"):
            return
        # Public key: n (4 octets) || B || y.  Private: n || A || B || y.
        body = pem_body(pub)
        n = int.from_bytes(body[:4], "big")
        nb = (n + 7) // 8
        B = int.from_bytes(body[4:4 + nb], "big")
        y = int.from_bytes(body[4 + nb:4 + 2 * nb], "big")
        A = int.from_bytes(pem_body(key)[4:4 + nb], "big")
        st, a2, dt = solve(n, B, y)
        if not rep.check(st == "sat" and hs.zkp_nl_f1(a2, B, n) == y,
                         "A' solved from the public key alone in %.2f s%s"
                         % (dt, "" if a2 != A else " (it equals A)")):
            return
        forged = os.path.join(d, "forged.pem")
        raw = n.to_bytes(4, "big") + b"".join(v.to_bytes(nb, "big") for v in (a2, B, y))
        b64 = base64.b64encode(raw).decode()
        with open(forged, "w") as f:
            f.write("-----BEGIN HERRADURA ZKP-NL PRIVATE KEY-----\n%s\n"
                    "-----END HERRADURA ZKP-NL PRIVATE KEY-----\n" % b64)
        for algo in ("nl-zkboo", "nl-zkbpp"):
            sig = os.path.join(d, algo + ".sig")
            r = run(py, "sign", "--algo", algo, "--key", forged, "--in", msg, "--out", sig)
            if not rep.check(r.returncode == 0,
                             "%s: signed with the forged key (default rounds)" % algo):
                continue
            for lang in ("py", "c", "go", "java"):
                if lang not in clis:
                    rep.skip("%s: the %s CLI is not built" % (algo, lang))
                    continue
                v = run(clis[lang], "verify", "--algo", algo, "--pubkey", pub,
                        "--in", msg, "--sig", sig)
                rep.check(v.returncode == 0,
                          "%s: the %s CLI accepts it under the ORIGINAL public key"
                          % (algo, lang))
            # Negative control: the same signature on another message is refused.
            other = os.path.join(d, "other.txt")
            with open(other, "w") as f:
                f.write("a different message\n")
            v = run(py, "verify", "--algo", algo, "--pubkey", pub, "--in", other,
                    "--sig", sig)
            rep.check(v.returncode != 0,
                      "negative: %s: the forged signature does not verify another message" % algo)


def section5(hs, quick):
    print("§5 information only: steps of F_1 the solver inverts in %d s"
          % (PROBE_TIMEOUT_MS // 1000))
    print("     (a timeout is a statement about z3, not a security level)")
    for n in ((16, 32) if quick else (16, 32, 64)):
        row = []
        for steps in (1, 2, 3):
            A, B = rand(n), rand(n)
            y = A
            for _ in range(steps):
                y = shipped_f1(hs, y, B, n)
            st, a2, dt = solve(n, B, y, steps, PROBE_TIMEOUT_MS)
            row.append("%d step(s): %s %.1f s" % (steps, st, dt))
        print("     n = %-3d %s" % (n, "; ".join(row)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true", help="fewer trials per width")
    args = ap.parse_args()
    if z3 is None:
        print("FAIL: z3 is missing, and this script IS its solver: "
              "pip install z3-solver (SecurityProofsCode/CLAUDE.md)")
        return 1
    hs = load_suite()
    rep = Report()
    trials = 4 if args.quick else 20
    section1(hs, rep)
    section2(hs, rep, (8, 16, 32, 64, 256), 50)
    section3(hs, rep, (8, 16, 32, 64, 256), trials)
    section4(hs, rep)
    section5(hs, args.quick)
    print()
    if rep.fails:
        print("*** FAILED: %d of %d checks (%d n/a) -- the finding no longer reproduces "
              "as stated, or a control did not fire ***"
              % (len(rep.fails), len(rep.fails) + rep.passes, len(rep.na)))
        for f in rep.fails:
            print("    " + f)
        return 1
    print("*** OK: %d checks (%d n/a): the ZKP-NL private key is recovered from the "
          "public key at every width, and its signatures verify ***"
          % (rep.passes, len(rep.na)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
