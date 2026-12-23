#!/usr/bin/env bash
# tests/cli/test_kat_vectors.sh — TODO #190: KAT/classical_quartet.json is current
# (the Python reference regenerates it byte-for-byte) and independently
# cross-checks against the Go herradura package.
#
# TODO #226 adds KAT/hkex_rnl.json on the same terms: the same generator emits
# both, --check covers both, and the Go verifier recomputes both.
#
# TODO #296 adds KAT/sampler_replay.json, and it needs no step of its own here:
# all four consumers below already read it.  --check REGENERATES it, which is
# Python's half (the generator drives the shipped samplers against the pinned
# stream, so a diff IS the Python replay) and also diffs the generated C view
# KAT/sampler_replay_vector.h; verify_kat_go.go, verify_kat_c and -- over in
# test_java_bindings.sh -- herradurakex.KatVerify each replay the same stream
# through their own port.  Four ports against one pinned vector is four ports
# against each other, so there is no separate cross-language step to write.
#
# TODO #297 adds KAT/operation_replay.json on exactly the same terms, one level
# up: whole randomised OPERATIONS rather than leaf samplers, with a fixed
# statement alongside the fixed stream.  Same four consumers, same generated C
# view (KAT/operation_replay_vector.h), same argument -- so again no step of its
# own.  If you add a THIRD vector of this shape, the thing to check is that all
# four consumers follow it, not that this script grew a section.
#
# TODO #303 adds a ROW rather than a vector -- hcred_prove_kkw, the operation
# TODO #302 §6 found pinned nowhere -- and it is the first one whose cost is
# worth knowing before you run this by hand.  One n=256 KKW prove, measured on
# an aarch64 SBC: C 0.7 s, Java 8.6 s, Go 38.5 s, Python 40.8 s -- the compiled
# consumers are NOT uniformly cheap, Go's KKW sits at interpreted-Python speed
# -- so `--check` and the Go cross-check each get about that much slower.  Go
# was already paying ~33 s per n=256 KKW VERIFY seven times over in the
# hcred_kkw[n256] block below, so this is about a sixth more of a cost that was
# already there, not a new order of magnitude.  n=256 is
# forced (HCRED_N and Hcred.N are compile-time constants) and
# (N_par, M, tau) = (4, 4, 2) is the cost choice; the generator asserts what
# that triple must still exercise.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

echo "=== KAT/generate_kat.py --check ==="
python3 KAT/generate_kat.py --check

# TODO #314: the BitArray conformance vectors.  --check verifies BOTH that
# bitarray.json is current AND that the generated C header transposed from it
# still matches -- the two cannot drift, on KAT/hcred_kkw_vector.h's precedent
# (TODO #266).  C (pass 2), Go (pass 3) and Python (pass 4) are in the gating
# set; Java joins at pass 5 (BITARRAY.md 8) and adds its consumer here.
# THIS IS NOT A CURRENCY CHECK: three INDEPENDENT implementations against ONE
# pinned answer is the cross-implementation check BITARRAY.md 7 describes, and
# it is what no round-trip or interop test can supply, because those compare a
# port against another port's OPINION.  The three do not even share an input
# file -- C reads the generated header, Go and Python read the JSON -- and the
# Python consumer's header says why checking a Python-generated vector from
# Python is not circular: the reference is a separate class in the generator,
# written against the document and sharing no code with the suite.
echo "=== KAT/generate_bitarray_kat.py --check (TODO #314) ==="
python3 KAT/generate_bitarray_kat.py --check

echo "=== tests/kat/verify_bitarray_c.c (C conformance, TODO #314 pass 2) ==="
mkdir -p bin
if ! cc -O2 -o bin/verify_bitarray_c tests/kat/verify_bitarray_c.c 2>/tmp/hkx_ba_cc.log; then
    echo "FAIL: could not compile tests/kat/verify_bitarray_c.c"
    cat /tmp/hkx_ba_cc.log
    exit 1
fi
./bin/verify_bitarray_c

# The Go consumer reads KAT/bitarray.json DIRECTLY -- encoding/json is in the
# standard library, so the generated C view exists for the dependency-free C
# tree alone and Go has no reason to consume a transposition of a file it can
# read.  It decodes with UseNumber: two cases carry integers above 2^53 and a
# float64 decode rounds one of them, which is the hazard CLAUDE.md records for
# nl_fscx_v3.json met for the first time here, and it FAILS rather than passing
# quietly (the consumer's own header says why).
echo "=== tests/kat/verify_bitarray_go.go (Go conformance, TODO #314 pass 3) ==="
mkdir -p bin && (cd tests/kat && go build -o ../../bin/verify_bitarray_go verify_bitarray_go.go) && ./bin/verify_bitarray_go   # its own module (tests/kat/go.mod); run from the root, where it reads KAT/

echo "=== tests/kat/verify_bitarray_py.py (Python conformance, TODO #314 pass 4) ==="
python3 tests/kat/verify_bitarray_py.py

echo "=== tests/kat/verify_kat_go.go (Go cross-check) ==="
mkdir -p bin && (cd tests/kat && go build -o ../../bin/verify_kat_go verify_kat_go.go) && ./bin/verify_kat_go   # its own module (tests/kat/go.mod); run from the root, where it reads KAT/

# TODO #266: C's consumer.  C had no KAT verifier of any kind before this, and
# is where two of the three KKW port bugs were -- both of them reader
# disagreements about a byte layout, which is what consuming another
# implementation's transcript catches and a self-round-trip cannot.  Compiled on
# demand rather than tracked, per TODO #229.
echo "=== tests/kat/verify_kat_c.c (C cross-check, TODO #266) ==="
# stderr is captured rather than discarded: herradura.h emits an SDF_ROUNDS
# #pragma message on every include, but discarding all of stderr to hide it
# would also hide a genuine compile error, leaving only a confusing "no such
# file" from the run below.  Show it only when the compile actually fails.
mkdir -p bin
if ! cc -O2 -o bin/verify_kat_c tests/kat/verify_kat_c.c 2>/tmp/hkx_kkw_cc.log; then
    echo "FAIL: could not compile tests/kat/verify_kat_c.c"
    cat /tmp/hkx_kkw_cc.log
    exit 1
fi
./bin/verify_kat_c

# Both files must exist; a missing one would otherwise pass silently, since
# --check only compares what it regenerates.
for f in KAT/classical_quartet.json KAT/hkex_rnl.json KAT/nl_fscx_v3.json \
         KAT/hcred_kkw.json KAT/sampler_replay.json \
         KAT/sampler_replay_vector.h KAT/operation_replay.json \
         KAT/operation_replay_vector.h; do
    [ -s "$f" ] || { echo "FAIL: $f missing or empty"; exit 1; }
done

echo "PASS test_kat_vectors"
