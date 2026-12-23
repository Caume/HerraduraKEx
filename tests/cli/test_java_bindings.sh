#!/usr/bin/env bash
# tests/cli/test_java_bindings.sh — TODO #192: builds and exercises the
# pure-Java herradurakex binding: KAT cross-check + round-trip self-test.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

# TODO #370: no JDK is a run that did not happen, not a pass (exit 2;
# HKX_ALLOW_SKIP=1 to override).
. "$ROOT/tests/cli/lib_build.sh"
hkx_require_built java

echo "=== scripts/build_java.sh ==="
bash scripts/build_java.sh

# TODO #314 pass 5: the Java BitArray conformance consumer.  It lives here
# rather than in test_kat_vectors.sh because this is where the Java toolchain is
# already built and on the path; the other three consumers run there.  ALL FOUR
# ports are now held to KAT/bitarray.json, which is what BITARRAY.md §8's pass 6
# was waiting for -- "the four agree" stops being a property of four people's
# care at one width and becomes a property of the code.
echo "=== herradurakex.VerifyBitArray (Java conformance, TODO #314 pass 5) ==="
java -cp bin/java herradurakex.VerifyBitArray KAT/bitarray.json

echo "=== herradurakex.KatVerify ==="
java -cp bin/java herradurakex.KatVerify KAT/classical_quartet.json

echo "=== herradurakex.SelfTest ==="
java -cp bin/java herradurakex.SelfTest

echo "PASS test_java_bindings"
