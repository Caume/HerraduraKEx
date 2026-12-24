#!/usr/bin/env bash
# HerraduraKEx — C sanitizer build script (TODO #188)
# Compiles the suite, test suite, and CLI with AddressSanitizer +
# UndefinedBehaviorSanitizer for local/CI memory-safety and UB auditing.
# Complements the manual constant-time audit (TODO #129/#182) and the
# tests/fuzz/ harness (TODO #130/#187), neither of which alone catches every
# memory-safety bug a normal, non-adversarial run can trip.
#
# Output binaries use an _asan suffix so they don't collide with the plain
# scripts/build_c.sh outputs (same rationale as scripts/build_c.sh's _c suffix vs. Go's
# unsuffixed default).
#
# Dependencies:
#   clang (with -fsanitize=address,undefined support)
#     sudo apt-get install -y clang
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # the repo root: scripts/ is one level down (TODO #472)

VERSION="$(sed -nE '1s/.*\(v([0-9]+\.[0-9]+\.[0-9]+)\).*/\1/p' README.md)"  # README title is the one version source
: "${VERSION:=unknown}"
SUITE_SRC="src/c/herradura_suite.c"
SUITE_BIN="bin/herradura_suite_c_asan"
TESTS_SRC="tests/suite/herradura_tests.c"
TESTS_BIN="bin/herradura_tests_c_asan"
CLI_SRC="src/c/herradura_cli.c"
CLI_BIN="bin/herradura_c_asan"
CODEC_SRC="src/c/codec_selftest.c"
CODEC_BIN="bin/codec_selftest_c_asan"

mkdir -p bin   # every build output goes under bin/ and nowhere else (TODO #472)

SAN_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -g -O1"

# ── dependency check ──────────────────────────────────────────────────────────
if ! command -v clang &>/dev/null; then
    echo "ERROR: clang not found."
    echo "  Install: sudo apt-get install -y clang"
    exit 1
fi

echo "=== HerraduraKEx v${VERSION} — C sanitizer build (ASan+UBSan) ==="

echo "  Compiling suite..."
clang ${SAN_FLAGS} -o "${SUITE_BIN}" "${SUITE_SRC}"
echo "    -> ${SUITE_BIN}"

echo "  Compiling tests..."
clang ${SAN_FLAGS} -o "${TESTS_BIN}" "${TESTS_SRC}"
echo "    -> ${TESTS_BIN}"

echo "  Compiling CLI..."
clang ${SAN_FLAGS} -o "${CLI_BIN}" "${CLI_SRC}"
echo "    -> ${CLI_BIN}"

echo "  Compiling codec self-test (TODO #401)..."
clang ${SAN_FLAGS} -o "${CODEC_BIN}" "${CODEC_SRC}"
echo "    -> ${CODEC_BIN}"

echo ""
echo "Build complete. Run:"
echo "  ./${TESTS_BIN} [-r ROUNDS] [-t SECONDS]      # security tests under ASan+UBSan"
echo "  ./${CLI_BIN} --help                          # CLI under ASan+UBSan"
echo "  ./${CODEC_BIN}                    # codec self-test under ASan+UBSan"
echo ""
echo "ASan/UBSan abort on the first detected issue (-fno-sanitize-recover=all);"
echo "a clean exit means nothing was caught in that run, not that nothing exists."
