#!/usr/bin/env bash
# HerraduraKEx — C build script
# Compiles the cryptographic suite, test suite, and CLI using gcc.
#
# Output binaries use the _c suffix to prevent collision with the Go build,
# which defaults to the same stem when invoked without -o.
#
# Dependencies:
#   gcc   — sudo apt-get install -y gcc
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # the repo root: scripts/ is one level down (TODO #472)

VERSION="$(sed -nE '1s/.*\(v([0-9]+\.[0-9]+\.[0-9]+)\).*/\1/p' README.md)"  # README title is the one version source
: "${VERSION:=unknown}"
SUITE_SRC="src/c/herradura_suite.c"
SUITE_BIN="bin/herradura_suite_c"
TESTS_SRC="tests/suite/herradura_tests.c"
TESTS_BIN="bin/herradura_tests_c"
CLI_SRC="src/c/herradura_cli.c"
CLI_BIN="bin/herradura_c"
CODEC_SRC="src/c/codec_selftest.c"
CODEC_BIN="bin/codec_selftest_c"

mkdir -p bin   # every build output goes under bin/ and nowhere else (TODO #472)

CC="${CC:-gcc}"
# TODO #482: each tool comes from the environment when set (make and ./configure
# pass the ones they found), else the name this script always used.

# ── dependency check ──────────────────────────────────────────────────────────
if ! command -v "${CC}" &>/dev/null; then
    echo "ERROR: ${CC} not found."
    echo "  Install: sudo apt-get install -y gcc"
    exit 1
fi

echo "=== HerraduraKEx v${VERSION} — C build ==="

echo "  Compiling suite..."
"${CC}" -O2 -o "${SUITE_BIN}" "${SUITE_SRC}"
echo "    -> ${SUITE_BIN}"

echo "  Compiling tests..."
"${CC}" -O2 -o "${TESTS_BIN}" "${TESTS_SRC}"
echo "    -> ${TESTS_BIN}"

echo "  Compiling CLI..."
"${CC}" -O2 -o "${CLI_BIN}" "${CLI_SRC}"
echo "    -> ${CLI_BIN}"

echo "  Compiling codec self-test (TODO #401)..."
"${CC}" -O2 -o "${CODEC_BIN}" "${CODEC_SRC}"
echo "    -> ${CODEC_BIN}"

echo ""
echo "Build complete. Run:"
echo "  ./${SUITE_BIN}"
echo "  ./${TESTS_BIN} [-r ROUNDS] [-t SECONDS]"
echo "  ./${CLI_BIN} --help"
echo "  ./${CODEC_BIN}"
