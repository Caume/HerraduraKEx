#!/usr/bin/env bash
# HerraduraKEx — Go build script
# Compiles the cryptographic suite and test suite using go build.
#
# Dependencies:
#   go   — sudo apt-get install -y golang-go
#           (or install from https://go.dev/dl/ for a newer version)
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # the repo root: scripts/ is one level down (TODO #472)

VERSION="$(sed -nE '1s/.*\(v([0-9]+\.[0-9]+\.[0-9]+)\).*/\1/p' README.md)"  # README title is the one version source
: "${VERSION:=unknown}"
SUITE_SRC="src/go/herradura_suite.go"
SUITE_BIN="bin/herradura_suite_go"
GO_MOD_DIR="src/go"          # the herradurakex module: the suite, the herradura package, the CLI
TESTS_DIR="tests/suite"
TESTS_BIN="bin/herradura_tests_go"
CLI_BIN="bin/herradura_go"

mkdir -p bin   # every build output goes under bin/ and nowhere else (TODO #472)

# ── dependency check ──────────────────────────────────────────────────────────
GO="${GO:-go}"
# TODO #482: each tool comes from the environment when set (make and ./configure
# pass the ones they found), else the name this script always used.
if ! command -v "${GO}" &>/dev/null; then
    echo "ERROR: ${GO} not found."
    echo "  Install: sudo apt-get install -y golang-go"
    echo "  Or download: https://go.dev/dl/"
    exit 1
fi

echo "=== HerraduraKEx v${VERSION} — Go build ==="

echo "  Compiling suite..."
(cd "${GO_MOD_DIR}" && "${GO}" build -o "../../${SUITE_BIN}" "$(basename "${SUITE_SRC}")")
echo "    -> ${SUITE_BIN}"

echo "  Compiling tests..."
(cd "${TESTS_DIR}" && "${GO}" build -o "../../${TESTS_BIN}" herradura_tests.go)
echo "    -> ${TESTS_BIN}"

echo "  Compiling CLI..."
# The CLI is the package src/go/cli (TODO #469, #472): herradura_cli.go, the shell
# (herradura_shell.go) and its terminal layer, one herradura_tty_*.go set per
# platform, chosen by the //go:build tags in those files.
(cd "${GO_MOD_DIR}" && "${GO}" build -o "../../${CLI_BIN}" ./cli)
echo "    -> ${CLI_BIN}"

echo ""
echo "Build complete. Run:"
echo "  ./${SUITE_BIN}"
echo "  ./${TESTS_BIN} [-r ROUNDS] [-t SECONDS]"
echo "  ./${CLI_BIN} <command> [options]"
echo ""
echo "CLI tests (tests/cli/):"
echo "  bash tests/cli/test_go_keygen.sh"
echo "  bash tests/cli/test_go_encrypt.sh"
echo "  bash tests/cli/test_go_sign.sh"
echo "  bash tests/cli/test_go_encfile.sh"
echo "  bash tests/cli/test_go_interop.sh"
