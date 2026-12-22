#!/usr/bin/env bash
# HerraduraKEx — Go build script
# Compiles the cryptographic suite and test suite using go build.
#
# Dependencies:
#   go   — sudo apt-get install -y golang-go
#           (or install from https://go.dev/dl/ for a newer version)
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

VERSION="$(sed -nE '1s/.*\(v([0-9]+\.[0-9]+\.[0-9]+)\).*/\1/p' README.md)"  # README title is the one version source
: "${VERSION:=unknown}"
SUITE_SRC="Herradura cryptographic suite.go"
SUITE_BIN="Herradura cryptographic suite_go"
TESTS_DIR="CryptosuiteTests"
TESTS_BIN="Herradura_tests_go"
CLI_DIR="HerraduraCli"
CLI_BIN="herradura_cli_go"

# ── dependency check ──────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
    echo "ERROR: go not found."
    echo "  Install: sudo apt-get install -y golang-go"
    echo "  Or download: https://go.dev/dl/"
    exit 1
fi

echo "=== HerraduraKEx v${VERSION} — Go build ==="

echo "  Compiling suite..."
go build -o "${SUITE_BIN}" "${SUITE_SRC}"
echo "    -> ${SUITE_BIN}"

echo "  Compiling tests..."
(cd "${TESTS_DIR}" && go build -o "${TESTS_BIN}" Herradura_tests.go)
echo "    -> ${TESTS_DIR}/${TESTS_BIN}"

echo "  Compiling CLI..."
# TODO #469: the CLI is herradura_cli.go plus the shell (herradura_shell.go) and
# its terminal layer, one herradura_tty_*.go set per platform.  A file list, not
# the package: HerraduraCli/ also holds the C CLI, which `go build .` refuses.  A
# file list ignores build tags, so the platform's files are chosen here; the tags
# in them say the same for go vet and editors.
case "$(go env GOOS)" in
    linux)                                     TTY_GO="herradura_tty_unix.go herradura_tty_linux.go" ;;
    darwin|freebsd|netbsd|openbsd|dragonfly)   TTY_GO="herradura_tty_unix.go herradura_tty_bsd.go" ;;
    *)                                         TTY_GO="herradura_tty_other.go" ;;
esac
# shellcheck disable=SC2086
(cd "${CLI_DIR}" && go build -o "${CLI_BIN}" herradura_cli.go herradura_shell.go ${TTY_GO})
echo "    -> ${CLI_DIR}/${CLI_BIN}"

echo ""
echo "Build complete. Run:"
echo "  ./${SUITE_BIN}"
echo "  ./${TESTS_DIR}/${TESTS_BIN} [-r ROUNDS] [-t SECONDS]"
echo "  ./${CLI_DIR}/${CLI_BIN} <command> [options]"
echo ""
echo "CLI tests (CliTest/):"
echo "  bash CliTest/test_go_keygen.sh"
echo "  bash CliTest/test_go_encrypt.sh"
echo "  bash CliTest/test_go_sign.sh"
echo "  bash CliTest/test_go_encfile.sh"
echo "  bash CliTest/test_go_interop.sh"
