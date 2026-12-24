#!/usr/bin/env bash
# tests/fuzz/run_fuzz.sh — time-boxed manual fuzzing run for TODO #130.
#
# No CI exists in this repo (see CLAUDE.md: tests are run manually), so this
# script is the documented invocation point for all four fuzz surfaces:
# C codec (libFuzzer), Go codec (native go test -fuzz), Python codec
# (hypothesis), and CLI argument parsing (black-box argv fuzzer, all 3 CLIs).
#
# Usage: ./tests/fuzz/run_fuzz.sh [SECONDS_PER_TARGET]   (default: 30)
#   The Go targets take an input COUNT derived from it (see below, TODO #460);
#   HKX_GO_FUZZ_EXECS=N sets that count directly.
#
# Requires: clang (with -fsanitize=fuzzer support) for the C targets,
# go1.18+ for the Go target, python3-hypothesis for the Python target.
# All three are standard apt packages (clang, golang, python3-hypothesis).
set -euo pipefail
cd "$(dirname "$0")"
REPO="$(cd ../.. && pwd)"
OUT="$REPO/bin/fuzz"   # every build output goes under bin/ (TODO #472)
mkdir -p "$OUT"
SECS="${1:-30}"

echo "=== C codec: libFuzzer (b64_decode, der_parse_seq, pem_unwrap) ==="
for t in fuzz_b64_decode fuzz_der_parse_seq fuzz_pem_unwrap; do
    echo "-- $t --"
    clang -fsanitize=fuzzer,address,undefined -g -O1 -o "$OUT/$t" "$t.c"
    mkdir -p "corpus/${t#fuzz_}"
    "$OUT/$t" -max_total_time="$SECS" -close_fd_mask=3 "corpus/${t#fuzz_}"
done

echo
# TODO #460: the Go targets run a FIXED NUMBER of inputs (-fuzztime=Nx), not a
# wall-clock budget.  With -fuzztime=<duration>, internal/fuzz wraps the run in
# context.WithTimeout and, when it fires, calls stop(ctx.Err()); stop() drops that
# error only if it equals the CHILD context's Err(), and the child is cancelled a
# moment after the parent.  Losing that race turns a clean timeout into
# "context deadline exceeded" and a red run with no crasher (PR #431).  A count
# stops through stop(nil) and never creates the deadline.  A real crash still
# fails go test and saves the input under src/go/herradura/testdata/fuzz/.
# Default: 60,000 inputs per second of budget (CI's runner does ~110k/s), so the
# run fits the budget there; HKX_GO_FUZZ_EXECS overrides the count.
GO_EXECS="${HKX_GO_FUZZ_EXECS:-$((SECS * 60000))}"
echo "=== Go codec: native fuzz (FuzzPemUnwrap, FuzzDerParseSeq), ${GO_EXECS} inputs each ==="
( cd "$REPO/src/go" && go test ./herradura/ -run=xxx -fuzz=FuzzPemUnwrap   -fuzztime="${GO_EXECS}x" )
( cd "$REPO/src/go" && go test ./herradura/ -run=xxx -fuzz=FuzzDerParseSeq -fuzztime="${GO_EXECS}x" )

echo
echo "=== Python codec: hypothesis (der_parse_seq, pem_unwrap) ==="
python3 fuzz_codec_py.py

echo
echo "=== CLI argument parsing: all three CLIs (requires scripts/build_c.sh / scripts/build_go.sh already run) ==="
clang -fsanitize=address,undefined -g -O1 -o "$OUT/herradura_c_asan" "$REPO/src/c/herradura_cli.c"
python3 fuzz_cli_args.py --seconds "$SECS"

echo
echo "=== Fuzzing run complete ==="
