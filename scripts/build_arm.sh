#!/usr/bin/env bash
# HerraduraKEx — ARM Thumb-2 build script
# Cross-compiles the demos (src/arm/<algorithm>.s, one program per algorithm
# over the shared src/arm/core.s; TODO #425) and the tests from ARM Thumb-2
# assembly using
# arm-linux-gnueabi-gcc.  Produces ELF binaries runnable under qemu-arm.
#
# Dependencies (build):
#   arm-linux-gnueabi-gcc + ARM sysroot
#     sudo apt-get install -y gcc-arm-linux-gnueabi libc6-dev-armel-cross
#   (libc6-armel-cross alone is runtime-only — no crt1.o/headers to link
#    against; libc6-dev-armel-cross is the actual cross-dev package, found
#    via TODO #139's Docker quickstart work)
#
# Dependencies (run — see scripts/run_arm.sh):
#   qemu-arm
#     sudo apt-get install -y qemu-user
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."   # the repo root: scripts/ is one level down (TODO #472)

VERSION="$(sed -nE '1s/.*\(v([0-9]+\.[0-9]+\.[0-9]+)\).*/\1/p' README.md)"  # README title is the one version source
: "${VERSION:=unknown}"
DEMO_DIR="src/arm"
DEMO_BIN_DIR="bin/demos"
DEMO_SRCS=()
for SRC in "${DEMO_DIR}"/*.s; do
    [ "$(basename "${SRC}")" = "core.s" ] || DEMO_SRCS+=("${SRC}")
done
if (( ${#DEMO_SRCS[@]} == 0 )); then
    echo "ERROR: no demo programs under ${DEMO_DIR}"; exit 1
fi
TESTS_SRC="tests/suite/herradura_tests.s"
TESTS_BIN="bin/herradura_tests_arm"

ARM_CC="${ARM_CC:-arm-linux-gnueabi-gcc}"   # TODO #482: overridable
ARM_SYSROOT_LIB="/usr/arm-linux-gnueabi/lib"

# ── dependency checks ─────────────────────────────────────────────────────────
if ! command -v "${ARM_CC}" &>/dev/null; then
    echo "ERROR: ${ARM_CC} not found."
    echo "  Install: sudo apt-get install -y gcc-arm-linux-gnueabi"
    exit 1
fi

if [ ! -f "${ARM_SYSROOT_LIB}/crt1.o" ]; then
    echo "ERROR: ARM sysroot not found at ${ARM_SYSROOT_LIB}/crt1.o"
    echo "  Install: sudo apt-get install -y libc6-dev-armel-cross"
    exit 1
fi

echo "=== HerraduraKEx v${VERSION} — ARM Thumb-2 build ==="

# ── TODO #234 / #350 gate guard ───────────────────────────────────────────────
# The test harness and (since TODO #350) the suite demo count "[FAIL]" markers
# inside hprintf, so every printf call site has to route through it.  A bare
# `bl printf` silently leaves its output ungated; the ones that legitimately
# need one (the verdict lines, hprintf's own tail call) are marked GATE-EXEMPT.
for SRC in "${DEMO_DIR}/core.s" "${DEMO_SRCS[@]}" "${TESTS_SRC}"; do
    UNGATED=$(grep -n 'b\(l\)\?[[:space:]]\+printf\b' "${SRC}" | grep -v 'GATE-EXEMPT' || true)
    if [ -n "${UNGATED}" ]; then
        echo "ERROR: ungated printf call site(s) in ${SRC}:"
        echo "${UNGATED}"
        echo "  Use 'bl hprintf' so the [FAIL] gate sees the output (TODO #234/#350),"
        echo "  or mark the line GATE-EXEMPT if it must bypass the counter."
        exit 1
    fi
done

# ── TODO #349 IT-flag guard ───────────────────────────────────────────────────
# Under .syntax unified a plain `sub` / `add` / ... assembles to the .W form,
# which does NOT set the flags, so an IT block straight after it tests whatever
# an earlier instruction left.  rnl_poly_mul's and rnl_ntt's `sub; it mi; addmi #q`
# reductions did exactly that: c*s came out wrong and the ZKP-RNL signer rejected
# all 200 attempts, while HKEX-RNL -- both parties sharing the same multiply --
# still agreed.  Use the S form, or mark the line FLAGS-OK if the flags an IT
# reads really are an earlier instruction's.
for SRC in "${DEMO_DIR}/core.s" "${DEMO_SRCS[@]}" "${TESTS_SRC}"; do
    STALE=$(awk -v F="${SRC}" '
        prev ~ /^[[:space:]]+(add|sub|rsb|adc|sbc|and|orr|eor|bic|lsl|lsr|asr|ror|mul|mov|mvn|uxth|uxtb|ldr|str)[[:space:]]/ &&
        prev !~ /FLAGS-OK/ && $0 ~ /^[[:space:]]+it[te]*[[:space:]]+[a-z][a-z]/ {
            print F ":" NR-1 ": " prev
        }
        { prev = $0 }' "${SRC}")
    if [ -n "${STALE}" ]; then
        echo "ERROR: an IT block reads flags the instruction before it does not set:"
        echo "${STALE}"
        echo "  Use the flag-setting form (subs, adds, ...) or mark it FLAGS-OK (TODO #349)."
        exit 1
    fi
done

# Each demo .includes core.s, so the assembler is told where it is.
mkdir -p "${DEMO_BIN_DIR}"   # every build output goes under bin/ (TODO #472)
echo "  Compiling ${#DEMO_SRCS[@]} demos..."
for SRC in "${DEMO_SRCS[@]}"; do
    BIN="${DEMO_BIN_DIR}/$(basename "${SRC}" .s)_arm"
    "${ARM_CC}" -O2 \
        -L"${ARM_SYSROOT_LIB}" \
        -B"${ARM_SYSROOT_LIB}" \
        -Wa,-I,"${DEMO_DIR}" \
        -o "${BIN}" "${SRC}"
    echo "    -> ${BIN}"
done

echo "  Compiling tests..."
"${ARM_CC}" -O2 \
    -L"${ARM_SYSROOT_LIB}" \
    -B"${ARM_SYSROOT_LIB}" \
    -o "${TESTS_BIN}" "${TESTS_SRC}"
echo "    -> ${TESTS_BIN}"

echo ""
echo "Build complete. Run with: ./scripts/run_arm.sh"
echo "  (requires qemu-arm — sudo apt-get install -y qemu-user)"
