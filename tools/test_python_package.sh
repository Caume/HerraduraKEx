#!/usr/bin/env bash
# tools/test_python_package.sh -- build the pip package's wheel, install it away from
# the checkout, and run the installed `herradurakex` command (TODO #473).
#
# No CI job built or ran the package, so when TODO #467 added a CLI module and no
# _vendor/ link for it, the installed CLI died with ModuleNotFoundError on every
# secret prompt while every test of the checkout passed.  This holds the INSTALLED
# command to the checkout's CLI:
#   - accept controls: --help, a genpkey / pkey --pubout / dgst / sign / verify round
#     trip, with --pubout and dgst byte-identical to the checkout's CLI and each CLI
#     verifying the other's signature;
#   - the module #473 lost: a secret flag without a value off a terminal, and
#     `shell` off a terminal, are each REFUSED by name (exit 1), with no traceback;
#   - `import herradurakex` reports pyproject.toml's version;
#   - negative control: the same checks against a wheel built WITHOUT
#     herradura_shell.py's link must FAIL, so this test would have caught #473.
#
# The wheel is built with the system setuptools (no network: no build isolation).
# It is installed with pip into a fresh virtualenv when `python3 -m venv` works,
# otherwise unpacked into an empty directory (what pip does for a pure wheel), and
# run from a directory outside the checkout with the user site disabled, so
# nothing from the checkout can be imported by accident.  Exit 2 if no wheel can be
# built at all (nothing ran).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP=$(mktemp -d)
[ -n "${HKX_KEEP_TMP:-}" ] && echo "keeping $TMP" || trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
check() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2"; fi; }

# build NAME [drop-link]: a wheel from the committed tree plus the working tree's
# package files, in a scratch copy (the build writes build/ and *.egg-info).
build() {
    local name=$1 drop=${2:-} src="$TMP/src_$1"
    mkdir -p "$src" "$TMP/whl_$name"
    (cd "$ROOT" && tar --exclude=./.git --exclude='./build' --exclude='*.egg-info' \
        --exclude='__pycache__' -cf - pyproject.toml README.md LICENSE* herradurakex \
        HerraduraCli/*.py "Herradura cryptographic suite.py") | tar -xf - -C "$src"
    [ -n "$drop" ] && rm -f "$src/herradurakex/_vendor/HerraduraCli/$drop"
    (cd "$src" && python3 -c "from setuptools import build_meta as b; b.build_wheel('$TMP/whl_$name')") \
        > "$TMP/build_$name.log" 2>&1
    ls "$TMP/whl_$name"/*.whl 2>/dev/null | head -1
}

# install NAME WHEEL: prints the command that runs the installed CLI.
install() {
    local name=$1 whl=$2
    if python3 -m venv "$TMP/venv_$name" >/dev/null 2>&1 && [ -x "$TMP/venv_$name/bin/pip" ]; then
        "$TMP/venv_$name/bin/pip" install -q --no-deps --no-index "$whl" >/dev/null 2>&1 \
            && { echo "$TMP/venv_$name/bin/herradurakex"; return; }
    fi
    mkdir -p "$TMP/site_$name"
    python3 -m zipfile -e "$whl" "$TMP/site_$name"
    cat > "$TMP/hkx_$name" <<EOF
#!/bin/sh
exec python3 -s -c 'import sys; sys.path.insert(0, "$TMP/site_$name"); sys.argv[0] = "herradurakex"; from herradurakex.cli import main; main()' "\$@"
EOF
    chmod +x "$TMP/hkx_$name"
    echo "$TMP/hkx_$name"
}

# checks NAME CMD: the refusal checks, for the real wheel and the control.  Prints
# how many of the two refusals came out right.
refusals() {
    local cmd=$1 run="$TMP/run_$2" ok=0 rc
    mkdir -p "$run"
    rc=0; (cd "$run" && "$cmd" genpkey --algo hpks --passphrase --out p.pem </dev/null) \
        > "$run/p.out" 2> "$run/p.err" || rc=$?
    [ "$rc" = 1 ] && grep -q "given without a value and stdin is not a terminal" "$run/p.err" \
        && ! grep -q Traceback "$run/p.err" && [ ! -e "$run/p.pem" ] && ok=$((ok + 1))
    rc=0; (cd "$run" && "$cmd" shell </dev/null) > "$run/s.out" 2> "$run/s.err" || rc=$?
    [ "$rc" = 1 ] && grep -q "must both be terminals" "$run/s.err" \
        && ! grep -q Traceback "$run/s.err" && ok=$((ok + 1))
    echo $ok
}

WHL=$(build real)
if [ -z "$WHL" ]; then
    echo "n/a: no wheel could be built (is setuptools installed?); nothing ran"
    tail -5 "$TMP/build_real.log"
    exit 2
fi
HKX=$(install real "$WHL")
case "$HKX" in */venv_*) echo "installed with pip into a virtualenv" ;;
                *)        echo "installed by unpacking the wheel (no python3 -m venv with pip here)" ;; esac
CHECKOUT=(python3 "$ROOT/HerraduraCli/herradura.py")
R="$TMP/run"; mkdir -p "$R"; cd "$R" || exit 1
printf 'package smoke test\n' > m.txt

# ── accept controls: the installed CLI works and agrees with the checkout's ──
"$HKX" --help > help.out 2>&1; check $? "the installed herradurakex --help exits 0"
"$HKX" genpkey --algo hpks --out a.pem 2>/dev/null && [ -s a.pem ]
check $? "the installed CLI generates a key"
"$HKX" pkey --in a.pem --pubout --out pkg.pub && "${CHECKOUT[@]}" pkey --in a.pem --pubout --out co.pub \
    && cmp -s pkg.pub co.pub
check $? "pkey --pubout is byte-identical to the checkout's CLI"
"$HKX" dgst --in m.txt --out pkg.dg && "${CHECKOUT[@]}" dgst --in m.txt --out co.dg && cmp -s pkg.dg co.dg
check $? "dgst is byte-identical to the checkout's CLI"
"$HKX" sign --algo hpks --key a.pem --in m.txt --out pkg.sig \
    && "${CHECKOUT[@]}" verify --algo hpks --pubkey co.pub --in m.txt --sig pkg.sig > /dev/null
check $? "the checkout's CLI verifies a signature the installed CLI made"
"${CHECKOUT[@]}" sign --algo hpks --key a.pem --in m.txt --out co.sig \
    && "$HKX" verify --algo hpks --pubkey pkg.pub --in m.txt --sig co.sig > /dev/null
check $? "the installed CLI verifies a signature the checkout's CLI made"

# ── the module #473 lost ─────────────────────────────────────────────────────
[ "$(refusals "$HKX" real)" = 2 ]
check $? "a secret flag without a value, and shell, off a terminal are refused by name (no traceback)"

# ── the version the package reports ──────────────────────────────────────────
want=$(sed -n 's/^version *= *"\([0-9.]*\)".*/\1/p' "$ROOT/pyproject.toml")
case "$HKX" in
    */venv_*) py="$(dirname "$HKX")/python" ;;
    *)        py="python3 -s -c" ;;
esac
if [ "${py%% *}" = python3 ]; then
    got=$(python3 -s -c "import sys; sys.path.insert(0, '$TMP/site_real'); import herradurakex; print(herradurakex.__version__)")
else
    got=$("$py" -c "import herradurakex; print(herradurakex.__version__)")
fi
[ "$got" = "$want" ]; check $? "import herradurakex reports pyproject.toml's version ($got = $want)"

# ── negative control: the #473 wheel must fail the refusal checks ────────────
BAD=$(build bad herradura_shell.py)
if [ -n "$BAD" ]; then
    BADHKX=$(install bad "$BAD")
    [ "$(refusals "$BADHKX" bad)" = 0 ]
    check $? "control: a wheel without herradura_shell.py's link fails both refusal checks (the test sees #473)"
else
    fail "control: the wheel without herradura_shell.py's link could not be built"
fi

echo
echo "Results: $PASS PASS / $FAIL FAIL"
[ "$FAIL" = 0 ]
