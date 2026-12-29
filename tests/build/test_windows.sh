#!/usr/bin/env bash
# tests/build/test_windows.sh -- the Windows cross-build, `make windows` and
# `make dist-windows` (TODO #484), in a scratch copy of the tree, so the build
# never touches the checkout.
#
# What it holds, with mingw-w64 alone:
#   - configure reports `make windows` as available, and make windows writes
#     every Windows output under bin/windows/ and nothing outside it.
#   - each .exe and the .dll are PE files for x86-64 that import only system
#     DLLs: KERNEL32.dll and msvcrt.dll, and ADVAPI32.dll for the CLI's
#     owner-only ACL (TODO #486; nothing else to ship); the .cmd launchers
#     have CRLF line ends; the dist zip holds every file under one directory.
# And, where wine is present (CI installs it; HKX_REQUIRE_WINE=1 makes it a
# failure to lack it), the executables RUN:
#   - the codec self-test and the C harness pass;
#   - --help no longer calls the build experimental (TODO #486; the file
#     rules themselves are checked on a real Windows host, test_windows_acl.sh);
#   - byte-exact against the pinned KAT/pem artifacts: pkey --pubout reproduces
#     n64_alice_pub.pem, and dec of rkem_ct.pem writes message_rkem.bin, also
#     through stdout -- so no \n became \r\n in a file or on stdout;
#   - the CSPRNG: two genpkey runs give two different keys;
#   - a sign/verify round trip with the native Linux CLIs, both ways, for the
#     C and Go executables.
# Controls, each required to fail: make windows with a cross-compiler that fails;
# the .exe's verify of a signature over another message (after it accepted the
# right one).  A section that cannot run says n/a; it is never a pass.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MAKE=${MAKE:-make}
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-buildvcs=false"   # see test_make.sh

PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
check() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2"; fi; }
logcheck() { check "$1" "$2"; [ "$1" = 0 ] || tail -n 15 "$3" | sed 's/^/    | /'; }

MINGW_CC=${MINGW_CC:-x86_64-w64-mingw32-gcc}
if ! command -v "$MINGW_CC" > /dev/null 2>&1; then
    echo "n/a: no $MINGW_CC (sudo apt-get install -y gcc-mingw-w64-x86-64); nothing was tested"
    exit 2
fi
OBJDUMP=${OBJDUMP:-${MINGW_CC%gcc}objdump}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
SRC=$TMP/src W=$TMP/work
mkdir -p "$SRC" "$W"
(cd "$ROOT" && git ls-files -co --exclude-standard -z | xargs -0 tar -cf - --no-recursion 2>/dev/null) \
    | tar -xf - -C "$SRC"
cd "$SRC" || exit 1
touch "$TMP/marker"; sleep 1

# ── configure, make windows ─────────────────────────────────────────────────
./configure > "$TMP/configure.log" 2>&1
grep -E '^  windows +yes ' "$TMP/configure.log" > /dev/null
check $? "configure reports make windows as available"
"$MAKE" windows > "$TMP/windows.log" 2>&1
logcheck $? "make windows builds" "$TMP/windows.log"
B=bin/windows
for f in herradura_c.exe herradura_suite_c.exe herradura_tests_c.exe codec_selftest_c.exe \
         herradura_ffi.dll libherradura_ffi.dll.a herradura_py.cmd python/herradura_cli.py; do
    [ -f "$B/$f" ]; check $? "make windows wrote $B/$f"
done
HAVE_GO=0; [ -f "$B/herradura_go.exe" ] && HAVE_GO=1
if grep -q '^GO = ' config.mk; then
    [ "$HAVE_GO" = 1 ]; check $? "make windows wrote $B/herradura_go.exe (Go is configured)"
else echo "n/a: herradura_go.exe (no Go configured)"; fi
if grep -q '^JAVAC = ' config.mk; then
    [ -f "$B/herradura_java.cmd" ] && [ -f "$B/herradurakex.jar" ]
    check $? "make windows wrote the Java launcher and jar (a JDK is configured)"
else echo "n/a: herradura_java.cmd (no JDK configured)"; fi
stray=$(find . -newer "$TMP/marker" -type f ! -path './bin/*' ! -name config.mk ! -name config.skip | head -n 5)
[ -z "$stray" ]; check $? "make windows wrote nothing outside bin/${stray:+ (wrote: $stray)}"

# ── what was built, without running it ──────────────────────────────────────
pe_ok() {   # pe_ok FILE: a PE image for x86-64 (machine 0x8664)
    python3 - "$1" <<'EOF'
import struct, sys
b = open(sys.argv[1], 'rb').read()
o = struct.unpack_from('<I', b, 0x3c)[0] if b[:2] == b'MZ' else 0
sys.exit(0 if o and b[o:o + 4] == b'PE\0\0' and struct.unpack_from('<H', b, o + 4)[0] == 0x8664 else 1)
EOF
}
for f in "$B"/*.exe "$B"/herradura_ffi.dll; do
    pe_ok "$f"; check $? "$(basename "$f") is a PE image for x86-64"
done
if command -v "$OBJDUMP" > /dev/null 2>&1; then
    for f in "$B"/*_c.exe "$B"/herradura_ffi.dll; do
        extra=$("$OBJDUMP" -p "$f" | sed -n 's/^.*DLL Name: //p' | tr 'A-Z' 'a-z' \
                | grep -vx -e kernel32.dll -e msvcrt.dll -e advapi32.dll | tr '\n' ' ')
        [ -z "$extra" ]; check $? "$(basename "$f") imports only KERNEL32, msvcrt and ADVAPI32${extra:+ (also: $extra)}"
    done
    # Into a file first: grep -q stopping early would SIGPIPE objdump (pipefail).
    "$OBJDUMP" -p "$B/herradura_ffi.dll" > "$TMP/dll.txt" 2>&1
    # The name as a word in the export table's name list: binutils releases lay
    # that line out differently (some print an ordinal and hint before it).
    sed -n '/\[Ordinal\/Name Pointer\] Table/,/^$/p' "$TMP/dll.txt" > "$TMP/exports.txt"
    grep -qw hffi_hkex_gf_pubkey "$TMP/exports.txt"
    rc=$?; check $rc "herradura_ffi.dll exports the FFI functions (hffi_hkex_gf_pubkey)"
    [ "$rc" = 0 ] || sed -n '1,15p' "$TMP/dll.txt" "$TMP/exports.txt" | sed 's/^/    | /'
else echo "n/a: import tables ($OBJDUMP not found)"; fi
for f in "$B"/*.cmd; do
    python3 -c 'import sys; b = open(sys.argv[1], "rb").read(); sys.exit(0 if b.count(b"\n") == b.count(b"\r\n") > 0 else 1)' "$f"
    check $? "$(basename "$f") has CRLF line ends"
done
"$MAKE" dist-windows > "$TMP/dist.log" 2>&1
logcheck $? "make dist-windows" "$TMP/dist.log"
Z=$(ls bin/dist/herradurakex-*-windows-x86_64.zip 2>/dev/null | head -n 1)
if [ -n "$Z" ]; then
    python3 - "$Z" "$B" <<'EOF'
import os, sys, zipfile
names = zipfile.ZipFile(sys.argv[1]).namelist()
top = {n.split('/')[0] for n in names}
want = {os.path.relpath(os.path.join(d, f), sys.argv[2]).replace(os.sep, '/')
        for d, _, fs in os.walk(sys.argv[2]) for f in fs}
sys.exit(0 if len(top) == 1 and {n.split('/', 1)[1] for n in names} == want else 1)
EOF
    check $? "the dist zip holds every file of bin/windows/, under one directory"
else fail "make dist-windows wrote no zip"; fi

# Control: a cross-compiler that fails must fail the build.
"$MAKE" windows MINGW_CC=false > /dev/null 2>&1
[ $? -ne 0 ]; check $? "control: make windows with a cross-compiler that fails, fails"

# ── run it, under wine ──────────────────────────────────────────────────────
WINE=${WINE:-}
if [ -z "$WINE" ]; then
    for w in wine wine64 /usr/lib/wine/wine64; do
        command -v "$w" > /dev/null 2>&1 && { WINE=$(command -v "$w"); break; }
    done
fi
if [ -z "$WINE" ]; then
    if [ "${HKX_REQUIRE_WINE:-0}" = 1 ]; then fail "wine is installed (HKX_REQUIRE_WINE=1)"
    else echo "n/a: no wine here; the executables were built but not run"; fi
else
    export WINEPREFIX=$TMP/wineprefix WINEDEBUG=-all
    wrun() { "$WINE" "$@" 2> "$TMP/wine.err"; }
    K=$SRC/KAT/pem
    E=$SRC/$B
    # The native CLIs to round-trip against.
    "$MAKE" c > "$TMP/c.log" 2>&1; logcheck $? "the native C CLI builds" "$TMP/c.log"
    NATIVE="c"
    if [ "$HAVE_GO" = 1 ]; then
        "$MAKE" go > "$TMP/go.log" 2>&1 && NATIVE="c go"
    fi
    cd "$W" || exit 1
    wrun "$E/codec_selftest_c.exe" > codec.out; grep -q '\*\*\* OK' codec.out
    check $? "codec_selftest_c.exe passes under wine"
    wrun "$E/herradura_tests_c.exe" -r 1 -t 0.05 > tests.out; grep -q '^\*\*\* OK' tests.out
    check $? "herradura_tests_c.exe passes under wine (-r 1 -t 0.05)"
    exes="c"; [ "$HAVE_GO" = 1 ] && exes="c go"
    for x in $exes; do
        X="$E/herradura_$x.exe"
        wrun "$X" --help > help.out 2>&1
        grep -q 'Usage: herradura_' help.out && ! grep -qi 'experimental' help.out
        check $? "$x.exe --help prints the usage and no longer calls the build experimental"
        wrun "$X" pkey --in "$K/n64_alice_priv.pem" --pubout --out "${x}_pub.pem" > /dev/null
        cmp -s "${x}_pub.pem" "$K/n64_alice_pub.pem"
        check $? "$x.exe pkey --pubout reproduces KAT/pem/n64_alice_pub.pem byte for byte"
        wrun "$X" dec --algo hpke-rnl-kem --key "$K/rkem_priv.pem" --in "$K/rkem_ct.pem" --out "${x}_pt.bin" > /dev/null
        cmp -s "${x}_pt.bin" "$K/message_rkem.bin"
        check $? "$x.exe dec of rkem_ct.pem writes message_rkem.bin byte for byte"
        wrun "$X" dec --algo hpke-rnl-kem --key "$K/rkem_priv.pem" --in "$K/rkem_ct.pem" --out - > "${x}_pt_stdout.bin"
        cmp -s "${x}_pt_stdout.bin" "$K/message_rkem.bin"
        check $? "$x.exe writes the same bytes to stdout (binary mode, no \\r\\n)"
        wrun "$X" genpkey --algo hpks --out "${x}_k1.pem" > /dev/null
        wrun "$X" genpkey --algo hpks --out "${x}_k2.pem" > /dev/null
        [ -s "${x}_k1.pem" ] && [ -s "${x}_k2.pem" ] && ! cmp -s "${x}_k1.pem" "${x}_k2.pem" \
            && ! grep -q $'\r' "${x}_k1.pem"
        check $? "$x.exe genpkey draws fresh keys from the CSPRNG (two runs differ, no \\r)"
        wrun "$X" pkey --in "${x}_k1.pem" --pubout --out "${x}_k1.pub" > /dev/null
        printf 'a message from wine\n' > msg; printf 'another message\n' > msg2
        wrun "$X" sign --algo hpks --key "${x}_k1.pem" --in msg --out "${x}.sig" > /dev/null
        for n in $NATIVE; do
            "$SRC/bin/herradura_$n" verify --algo hpks --pubkey "${x}_k1.pub" --in msg --sig "${x}.sig" > /dev/null 2>&1
            check $? "a signature by $x.exe verifies with the native $n CLI"
            "$SRC/bin/herradura_$n" genpkey --algo hpks --out "n_$n.pem" > /dev/null 2>&1
            "$SRC/bin/herradura_$n" pkey --in "n_$n.pem" --pubout --out "n_$n.pub" > /dev/null 2>&1
            "$SRC/bin/herradura_$n" sign --algo hpks --key "n_$n.pem" --in msg --out "n_$n.sig" > /dev/null 2>&1
            wrun "$X" verify --algo hpks --pubkey "n_$n.pub" --in msg --sig "n_$n.sig" > /dev/null
            check $? "a signature by the native $n CLI verifies with $x.exe"
            wrun "$X" verify --algo hpks --pubkey "n_$n.pub" --in msg2 --sig "n_$n.sig" > /dev/null
            [ $? -ne 0 ]; check $? "control: $x.exe refuses that signature over another message"
        done
    done
fi

echo "Results: $PASS PASS / $FAIL FAIL"
[ "$FAIL" -eq 0 ]
