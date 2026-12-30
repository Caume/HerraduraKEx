#!/usr/bin/env bash
# tests/build/test_make.sh -- ./configure, the Makefile, make install and
# make uninstall (TODO #482), in a scratch copy of the tree, so a build or a
# `make clean` here never touches the checkout.
#
# What it holds:
#   - configure finds what this machine has, and turns a missing tool off with a
#     reason that `make all` prints; `make <lang>` for a missing tool fails.
#   - make all builds each enabled language's outputs, and writes nothing outside
#     bin/ (configure's config.mk / config.skip aside).
#   - make lib builds each enabled language's library.
#   - make install to a real PREFIX: the installed CLIs, run from outside the
#     tree, sign and verify across languages (so the installed launchers are what
#     runs), and a C program builds and runs against the installed library with
#     pkg-config's flags.
#   - make uninstall removes every file install wrote, and the project's own
#     directories; shared ones are kept.  The same with DESTDIR staging, whose
#     launchers name PREFIX, never the staging directory.
#   - make clean leaves only the two tracked launchers in bin/.
#   - BSD make (bmake), when present, builds, installs and uninstalls the C target.
#   - macOS (TODO #483): the library is libherradura_ffi.V.dylib, and its
#     install_name is its installed path, so a program runs with no
#     DYLD_LIBRARY_PATH.  HKX_REQUIRE_LANGS lists the languages that must be on.
# Controls, each required to fail: `make c CC=false`; an install whose PREFIX
# cannot be written; a file left behind is seen (one is planted and must be
# reported before it is removed).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MAKE=${MAKE:-make}
# The scratch copy is not a git checkout; Go would otherwise take any .git
# above it (an empty /tmp/.git is enough) as its VCS and fail to stamp it.
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-buildvcs=false"

PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
check() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2"; fi; }
# logcheck RC MSG LOG: check, and on a failure show the log's last lines.
logcheck() { check "$1" "$2"; [ "$1" = 0 ] || tail -n 15 "$3" | sed 's/^/    | /'; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
SRC=$TMP/src PFX=$TMP/pfx STAGE=$TMP/stage W=$TMP/work
mkdir -p "$SRC" "$W"
# Every tracked file plus the working tree's new ones, as they are now.
(cd "$ROOT" && git ls-files -co --exclude-standard -z | xargs -0 tar -cf - --no-recursion 2>/dev/null) \
    | tar -xf - -C "$SRC"
cd "$SRC" || exit 1
touch "$TMP/marker"; sleep 1

# ── configure ──────────────────────────────────────────────────────────────
./configure --prefix="$PFX" > "$TMP/configure.log" 2>&1
logcheck $? "./configure runs" "$TMP/configure.log"
ENABLED=$(sed -n 's/^ENABLED = //p' config.mk)
echo "  enabled: $ENABLED"
case " $ENABLED " in *" c "*) ;; *) fail "the C target is enabled (this test needs a C compiler)" ;; esac
on() { case " $ENABLED " in *" $1 "*) return 0 ;; esac; return 1; }
# HKX_REQUIRE_LANGS (CI sets it per runner, TODO #483): languages configure must
# find here, so a toolchain the runner lost turns into a failure, not an n/a.
for l in ${HKX_REQUIRE_LANGS:-}; do
    on "$l"; check $? "configure enabled $l, which this runner must have${ENABLED:+ (enabled: $ENABLED)}"
done

GO=/nonexistent/go ./configure --prefix="$PFX" > "$TMP/configure_nogo.log" 2>&1
grep -q '^go: go not found' config.skip
check $? "a missing Go is turned off, with the reason, in config.skip"
grep -q 'install' < <(grep -E '^  go +no ' "$TMP/configure_nogo.log")
check $? "configure's summary names how to install the missing tool"
"$MAKE" go GO=/nonexistent/go > "$TMP/make_nogo.log" 2>&1
[ $? -ne 0 ] && grep -q 'not found' "$TMP/make_nogo.log"
check $? "make go with no Go fails, naming it"
GO=/nonexistent/go ./configure --prefix="$PFX" --enable-go > /dev/null 2>&1
[ $? -ne 0 ]; check $? "--enable-go with no Go is an error"
./configure --prefix="$PFX" > /dev/null 2>&1

# ── make all ───────────────────────────────────────────────────────────────
"$MAKE" all > "$TMP/all.log" 2>&1
logcheck $? "make all builds every enabled language" "$TMP/all.log"
want() {   # want LANG FILE...: each FILE exists if LANG is enabled
    local l=$1; shift
    on "$l" || { echo "n/a: $l not enabled here"; return; }
    local f ok=0
    for f in "$@"; do [ -e "$f" ] || { ok=1; echo "  missing $f"; }; done
    check $ok "make all built the $l outputs"
}
want c bin/herradura_c bin/herradura_suite_c bin/herradura_tests_c
want go bin/herradura_go bin/herradura_suite_go bin/herradura_tests_go
want java bin/java/herradurakex/HerraduraCli.class
want asm bin/herradura_tests_i386
want s bin/herradura_tests_arm
want arduino bin/herradura_tests_avr.elf
stray=$(find . -newer "$TMP/marker" -type f ! -path './bin/*' ! -name config.mk ! -name config.skip \
        ! -path '*/__pycache__/*' | head -n 5)
[ -z "$stray" ]; check $? "make all wrote nothing outside bin/${stray:+ (found: $stray)}"

# ── make lib ───────────────────────────────────────────────────────────────
"$MAKE" lib > "$TMP/lib.log" 2>&1
logcheck $? "make lib builds the libraries" "$TMP/lib.log"
V=$(sed -n 's/^VERSION = //p' config.mk)
# The FFI shim's versioned name: .so.V on Linux, .V.dylib on macOS (TODO #483).
case $(uname -s) in Darwin) SOV=libherradura_ffi.$V.dylib ;; *) SOV=libherradura_ffi.so.$V ;; esac
[ -f "bin/lib/$SOV" ]; check $? "make lib built bin/lib/$SOV"
[ -f bin/arduino/Herradura32.zip ] && python3 -c 'import sys, zipfile; n = zipfile.ZipFile(sys.argv[1]).namelist(); sys.exit(not any(x.endswith("library.properties") for x in n))' bin/arduino/Herradura32.zip
check $? "make lib built the Arduino library zip, with its library.properties"
if on java; then [ -f bin/java/herradurakex.jar ]; check $? "make lib built bin/java/herradurakex.jar"; fi
if grep -q '^HAVE_SETUPTOOLS = yes' config.mk; then
    ls bin/python/herradurakex-"$V"-*.whl > /dev/null 2>&1; check $? "make lib built the Python wheel"
else echo "n/a: no setuptools, no wheel"; fi

# ── make install, to a real PREFIX ─────────────────────────────────────────
"$MAKE" install > "$TMP/install.log" 2>&1
logcheck $? "make install" "$TMP/install.log"
cd "$W" || exit 1
echo hello > m.txt
CLIS=""
for c in c go py java; do [ -x "$PFX/bin/herradura_$c" ] && CLIS="$CLIS $c"; done
echo "  installed CLIs:$CLIS"
"$PFX/bin/herradura_c" genpkey --algo hpks --out k.pem > /dev/null 2>&1 &&
    "$PFX/bin/herradura_c" pkey --in k.pem --pubout --out k.pub > /dev/null 2>&1
check $? "the installed C CLI makes a key, outside the tree"
for s in $CLIS; do
    "$PFX/bin/herradura_$s" sign --algo hpks --key k.pem --in m.txt --out "m_$s.sig" > /dev/null 2>&1 || { fail "installed $s signs"; continue; }
    ok=0
    for v in $CLIS; do
        { _po=$("$PFX/bin/herradura_$v" verify --algo hpks --pubkey k.pub --in m.txt --sig "m_$s.sig" 2>&1) && grep -q 'Signature OK' <<<"$_po"; } || ok=1
    done
    check $ok "a signature by the installed $s CLI verifies with every installed CLI"
done
echo tampered > t.txt
"$PFX/bin/herradura_c" verify --algo hpks --pubkey k.pub --in t.txt --sig m_c.sig > /dev/null 2>&1
[ $? -ne 0 ]; check $? "control: the installed CLI refuses a signature over another message"
grep -q "$PFX/lib/herradurakex/python/herradura_cli.py" "$PFX/bin/herradura_py"
check $? "the installed herradura_py runs the installed sources, not the checkout's"
! grep -q "$SRC" "$PFX/bin/herradura_py" "$PFX/bin/herradura_java" 2>/dev/null
check $? "no installed launcher names the build tree"

cat > ffi.c <<'EOF'
#include <stdio.h>
#include <string.h>
#include <herradura_shim.h>
int main(void) {
    uint8_t a[HFFI_KEYBYTES] = {1}, b[HFFI_KEYBYTES] = {2}, pa[HFFI_KEYBYTES], pb[HFFI_KEYBYTES];
    uint8_t sa[HFFI_KEYBYTES], sb[HFFI_KEYBYTES];
    hffi_hkex_gf_pubkey(a, pa); hffi_hkex_gf_pubkey(b, pb);
    int ra = hffi_hkex_gf_agree(a, pb, sa), rb = hffi_hkex_gf_agree(b, pa, sb);
    puts(ra == rb && !memcmp(sa, sb, sizeof sa) && memcmp(pa, pb, sizeof pa) ? "agree OK" : "agree FAIL");
    return 0;
}
EOF
if command -v pkg-config > /dev/null 2>&1; then
    flags=$(PKG_CONFIG_PATH="$PFX/lib/pkgconfig" pkg-config --cflags --libs herradurakex)
else
    flags="-I$PFX/include/herradurakex -L$PFX/lib -lherradura_ffi"; echo "  (no pkg-config: its flags by hand)"
fi
if [ "$(uname -s)" = Darwin ]; then
    # macOS: the installed library's install_name is its installed path, so the
    # program finds it with no DYLD_LIBRARY_PATH (which SIP strips anyway).
    grep -qx "$PFX/lib/$SOV" < <(otool -D "$PFX/lib/$SOV" | tail -n 1)
    check $? "the installed dylib's install_name is its installed path"
    cc -o ffi ffi.c $flags > "$TMP/ffi.log" 2>&1 && { _po=$(env -u DYLD_LIBRARY_PATH ./ffi) && grep -q 'agree OK' <<<"$_po"; }
else
    cc -o ffi ffi.c $flags > "$TMP/ffi.log" 2>&1 && { _po=$(LD_LIBRARY_PATH="$PFX/lib" ./ffi) && grep -q 'agree OK' <<<"$_po"; }
fi
check $? "a C program builds against the installed header and library, and runs"
cd "$SRC" || exit 1

# ── make uninstall ─────────────────────────────────────────────────────────
leftover() { find "$1" \( -type f -o -type l \) 2>/dev/null; }
# Control: a file left behind must be seen.  Planted, checked, then removed.
mkdir -p "$PFX/lib/herradurakex" && touch "$PFX/lib/herradurakex/planted"
"$MAKE" uninstall > "$TMP/uninstall.log" 2>&1
check $? "make uninstall"
[ "$(leftover "$PFX")" = "$PFX/lib/herradurakex/planted" ]
check $? "control: a file install did not write is left alone, and the check sees it"
rm -f "$PFX/lib/herradurakex/planted"
"$MAKE" uninstall > /dev/null 2>&1
[ -z "$(leftover "$PFX")" ]
check $? "make uninstall leaves no installed file or link (bytecode included)"
[ ! -e "$PFX/lib/herradurakex" ] && [ ! -e "$PFX/include/herradurakex" ]
check $? "make uninstall removes the project's own directories"
[ -d "$PFX/bin" ] && [ -d "$PFX/lib" ]
check $? "make uninstall keeps the shared directories (bin/, lib/)"

# ── DESTDIR staging ────────────────────────────────────────────────────────
"$MAKE" install DESTDIR="$STAGE" > /dev/null 2>&1
[ -x "$STAGE$PFX/bin/herradura_c" ] && [ ! -e "$PFX/bin/herradura_c" ]
check $? "make install DESTDIR stages under DESTDIR only"
grep -q "$PFX/lib/herradurakex/python" "$STAGE$PFX/bin/herradura_py" && ! grep -q "$STAGE" "$STAGE$PFX/bin/herradura_py"
check $? "a staged launcher names PREFIX, not the staging directory"
"$MAKE" uninstall DESTDIR="$STAGE" > /dev/null 2>&1
[ -z "$(leftover "$STAGE")" ]; check $? "make uninstall DESTDIR leaves the stage with no file"

# ── controls ───────────────────────────────────────────────────────────────
"$MAKE" c CC=false > /dev/null 2>&1
[ $? -ne 0 ]; check $? "control: make c with a compiler that fails, fails"
# A PREFIX under a regular file: mkdir fails there even for root (the Debian
# and Fedora containers run as root) and on every system (/proc is Linux-only).
: > "$TMP/notadir"
"$MAKE" install PREFIX="$TMP/notadir/p" > "$TMP/badpfx.log" 2>&1
[ $? -ne 0 ]; check $? "control: an install whose PREFIX cannot be written fails"

# ── bmake ──────────────────────────────────────────────────────────────────
if command -v bmake > /dev/null 2>&1; then
    bmake c > "$TMP/bmake.log" 2>&1 && bmake lib-c >> "$TMP/bmake.log" 2>&1 &&
        bmake install PREFIX="$TMP/bpfx" >> "$TMP/bmake.log" 2>&1 &&
        { _po=$("$TMP/bpfx/bin/herradura_c" verify --algo hpks --pubkey "$W/k.pub" --in "$W/m.txt" --sig "$W/m_c.sig" 2>&1) && grep -q 'Signature OK' <<<"$_po"; } &&
        bmake uninstall PREFIX="$TMP/bpfx" >> "$TMP/bmake.log" 2>&1 && [ -z "$(leftover "$TMP/bpfx")" ]
    check $? "BSD make builds, installs and uninstalls the C target"
else
    echo "n/a: no bmake here (CI runs it)"
fi

# ── clean ──────────────────────────────────────────────────────────────────
"$MAKE" clean > /dev/null 2>&1
[ "$(ls -A bin | sort | tr '\n' ' ')" = "herradura_java herradura_py " ]
check $? "make clean leaves only the two tracked launchers in bin/"
"$MAKE" distclean > /dev/null 2>&1
[ ! -e config.mk ] && [ ! -e config.skip ]; check $? "make distclean removes configure's output"

echo "Results: $PASS PASS / $FAIL FAIL"
[ "$FAIL" -eq 0 ]
