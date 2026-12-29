#!/usr/bin/env bash
# Cross-builds the Windows (x86-64) executables from Linux with Linux tools
# (TODO #484): run it on Linux, or in a Linux VM on Windows (WSL2, or any guest).
# There is no native Windows build.  Every output goes under bin/windows/, so the
# Linux build in bin/ is untouched:
#
#   herradura_c.exe, herradura_suite_c.exe, herradura_tests_c.exe,
#   codec_selftest_c.exe       C, by mingw-w64 ($MINGW_CC), static: they need
#                              only KERNEL32, msvcrt and ADVAPI32 (all
#                              part of Windows)
#   herradura_ffi.dll (+ libherradura_ffi.dll.a, its import library)
#   herradura_go.exe           Go with GOOS=windows, when $GO is found
#   herradura_py.cmd + python/ the Python CLI's sources and a launcher (py -3)
#   herradura_java.cmd + herradurakex.jar   when bin/java/herradurakex.jar
#                              exists (make lib-java)
#
# On Windows every CLI keeps the Linux file rules (TODO #486): a new key gets an
# owner-only ACL, and a link or junction as an output is refused; CI's
# windows-native job checks it on a real Windows host.
# The i386/ARM demos (Linux system calls) and the Arduino firmware (the same file
# for any host) are not built here; the interactive shell is not available on
# Windows.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=$(sed -n '1s/.*(v\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p' README.md)
OUT=bin/windows
MINGW_CC="${MINGW_CC:-x86_64-w64-mingw32-gcc}"
GO="${GO:-go}"

if ! command -v "${MINGW_CC}" &>/dev/null; then
    echo "ERROR: ${MINGW_CC} not found (the mingw-w64 cross-compiler)."
    echo "  Install: sudo apt-get install -y gcc-mingw-w64-x86-64   (Debian/Ubuntu)"
    echo "           sudo dnf install -y mingw64-gcc                (RHEL/Fedora)"
    exit 1
fi

echo "=== HerraduraKEx v${VERSION} — Windows (x86-64) cross-build ==="
mkdir -p "${OUT}"

# -static: no mingw runtime DLL to ship (clock_gettime, the harness's timer, is
# in libwinpthread).
for t in "src/c/herradura_cli.c herradura_c" \
         "src/c/herradura_suite.c herradura_suite_c" \
         "tests/suite/herradura_tests.c herradura_tests_c" \
         "src/c/codec_selftest.c codec_selftest_c"; do
    set -- $t
    "${MINGW_CC}" -O2 -static -o "${OUT}/$2.exe" "$1" -lpthread -ladvapi32
    echo "    -> ${OUT}/$2.exe"
done

"${MINGW_CC}" -O2 -shared -static-libgcc -o "${OUT}/herradura_ffi.dll" \
    -Wl,--out-implib,"${OUT}/libherradura_ffi.dll.a" bindings/ffi/herradura_shim.c
echo "    -> ${OUT}/herradura_ffi.dll (+ libherradura_ffi.dll.a)"

if command -v "${GO}" &>/dev/null; then
    # ./cli picks the Windows terminal files by their //go:build tags.
    (cd src/go && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "${GO}" build -o "../../${OUT}/herradura_go.exe" ./cli)
    echo "    -> ${OUT}/herradura_go.exe"
else
    echo "    n/a herradura_go.exe (${GO} not found)"
fi

# The launchers are batch files, which cmd.exe reads with CRLF line ends.
crlf() { sed 's/$/\r/'; }
mkdir -p "${OUT}/python"
cp src/python/*.py "${OUT}/python/"
crlf > "${OUT}/herradura_py.cmd" <<'EOF'
@echo off
rem herradura_py.cmd -- the Python CLI on Windows (TODO #484), run from the
rem sources in python\ beside this file by the py launcher.
py -3 "%~dp0python\herradura_cli.py" %*
EOF
echo "    -> ${OUT}/herradura_py.cmd + ${OUT}/python/"

if [ -f bin/java/herradurakex.jar ]; then
    cp bin/java/herradurakex.jar "${OUT}/herradurakex.jar"
    crlf > "${OUT}/herradura_java.cmd" <<'EOF'
@echo off
rem herradura_java.cmd -- the Java CLI on Windows (TODO #484), from the jar
rem beside this file.
java -jar "%~dp0herradurakex.jar" %*
EOF
    echo "    -> ${OUT}/herradura_java.cmd + ${OUT}/herradurakex.jar"
else
    echo "    n/a herradura_java.cmd (no bin/java/herradurakex.jar; run make lib-java first)"
fi

echo ""
echo "Windows build complete: ${OUT}/.  make dist-windows zips it for copying to Windows."
