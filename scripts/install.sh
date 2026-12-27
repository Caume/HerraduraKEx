#!/bin/sh
# scripts/install.sh install|uninstall|list -- what `make install` and `make
# uninstall` do (TODO #482).  One file holds both, so uninstall removes exactly
# the files install writes, from the same list, and no directory it did not
# create.  POSIX sh; run from the repository root by the Makefile, with
#   DESTDIR (staging, may be empty) BINDIR LIBDIR INCLUDEDIR DATADIR VERSION
#   PYTHON JAVA   (the interpreters the installed launchers run)
# It builds nothing: an artifact that `make` / `make lib` did not produce is
# skipped with a line saying so, never built here (a `sudo make install` that
# built would leave root-owned files in bin/).

set -eu
mode=${1:-}
: "${DESTDIR=}" "${BINDIR:?}" "${LIBDIR:?}" "${INCLUDEDIR:?}" "${DATADIR:?}" "${VERSION:?}"
: "${PYTHON:=python3}" "${JAVA:=java}"
for d in "$BINDIR" "$LIBDIR" "$INCLUDEDIR" "$DATADIR"; do
    case $d in /*) ;; *) echo "install: $d is not an absolute path" >&2; exit 2 ;; esac
done

PYDIR=$LIBDIR/herradurakex/python
JARDIR=$DATADIR/java
HDRDIR=$INCLUDEDIR/herradurakex
# The FFI shim's name: libherradura_ffi.so.V + a .so link on Linux and the other
# ELF systems, libherradura_ffi.V.dylib + a .dylib link on macOS (TODO #483).
case $(uname -s) in
    Darwin) SO=libherradura_ffi.dylib; SOV=libherradura_ffi.$VERSION.dylib; LIBTYPE=dylib ;;
    *)      SO=libherradura_ffi.so;    SOV=$SO.$VERSION;                    LIBTYPE=bin ;;
esac

# The installed files, one per line: TYPE SOURCE DEST.  TYPE is bin (0755),
# file (0644), dylib (0755, its install_name set to DEST so a consumer finds it
# without DYLD_LIBRARY_PATH), link (a symlink DEST -> SOURCE), gen-py / gen-java
# (a launcher written here).  The Python sources are the top-level src/python/*.py.
entries() {
    echo "bin bin/herradura_c $BINDIR/herradura_c"
    echo "bin bin/herradura_go $BINDIR/herradura_go"
    for f in src/python/*.py; do
        echo "file $f $PYDIR/${f##*/}"
    done
    echo "gen-py - $BINDIR/herradura_py"
    echo "file bin/java/herradurakex.jar $JARDIR/herradurakex.jar"
    echo "gen-java - $BINDIR/herradura_java"
    for h in herradura.h herradura_codec.h; do
        echo "file src/c/$h $HDRDIR/$h"
    done
    echo "file bindings/ffi/herradura_shim.h $HDRDIR/herradura_shim.h"
    echo "$LIBTYPE bin/lib/$SOV $LIBDIR/$SOV"
    echo "link $SOV $LIBDIR/$SO"
    echo "gen-pc - $LIBDIR/pkgconfig/herradurakex.pc"
}

# The project's own directories, deepest first: uninstall removes each if it is
# then empty.  Shared ones (BINDIR, LIBDIR, DATADIR/java, LIBDIR/pkgconfig, ...)
# are never removed, even when empty: install cannot know it created them.
dirs() {
    echo "$PYDIR/__pycache__"; echo "$PYDIR"; echo "$LIBDIR/herradurakex"; echo "$HDRDIR"
}

# Whether the thing an entry installs exists in the tree.
present() {
    case $1 in
        gen-py)   [ -f src/python/herradura_cli.py ] ;;
        gen-java) [ -f bin/java/herradurakex.jar ] ;;
        gen-pc)   [ -f "bin/lib/$SOV" ] ;;
        link)     [ -f "bin/lib/$SOV" ] ;;
        *)        [ -f "$2" ] ;;
    esac
}

# set_id FILE DEST: set a macOS library's install_name to DEST (the installed
# path, never the DESTDIR one).  The change invalidates the linker's ad-hoc
# signature, which Apple silicon refuses to load, so FILE is signed again.
set_id() {
    command -v install_name_tool > /dev/null 2>&1 ||
        { echo "install: install_name_tool not found (xcode-select --install)" >&2; return 1; }
    install_name_tool -id "$2" "$1" || return 1
    if command -v codesign > /dev/null 2>&1; then codesign -f -s - "$1" 2>/dev/null || return 1; fi
}

launcher_py() {
    cat <<EOF
#!/bin/sh
# herradura_py, installed by make install (TODO #482): the Python CLI from
# $PYDIR.
exec "$PYTHON" "$PYDIR/herradura_cli.py" "\$@"
EOF
}

# The pkg-config file, written for the directories actually installed to.
pc() {
    cat <<EOF
libdir=$LIBDIR
includedir=$INCLUDEDIR

Name: herradurakex
Description: Herradura cryptographic suite: header-only C library and its FFI shim
Version: $VERSION
Cflags: -I\${includedir}/herradurakex
Libs: -L\${libdir} -lherradura_ffi
EOF
}

launcher_java() {
    cat <<EOF
#!/bin/sh
# herradura_java, installed by make install (TODO #482): the Java CLI from
# $JARDIR/herradurakex.jar.
exec "$JAVA" -jar "$JARDIR/herradurakex.jar" "\$@"
EOF
}

case $mode in
    list)
        entries | while read -r type src dest; do echo "$DESTDIR$dest"; done
        ;;
    install)
        n=0
        entries | {
            while read -r type src dest; do
                if ! present "$type" "$src"; then
                    echo "  skip $dest (${src#-} not built; run make / make lib)"
                    continue
                fi
                out=$DESTDIR$dest
                mkdir -p "${out%/*}"
                case $type in
                    bin)      cp "$src" "$out.tmp.$$" && chmod 755 "$out.tmp.$$" && mv -f "$out.tmp.$$" "$out" ;;
                    file)     cp "$src" "$out.tmp.$$" && chmod 644 "$out.tmp.$$" && mv -f "$out.tmp.$$" "$out" ;;
                    dylib)    cp "$src" "$out.tmp.$$" && chmod 755 "$out.tmp.$$" && set_id "$out.tmp.$$" "$dest" && mv -f "$out.tmp.$$" "$out" ;;
                    link)     rm -f "$out" && ln -s "$src" "$out" ;;
                    gen-py)   launcher_py > "$out.tmp.$$" && chmod 755 "$out.tmp.$$" && mv -f "$out.tmp.$$" "$out" ;;
                    gen-java) launcher_java > "$out.tmp.$$" && chmod 755 "$out.tmp.$$" && mv -f "$out.tmp.$$" "$out" ;;
                    gen-pc)   pc > "$out.tmp.$$" && chmod 644 "$out.tmp.$$" && mv -f "$out.tmp.$$" "$out" ;;
                esac || { rm -f "$out.tmp.$$"; echo "install: cannot write $out" >&2; exit 1; }
                echo "  install $dest"
                n=$((n + 1))
            done
            echo "installed $n file(s) under ${DESTDIR:-/}"
        }
        ;;
    uninstall)
        entries | {
            n=0
            while read -r type src dest; do
                out=$DESTDIR$dest
                if [ -e "$out" ] || [ -h "$out" ]; then
                    rm -f "$out" || { echo "uninstall: cannot remove $out" >&2; exit 1; }
                    echo "  remove $dest"
                    n=$((n + 1))
                fi
                # Running the installed Python CLI writes bytecode beside each
                # module; it is derived from the file just removed, so it goes too.
                case $dest in
                    "$PYDIR"/*.py)
                        m=${dest##*/}
                        for c in "$DESTDIR$PYDIR/__pycache__/${m%.py}".*.pyc; do
                            [ -f "$c" ] && rm -f "$c"
                        done ;;
                esac
            done
            dirs | while read -r d; do
                [ -d "$DESTDIR$d" ] && rmdir "$DESTDIR$d" 2>/dev/null || true
            done
            echo "removed $n file(s) under ${DESTDIR:-/}"
        }
        ;;
    *)
        echo "usage: $0 install|uninstall|list" >&2
        exit 2
        ;;
esac
