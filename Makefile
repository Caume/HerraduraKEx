# HerraduraKEx -- the portable Makefile (TODO #482).
#
#   ./configure          find the toolchains; writes config.mk (optional for
#                        the language targets, run by `make all` if missing)
#   make | make all      every language configure found a toolchain for
#   make c go py java asm s arduino     one language (i386 = asm, arm = s)
#   make lib             the libraries: lib-c lib-go lib-py lib-java lib-arduino
#   make check           each built harness, at small caps
#   make windows         Windows executables, cross-built with mingw-w64 into
#                        bin/windows/ (TODO #484; EXPERIMENTAL, TODO #486);
#                        not part of `make all`
#   make dist-windows    zips bin/windows/ for copying to Windows
#   make install         copies what make / make lib built (builds nothing);
#   make uninstall       PREFIX (/usr/local), BINDIR, LIBDIR, INCLUDEDIR,
#                        DATADIR, DESTDIR as in GNU makefiles
#   make clean | distclean
#
# Every output goes under bin/ (tools/check_layout.py).  A language target runs
# that language's scripts/build_*.sh, the one definition of its build: the
# scripts carry checks the build must keep (the assembly output gates, TODO
# #234/#350; Arduino's SRAM floor).  This file adds configure, lib, check and
# install around them.  POSIX make, plus -include and ?=, which GNU make (3.81,
# macOS's, included), BSD make and POSIX.1-2024 all take; no GNU-only function.

.POSIX:

-include config.mk

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
DATADIR ?= $(PREFIX)/share
DESTDIR ?=
CC ?= cc
GO ?= go
PYTHON ?= python3
JAVAC ?= javac
JAR ?= jar
JAVA ?= java
NASM ?= nasm
I386_LD ?=
ARM_CC ?= arm-linux-gnueabi-gcc
AVR_CC ?= avr-gcc
AVR_CXX ?= avr-g++
AVR_SIZE ?= avr-size
ARDUINO_HW ?=
MINGW_CC ?= x86_64-w64-mingw32-gcc
BASH ?= bash
SH ?= /bin/sh
ENABLED ?= c go py java asm s arduino
HAVE_SETUPTOOLS ?= no
VERSION ?=
# The one version source, as the build scripts read it; config.mk sets it too.
VERSION_CMD = sed -n '1s/.*(v\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p' README.md

all:
	@test -f config.mk || ./configure
	@$(MAKE) build-enabled

build-enabled:
	@for l in $(ENABLED); do $(MAKE) $$l || exit 1; done; \
	if [ -s config.skip ]; then sed 's/^/make all: skipped /' config.skip; fi

# ── the languages ───────────────────────────────────────────────────────────
c:
	CC="$(CC)" $(BASH) scripts/build_c.sh

go:
	GO="$(GO)" $(BASH) scripts/build_go.sh

# Nothing to compile: the sources must parse, and bin/herradura_py runs them
# in place (no __pycache__ is written into src/).
py:
	$(PYTHON) -c 'import ast, sys; [ast.parse(open(f, "rb").read(), f) for f in sys.argv[1:]]' src/python/*.py
	@test -x bin/herradura_py
	@echo "  src/python parses; run it with bin/herradura_py"

java:
	JAVAC="$(JAVAC)" $(BASH) scripts/build_java.sh

asm i386:
	NASM="$(NASM)" I386_LD="$(I386_LD)" $(BASH) scripts/build_asm_i386.sh

s arm:
	ARM_CC="$(ARM_CC)" $(BASH) scripts/build_arm.sh

arduino:
	AVR_CC="$(AVR_CC)" AVR_CXX="$(AVR_CXX)" AVR_SIZE="$(AVR_SIZE)" ARDUINO_HW="$(ARDUINO_HW)" $(BASH) scripts/build_arduino.sh

# ── the libraries ───────────────────────────────────────────────────────────
lib:
	@for l in $(ENABLED); do \
	    case $$l in \
	        c|go|java) $(MAKE) lib-$$l || exit 1 ;; \
	        py) if [ "$(HAVE_SETUPTOOLS)" = yes ]; then $(MAKE) lib-py || exit 1; \
	            else echo "make lib: skipped the Python wheel (no setuptools; ./configure)"; fi ;; \
	    esac; \
	done; \
	if command -v "$(PYTHON)" >/dev/null 2>&1; then $(MAKE) lib-arduino; \
	else echo "make lib: skipped the Arduino library zip (no python3)"; fi

# C: the header-only library is installed as is; its FFI shim is the one
# compiled library (bindings/ffi/build.sh), copied with its version:
# libherradura_ffi.so.V on Linux, libherradura_ffi.V.dylib on macOS (TODO #483).
lib-c:
	CC="$(CC)" $(BASH) bindings/ffi/build.sh
	@v="$(VERSION)"; [ -n "$$v" ] || v=$$($(VERSION_CMD)); mkdir -p bin/lib && \
	case $$(uname -s) in \
	    Darwin) s=libherradura_ffi.dylib; o=libherradura_ffi.$$v.dylib ;; \
	    *)      s=libherradura_ffi.so;    o=libherradura_ffi.so.$$v ;; \
	esac && cp "bin/$$s" "bin/lib/$$o" && echo "  -> bin/lib/$$o"

# Go: a library is taken by module path, so there is nothing to install; this
# compiles and vets the package.
lib-go:
	cd src/go && $(GO) build ./herradura/ && $(GO) vet ./herradura/
	@echo "  src/go/herradura builds and vets (Go consumers import the module)"

lib-java: java
	$(JAR) cfe bin/java/herradurakex.jar herradurakex.HerraduraCli -C bin/java herradurakex
	@echo "  -> bin/java/herradurakex.jar"

# The pip package's wheel, built from a scratch copy (setuptools writes build/
# and *.egg-info next to its sources) with no network.  `pip install` it.
lib-py:
	@t=$$(mktemp -d) && trap 'rm -rf "$$t"' EXIT && \
	tar -cf - pyproject.toml README.md LICENSE* src/python/*.py src/python/herradurakex \
	    | tar -xf - -C "$$t" && mkdir -p bin/python && \
	o=$$(pwd)/bin/python && (cd "$$t" && \
	    $(PYTHON) -c 'import sys; from setuptools import build_meta as b; print(b.build_wheel(sys.argv[1]))' "$$o" \
	    > "$$t/log" 2>&1 || { cat "$$t/log"; exit 1; }) && \
	echo "  -> $$(ls bin/python/*.whl | tail -n 1)"

# The Arduino library as the zip `arduino-cli lib install --zip-path` takes.
lib-arduino:
	@mkdir -p bin/arduino && $(PYTHON) -c 'import os, sys, zipfile; \
	root = "src/arduino/libraries"; z = zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED); \
	[z.write(os.path.join(d, f), os.path.relpath(os.path.join(d, f), root)) \
	 for d, _, fs in sorted(os.walk(os.path.join(root, "Herradura32"))) for f in sorted(fs)]; z.close()' \
	bin/arduino/Herradura32.zip && echo "  -> bin/arduino/Herradura32.zip"

# ── Windows, cross-built (TODO #484) ─────────────────────────────────────────
# Only from Linux tools (a Linux VM on Windows included): scripts/build_windows.sh
# is the one definition of the build, and writes only under bin/windows/.  The
# Java launcher needs the jar, so a Java toolchain builds it first.
windows:
	@case " $(ENABLED) " in *" java "*) $(MAKE) lib-java ;; esac
	MINGW_CC="$(MINGW_CC)" GO="$(GO)" $(BASH) scripts/build_windows.sh

dist-windows:
	@test -f bin/windows/herradura_c.exe || { echo "make dist-windows: run make windows first" >&2; exit 1; }
	@v="$(VERSION)"; [ -n "$$v" ] || v=$$($(VERSION_CMD)); mkdir -p bin/dist && \
	o=bin/dist/herradurakex-$$v-windows-x86_64.zip && \
	$(PYTHON) -c 'import os, sys, zipfile; out, top = sys.argv[1], sys.argv[2]; \
	z = zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED); \
	[z.write(os.path.join(d, f), os.path.join(top, os.path.relpath(os.path.join(d, f), "bin/windows"))) \
	 for d, _, fs in sorted(os.walk("bin/windows")) for f in sorted(fs)]; z.close()' \
	"$$o" "herradurakex-$$v-windows-x86_64" && echo "  -> $$o"

# ── check, install ──────────────────────────────────────────────────────────
check:
	@for l in $(ENABLED); do \
	    case $$l in \
	        c)    t=bin/herradura_tests_c; [ -x $$t ] && { $$t -r 2 -t 0.2 || exit 1; } || echo "check: n/a c (not built)" ;; \
	        go)   t=bin/herradura_tests_go; [ -x $$t ] && { $$t -r 2 -t 0.2 || exit 1; } || echo "check: n/a go (not built)" ;; \
	        py)   $(PYTHON) tests/suite/herradura_tests.py -r 2 -t 0.2 || exit 1 ;; \
	        java) [ -d bin/java/herradurakex ] && { $(JAVA) -cp bin/java herradurakex.SelfTest || exit 1; } || echo "check: n/a java (not built)" ;; \
	        asm)  if command -v qemu-i386 >/dev/null 2>&1 && [ -x bin/herradura_tests_i386 ]; then qemu-i386 bin/herradura_tests_i386 || exit 1; \
	              else echo "check: n/a asm (needs qemu-i386 and make asm)"; fi ;; \
	        s)    if command -v qemu-arm >/dev/null 2>&1 && [ -x bin/herradura_tests_arm ]; then qemu-arm -L /usr/arm-linux-gnueabi bin/herradura_tests_arm || exit 1; \
	              else echo "check: n/a s (needs qemu-arm and make s)"; fi ;; \
	        arduino) if command -v simavr >/dev/null 2>&1 && [ -f bin/herradura_tests_avr.elf ]; then $(BASH) scripts/run_arduino.sh tests || exit 1; \
	              else echo "check: n/a arduino (needs simavr and make arduino)"; fi ;; \
	    esac; \
	done

INSTALL_ENV = DESTDIR="$(DESTDIR)" BINDIR="$(BINDIR)" LIBDIR="$(LIBDIR)" \
	INCLUDEDIR="$(INCLUDEDIR)" DATADIR="$(DATADIR)" PYTHON="$(PYTHON)" JAVA="$(JAVA)"

install:
	@v="$(VERSION)"; [ -n "$$v" ] || v=$$($(VERSION_CMD)); $(INSTALL_ENV) VERSION="$$v" $(SH) scripts/install.sh install

uninstall:
	@v="$(VERSION)"; [ -n "$$v" ] || v=$$($(VERSION_CMD)); $(INSTALL_ENV) VERSION="$$v" $(SH) scripts/install.sh uninstall

# ── clean ───────────────────────────────────────────────────────────────────
# bin/ holds build output and the two tracked launchers, which stay.
clean:
	find bin -mindepth 1 -maxdepth 1 ! -name herradura_py ! -name herradura_java -exec rm -rf {} +

distclean: clean
	rm -f config.mk config.skip

.PHONY: all build-enabled c go py java asm i386 s arm arduino lib lib-c lib-go \
	lib-java lib-py lib-arduino windows dist-windows check install uninstall \
	clean distclean
