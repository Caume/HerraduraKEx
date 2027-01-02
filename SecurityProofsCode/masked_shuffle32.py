#!/usr/bin/env python3
"""TODO #499: hold the masked 32-bit Stern shuffle prototype to what ships.

SecurityProofsCode/masked_shuffle32.h is a PROTOTYPE (no port includes it) of
a first-order masked stern_gen_perm_32 / stern_apply_perm_32, the shuffle the
Arduino, ARM Thumb-2 and i386 ports run.  Its leakage is tested in
sca_hiding_model.py §8 (on the host algorithm); this gate tests that it
computes exactly what ships.

SECTIONS (each a verdict):

  §1  the four shipped functions it is compared to (fscx and its rotations,
      nl_fscx_v1, stern_gen_perm_32, stern_apply_perm_32) are EXTRACTED from
      src/arduino/libraries/Herradura32/src/Herradura32.h, not copied, and
      compiled for the host with uint32 as a 32-bit type.
  §2  the masked shuffle's permutation, unmasked, and the masked
      apply-permutation equal the shipped ones for 100000 seeds (20000 with
      --quick).
  §3  negative control: the same check on a build with one share of the swap
      index corrupted (-DMASKED_SHUFFLE32_BUG) must report mismatches.
  §4  the remainder tables: the multiply-shift by ceil(2^16 / R) is exact for
      every x < 2^11 and 2 <= R <= 32, and the 256 mod R and 2^64 mod R tables
      hold those values.

--avr (not run by CI): builds the prototype and the shipped functions for the
ATmega2560 against the Arduino core, runs them under simavr, and prints cycles,
flash and stack for both, the 200-seed equality on the AVR itself, and the
flash of option 1b (16 copies whose masks come from constants in their code).
Needs avr-gcc, avr-g++, avr-size, avr-nm, simavr and the Arduino core
(sudo apt-get install -y gcc-avr avr-libc arduino-core simavr).

Exit status: non-zero if any section fails (with --avr: or the AVR run does).
Usage: python3 SecurityProofsCode/masked_shuffle32.py [--quick] [--avr]
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
H32 = os.path.join(ROOT, "src/arduino/libraries/Herradura32/src/Herradura32.h")
PROTO = os.path.join(HERE, "masked_shuffle32.h")
NAMES = ["rol32", "ror32", "fscx", "_rol32", "nl_fscx_v1", "stern_gen_perm_32",
         "stern_apply_perm_32"]

FAILS = []


def check(ok, what):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", what), flush=True)
    if not ok:
        FAILS.append(what)
    return ok


def extract(src, name):
    """The full definition of function `name`: its signature line through the
    matching closing brace."""
    m = re.search(r"^(?:static\s+)?(?:uint32|void)\s+" + re.escape(name) + r"\s*\(", src, re.M)
    if not m:
        return None
    i = src.index("{", m.end())
    depth = 0
    for k in range(i, len(src)):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[m.start():k + 1]
    return None


CHECK_MAIN = r"""
int main(int argc, char **argv) {
    long n = atol(argv[1]), bad = 0, t;
    mrng_t m = {1, 2, 3, 4}, d = {9, 8, 7, 6};
    for (t = 0; t < n; t++) {
        u32 seed = mrand32(&d), v = mrand32(&d);
        uint8_t p[SDF_N], pm[SDF_N], vm; int i;
        stern_gen_perm_32(p, seed);
        masked_gen_perm_32(pm, &vm, seed, &m);
        for (i = 0; i < SDF_N; i++) bad += (pm[i] ^ vm) != p[i];
        bad += masked_apply_perm_32(pm, vm, v) != stern_apply_perm_32(p, v);
    }
    printf("%ld\n", bad);
    return 0;
}
"""


def shipped_source():
    src = open(H32).read()
    parts = {nm: extract(src, nm) for nm in NAMES}
    sdf = re.search(r"^#define\s+SDF_N\s+(\d+)", src, re.M)
    return parts, (int(sdf.group(1)) if sdf else None)


def host_program(parts, sdf_n):
    return ("#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n"
            "typedef uint32_t uint32;\n#define SDF_N %d\n" % sdf_n
            + "\n".join(parts[nm] for nm in NAMES)
            + '\n#include "%s"\n' % PROTO + CHECK_MAIN)


def build_host(cc, prog, extra, tmp, name):
    c = os.path.join(tmp, name + ".c")
    exe = os.path.join(tmp, name)
    open(c, "w").write(prog)
    r = subprocess.run([cc, "-O2", "-w", "-o", exe, c] + extra, capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-2000:])
        return None
    return exe


def tables_ok():
    s = open(PROTO).read()

    def tab(nm):
        m = re.search(r"%s\[33\]\s*=\s*\{([^}]*)\}" % nm, s)
        return [int(x) for x in m.group(1).split(",")] if m else None
    inv, m256, two = tab("m_inv"), tab("m_256"), tab("m_two64")
    if not (inv and m256 and two):
        return False, "a table is missing"
    for R in range(2, 33):
        if inv[R] != -(-65536 // R) or m256[R] != 256 % R or two[R] != (1 << 64) % R:
            return False, "R = %d: wrong entry" % R
        for x in range(1 << 11):
            if (x * inv[R]) >> 16 != x // R:
                return False, "R = %d, x = %d: multiply-shift inexact" % (R, x)
    # the largest operand the byte loop forms: rem*(256 mod R) + byte
    worst = max((R - 1) * m256[R] + 255 for R in range(2, 33))
    return worst < (1 << 11), "largest operand %d < 2^11" % worst


AVR_BENCH = r"""
#include <Arduino.h>
#include <Herradura32.h>
#include "masked_shuffle32.h"
static volatile uint16_t ovf;
ISR(TIMER1_OVF_vect) { ovf++; }
static void t1_start(void) { TCCR1A = 0; TCCR1B = 0; TCNT1 = 0; ovf = 0; TIFR1 = 1; TIMSK1 = 1; TCCR1B = 1; }
static uint32_t t1_stop(void) { uint16_t c = TCNT1; TCCR1B = 0; return ((uint32_t)ovf << 16) | c; }
extern char __bss_end;
static void paint(void) { char *p = &__bss_end + 64; char *sp = (char *)SP - 24; while (p < sp) *p++ = 0xA5; }
static uint16_t used(void) { char *p = &__bss_end + 64; while (*p == (char)0xA5) p++; return (uint16_t)(RAMEND - (uint16_t)p); }
static volatile uint32_t sink;
static uint8_t g_p[32], g_pm[32], g_vm;
static mrng_t g_m = {0x12345678UL, 0x9abcdef0UL, 0x0fedcba9UL, 0x87654321UL};
__attribute__((noinline)) static void run_plain(uint32_t s) { stern_gen_perm_32(g_p, s); }
__attribute__((noinline)) static void run_masked(uint32_t s) { masked_gen_perm_32(g_pm, &g_vm, s, &g_m); }
__attribute__((noinline)) static uint32_t run_ap(uint32_t v) { return stern_apply_perm_32(g_p, v); }
__attribute__((noinline)) static uint32_t run_map(uint32_t v) { return masked_apply_perm_32(g_pm, g_vm, v); }
#define OUT(k, v) { Serial.print(F("RESULT " k "=")); Serial.println(v); }
void setup() {
    Serial.begin(115200);
    mrng_t d = {5, 6, 7, 8}; long bad = 0; int t, i;
    for (t = 0; t < 200; t++) { uint32_t s = mrand32(&d), v = mrand32(&d); run_plain(s); run_masked(s);
        for (i = 0; i < 32; i++) bad += (g_pm[i] ^ g_vm) != g_p[i];
        bad += run_map(v) != run_ap(v); }
    OUT("mismatches", bad);
    uint32_t c; uint16_t u0, u1;
    paint(); u0 = used();
    t1_start(); run_plain(0xC0FFEEUL); c = t1_stop(); OUT("plain_perm_cycles", c);
    paint(); run_plain(1); u1 = used(); OUT("plain_perm_stack", u1 - u0);
    t1_start(); run_masked(0xC0FFEEUL); c = t1_stop(); OUT("masked_perm_cycles", c);
    paint(); run_masked(1); u1 = used(); OUT("masked_perm_stack", u1 - u0);
    t1_start(); sink = run_ap(0xA5A5A5A5UL); c = t1_stop(); OUT("plain_apply_cycles", c);
    t1_start(); sink = run_map(0xA5A5A5A5UL); c = t1_stop(); OUT("masked_apply_cycles", c);
    OUT("done", 1);
}
void loop() {}
"""

AVR_POLY = r"""
#include <Arduino.h>
#include <Herradura32.h>
#define MRAND_INLINE static inline __attribute__((always_inline))
#include "masked_shuffle32.h"
#define POLY(k) __attribute__((noinline)) static void pv_##k(uint8_t *pm, uint8_t *vm, u32 s) { \
    mrng_t m = {0x9E3779B9UL * (k + 1), 0x85EBCA6BUL ^ (k * 0x01000193UL), 0xC2B2AE35UL + k, 0x27D4EB2FUL * (2 * k + 1)}; \
    masked_gen_perm_32(pm, vm, s, &m); }
POLY(0) POLY(1) POLY(2) POLY(3) POLY(4) POLY(5) POLY(6) POLY(7)
POLY(8) POLY(9) POLY(10) POLY(11) POLY(12) POLY(13) POLY(14) POLY(15)
typedef void (*pv_t)(uint8_t *, uint8_t *, u32);
static const pv_t pv[16] = {pv_0, pv_1, pv_2, pv_3, pv_4, pv_5, pv_6, pv_7,
                            pv_8, pv_9, pv_10, pv_11, pv_12, pv_13, pv_14, pv_15};
static uint8_t g_p[32], g_pm[32], g_vm;
void setup() { Serial.begin(115200); mrng_t d = {5, 6, 7, 8}; long bad = 0;
  for (int t = 0; t < 64; t++) { u32 s = mrand32(&d); stern_gen_perm_32(g_p, s); pv[mrand32(&d) & 15](g_pm, &g_vm, s);
    for (int i = 0; i < 32; i++) bad += (g_pm[i] ^ g_vm) != g_p[i]; }
  Serial.print(F("RESULT poly_mismatches=")); Serial.println(bad); }
void loop() {}
"""


def avr():
    """Cycles, flash and stack on the ATmega2560 under simavr: figures, and the
    equality verdict on the AVR itself."""
    tools = ["avr-gcc", "avr-g++", "avr-size", "avr-nm", "simavr"]
    miss = [t for t in tools if not shutil.which(t)]
    hw = os.environ.get("ARDUINO_HW", "/usr/share/arduino/hardware/arduino/avr")
    if miss or not os.path.exists(os.path.join(hw, "cores/arduino/Arduino.h")):
        return check(False, "--avr: missing %s" % (", ".join(miss) or "the Arduino core at " + hw))
    tmp = tempfile.mkdtemp(prefix="masked32_avr_")
    flags = ["-O2", "-mmcu=atmega2560", "-DF_CPU=16000000UL", "-I" + hw + "/cores/arduino",
             "-I" + hw + "/variants/mega", "-I" + os.path.dirname(H32), "-I" + HERE, "-w"]
    objs = []
    for src in sorted(glob.glob(hw + "/cores/arduino/*.[cS]") + glob.glob(hw + "/cores/arduino/*.cpp")):
        o = os.path.join(tmp, os.path.basename(src) + ".o")
        cc = "avr-g++" if src.endswith(".cpp") else "avr-gcc"
        extra = ["-x", "assembler-with-cpp"] if src.endswith(".S") else []
        subprocess.run([cc] + flags + extra + ["-c", "-o", o, src], check=True)
        objs.append(o)
    res = {}
    for name, text in (("bench", AVR_BENCH), ("poly", AVR_POLY)):
        cpp, o, elf = (os.path.join(tmp, name + x) for x in (".cpp", ".o", ".elf"))
        open(cpp, "w").write(text)
        subprocess.run(["avr-g++"] + flags + ["-c", "-o", o, cpp], check=True)
        subprocess.run(["avr-gcc", "-mmcu=atmega2560", "-o", elf, o] + objs, check=True)
        try:
            out = subprocess.run(["simavr", "-m", "atmega2560", "-f", "16000000", elf],
                                 capture_output=True, text=True, timeout=150,
                                 errors="replace")
            text_out = out.stdout + out.stderr
        except subprocess.TimeoutExpired as e:
            text_out = ((e.stdout or b"") + (e.stderr or b"")).decode("utf-8", "replace")
        for k, v in re.findall(r"RESULT (\w+)=(-?\d+)", re.sub(r"\x1b\[[0-9;]*m", "", text_out)):
            res[k] = int(v)
        nm = subprocess.run(["avr-nm", "-S", "-C", elf], capture_output=True, text=True).stdout
        for line in nm.splitlines():
            f = line.split(None, 3)
            if len(f) == 4 and re.match(r"(run_\w+|pv_\d+|masked_nl32)\(", f[3]):
                res["flash_" + f[3].split("(")[0]] = int(f[1], 16)
    for k in sorted(res):
        print("    %-26s %d" % (k, res[k]))
    pv = [v for k, v in res.items() if k.startswith("flash_pv_")]
    if pv:
        print("    option 1b: %d copies, %d bytes of flash (+ masked_nl32 %d shared); 256 copies "
              "would need about %d KB of the ATmega2560's 256 KB"
              % (len(pv), sum(pv), res.get("flash_masked_nl32", 0), sum(pv) * 16 // 1024))
    check(res.get("mismatches") == 0 and res.get("done") == 1,
          "on the AVR: the masked shuffle equals the shipped one for 200 seeds")
    return check(res.get("poly_mismatches") == 0 and len(pv) == 16,
                 "on the AVR: each of the 16 option-1b copies equals the shipped shuffle")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--avr", action="store_true")
    a = ap.parse_args()
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        print("  no C compiler found (gcc/cc/clang): this gate cannot run.")
        return 1
    tmp = tempfile.mkdtemp(prefix="masked32_")

    print("§1 the shipped functions, extracted from Herradura32.h")
    parts, sdf_n = shipped_source()
    found = [nm for nm in NAMES if parts[nm]]
    check(len(found) == len(NAMES) and sdf_n == 32,
          "found %d of %d functions (%s) and SDF_N = %s" % (len(found), len(NAMES), ", ".join(found), sdf_n))
    if FAILS:
        return 1
    prog = host_program(parts, sdf_n)

    print("§2 the masked shuffle computes what ships")
    n = 20000 if a.quick else 100000
    exe = build_host(cc, prog, [], tmp, "check")
    bad = int(subprocess.run([exe, str(n)], capture_output=True, text=True).stdout) if exe else -1
    check(bad == 0, "%d seeds: %d mismatches in the permutation and in apply-permutation" % (n, bad))

    print("§3 negative control: one share of the swap index corrupted")
    exe = build_host(cc, prog, ["-DMASKED_SHUFFLE32_BUG"], tmp, "check_bug")
    badc = int(subprocess.run([exe, "2000"], capture_output=True, text=True).stdout) if exe else 0
    check(badc > 0, "2000 seeds: %d mismatches -- the comparison fires" % badc)

    print("§4 the remainder tables")
    ok, why = tables_ok()
    check(ok, "multiply-shift exact for every x < 2^11, 2 <= R <= 32; tables right; " + why)

    if a.avr:
        print("--avr: ATmega2560 under simavr")
        avr()

    if FAILS:
        print("*** FAILED: %d checks ***" % len(FAILS))
        return 1
    print("*** OK: the masked 32-bit shuffle prototype computes exactly what ships ***")
    return 0


if __name__ == "__main__":
    sys.exit(main())
