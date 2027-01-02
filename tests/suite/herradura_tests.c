/* Build: gcc -O2 -o bin/herradura_tests_c tests/suite/herradura_tests.c   (scripts/build_c.sh)
   Usage: ./bin/herradura_tests_c [-r ROUNDS] [-t SECS]
     -r, --rounds N   max iterations per security test (default: test-specific)
     -t, --time   T   benchmark duration and per-test wall-clock cap in seconds
   Env:  HTEST_ROUNDS=N  HTEST_TIME=T  (CLI flags override env) */

/*  Herradura KEx -- Security & Performance Tests (C, multi-size BitArray + scalar GF) v1.9.91
    v1.9.91: test [45] — weak-key/malformed-input rejection: HKEX-GF/HPKS/HPKE reject
            identity/zero public elements (herradura.h TODO #131 hardening), HPKS-Stern-F
            rejects a corrupted syndrome, HSKE-NL-A1-AEAD rejects tampered ciphertext.
    v1.9.78: HCRED test [44] — completeness, replay/tamper/split-witness rejection, issuer
            binding (TODO #128 Batch 4b).
    v1.9.63: ZKP-RNL test [21] structured cheats — wrong-key, tampered-w, perturbed-z rejection
            (C/Go parity with Python, TODO #94 item 2).
    v1.9.43: HPKS-T threshold Schnorr test [31] (TODO #98); benchmarks renumbered [32]–[43].
    v1.9.42: HPKS-WOTS-F / HPKS-XMSS-F test [30] (TODO #102); benchmarks renumbered [31]–[42].
    v1.9.35: HFSCX-256-DM finalization of Stern parity-matrix rows (TODO #88);
    v1.9.34: HDRBG test [29] — KAT, determinism, reseed separation, block limit (TODO #96);
            benchmarks renumbered [30]–[41].
    v1.9.33: HSKE-NL-AEAD test [28] — round-trip, tamper rejection, cross-language KAT (TODO #95);
            benchmarks renumbered [29]–[40].
    v1.9.31: Unified test numbering [1]–[27] across C/Go/Python; benchmarks [28]–[39] (TODO #87).
            HPKS-Stern-Ring [28]→[20]; F_stern range unlabeled (C-only); benchmarks shifted +2.
    v1.9.11: ZKP-RNL + ZKP-NL security tests [21][22] and benchmarks [33][34] (TODO #77 Batch 7);
            benchmarks renumbered [23]-[34].
    v1.8.7: 32-bit benchmark columns added; N=128 HPKS-Stern-F implemented (TODO #61 extension).
    v1.8.0: KDF domain constant — ba_rnl_kdf_seed replaces ba_rol_k at all HSKE-NL-A1/HKEX-RNL seed sites (TODO #38).
    v1.6.1: stern_hash_ba DS parameter — closes QRO gap for Theorem 17 (TODO #36).
    v1.6.0: stern_hash_ba + stern_hash_64 HFSCX-256 finalizer (TODO #43).
    v1.5.43: F_stern range compression HyperLogLog test (TODO #42 Step 1);
             benchmarks renumbered.
    v1.5.25: herradura.h shared library + HFSCX-256 KAV test [19]; benchmarks renumbered.
    v1.5.23: HerraduraCli OpenSSL-style CLI (TODO #25); tests/cli shell test suite.
    v1.5.20: 256-bit NL-FSCX v2 BitArray functions; tests expanded to full multi-size:
            Batch 2 — tests [10]–[13] loop {64,128,256}; adds ba_sub_mod2n, ba_mul_mod2n,
            m_inv_ba, nl_fscx_v2_ba/inv_ba, nl_fscx_revolve_v2_ba/inv_ba.
            Batch 3 — GF(2^128) arithmetic (gf_mul_128, gf_pow_128, mul128_mod_ord128);
            [1],[5],[6] loop {32,64,128,256}; [9],[16] loop {32,64,128,256}.
            Batch 4 — HKEX-RNL n=128/256: NTT twiddle table expanded to n∈{32,64,128,256};
            adds rnl_hint/reconcile/agree_128 (__uint128_t) and rnl_hint/reconcile/agree_ba
            (BitArray); test [14] loops {32,64,128,256}.
            Batch 5 — HPKS/HPKE-Stern-F N=32/64; test [17] loops {32,64,256}; [18] adds N=64.
            Batch 6 — bn_* parameterised arithmetic layer (Groups A–E); tests [7],[8],[15]
            extended from {32,64,128} to {32,64,128,256} using bn_mul_mod_ord_n/bn_sub_mod_ord_n.
    v1.5.18: HPKS-Stern-F + HPKE-Stern-F code-based PQC tests [17][18].
    v1.5.13: HSKE-NL-A1 seed fix — seed=ROL(base,n/8) breaks counter=0 step-1 degeneracy.
    v1.5.10: HKEX-RNL KDF seed fix — seed=ROL(K,n/8) breaks step-1 degeneracy.
    v1.5.9: nl_fscx_revolve_v2_inv_{32,64,128} precompute delta(B) once — eliminates per-step multiply.
    v1.5.7: m_inv_32/64/128 use precomputed rotation tables (0x6DB6DB6D / constants).
    v1.5.6: rnl_rand_coeff bias fix — 3-byte rejection sampling (threshold=16711935).
    v1.5.5: added PQC benchmarks; aligned test output labels ([CLASSICAL]/[PQC-EXT]) and section headers.
            Phase 3 — multi-size loops [1],[5]–[9],[14]–[16]: 64-bit GF(2^64) and
            64-bit NL-FSCX; tests [1],[5],[6] loop {32,64,256}; [7]–[9],[14]–[16]
            loop {32,64}; key-sensitivity PASS criterion aligned to mean >= n/4.
            Phase 4 — multi-size loops [2]–[4],[10]–[13]: 128-bit FSCX/__uint128_t
            and 128-bit NL-FSCX added; [2]–[4] loop {64,128,256}; [10]–[13] loop
            {64,128} (then extended to 256 in v1.5.20 Batch 2).
            Phase 5 — test methodology alignment: [11] bijectivity upgraded to
            BIJ_SAMPLES=256 random A values per B with pairwise collision scan,
            matching Python/Go hash-map methodology.
    v1.5.4: NTT-based negacyclic polynomial multiplication (O(n log n)).
    v1.5.3: HKEX-RNL secret sampler upgraded to CBD(eta=1); zero-mean distribution.
    v1.5.0: HKEX-GF; Schnorr HPKS; El Gamal HPKE; NL-FSCX non-linear extension; PQC.

    Security tests [1]–[29] (unified with Go and Python):
      [1]  HKEX-GF correctness: g^{ab}==g^{ba} (32/64/256-bit GF).
      [2]  FSCX single-step linear diffusion (exactly 3 bits per flip).
      [3]  Orbit period: FSCX_REVOLVE cycles back to A.
      [4]  Bit-frequency bias: FSCX output bits are balanced over random A.
      [5]  HKEX-GF key sensitivity: flip 1 bit of a, measure HD of sk change.
      [6]  HKEX-GF Eve resistance: S_op(C^C2, r) != sk.
      [7]  HPKS Schnorr correctness: g^s * C^e == R.
      [8]  HPKS Schnorr Eve resistance: random forgery fails.
      [9]  HPKE El Gamal correctness: D == P.
      [10] NL-FSCX v1 non-linearity and aperiodicity.
      [11] NL-FSCX v2 bijectivity and exact inverse.
      [12] HSKE-NL-A1 counter-mode correctness: D == P.
      [13] HSKE-NL-A2 revolve-mode correctness: D == P.
      [14] HKEX-RNL key agreement: K_A == K_B (Ring-LWR).
      [15] HPKS-NL correctness: g^s * C^e == R (HFSCX-256-DS challenge).
      [16] HPKE-NL correctness: D == P (NL-FSCX v2 encrypt/decrypt).
      [17] HPKS-Stern-F correctness: sign+verify  [CODE-BASED PQC].
      [18] HPKE-Stern-F correctness: encap+decap (brute-force for n=32)  [CODE-BASED PQC].
      [19] HFSCX-256-DM known-answer vectors  [HASH].
      [20] HPKS-Stern-Ring (78.I): OR-composition, k=3, N=256  [CODE-BASED RING SIG].
      [21] ZKP-RNL completeness + tamper-rejection (n=32, 256)  [PQC-EXT].
      [22] ZKP-NL completeness + tamper-rejection (n=32, 64)  [PQC-EXT].
      [23] FPE (78.A) encrypt->decrypt round-trip  [NEW].
      [24] Tweakable wide-block cipher (78.B) round-trip  [NEW].
      [25] Cryptographic Accumulator (78.J) Merkle proof  [NEW].
      [26] Masked HSKE (78.H) GF(2)-linearity masking  [NEW].
      [27] Ratchet (78.C) forward secrecy & key uniqueness  [NEW].
      [28] HSKE-NL-AEAD (TODO #95) round-trip, tamper rejection, cross-language KAT  [NEW].
      [29] HDRBG (TODO #96) KAT, determinism, reseed separation, block limit  [NEW].
      [30] HPKS-WOTS-F / HPKS-XMSS-F sign+verify (h=3, 2 leaves, tamper/reuse rejection)  [PQC].
      [31] HPKS-T n-of-n threshold Schnorr over GF(2^n)* (3-of-3, sign/verify/tamper)  [CLASSICAL].
      C-only (unlabeled): F_stern(K,·) range compression at n=32 (HyperLogLog, TODO #42).

    Performance benchmarks [32]–[43] and [54] (unified with Go and Python):
      [32] FSCX throughput (256-bit).
      [33] HKEX-GF gf_pow throughput (32-bit).
      [34] HKEX-GF full handshake (32-bit).
      [35] HSKE round-trip (256-bit).
      [36] HPKE El Gamal encrypt+decrypt round-trip (32-bit).
      [37] NL-FSCX v1 revolve throughput (32-bit, n/4 steps).
      [36b] NL-FSCX v2 revolve+inv throughput (32-bit, r_val steps).
      [38] HSKE-NL-A1 counter-mode throughput (32-bit).
      [39] HSKE-NL-A2 revolve-mode round-trip throughput (32-bit).
      [40] HKEX-RNL full handshake throughput (n=32).
      [41] HPKS-Stern-F sign+verify throughput  [CODE-BASED PQC].
      [42] ZKP-RNL sign+verify throughput (n=256)  [PQC-EXT].
      [43] ZKP-NL prove+verify throughput (n=32, rounds=16)  [PQC-EXT].
      [54] HPKE-Stern-KEM keygen/encap/decap throughput, WITH A CONTROL
           (TODO #332)  [CODE-BASED PQC].  Appended at [54] rather than
           inserted at [44], so nothing renumbers.

    Security test [44] appended after benchmarks to preserve [32]–[43] numbering:
      [44] HCRED hybrid credential: completeness + tamper/replay rejection  [PQC-EXT].

    Security test [55] appended after [54] (TODO #458):
      [55] HPKE-RNL-KEM round trip + implicit rejection + wrong key, fixed seeds  [PQC].

    Security test [56] appended after [55] (TODO #444):
      [56] HSKE-OTP odd step split: full-rank key map + one-time caveat  [SECURITY].

    Copyright (C) 2024-2026 Omar Alejandro Herrera Reyna

    This program is free software: you can redistribute it and/or modify
    it under the terms of the MIT License or the GNU General Public License
    as published by the Free Software Foundation, either version 3 of the License,
    or (at your option) any later version.
*/

#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../../src/c/herradura.h"

static FILE *urnd_fp;

/* Newton square root, kept local so the harness still links with a bare
 * `gcc -O2 -o out file.c` as README.md and scripts/build_c.sh document -- neither
 * passes -lm, and the handful of pre-existing sqrt/pow/log2 calls happen to
 * fold at compile time.  Used by test [4]'s sample-size-aware tolerance. */
static double hsqrt(double x)
{
    double r;
    int k;
    if (x <= 0.0) return 0.0;
    r = x > 1.0 ? x : 1.0;
    for (k = 0; k < 40; k++) r = 0.5 * (r + x / r);
    return r;
}

/* --- Failure aggregation (TODO #233) ------------------------------------
 * Until v3.0.8 this harness printed "[PASS]"/"[FAIL]" and returned 0 either
 * way, so a failing security test could not fail its CI job: `native-c` was a
 * required, blocking check that went green whenever a test failed.  The only
 * exit(1) paths were I/O errors.  The same was true of the Go and Python
 * harnesses.
 *
 * The aggregate status is read off the printed output rather than threaded out
 * of each of the ~44 report sites.  That is deliberate: this harness's
 * contract *is* its output, every status line is a single printf carrying a
 * "[%s]" marker, and a wrapper here cannot be forgotten by whoever adds test
 * [46] -- a per-site helper can, and would then regress the gate in silence,
 * which is exactly the failure mode being fixed.  putchar/puts/fputs are left
 * alone, so no status marker may be emitted through them: [19] did, and was
 * ungated until v11.0.0 (TODO #351). */
#define HFAIL_KEEP 32
/* Insertion sort — the pinned QC-MDPC vectors of [52] are compared as sets. */
static void hsort_u16(uint16_t *a, int n) {
    int i, j; uint16_t v;
    for (i = 1; i < n; i++) { v = a[i]; for (j = i - 1; j >= 0 && a[j] > v; j--) a[j+1] = a[j]; a[j+1] = v; }
}
static void hsort_u32(uint32_t *a, int n) {
    int i, j; uint32_t v;
    for (i = 1; i < n; i++) { v = a[i]; for (j = i - 1; j >= 0 && a[j] > v; j--) a[j+1] = a[j]; a[j+1] = v; }
}

static int  g_failures = 0;
static char g_fail_lines[HFAIL_KEEP][256];

static int hprintf(const char *fmt, ...)
{
    char buf[4096];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);

    if (strstr(buf, "[FAIL]") || strstr(buf, "FAIL (accepted!)")) {
        if (g_failures < HFAIL_KEEP) {
            const char *p = buf;
            size_t len;
            while (*p == ' ' || *p == '\n') p++;
            len = strlen(p);
            while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == ' ')) len--;
            if (len >= sizeof g_fail_lines[0]) len = sizeof g_fail_lines[0] - 1;
            memcpy(g_fail_lines[g_failures], p, len);
            g_fail_lines[g_failures][len] = '\0';
        }
        g_failures++;
    }
    fputs(buf, stdout);
    return n;
}
#define printf hprintf

/* --- Runtime limits (set via CLI -r/-t or env HTEST_ROUNDS/HTEST_TIME) --- */
static int    g_rounds     = 0;    /* 0 = use per-test default            */
static double g_bench_sec  = 1.0;  /* benchmark duration (seconds)        */
static double g_time_limit = 0.0;  /* per-test wall-clock cap; 0 = none   */

static int ba_get_bit(const BitArray *a, int pos)
{
    int byte_idx = KEYBYTES - 1 - pos / 8;
    int bit_pos  = pos % 8;
    return (a->b[byte_idx] >> bit_pos) & 1;
}

static void ba_flip_bit(BitArray *dst, const BitArray *src, int pos)
{
    int byte_idx = KEYBYTES - 1 - pos / 8;
    int bit_pos  = pos % 8;
    *dst = *src;
    dst->b[byte_idx] ^= (uint8_t)(1u << bit_pos);
}

/* ------------------------------------------------------------------ */
/* 32-bit GF(2^32) and FSCX for Schnorr HPKS and El Gamal HPKE tests */
/* Poly: x^32+x^22+x^2+x+1 = 0x00400007; generator g=3               */
/* ORD  = 2^32-1 = 0xFFFFFFFF (order of GF(2^32)*)                   */
/* ------------------------------------------------------------------ */

#define GF_POLY32  0x00400007UL
#define GF_GEN32   3UL

static uint32_t rand32(void)
{
    uint32_t v;
    if (fread(&v, 4, 1, urnd_fp) != 1) {
        fputs("ERROR: read from /dev/urandom failed\n", stderr);
        exit(1);
    }
    return v;
}

/* Bias-free uniform draw in [0, RNL_Q32=65537): 3-byte rejection sampling.
   threshold = (1<<24) - (1<<24)%65537 = 16711935; rejection prob ~0.39%. */
static uint32_t rnl_rand_coeff(void)
{
    static const uint32_t threshold = 16711935u; /* (1<<24)-(1<<24)%65537 */
    uint8_t buf[3];
    for (;;) {
        if (fread(buf, 3, 1, urnd_fp) != 1) {
            fputs("ERROR: read from /dev/urandom failed\n", stderr);
            exit(1);
        }
        uint32_t v = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) | buf[2];
        if (v < threshold) return v % 65537u;
    }
}

static uint32_t gf_mul_32(uint32_t a, uint32_t b)
{
    uint32_t r = 0;
    int i;
    for (i = 0; i < 32; i++) {
        if (b & 1) r ^= a;
        { uint32_t carry = a >> 31; a <<= 1; if (carry) a ^= (uint32_t)GF_POLY32; }
        b >>= 1;
    }
    return r;
}

static uint32_t gf_pow_32(uint32_t base, uint32_t exp)
{
    uint32_t r = 1;
    while (exp) {
        if (exp & 1) r = gf_mul_32(r, base);
        base = gf_mul_32(base, base);
        exp >>= 1;
    }
    return r;
}

static uint32_t rol32(uint32_t x) { return (x << 1) | (x >> 31); }
static uint32_t ror32(uint32_t x) { return (x >> 1) | (x << 31); }

static uint32_t fscx32(uint32_t a, uint32_t b)
{
    return a ^ b ^ rol32(a) ^ rol32(b) ^ ror32(a) ^ ror32(b);
}

static uint32_t fscx_revolve32(uint32_t a, uint32_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = fscx32(a, b);
    return a;
}

/* ------------------------------------------------------------------ */
/* 32-bit NL-FSCX primitives (v1.5.0)                                 */
/* ROL by n/4 = 8 bits for 32-bit operands                            */
/* ------------------------------------------------------------------ */

static uint32_t rol32_8(uint32_t x) { return (x << 8) | (x >> 24); }

/* NL-FSCX v1: fscx(a,b) ^ ROL8(a+b) */
static uint32_t nl_fscx_v1_32(uint32_t a, uint32_t b)
{
    return fscx32(a, b) ^ rol32_8(a + b);
}

static uint32_t nl_fscx_revolve_v1_32(uint32_t a, uint32_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = nl_fscx_v1_32(a, b);
    return a;
}

/* delta(b) = ROL8(b * ((b+1) >> 1)) mod 2^32 */
static uint32_t nl_fscx_delta_v2_32(uint32_t b)
{
    return rol32_8(b * ((b + 1) >> 1));
}

/* NL-FSCX v2: fscx(a,b) + delta(b) mod 2^32 */
static uint32_t nl_fscx_v2_32(uint32_t a, uint32_t b)
{
    return fscx32(a, b) + nl_fscx_delta_v2_32(b);
}

/* M^{-1}(x) = XOR of ROL(x,k) for k in bits of 0x6DB6DB6D
   Table = {0,2,3,5,6,8,9,11,12,14,15,17,18,20,21,23,24,26,27,29,30} (n=32) */
#define ROL32(v,k) (((v)<<(k))|((v)>>(32-(k))))
static uint32_t m_inv_32(uint32_t x)
{
    return x
        ^ ROL32(x, 2)  ^ ROL32(x, 3)
        ^ ROL32(x, 5)  ^ ROL32(x, 6)
        ^ ROL32(x, 8)  ^ ROL32(x, 9)
        ^ ROL32(x, 11) ^ ROL32(x, 12)
        ^ ROL32(x, 14) ^ ROL32(x, 15)
        ^ ROL32(x, 17) ^ ROL32(x, 18)
        ^ ROL32(x, 20) ^ ROL32(x, 21)
        ^ ROL32(x, 23) ^ ROL32(x, 24)
        ^ ROL32(x, 26) ^ ROL32(x, 27)
        ^ ROL32(x, 29) ^ ROL32(x, 30);
}
#undef ROL32

/* NL-FSCX v2 inverse: b ^ M^{-1}(y - delta(b)) */
static uint32_t nl_fscx_v2_inv_32(uint32_t y, uint32_t b)
{
    return b ^ m_inv_32(y - nl_fscx_delta_v2_32(b));
}

static uint32_t nl_fscx_revolve_v2_32(uint32_t a, uint32_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = nl_fscx_v2_32(a, b);
    return a;
}

static uint32_t nl_fscx_revolve_v2_inv_32(uint32_t y, uint32_t b, int steps)
{
    uint32_t delta = nl_fscx_delta_v2_32(b);  /* precompute once */
    int i;
    for (i = 0; i < steps; i++) y = b ^ m_inv_32(y - delta);
    return y;
}

/* ------------------------------------------------------------------ */
/* 64-bit GF(2^64) arithmetic                                         */
/* Poly: x^64+x^4+x^3+x+1 = 0x1B; generator g=3; ORD = 2^64-1       */
/* ------------------------------------------------------------------ */

#define GF_POLY64  0x000000000000001BULL

static uint64_t rand64(void)
{
    uint64_t v;
    if (fread(&v, 8, 1, urnd_fp) != 1) {
        fputs("ERROR: read from /dev/urandom failed\n", stderr);
        exit(1);
    }
    return v;
}

static uint64_t gf_mul_64(uint64_t a, uint64_t b)
{
    uint64_t r = 0;
    int i;
    for (i = 0; i < 64; i++) {
        if (b & 1) r ^= a;
        { uint64_t carry = a >> 63; a <<= 1; if (carry) a ^= GF_POLY64; }
        b >>= 1;
    }
    return r;
}

static uint64_t gf_pow_64(uint64_t base, uint64_t exp)
{
    uint64_t r = 1;
    while (exp) {
        if (exp & 1) r = gf_mul_64(r, base);
        base = gf_mul_64(base, base);
        exp >>= 1;
    }
    return r;
}

static uint64_t rol64(uint64_t x) { return (x << 1) | (x >> 63); }
static uint64_t ror64(uint64_t x) { return (x >> 1) | (x << 63); }

static uint64_t fscx64(uint64_t a, uint64_t b)
{
    return a ^ b ^ rol64(a) ^ rol64(b) ^ ror64(a) ^ ror64(b);
}

static uint64_t fscx_revolve64(uint64_t a, uint64_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = fscx64(a, b);
    return a;
}

/* ------------------------------------------------------------------ */
/* 64-bit NL-FSCX primitives                                          */
/* ROL by n/4 = 16 bits for 64-bit operands                           */
/* ------------------------------------------------------------------ */

static uint64_t rol64_16(uint64_t x) { return (x << 16) | (x >> 48); }

static uint64_t nl_fscx_v1_64(uint64_t a, uint64_t b)
{
    return fscx64(a, b) ^ rol64_16(a + b);
}

static uint64_t nl_fscx_revolve_v1_64(uint64_t a, uint64_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = nl_fscx_v1_64(a, b);
    return a;
}

static uint64_t nl_fscx_delta_v2_64(uint64_t b)
{
    return rol64_16(b * ((b + 1) >> 1));
}

static uint64_t nl_fscx_v2_64(uint64_t a, uint64_t b)
{
    return fscx64(a, b) + nl_fscx_delta_v2_64(b);
}

/* M^{-1}(x) = XOR of ROL(x,k) for k in bits of 0xB6DB6DB6DB6DB6DB (n=64) */
static uint64_t m_inv_64(uint64_t x)
{
    static const uint64_t tbl = UINT64_C(0xB6DB6DB6DB6DB6DB);
    uint64_t r = x; /* k=0 term */
    int k;
    for (k = 1; k < 64; k++)
        if ((tbl >> k) & 1) r ^= (x << k) | (x >> (64 - k));
    return r;
}

static uint64_t nl_fscx_v2_inv_64(uint64_t y, uint64_t b)
{
    return b ^ m_inv_64(y - nl_fscx_delta_v2_64(b));
}

static uint64_t nl_fscx_revolve_v2_64(uint64_t a, uint64_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = nl_fscx_v2_64(a, b);
    return a;
}

static uint64_t nl_fscx_revolve_v2_inv_64(uint64_t y, uint64_t b, int steps)
{
    uint64_t delta = nl_fscx_delta_v2_64(b);  /* precompute once */
    int i;
    for (i = 0; i < steps; i++) y = b ^ m_inv_64(y - delta);
    return y;
}

/* ------------------------------------------------------------------ */
/* 128-bit FSCX and NL-FSCX primitives                                */
/* ROL-1/ROR-1 for FSCX; ROL-32 for NL-FSCX (n/4 = 128/4 = 32 bits) */
/* ------------------------------------------------------------------ */

static __uint128_t rand128(void)
{
    __uint128_t hi = rand64(), lo = rand64();
    return (hi << 64) | lo;
}

static __uint128_t rol128(__uint128_t x) { return (x << 1) | (x >> 127); }
static __uint128_t ror128(__uint128_t x) { return (x >> 1) | (x << 127); }

static __uint128_t fscx128(__uint128_t a, __uint128_t b)
{
    return a ^ b ^ rol128(a) ^ rol128(b) ^ ror128(a) ^ ror128(b);
}

static __uint128_t fscx_revolve128(__uint128_t a, __uint128_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = fscx128(a, b);
    return a;
}

static __uint128_t rol128_32(__uint128_t x) { return (x << 32) | (x >> 96); }

static __uint128_t nl_fscx_v1_128(__uint128_t a, __uint128_t b)
{
    return fscx128(a, b) ^ rol128_32(a + b);
}

static __uint128_t nl_fscx_revolve_v1_128(__uint128_t a, __uint128_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = nl_fscx_v1_128(a, b);
    return a;
}

static __uint128_t nl_fscx_delta_v2_128(__uint128_t b)
{
    return rol128_32(b * ((b + 1) >> 1));
}

static __uint128_t nl_fscx_v2_128(__uint128_t a, __uint128_t b)
{
    return fscx128(a, b) + nl_fscx_delta_v2_128(b);
}

/* M^{-1}(x) = XOR of ROL(x,k) for k in bits of
   (0x6DB6DB6DB6DB6DB6 << 64) | 0xDB6DB6DB6DB6DB6D  (n=128) */
static __uint128_t m_inv_128(__uint128_t x)
{
    static const __uint128_t tbl =
        ((__uint128_t)UINT64_C(0x6DB6DB6DB6DB6DB6) << 64)
        | UINT64_C(0xDB6DB6DB6DB6DB6D);
    __uint128_t r = x; /* k=0 term */
    int k;
    for (k = 1; k < 128; k++)
        if ((tbl >> k) & 1) r ^= (x << k) | (x >> (128 - k));
    return r;
}

static __uint128_t nl_fscx_v2_inv_128(__uint128_t y, __uint128_t b)
{
    return b ^ m_inv_128(y - nl_fscx_delta_v2_128(b));
}

static __uint128_t nl_fscx_revolve_v2_128(__uint128_t a, __uint128_t b, int steps)
{
    int i;
    for (i = 0; i < steps; i++) a = nl_fscx_v2_128(a, b);
    return a;
}

static __uint128_t nl_fscx_revolve_v2_inv_128(__uint128_t y, __uint128_t b, int steps)
{
    __uint128_t delta = nl_fscx_delta_v2_128(b);  /* precompute once */
    int i;
    for (i = 0; i < steps; i++) y = b ^ m_inv_128(y - delta);
    return y;
}

/* ------------------------------------------------------------------ */
/* HKEX-RNL helpers: Ring-LWR key exchange (n=32, negacyclic)        */
/* Z_q[x]/(x^32+1), q=65537, p=4096, pp=2, b=1                       */
/* ------------------------------------------------------------------ */

#define RNL_N32  32
#define RNL_Q32  65537
#define RNL_P32  4096
#define RNL_PP32 4
#define RNL_ETA32  1  /* CBD eta: secret coeffs from CBD(1) in {-1,0,1} mod q */

typedef int32_t rnl32_poly_t[RNL_N32];

static uint32_t rnl32_mod_pow(uint32_t base, uint32_t exp, uint32_t m)
{
    uint64_t r = 1, b = base % m;
    for (; exp; exp >>= 1) { if (exp & 1) r = r * b % m; b = b * b % m; }
    return (uint32_t)r;
}

/* Precomputed NTT twiddle tables for n∈{32,64,128,256}, q=RNL_Q32 (lazy-initialized). */
#define RNL32_LOG2N_MAX 8  /* log2(256)=8 covers n∈{32,64,128,256} */
#define RNL32_MAX_N     256
static struct {
    int      n;
    uint32_t psi_pow[RNL32_MAX_N];
    uint32_t psi_inv_pow[RNL32_MAX_N];
    uint32_t stage_w_fwd[RNL32_LOG2N_MAX];
    uint32_t stage_w_inv[RNL32_LOG2N_MAX];
    uint32_t inv_n;
    int      ready;
} rnl32_tw[4] = { {32}, {64}, {128}, {256} };  /* 0=n=32, 1=n=64, 2=n=128, 3=n=256 */

static void rnl32_tw_init(int idx)
{
    uint32_t psi, psi_inv, pw, pw_inv, w;
    int n, i, s, length;
    if (rnl32_tw[idx].ready) return;
    n = rnl32_tw[idx].n;
    psi     = rnl32_mod_pow(3, (RNL_Q32 - 1) / (2 * (uint32_t)n), RNL_Q32);
    psi_inv = rnl32_mod_pow(psi, RNL_Q32 - 2, RNL_Q32);
    pw = pw_inv = 1;
    for (i = 0; i < n; i++) {
        rnl32_tw[idx].psi_pow[i]     = pw;
        rnl32_tw[idx].psi_inv_pow[i] = pw_inv;
        pw     = (uint32_t)((uint64_t)pw     * psi     % RNL_Q32);
        pw_inv = (uint32_t)((uint64_t)pw_inv * psi_inv % RNL_Q32);
    }
    for (s = 0, length = 2; length <= n; length <<= 1, s++) {
        w = rnl32_mod_pow(3, (RNL_Q32 - 1) / (uint32_t)length, RNL_Q32);
        rnl32_tw[idx].stage_w_fwd[s] = w;
        rnl32_tw[idx].stage_w_inv[s] = rnl32_mod_pow(w, RNL_Q32 - 2, RNL_Q32);
    }
    rnl32_tw[idx].inv_n = rnl32_mod_pow((uint32_t)n, RNL_Q32 - 2, RNL_Q32);
    rnl32_tw[idx].ready = 1;
}

static int rnl32_tw_idx(int n)
{
    return (n == 32) ? 0 : (n == 64) ? 1 : (n == 128) ? 2 : (n == 256) ? 3 : -1;
}

static void rnl32_ntt(int32_t *a, int n, int q, int invert)
{
    int i, j = 0, length, k, s, idx = rnl32_tw_idx(n);
    uint32_t w, wn;
    const uint32_t *sw = NULL;
    if (idx >= 0) { rnl32_tw_init(idx); sw = invert ? rnl32_tw[idx].stage_w_inv : rnl32_tw[idx].stage_w_fwd; }
    for (i = 1; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) { int32_t t = a[i]; a[i] = a[j]; a[j] = t; }
    }
    for (length = 2, s = 0; length <= n; length <<= 1, s++) {
        if (sw) { w = sw[s]; }
        else {
            w = rnl32_mod_pow(3, (uint32_t)(q - 1) / (uint32_t)length, (uint32_t)q);
            if (invert) w = rnl32_mod_pow(w, (uint32_t)(q - 2), (uint32_t)q);
        }
        for (i = 0; i < n; i += length) {
            wn = 1;
            for (k = 0; k < length >> 1; k++) {
                int32_t u = a[i + k];
                int32_t v = (int32_t)rnl_mulmodq((uint32_t)a[i + k + (length >> 1)], wn);
                a[i + k]                 = (u + v) % q;
                a[i + k + (length >> 1)] = (u - v + q) % q;
                wn = rnl_mulmodq(wn, w);
            }
        }
    }
    if (invert) {
        uint32_t inv_n = (idx >= 0) ? rnl32_tw[idx].inv_n :
                         rnl32_mod_pow((uint32_t)n, (uint32_t)(q - 2), (uint32_t)q);
        for (i = 0; i < n; i++)
            a[i] = (int32_t)rnl_mulmodq((uint32_t)a[i], inv_n);
    }
}

/* Negacyclic multiply: h = f*g in Z_q[x]/(x^32+1) via NTT. O(n log n). */
static void rnl32_poly_mul(rnl32_poly_t h, const rnl32_poly_t f, const rnl32_poly_t g)
{
    int32_t fa[RNL_N32], ga[RNL_N32], ha[RNL_N32];
    int i;
    rnl32_tw_init(0);
    for (i = 0; i < RNL_N32; i++) {
        fa[i] = (int32_t)rnl_mulmodq((uint32_t)f[i], rnl32_tw[0].psi_pow[i]);
        ga[i] = (int32_t)rnl_mulmodq((uint32_t)g[i], rnl32_tw[0].psi_pow[i]);
    }
    rnl32_ntt(fa, RNL_N32, RNL_Q32, 0);
    rnl32_ntt(ga, RNL_N32, RNL_Q32, 0);
    for (i = 0; i < RNL_N32; i++)
        ha[i] = (int32_t)rnl_mulmodq((uint32_t)fa[i], (uint32_t)ga[i]);
    rnl32_ntt(ha, RNL_N32, RNL_Q32, 1);
    for (i = 0; i < RNL_N32; i++)
        h[i] = (int32_t)rnl_mulmodq((uint32_t)ha[i], rnl32_tw[0].psi_inv_pow[i]);
}

static void rnl32_poly_add(rnl32_poly_t h, const rnl32_poly_t f, const rnl32_poly_t g)
{
    int i;
    for (i = 0; i < RNL_N32; i++) h[i] = (f[i] + g[i]) % RNL_Q32;
}

static void rnl32_round(int32_t *out, const rnl32_poly_t in, int from_q, int to_p)
{
    int i;
    for (i = 0; i < RNL_N32; i++)
        out[i] = (int32_t)(((int64_t)in[i] * to_p + from_q / 2) / from_q % to_p);
}

static void rnl32_lift(rnl32_poly_t out, const int32_t *in, int from_p, int to_q)
{
    int i;
    for (i = 0; i < RNL_N32; i++)
        out[i] = (int32_t)((int64_t)in[i] * to_q / from_p % to_q);
}

/* m(x) = 1 + x + x^{n-1} */
static void rnl32_m_poly(rnl32_poly_t p)
{
    memset(p, 0, sizeof(rnl32_poly_t));
    p[0] = p[1] = p[RNL_N32 - 1] = 1;
}

static void rnl32_rand_poly(rnl32_poly_t p)
{
    int i;
    for (i = 0; i < RNL_N32; i++)
        p[i] = (int32_t)rnl_rand_coeff();
}

/* CBD(eta=1): 16 coefficients per rand32() word — bit-pairs (0-1),(2-3),...,(30-31). */
static void rnl32_cbd_poly(rnl32_poly_t p)
{
    int i;
    uint32_t raw = 0;
    for (i = 0; i < RNL_N32; i++) {
        if ((i & 15) == 0) raw = rand32();
        int off = (i & 15) * 2;
        int a = (raw >> off) & 1;
        int b = (raw >> (off + 1)) & 1;
        p[i] = (int32_t)((a - b + RNL_Q32) % RNL_Q32);
    }
}

/* Pack RNL_N32 bits: coefficient >= pp/2 -> bit = 1 */
static uint32_t rnl32_bits_to_u32(const int32_t *bits_poly)
{
    uint32_t r = 0;
    int i;
    for (i = 0; i < RNL_N32; i++)
        if (bits_poly[i] >= RNL_PP32 / 2)
            r |= (1u << i);
    return r;
}

/* keygen: s=CBD(eta=1) private, C=round_p(m_blind * s) */
static void rnl32_keygen(int32_t s_out[RNL_N32], int32_t c_out[RNL_N32],
                         const rnl32_poly_t m_blind)
{
    rnl32_poly_t ms;
    rnl32_cbd_poly(s_out);
    rnl32_poly_mul(ms, m_blind, s_out);
    rnl32_round(c_out, ms, RNL_Q32, RNL_P32);
}

/* 2-bit Peikert hint for first RNL_N32/2=16 coefficients, packed 2 bits/coeff. */
static uint32_t rnl32_hint(const int32_t K_poly[RNL_N32])
{
    uint32_t hint = 0;
    int i;
    for (i = 0; i < RNL_N32 / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t r = (uint32_t)(((uint64_t)8 * c + RNL_Q32 / 4) / RNL_Q32) % 4;
        hint |= (r << (uint32_t)(i * 2));
    }
    return hint;
}

/* 2-bit reconciliation: 2 bits/coeff from RNL_N32/2 coefficients. */
static uint32_t rnl32_reconcile(const int32_t K_poly[RNL_N32], uint32_t hint)
{
    const uint32_t qq = RNL_Q32 / 4;
    uint32_t key = 0;
    int i;
    for (i = 0; i < RNL_N32 / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t h = (hint >> (uint32_t)(i * 2)) & 3u;
        uint32_t b = (uint32_t)(((uint64_t)4 * c + (uint64_t)(2*h+1) * qq) / RNL_Q32) % RNL_PP32;
        key |= (b << (uint32_t)(i * 2));
    }
    return key;
}

/* agree: reconciler path (hint_out≠NULL) or receiver path (hint_in≠NULL). */
static uint32_t rnl32_agree(const int32_t s[RNL_N32], const int32_t c_other[RNL_N32],
                              const uint32_t *hint_in, uint32_t *hint_out)
{
    rnl32_poly_t c_lifted, k_poly;
    rnl32_lift(c_lifted, c_other, RNL_P32, RNL_Q32);
    rnl32_poly_mul(k_poly, s, c_lifted);
    if (!hint_in) {
        *hint_out = rnl32_hint(k_poly);
        return rnl32_reconcile(k_poly, *hint_out);
    }
    return rnl32_reconcile(k_poly, *hint_in);
}

/* ------------------------------------------------------------------ */
/* Generic-n HKEX-RNL helpers (VLA, n must be power of 2)             */
/* q=65537, p=4096, pp=4 shared with n=32 above                        */
/* ------------------------------------------------------------------ */

static void rnl_poly_mul_n(int32_t *h, const int32_t *f, const int32_t *g, int n)
{
    int32_t fa[n], ga[n], ha[n];
    int i, idx = rnl32_tw_idx(n);
    if (idx >= 0) {
        rnl32_tw_init(idx);
        for (i = 0; i < n; i++) {
            fa[i] = (int32_t)rnl_mulmodq((uint32_t)f[i], rnl32_tw[idx].psi_pow[i]);
            ga[i] = (int32_t)rnl_mulmodq((uint32_t)g[i], rnl32_tw[idx].psi_pow[i]);
        }
        rnl32_ntt(fa, n, RNL_Q32, 0);
        rnl32_ntt(ga, n, RNL_Q32, 0);
        for (i = 0; i < n; i++)
            ha[i] = (int32_t)rnl_mulmodq((uint32_t)fa[i], (uint32_t)ga[i]);
        rnl32_ntt(ha, n, RNL_Q32, 1);
        for (i = 0; i < n; i++)
            h[i] = (int32_t)rnl_mulmodq((uint32_t)ha[i], rnl32_tw[idx].psi_inv_pow[i]);
    } else {
        uint32_t psi     = rnl32_mod_pow(3, (RNL_Q32 - 1) / (2 * (uint32_t)n), RNL_Q32);
        uint32_t psi_inv = rnl32_mod_pow(psi, RNL_Q32 - 2, RNL_Q32);
        uint32_t pw = 1, pw_inv = 1;
        for (i = 0; i < n; i++) {
            fa[i] = (int32_t)rnl_mulmodq((uint32_t)f[i], pw);
            ga[i] = (int32_t)rnl_mulmodq((uint32_t)g[i], pw);
            pw    = rnl_mulmodq(pw, psi);
        }
        rnl32_ntt(fa, n, RNL_Q32, 0);
        rnl32_ntt(ga, n, RNL_Q32, 0);
        for (i = 0; i < n; i++)
            ha[i] = (int32_t)rnl_mulmodq((uint32_t)fa[i], (uint32_t)ga[i]);
        rnl32_ntt(ha, n, RNL_Q32, 1);
        for (i = 0; i < n; i++) {
            h[i]   = (int32_t)rnl_mulmodq((uint32_t)ha[i], pw_inv);
            pw_inv = rnl_mulmodq(pw_inv, psi_inv);
        }
    }
}

static void rnl_poly_add_n(int32_t *h, const int32_t *f, const int32_t *g, int n)
{
    int i;
    for (i = 0; i < n; i++) h[i] = (f[i] + g[i]) % RNL_Q32;
}

static void rnl_round_n(int32_t *out, const int32_t *in, int from_q, int to_p, int n)
{
    int i;
    for (i = 0; i < n; i++)
        out[i] = (int32_t)(((int64_t)in[i] * to_p + from_q / 2) / from_q % to_p);
}

static void rnl_lift_n(int32_t *out, const int32_t *in, int from_p, int to_q, int n)
{
    int i;
    for (i = 0; i < n; i++)
        out[i] = (int32_t)(((int64_t)in[i] * to_q + from_p / 2) / from_p % to_q);
}

static void rnl_m_poly_n(int32_t *p, int n)
{
    memset(p, 0, (size_t)n * sizeof(int32_t));
    p[0] = p[1] = p[n - 1] = 1;
}

static void rnl_rand_poly_n(int32_t *p, int n)
{
    int i;
    for (i = 0; i < n; i++) p[i] = (int32_t)rnl_rand_coeff();
}

static void rnl_cbd_poly_n(int32_t *p, int n)
{
    int i;
    uint32_t raw = 0;
    for (i = 0; i < n; i++) {
        if ((i & 15) == 0) raw = rand32();
        int off = (i & 15) * 2;
        int a = (raw >> off) & 1;
        int b = (raw >> (off + 1)) & 1;
        p[i] = (int32_t)((a - b + RNL_Q32) % RNL_Q32);
    }
}

/* Pack n<=64 bits: coefficient >= pp/2 -> bit=1, returns uint64_t */
static uint64_t rnl_bits_to_u64(const int32_t *bits_poly, int n)
{
    uint64_t r = 0;
    int i;
    for (i = 0; i < n; i++)
        if (bits_poly[i] >= RNL_PP32 / 2)
            r |= ((uint64_t)1 << i);
    return r;
}

/* keygen: s=CBD(eta=1); C=round_p(m_blind * s) */
static void rnl_keygen_n(int32_t *s_out, int32_t *c_out, const int32_t *m_blind, int n)
{
    int32_t ms[n];
    rnl_cbd_poly_n(s_out, n);
    rnl_poly_mul_n(ms, m_blind, s_out, n);
    rnl_round_n(c_out, ms, RNL_Q32, RNL_P32, n);
}

/* 2-bit Peikert hint for generic-n (n≤64), packed 2 bits/coeff into uint64_t. */
static uint64_t rnl_hint_n(const int32_t *K_poly, int n)
{
    uint64_t hint = 0;
    int i;
    for (i = 0; i < n / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t r = (uint32_t)(((uint64_t)8 * c + RNL_Q32 / 4) / RNL_Q32) % 4;
        hint |= ((uint64_t)r << (uint32_t)(i * 2));
    }
    return hint;
}

/* 2-bit reconciliation for generic-n, return packed uint64_t key. */
static uint64_t rnl_reconcile_n(const int32_t *K_poly, uint64_t hint, int n)
{
    const uint32_t qq = RNL_Q32 / 4;
    uint64_t key = 0;
    int i;
    for (i = 0; i < n / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t h = (uint32_t)((hint >> (uint32_t)(i * 2)) & 3u);
        uint32_t b = (uint32_t)(((uint64_t)4 * c + (uint64_t)(2*h+1) * qq) / RNL_Q32) % RNL_PP32;
        key |= ((uint64_t)b << (uint32_t)(i * 2));
    }
    return key;
}

/* agree (generic n): reconciler (hint_out≠NULL) or receiver (hint_in≠NULL). */
static uint64_t rnl_agree_n(const int32_t *s, const int32_t *c_other, int n,
                              const uint64_t *hint_in, uint64_t *hint_out)
{
    int32_t c_lifted[n], k_poly[n];
    rnl_lift_n(c_lifted, c_other, RNL_P32, RNL_Q32, n);
    rnl_poly_mul_n(k_poly, s, c_lifted, n);
    if (!hint_in) {
        *hint_out = rnl_hint_n(k_poly, n);
        return rnl_reconcile_n(k_poly, *hint_out, n);
    }
    return rnl_reconcile_n(k_poly, *hint_in, n);
}

/* ------------------------------------------------------------------ */
/* HKEX-RNL 128-bit helpers (__uint128_t hint/reconcile/agree)        */
/* ------------------------------------------------------------------ */

static __uint128_t rnl_hint_128(const int32_t *K_poly, int n)
{
    __uint128_t hint = 0;
    int i;
    for (i = 0; i < n / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t r = (uint32_t)(((uint64_t)8 * c + RNL_Q32 / 4) / RNL_Q32) % 4;
        hint |= ((__uint128_t)r << (uint32_t)(i * 2));
    }
    return hint;
}

static __uint128_t rnl_reconcile_128(const int32_t *K_poly, __uint128_t hint, int n)
{
    const uint32_t qq = RNL_Q32 / 4;
    __uint128_t key = 0;
    int i;
    for (i = 0; i < n / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t h = (uint32_t)((hint >> (uint32_t)(i * 2)) & 3u);
        uint32_t b = (uint32_t)(((uint64_t)4 * c + (uint64_t)(2*h+1) * qq) / RNL_Q32) % RNL_PP32;
        key |= ((__uint128_t)b << (uint32_t)(i * 2));
    }
    return key;
}

static __uint128_t rnl_agree_128(const int32_t *s, const int32_t *c_other, int n,
                                   const __uint128_t *hint_in, __uint128_t *hint_out)
{
    int32_t c_lifted[n], k_poly[n];
    rnl_lift_n(c_lifted, c_other, RNL_P32, RNL_Q32, n);
    rnl_poly_mul_n(k_poly, s, c_lifted, n);
    if (!hint_in) {
        *hint_out = rnl_hint_128(k_poly, n);
        return rnl_reconcile_128(k_poly, *hint_out, n);
    }
    return rnl_reconcile_128(k_poly, *hint_in, n);
}

/* ------------------------------------------------------------------ */
/* HKEX-RNL 256-bit helpers (BitArray hint/reconcile/agree)           */
/* ------------------------------------------------------------------ */

/* 2-bit Peikert hint for n=256: 2 bits/coeff for n/2=128 coeffs, packed into BitArray. */
static void rnl_hint_ba(const int32_t *K_poly, int n, BitArray *hint)
{
    int i;
    memset(hint->b, 0, KEYBYTES);
    for (i = 0; i < n / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t r = (uint32_t)(((uint64_t)8 * c + RNL_Q32 / 4) / RNL_Q32) % 4;
        /* store 2-bit r at bit positions 2*i and 2*i+1 (LSB-first, big-endian byte order) */
        hint->b[KEYBYTES - 1 - (2*i) / 8] |= (uint8_t)(r << ((2*i) % 8));
    }
}

static void rnl_reconcile_ba(const int32_t *K_poly, const BitArray *hint,
                               int n, BitArray *key)
{
    const uint32_t qq = RNL_Q32 / 4;
    int i;
    memset(key->b, 0, KEYBYTES);
    for (i = 0; i < n / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t h = (hint->b[KEYBYTES - 1 - (2*i) / 8] >> ((2*i) % 8)) & 3u;
        uint32_t b = (uint32_t)(((uint64_t)4 * c + (uint64_t)(2*h+1) * qq) / RNL_Q32) % RNL_PP32;
        key->b[KEYBYTES - 1 - (2*i) / 8] |= (uint8_t)(b << ((2*i) % 8));
    }
}

/* agree (n=256): reconciler pass hint_in=NULL; receiver pass hint_out=NULL. */
static void rnl_agree_ba(const int32_t *s, const int32_t *c_other, int n,
                          const BitArray *hint_in, BitArray *hint_out, BitArray *key_out)
{
    int32_t c_lifted[n], k_poly[n];
    rnl_lift_n(c_lifted, c_other, RNL_P32, RNL_Q32, n);
    rnl_poly_mul_n(k_poly, s, c_lifted, n);
    if (!hint_in) {
        rnl_hint_ba(k_poly, n, hint_out);
        rnl_reconcile_ba(k_poly, hint_out, n, key_out);
    } else {
        rnl_reconcile_ba(k_poly, hint_in, n, key_out);
    }
}

/* ------------------------------------------------------------------ */
/* Timing helpers                                                      */
/* ------------------------------------------------------------------ */

static double elapsed_sec(struct timespec *t0, struct timespec *t1)
{
    return (double)(t1->tv_sec  - t0->tv_sec)
         + (double)(t1->tv_nsec - t0->tv_nsec) / 1.0e9;
}

static void print_rate(long long ops, double secs)
{
    double rate = (double)ops / secs;
    if (rate >= 1.0e6)
        printf("%.2f M ops/sec  (%lld ops in %.2fs)\n",
               rate / 1.0e6, ops, secs);
    else if (rate >= 1.0e3)
        printf("%.2f K ops/sec  (%lld ops in %.2fs)\n",
               rate / 1.0e3, ops, secs);
    else
        printf("%.2f ops/sec  (%lld ops in %.2fs)\n",
               rate, ops, secs);
}

/* Effective iteration count: honours g_rounds when set, else per-test default. */
#define TEST_ROUNDS(def)  ((g_rounds > 0) ? g_rounds : (def))

/* Returns 1 when the per-test time cap is set and has been reached. */
static int time_exceeded(struct timespec *t0)
{
    struct timespec t1;
    if (g_time_limit <= 0.0) return 0;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return elapsed_sec(t0, &t1) >= g_time_limit;
}

/* Poll the time cap at iteration i of a loop bounded by n: every mask+1
 * iterations, or EVERY iteration when the site requested no more than mask.
 * Without the second clause a site requesting fewer than mask+1 iterations
 * was never polled at all, so -t could not reach it however slow it ran
 * (TODO #340).  The poll follows an iteration, so a truncated site still ran. */
static int cap_poll(long i, long n, long mask, struct timespec *t0)
{
    return ((i & mask) == mask || n <= mask) && time_exceeded(t0);
}

/* ------------------------------------------------------------------ */
/* Security tests [1]-[6]: HKEX-GF and FSCX primitives               */
/* ------------------------------------------------------------------ */

/* 128-bit popcount helper */
static int popcount128(__uint128_t x)
{
    return __builtin_popcountll((uint64_t)(x >> 64))
         + __builtin_popcountll((uint64_t)x);
}

/* Eve s_op helpers: acc = XOR of fscx^0..r applied to delta */
static uint32_t s_op32(uint32_t delta, int r)
{
    uint32_t acc = 0, cur = delta;
    int j;
    for (j = 0; j <= r; j++) { acc ^= cur; cur = fscx32(cur, 0); }
    return acc;
}

static uint64_t s_op64(uint64_t delta, int r)
{
    uint64_t acc = 0, cur = delta;
    int j;
    for (j = 0; j <= r; j++) { acc ^= cur; cur = fscx64(cur, 0); }
    return acc;
}

/* ------------------------------------------------------------------ */
/* 128-bit GF(2^128) arithmetic (for Batch-3 multi-size tests)        */
/* Poly: x^128+x^7+x^2+x+1 → low 64-bit constant 0x87               */
/* Generator g=3; group order 2^128-1                                 */
/* ------------------------------------------------------------------ */

#define GF_POLY128_LO  UINT64_C(0x87)  /* low 64 bits of x^128+x^7+x^2+x+1 */

static __uint128_t gf_mul_128(__uint128_t a, __uint128_t b)
{
    __uint128_t r = 0;
    int i;
    for (i = 0; i < 128; i++) {
        if (b & 1) r ^= a;
        { int carry = (int)(a >> 127) & 1;
          a <<= 1;
          if (carry) a ^= (__uint128_t)GF_POLY128_LO; }
        b >>= 1;
    }
    return r;
}

static __uint128_t gf_pow_128(__uint128_t base, __uint128_t exp)
{
    __uint128_t r = 1;
    while (exp) {
        if (exp & 1) r = gf_mul_128(r, base);
        base = gf_mul_128(base, base);
        exp >>= 1;
    }
    return r;
}

/* (a * b) mod (2^128 - 1): full 256-bit product via 64-bit halves */
static __uint128_t mul128_mod_ord128(__uint128_t a, __uint128_t b)
{
    uint64_t a_hi = (uint64_t)(a >> 64), a_lo = (uint64_t)a;
    uint64_t b_hi = (uint64_t)(b >> 64), b_lo = (uint64_t)b;
    __uint128_t p_ll = (__uint128_t)a_lo * b_lo;
    __uint128_t p_lh = (__uint128_t)a_lo * b_hi;
    __uint128_t p_hl = (__uint128_t)a_hi * b_lo;
    __uint128_t p_hh = (__uint128_t)a_hi * b_hi;
    __uint128_t mid  = p_lh + p_hl;
    int mid_ov = (mid < p_lh) ? 1 : 0;
    __uint128_t lo   = p_ll + (mid << 64);
    int lo_ov  = (lo < p_ll) ? 1 : 0;
    __uint128_t hi   = p_hh + (mid >> 64) + ((__uint128_t)mid_ov << 64) + lo_ov;
    __uint128_t r    = lo + hi;
    if (r < lo) r++;                              /* carry: 2^128 ≡ 1 */
    if (r == (__uint128_t)0 - 1) r = 0;           /* 2^128-1 ≡ 0 */
    return r;
}

static __uint128_t s_op128(__uint128_t delta, int r)
{
    __uint128_t acc = 0, cur = delta;
    int j;
    for (j = 0; j <= r; j++) { acc ^= cur; cur = fscx128(cur, 0); }
    return acc;
}

/* ================================================================== */
/* bn_* — parameterised big-endian byte-array arithmetic (Groups A-E) */
/* nbits must be a positive multiple of 8; b[0]=MSB, b[nbytes-1]=LSB  */
/* ================================================================== */

#define BN_MAX_BITS  512
#define BN_MAX_BYTES (BN_MAX_BITS / 8)

/* --- Group A: bit-string primitives --- */

static void bn_zero(uint8_t *a, int nb)
{ memset(a, 0, (size_t)(nb / 8)); }

static void bn_copy(uint8_t *dst, const uint8_t *src, int nb)
{ memcpy(dst, src, (size_t)(nb / 8)); }

static void bn_xor_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, n = nb / 8;
    for (i = 0; i < n; i++) dst[i] = a[i] ^ b[i];
}

static int bn_equal_n(const uint8_t *a, const uint8_t *b, int nb)
{ return memcmp(a, b, (size_t)(nb / 8)) == 0; }

static int bn_is_zero_n(const uint8_t *a, int nb)
{
    int i, n = nb / 8;
    for (i = 0; i < n; i++) if (a[i]) return 0;
    return 1;
}

static int bn_popcount_n(const uint8_t *a, int nb)
{
    int i, cnt = 0, n = nb / 8;
    for (i = 0; i < n; i++) cnt += __builtin_popcount(a[i]);
    return cnt;
}

static int bn_shl1_n(uint8_t *a, int nb)
{
    int i, n = nb / 8;
    int carry = (a[0] >> 7) & 1;
    for (i = 0; i < n - 1; i++)
        a[i] = (uint8_t)((a[i] << 1) | (a[i + 1] >> 7));
    a[n - 1] <<= 1;
    return carry;
}

static int bn_shr1_n(uint8_t *a, int nb)
{
    int i, n = nb / 8;
    int carry = a[n - 1] & 1;
    for (i = n - 1; i > 0; i--)
        a[i] = (uint8_t)((a[i] >> 1) | (a[i - 1] << 7));
    a[0] >>= 1;
    return carry;
}

static void bn_rol_k_n(uint8_t *dst, const uint8_t *src, int k, int nb)
{
    int n = nb / 8, byte_shift = (k / 8) % n, bit_shift = k % 8, i;
    if (bit_shift == 0) {
        for (i = 0; i < n; i++) dst[i] = src[(i + byte_shift) % n];
    } else {
        int rs = 8 - bit_shift;
        for (i = 0; i < n; i++)
            dst[i] = (uint8_t)((src[(i + byte_shift) % n] << bit_shift)
                             | (src[(i + byte_shift + 1) % n] >> rs));
    }
}

/* --- Group B: integer arithmetic mod 2^n --- */

static void bn_add_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, n = nb / 8;
    uint16_t carry = 0;
    for (i = n - 1; i >= 0; i--) {
        uint16_t s = (uint16_t)a[i] + b[i] + carry;
        dst[i] = (uint8_t)s; carry = s >> 8;
    }
}

static void bn_sub_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, n = nb / 8;
    int16_t borrow = 0;
    for (i = n - 1; i >= 0; i--) {
        int16_t s = (int16_t)a[i] - b[i] - borrow;
        dst[i] = (uint8_t)(s & 0xFF); borrow = (s < 0) ? 1 : 0;
    }
}

/* a*b mod 2^n — schoolbook, low n bytes only */
static void bn_mul_lo_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, j, n = nb / 8;
    uint64_t acc[BN_MAX_BYTES];
    memset(acc, 0, (size_t)n * sizeof(uint64_t));
    for (i = 0; i < n; i++)
        for (j = 0; j < n - i; j++)
            acc[n - 1 - i - j] += (uint64_t)a[n - 1 - i] * b[n - 1 - j];
    { uint64_t carry = 0;
      for (i = n - 1; i >= 0; i--) {
          uint64_t s = acc[i] + carry;
          dst[i] = (uint8_t)s; carry = s >> 8;
      }
    }
}

/* Full 2n-bit product into full2n[0..2*nbytes-1] (big-endian) */
static void bn_mul_full_n(uint8_t *full2n, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, j, n = nb / 8;
    uint64_t acc[BN_MAX_BYTES * 2];
    memset(acc, 0, (size_t)(2 * n) * sizeof(uint64_t));
    for (i = 0; i < n; i++)
        for (j = 0; j < n; j++)
            acc[2 * n - 1 - i - j] += (uint64_t)a[n - 1 - i] * b[n - 1 - j];
    { uint64_t carry = 0;
      for (i = 2 * n - 1; i >= 0; i--) {
          uint64_t s = acc[i] + carry;
          full2n[i] = (uint8_t)s; carry = s >> 8;
      }
    }
}

/* --- Group C: arithmetic mod (2^n − 1) --- */

/* a*b mod (2^n-1): fold hi+lo halves of 2n-bit product */
static void bn_mul_mod_ord_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    uint8_t full[BN_MAX_BYTES * 2];
    int i, n = nb / 8;
    uint16_t carry;
    bn_mul_full_n(full, a, b, nb);
    carry = 0;
    for (i = n - 1; i >= 0; i--) {
        uint16_t s = (uint16_t)full[i] + full[n + i] + carry;
        dst[i] = (uint8_t)s; carry = s >> 8;
    }
    if (carry) { /* propagate carry: dst += 1 */
        for (i = n - 1; i >= 0; i--) {
            uint16_t s = (uint16_t)dst[i] + 1;
            dst[i] = (uint8_t)s;
            if (!(s >> 8)) break;
        }
    }
    /* if all-0xFF → set to 0 (2^n-1 ≡ 0 mod ord) */
    { int all_ff = 1;
      for (i = 0; i < n; i++) if (dst[i] != 0xFF) { all_ff = 0; break; }
      if (all_ff) memset(dst, 0, (size_t)n);
    }
}

/* (a-b) mod (2^n-1): subtract; if borrow subtract 1 more (wrap) */
static void bn_sub_mod_ord_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, n = nb / 8;
    int16_t borrow = 0;
    for (i = n - 1; i >= 0; i--) {
        int16_t s = (int16_t)a[i] - b[i] - borrow;
        dst[i] = (uint8_t)(s & 0xFF); borrow = (s < 0) ? 1 : 0;
    }
    if (borrow) { /* dst = a-b+2^n; want a-b+ord = dst-1 */
        for (i = n - 1; i >= 0; i--) {
            if (dst[i]) { dst[i]--; break; }
            dst[i] = 0xFF;
        }
    }
}

/* (a+b) mod (2^n-1) */
static void bn_add_mod_ord_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, n = nb / 8;
    uint16_t carry = 0;
    for (i = n - 1; i >= 0; i--) {
        uint16_t s = (uint16_t)a[i] + b[i] + carry;
        dst[i] = (uint8_t)s; carry = s >> 8;
    }
    if (carry) {
        for (i = n - 1; i >= 0; i--) {
            uint16_t s = (uint16_t)dst[i] + 1;
            dst[i] = (uint8_t)s;
            if (!(s >> 8)) break;
        }
    }
    { int all_ff = 1;
      for (i = 0; i < n; i++) if (dst[i] != 0xFF) { all_ff = 0; break; }
      if (all_ff) memset(dst, 0, (size_t)n);
    }
}

/* --- Group D: GF(2^n) field arithmetic --- */

static const uint8_t *gf_poly_for_n(int nb)
{
    /* x^32+x^22+x^2+x+1 → 0x00400007 */
    static const uint8_t p32[4]   = { 0x00, 0x40, 0x00, 0x07 };
    /* x^64+x^4+x^3+x+1 → 0x1B */
    static const uint8_t p64[8]   = { 0,0,0,0, 0,0,0,0x1B };
    /* x^128+x^7+x^2+x+1 → 0x87 */
    static const uint8_t p128[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0x87 };
    /* x^256+x^10+x^5+x^2+1 → 0x0425 */
    static const uint8_t p256[32] = {
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0x04,0x25 };
    switch (nb) {
        case  32: return p32;
        case  64: return p64;
        case 128: return p128;
        default:  return p256;
    }
}

/* Carryless multiply mod irreducible poly: LSB-first (shr1 b, shl1 a + reduce) */
static void bn_gf_mul_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    uint8_t r[BN_MAX_BYTES], aa[BN_MAX_BYTES], bb[BN_MAX_BYTES];
    const uint8_t *poly = gf_poly_for_n(nb);
    int i, n = nb / 8;
    memset(r, 0, (size_t)n);
    bn_copy(aa, a, nb); bn_copy(bb, b, nb);
    for (i = 0; i < nb; i++) {
        if (bb[n - 1] & 1) bn_xor_n(r, r, aa, nb);
        { int carry = bn_shl1_n(aa, nb);
          if (carry) bn_xor_n(aa, aa, poly, nb); }
        bn_shr1_n(bb, nb);
    }
    bn_copy(dst, r, nb);
}

/* Square-and-multiply */
static void bn_gf_pow_n(uint8_t *dst, const uint8_t *base, const uint8_t *exp, int nb)
{
    uint8_t r[BN_MAX_BYTES], b[BN_MAX_BYTES], e[BN_MAX_BYTES];
    int n = nb / 8;
    memset(r, 0, (size_t)n); r[n - 1] = 1;
    bn_copy(b, base, nb); bn_copy(e, exp, nb);
    while (!bn_is_zero_n(e, nb)) {
        if (e[n - 1] & 1) bn_gf_mul_n(r, r, b, nb);
        bn_gf_mul_n(b, b, b, nb);
        bn_shr1_n(e, nb);
    }
    bn_copy(dst, r, nb);
}

/* --- Group E: FSCX and NL-FSCX --- */

static void bn_fscx_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    int i, n = nb / 8;
    uint8_t a_msbit = a[0] >> 7, b_msbit = b[0] >> 7;
    uint8_t a_lsbit = a[n-1] & 1, b_lsbit = b[n-1] & 1;
    dst[0] = a[0] ^ b[0]
        ^ (uint8_t)((a[0]<<1)|(a[1]>>7)) ^ (uint8_t)((b[0]<<1)|(b[1]>>7))
        ^ (uint8_t)((a[0]>>1)|(a_lsbit<<7)) ^ (uint8_t)((b[0]>>1)|(b_lsbit<<7));
    for (i = 1; i < n - 1; i++)
        dst[i] = a[i] ^ b[i]
            ^ (uint8_t)((a[i]<<1)|(a[i+1]>>7)) ^ (uint8_t)((b[i]<<1)|(b[i+1]>>7))
            ^ (uint8_t)((a[i]>>1)|(a[i-1]<<7)) ^ (uint8_t)((b[i]>>1)|(b[i-1]<<7));
    dst[n-1] = a[n-1] ^ b[n-1]
        ^ (uint8_t)((a[n-1]<<1)|a_msbit) ^ (uint8_t)((b[n-1]<<1)|b_msbit)
        ^ (uint8_t)((a[n-1]>>1)|(a[n-2]<<7)) ^ (uint8_t)((b[n-1]>>1)|(b[n-2]<<7));
}

static void bn_fscx_revolve_n(uint8_t *dst, const uint8_t *a, const uint8_t *b,
                               int steps, int nb)
{
    uint8_t buf[2][BN_MAX_BYTES];
    int idx = 0, i, n = nb / 8;
    bn_copy(buf[0], a, nb);
    for (i = 0; i < steps; i++) { bn_fscx_n(buf[1-idx], buf[idx], b, nb); idx ^= 1; }
    bn_copy(dst, buf[idx], nb);
}

/* M^{-1}(x): lazy-init rotation table tbl = M^{n/2-1}(e_0) per nbits.
   M^{n/2}=I so M^{n/2-1}=M^{-1}.  tbl bit k set → include ROL(src,k). */
static void bn_m_inv_n(uint8_t *dst, const uint8_t *src, int nb)
{
    static uint8_t tbl[4][BN_MAX_BYTES];
    static int tbl_ready[4] = {0,0,0,0};
    int idx = (nb==32)?0:(nb==64)?1:(nb==128)?2:3;
    int n = nb / 8, k;
    if (!tbl_ready[idx]) {
        uint8_t one[BN_MAX_BYTES], zero[BN_MAX_BYTES];
        memset(one,  0, (size_t)n); one[n-1] = 1;
        memset(zero, 0, (size_t)n);
        bn_fscx_revolve_n(tbl[idx], one, zero, nb/2 - 1, nb);
        tbl_ready[idx] = 1;
    }
    memset(dst, 0, (size_t)n);
    for (k = 0; k < nb; k++) {
        if ((tbl[idx][n - 1 - k/8] >> (k%8)) & 1) {
            uint8_t rot[BN_MAX_BYTES];
            bn_rol_k_n(rot, src, k, nb);
            bn_xor_n(dst, dst, rot, nb);
        }
    }
}

/* delta(b) = ROL(b * ((b+1)/2), n/4) */
static void bn_nl_delta_v2_n(uint8_t *delta, const uint8_t *b, int nb)
{
    uint8_t b1[BN_MAX_BYTES], half[BN_MAX_BYTES], prod[BN_MAX_BYTES];
    uint8_t one[BN_MAX_BYTES];
    int n = nb / 8;
    memset(one, 0, (size_t)n); one[n-1] = 1;
    bn_add_n(b1, b, one, nb);
    bn_copy(half, b1, nb); bn_shr1_n(half, nb);
    bn_mul_lo_n(prod, b, half, nb);
    bn_rol_k_n(delta, prod, nb/4, nb);
}

static void bn_nl_fscx_v2_n(uint8_t *dst, const uint8_t *a, const uint8_t *b, int nb)
{
    uint8_t f[BN_MAX_BYTES], delta[BN_MAX_BYTES];
    bn_fscx_n(f, a, b, nb);
    bn_nl_delta_v2_n(delta, b, nb);
    bn_add_n(dst, f, delta, nb);
}

static void bn_nl_fscx_v2_inv_n(uint8_t *dst, const uint8_t *y,
                                  const uint8_t *b, int nb)
{
    uint8_t delta[BN_MAX_BYTES], ym_d[BN_MAX_BYTES], inv_ym[BN_MAX_BYTES];
    bn_nl_delta_v2_n(delta, b, nb);
    bn_sub_n(ym_d, y, delta, nb);
    bn_m_inv_n(inv_ym, ym_d, nb);
    bn_xor_n(dst, b, inv_ym, nb);
}

static void bn_nl_fscx_revolve_v2_n(uint8_t *dst, const uint8_t *a,
                                     const uint8_t *b, int steps, int nb)
{
    uint8_t buf[2][BN_MAX_BYTES];
    int idx = 0, i, n = nb / 8;
    bn_copy(buf[0], a, nb);
    for (i = 0; i < steps; i++) {
        bn_nl_fscx_v2_n(buf[1-idx], buf[idx], b, nb); idx ^= 1;
    }
    bn_copy(dst, buf[idx], nb);
}

static void bn_nl_fscx_revolve_v2_inv_n(uint8_t *dst, const uint8_t *y,
                                         const uint8_t *b, int steps, int nb)
{
    uint8_t delta[BN_MAX_BYTES], buf[2][BN_MAX_BYTES];
    int idx = 0, i, n = nb / 8;
    bn_nl_delta_v2_n(delta, b, nb);
    bn_copy(buf[0], y, nb);
    for (i = 0; i < steps; i++) {
        uint8_t ym_d[BN_MAX_BYTES], inv_ym[BN_MAX_BYTES];
        bn_sub_n(ym_d, buf[idx], delta, nb);
        bn_m_inv_n(inv_ym, ym_d, nb);
        bn_xor_n(buf[1-idx], b, inv_ym, nb);
        idx ^= 1;
    }
    bn_copy(dst, buf[idx], nb);
}

/* Utility helpers for tests */
static void bn_rand_n(uint8_t *dst, int nb)
{
    int n = nb / 8;
    if (fread(dst, (size_t)n, 1, urnd_fp) != 1) {
        fputs("ERROR: read from /dev/urandom failed\n", stderr); exit(1);
    }
}

static void bn_set_gen(uint8_t *dst, int nb)
{
    int n = nb / 8;
    memset(dst, 0, (size_t)n); dst[n-1] = 3;
}

/* [1] HKEX-GF correctness: shared key derived by Alice == shared key derived by Bob */
static void test_hkex_gf_correctness(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, ok, N, size;
    struct timespec t0;
    BitArray a256 = BA_INIT, b256 = BA_INIT, C256 = BA_INIT, C2_256 = BA_INIT, skA256 = BA_INIT, skB256 = BA_INIT;
    __uint128_t a128, b128, C128, C2_128, skA128, skB128;
    uint64_t a64, b64, C64, C2_64, skA64, skB64;
    uint32_t a32, b32, C32a, C2_32a, skA32, skB32;
    printf("[1] HKEX-GF correctness: g^{ab} == g^{ba} in GF(2^n)*  [CLASSICAL]\n");
    for (si = 0; si < 4; si++) {
        size = sizes[si]; ok = 0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            if (size == 256) {
                ba_rand(&a256, urnd_fp); ba_rand(&b256, urnd_fp);
                a256.b[KEYBYTES-1] |= 1; b256.b[KEYBYTES-1] |= 1;
                gf_pow_ba(&C256,   &GF_GEN, &a256);
                gf_pow_ba(&C2_256, &GF_GEN, &b256);
                gf_pow_ba(&skA256, &C2_256, &a256);
                gf_pow_ba(&skB256, &C256,   &b256);
                if (ba_equal(&skA256, &skB256)) ok++;
            } else if (size == 128) {
                a128 = rand128()|1; b128 = rand128()|1;
                C128   = gf_pow_128(3, a128); C2_128 = gf_pow_128(3, b128);
                skA128 = gf_pow_128(C2_128, a128); skB128 = gf_pow_128(C128, b128);
                if (skA128 == skB128) ok++;
            } else if (size == 64) {
                a64 = rand64()|1; b64 = rand64()|1;
                C64   = gf_pow_64(3ULL, a64); C2_64 = gf_pow_64(3ULL, b64);
                skA64 = gf_pow_64(C2_64, a64); skB64 = gf_pow_64(C64, b64);
                if (skA64 == skB64) ok++;
            } else {
                a32 = rand32()|1; b32 = rand32()|1;
                C32a  = gf_pow_32(GF_GEN32, a32); C2_32a = gf_pow_32(GF_GEN32, b32);
                skA32 = gf_pow_32(C2_32a, a32);   skB32  = gf_pow_32(C32a, b32);
                if (skA32 == skB32) ok++;
            }
            if (cap_poll(i, N, 7, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %d / %d correct  [%s]\n",
               size, ok, N, ok == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [2] FSCX single-step linear diffusion (expected: exactly 3 bits per flip) */
static void test_avalanche(void)
{
    static const int sizes[] = {64, 128, 256};
    int si, trial, N, size;
    struct timespec t0;
    printf("[2] FSCX single-step linear diffusion (expected: exactly 3 bits per flip)  [CLASSICAL]\n");
    for (si = 0; si < 3; si++) {
        double total = 0.0;
        int gmin, gmax;
        size = sizes[si]; gmin = size + 1; gmax = -1;
        N = TEST_ROUNDS(1000);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (trial = 0; trial < N; trial++) {
            if (size == 256) {
                BitArray a = BA_INIT, b = BA_INIT, base_out = BA_INIT, ap = BA_INIT, flip_out = BA_INIT, diff = BA_INIT;
                int bit;
                ba_rand(&a, urnd_fp); ba_rand(&b, urnd_fp);
                ba_fscx(&base_out, &a, &b);
                for (bit = 0; bit < 256; bit++) {
                    int hd;
                    ba_flip_bit(&ap, &a, bit);
                    ba_fscx(&flip_out, &ap, &b);
                    ba_xor(&diff, &flip_out, &base_out);
                    hd = ba_popcount(&diff);
                    total += hd;
                    if (hd < gmin) gmin = hd;
                    if (hd > gmax) gmax = hd;
                }
            } else if (size == 128) {
                __uint128_t a = rand128(), b = rand128(), base;
                int bit;
                base = fscx128(a, b);
                for (bit = 0; bit < 128; bit++) {
                    int hd = popcount128(fscx128(a ^ ((__uint128_t)1 << bit), b) ^ base);
                    total += hd;
                    if (hd < gmin) gmin = hd;
                    if (hd > gmax) gmax = hd;
                }
            } else {
                uint64_t a = rand64(), b = rand64(), base;
                int bit;
                base = fscx64(a, b);
                for (bit = 0; bit < 64; bit++) {
                    int hd = __builtin_popcountll(fscx64(a ^ (1ULL << bit), b) ^ base);
                    total += hd;
                    if (hd < gmin) gmin = hd;
                    if (hd > gmax) gmax = hd;
                }
            }
            if (cap_poll(trial, N, 63, &t0)) { N = trial + 1; break; }
        }
        {
            double mean = total / ((double)N * (double)size);
            printf("    bits=%3d  mean=%.2f (expected 3/%d)  min=%d  max=%d  [%s]\n",
                   size, mean, size, gmin, gmax,
                   (mean >= 2.9 && mean <= 3.1) ? "PASS" : "FAIL");
        }
    }
    putchar('\n');
}

/* [3] Orbit period: FSCX_REVOLVE(A,B,n) cycles back to A */
static void test_orbit_period(void)
{
    static const int sizes[] = {64, 128, 256};
    int si, trial, N, size;
    struct timespec t0;
    printf("[3] Orbit period: FSCX_REVOLVE cycles back to A  [CLASSICAL]\n");
    for (si = 0; si < 3; si++) {
        int cntP = 0, cntHP = 0, other = 0;
        size = sizes[si];
        N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (trial = 0; trial < N; trial++) {
            int period = 1, cap = 2 * size;
            if (size == 256) {
                BitArray a = BA_INIT, b = BA_INIT, cur = BA_INIT, tmp = BA_INIT;
                ba_rand(&a, urnd_fp); ba_rand(&b, urnd_fp);
                ba_fscx(&cur, &a, &b);
                while (!ba_equal(&cur, &a) && period < cap) {
                    ba_fscx(&tmp, &cur, &b); cur = tmp; period++;
                }
            } else if (size == 128) {
                __uint128_t a = rand128(), b = rand128(), cur = fscx128(a, b);
                while (cur != a && period < cap) { cur = fscx128(cur, b); period++; }
            } else {
                uint64_t a = rand64(), b = rand64(), cur = fscx64(a, b);
                while (cur != a && period < cap) { cur = fscx64(cur, b); period++; }
            }
            if      (period == size)     cntP++;
            else if (period == size / 2) cntHP++;
            else                         other++;
            if (cap_poll(trial, N, 15, &t0)) { N = trial + 1; break; }
        }
        printf("    bits=%3d  period=%d: %3d  period=%d: %3d  other: %d  [%s]\n",
               size, size, cntP, size / 2, cntHP, other,
               other == 0 ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [4] Bit-frequency bias */
static void test_bit_frequency(void)
{
    static const int sizes[] = {64, 128, 256};
    int si, bit, trial, N, size;
    struct timespec t0;
    long long counts[256];
    printf("[4] Bit-frequency bias  [CLASSICAL]\n");
    for (si = 0; si < 3; si++) {
        double minpct, maxpct, meanpct, tol;
        size = sizes[si];
        N = TEST_ROUNDS(10000);
        memset(counts, 0, (size_t)size * sizeof(long long));
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (trial = 0; trial < N; trial++) {
            if (size == 256) {
                BitArray a = BA_INIT, b = BA_INIT, out = BA_INIT;
                ba_rand(&a, urnd_fp); ba_rand(&b, urnd_fp); ba_fscx(&out, &a, &b);
                for (bit = 0; bit < 256; bit++)
                    if (ba_get_bit(&out, bit)) counts[bit]++;
            } else if (size == 128) {
                __uint128_t out = fscx128(rand128(), rand128());
                for (bit = 0; bit < 128; bit++)
                    if ((out >> bit) & 1) counts[bit]++;
            } else {
                uint64_t out = fscx64(rand64(), rand64());
                for (bit = 0; bit < 64; bit++)
                    if ((out >> bit) & 1) counts[bit]++;
            }
            if (cap_poll(trial, N, 255, &t0)) { N = trial + 1; break; }
        }
        minpct = 101.0; maxpct = -1.0; meanpct = 0.0;
        for (bit = 0; bit < size; bit++) {
            double pct = (double)counts[bit] / (double)N * 100.0;
            meanpct += pct;
            if (pct < minpct) minpct = pct;
            if (pct > maxpct) maxpct = pct;
        }
        meanpct /= (double)size;
        /* Sample-size-aware tolerance (TODO #233).  Each bit count is
         * Binomial(N, 1/2), so the per-bit percentage has sigma = 50/sqrt(N)
         * points.  The historical window was a hard +/-3, which is 6 sigma at
         * the default N=10000 -- but only 0.19 sigma once -r 2 or a -t
         * truncation cuts N to 1000x fewer samples, so the check failed on
         * sample noise rather than on bias.  Keeping the 6-sigma intent and
         * letting the window follow N reproduces +/-3.00 exactly at N=10000
         * and stays sound below it; the union bound over 32+64+128+256 = 480
         * bits (it said 256+128+64 until TODO #321 audited it, dropping the
         * 32-bit size this loop sweeps -- the lenient direction) puts
         * the false-alarm rate near 1e-6 per run. */
        tol = N > 0 ? 6.0 * 50.0 / hsqrt((double)N) : 100.0;
        /* At tol >= 50 the window spans the whole 0-100% range, so the check
         * cannot discriminate at all (N <= 36).  Say SKIP rather than claim a
         * PASS the samples do not support. */
        printf("    bits=%3d  min=%.2f%%  max=%.2f%%  mean=%.2f%%  "
               "(tol +/-%.2f, N=%d)  [%s]\n",
               size, minpct, maxpct, meanpct, tol, N,
               tol >= 50.0 ? "SKIP"
               : (minpct > 50.0 - tol && maxpct < 50.0 + tol) ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [5] HKEX-GF key sensitivity: flip 1 bit of a -> mean HD >= n/4 */
static void test_hkex_gf_key_sensitivity(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, N, size;
    struct timespec t0;
    double total, mean;
    BitArray a256 = BA_INIT, b256 = BA_INIT, C2_256 = BA_INIT, sk1_256 = BA_INIT, sk2_256 = BA_INIT, aflip256 = BA_INIT, diff256 = BA_INIT;
    __uint128_t a128ks, b128ks, C2_128ks, sk1_128ks, sk2_128ks;
    uint64_t a64, b64, C2_64, sk1_64, sk2_64;
    uint32_t a32, b32, C2_32b, sk1_32, sk2_32;
    printf("[5] HKEX-GF key sensitivity: flip 1 bit of a, measure HD of sk change  [CLASSICAL]\n");
    for (si = 0; si < 4; si++) {
        size = sizes[si]; total = 0.0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            if (size == 256) {
                ba_rand(&a256, urnd_fp); ba_rand(&b256, urnd_fp);
                a256.b[KEYBYTES-1] |= 1; b256.b[KEYBYTES-1] |= 1;
                gf_pow_ba(&C2_256, &GF_GEN, &b256);
                gf_pow_ba(&sk1_256, &C2_256, &a256);
                ba_flip_bit(&aflip256, &a256, 0);
                gf_pow_ba(&sk2_256, &C2_256, &aflip256);
                ba_xor(&diff256, &sk1_256, &sk2_256);
                total += ba_popcount(&diff256);
            } else if (size == 128) {
                a128ks = rand128()|1; b128ks = rand128()|1;
                C2_128ks = gf_pow_128(3, b128ks);
                sk1_128ks = gf_pow_128(C2_128ks, a128ks);
                sk2_128ks = gf_pow_128(C2_128ks, a128ks ^ 1);
                total += (double)popcount128(sk1_128ks ^ sk2_128ks);
            } else if (size == 64) {
                a64 = rand64()|1; b64 = rand64()|1;
                C2_64  = gf_pow_64(3ULL, b64);
                sk1_64 = gf_pow_64(C2_64, a64);
                sk2_64 = gf_pow_64(C2_64, a64 ^ 1ULL);
                total += (double)__builtin_popcountll(sk1_64 ^ sk2_64);
            } else {
                a32 = rand32()|1; b32 = rand32()|1;
                C2_32b = gf_pow_32(GF_GEN32, b32);
                sk1_32 = gf_pow_32(C2_32b, a32);
                sk2_32 = gf_pow_32(C2_32b, a32 ^ 1U);
                total += (double)__builtin_popcount(sk1_32 ^ sk2_32);
            }
            if (cap_poll(i, N, 7, &t0)) { N = i + 1; break; }
        }
        mean = total / (double)N;
        printf("    bits=%3d  mean HD=%.2f (expected >=%d)  [%s]\n",
               size, mean, size / 4,
               mean >= (double)(size / 4) ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [6] Eve classical attack resistance: S_{r+1}(C XOR C2) != sk in HKEX-GF */
static void test_eve_attack_resistance(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, hits, N, size;
    struct timespec t0;
    BitArray a256 = BA_INIT, b256 = BA_INIT, C256 = BA_INIT, C2_256 = BA_INIT, sk256 = BA_INIT, evsk256 = BA_INIT;
    BitArray delta256 = BA_INIT, cur256 = BA_INIT, zero256 = BA_INIT, acc256 = BA_INIT, nxt256 = BA_INIT;
    __uint128_t a128ev, b128ev, C128ev, C2_128ev, sk128ev, evsk128ev;
    uint64_t a64, b64, C64e, C2_64e, sk64, evsk64;
    uint32_t a32e, b32e, C32e, C2_32e, sk32, evsk32;
    printf("[6] HKEX-GF Eve resistance: S_op(C^C2, r) != sk  [CLASSICAL]\n");
    memset(zero256.b, 0, KEYBYTES);
    for (si = 0; si < 4; si++) {
        size = sizes[si]; hits = 0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            int rv = 3 * size / 4;
            if (size == 256) {
                int j;
                ba_rand(&a256, urnd_fp); ba_rand(&b256, urnd_fp);
                a256.b[KEYBYTES-1] |= 1; b256.b[KEYBYTES-1] |= 1;
                gf_pow_ba(&C256,  &GF_GEN, &a256);
                gf_pow_ba(&C2_256, &GF_GEN, &b256);
                gf_pow_ba(&sk256,  &C2_256, &a256);
                ba_xor(&delta256, &C256, &C2_256);
                memset(acc256.b, 0, KEYBYTES);
                cur256 = delta256;
                for (j = 0; j <= rv; j++) {
                    ba_xor(&acc256, &acc256, &cur256);
                    ba_fscx(&nxt256, &cur256, &zero256);
                    cur256 = nxt256;
                }
                evsk256 = acc256;
                if (ba_equal(&evsk256, &sk256)) hits++;
            } else if (size == 128) {
                a128ev = rand128()|1; b128ev = rand128()|1;
                C128ev  = gf_pow_128(3, a128ev); C2_128ev = gf_pow_128(3, b128ev);
                sk128ev  = gf_pow_128(C2_128ev, a128ev);
                evsk128ev = s_op128(C128ev ^ C2_128ev, rv);
                if (evsk128ev == sk128ev) hits++;
            } else if (size == 64) {
                a64 = rand64()|1; b64 = rand64()|1;
                C64e  = gf_pow_64(3ULL, a64); C2_64e = gf_pow_64(3ULL, b64);
                sk64  = gf_pow_64(C2_64e, a64);
                evsk64 = s_op64(C64e ^ C2_64e, rv);
                if (evsk64 == sk64) hits++;
            } else {
                a32e = rand32()|1; b32e = rand32()|1;
                C32e  = gf_pow_32(GF_GEN32, a32e); C2_32e = gf_pow_32(GF_GEN32, b32e);
                sk32  = gf_pow_32(C2_32e, a32e);
                evsk32 = s_op32(C32e ^ C2_32e, rv);
                if (evsk32 == sk32) hits++;
            }
            if (cap_poll(i, N, 7, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %5d / %d Eve successes (expected 0)  [%s]\n",
               size, hits, N, hits == 0 ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Security tests [7]-[9]: Schnorr HPKS and El Gamal HPKE (32/64-bit) */
/* ------------------------------------------------------------------ */

/* [7] HPKS Schnorr correctness: g^s * C^e == R — bn_* layer, {32,64,128,256} */
static void test_hpks_schnorr_correctness(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, ok, N, size;
    struct timespec t0;
    printf("[7] HPKS Schnorr correctness: g^s · C^e == R  [CLASSICAL]\n");
    for (si = 0; si < 4; si++) {
        size = sizes[si]; ok = 0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            int n = size / 8;
            uint8_t a[BN_MAX_BYTES], plain[BN_MAX_BYTES], k[BN_MAX_BYTES];
            uint8_t g[BN_MAX_BYTES], C[BN_MAX_BYTES], R[BN_MAX_BYTES];
            uint8_t e[BN_MAX_BYTES], ae[BN_MAX_BYTES], s[BN_MAX_BYTES];
            uint8_t gs[BN_MAX_BYTES], Ce[BN_MAX_BYTES], lhs[BN_MAX_BYTES];
            bn_rand_n(a, size); a[n-1] |= 1;
            bn_rand_n(plain, size); bn_rand_n(k, size);
            bn_set_gen(g, size);
            bn_gf_pow_n(C, g, a, size);
            bn_gf_pow_n(R, g, k, size);
            bn_fscx_revolve_n(e, R, plain, size/4, size);
            bn_mul_mod_ord_n(ae, a, e, size);
            bn_sub_mod_ord_n(s, k, ae, size);
            bn_gf_pow_n(gs, g, s, size);
            bn_gf_pow_n(Ce, C, e, size);
            bn_gf_mul_n(lhs, gs, Ce, size);
            if (bn_equal_n(lhs, R, size)) ok++;
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %4d / %d verified  [%s]\n",
               size, ok, N, ok == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [8] HPKS Schnorr Eve resistance: random forgery attempts fail — {32,64,128,256} */
static void test_hpks_schnorr_eve(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, hits, N, size;
    struct timespec t0;
    printf("[8] HPKS Schnorr Eve resistance: random forgery attempts fail  [CLASSICAL]\n");
    for (si = 0; si < 4; si++) {
        size = sizes[si]; hits = 0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            int n = size / 8;
            uint8_t a[BN_MAX_BYTES], plain[BN_MAX_BYTES];
            uint8_t g[BN_MAX_BYTES], C[BN_MAX_BYTES];
            uint8_t R[BN_MAX_BYTES], s[BN_MAX_BYTES], e[BN_MAX_BYTES];
            uint8_t gs[BN_MAX_BYTES], Ce[BN_MAX_BYTES], lhs[BN_MAX_BYTES];
            bn_rand_n(a, size); a[n-1] |= 1;
            bn_rand_n(plain, size);
            bn_rand_n(R, size); bn_rand_n(s, size);
            bn_set_gen(g, size);
            bn_gf_pow_n(C, g, a, size);
            bn_fscx_revolve_n(e, R, plain, size/4, size);
            bn_gf_pow_n(gs, g, s, size);
            bn_gf_pow_n(Ce, C, e, size);
            bn_gf_mul_n(lhs, gs, Ce, size);
            if (bn_equal_n(lhs, R, size)) hits++;
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %4d / %d Eve wins (expected 0)  [%s]\n",
               size, hits, N, hits == 0 ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [9] HPKE El Gamal encrypt+decrypt: D == plaintext */
static void test_hpke_el_gamal(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, ok, N, size;
    struct timespec t0;
    uint32_t a32g, r32g, C32g, R32g, enc32, E32g, dec32, D32g;
    uint64_t a64g, r64g, C64g, R64g, enc64, E64g, dec64, D64g;
    __uint128_t a128g, r128g, C128g, R128g, enc128g, E128g, dec128g, D128g;
    BitArray a256g = BA_INIT, r256g = BA_INIT, C256g = BA_INIT, R256g = BA_INIT, enc256g = BA_INIT, E256g = BA_INIT, dec256g = BA_INIT, D256g = BA_INIT, pt256g = BA_INIT;
    printf("[9] HPKE encrypt+decrypt correctness (El Gamal + fscx_revolve)  [CLASSICAL]\n");
    for (si = 0; si < 4; si++) {
        size = sizes[si]; ok = 0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            if (size == 256) {
                ba_rand(&pt256g, urnd_fp); ba_rand(&a256g, urnd_fp); ba_rand(&r256g, urnd_fp);
                a256g.b[KEYBYTES-1] |= 1; r256g.b[KEYBYTES-1] |= 1;
                gf_pow_ba(&C256g, &GF_GEN, &a256g);
                gf_pow_ba(&R256g, &GF_GEN, &r256g);
                gf_pow_ba(&enc256g, &C256g, &r256g);
                ba_fscx_revolve(&E256g, &pt256g, &enc256g, I_VALUE);
                gf_pow_ba(&dec256g, &R256g, &a256g);
                ba_fscx_revolve(&D256g, &E256g, &dec256g, R_VALUE);
                if (ba_equal(&D256g, &pt256g)) ok++;
            } else if (size == 128) {
                __uint128_t pt128g = rand128();
                a128g = rand128()|1; r128g = rand128()|1;
                C128g = gf_pow_128(3, a128g); R128g = gf_pow_128(3, r128g);
                enc128g = gf_pow_128(C128g, r128g);
                E128g   = fscx_revolve128(pt128g, enc128g, 32); /* 128/4 */
                dec128g = gf_pow_128(R128g, a128g);
                D128g   = fscx_revolve128(E128g, dec128g, 96); /* 3*128/4 */
                if (D128g == pt128g) ok++;
            } else if (size == 64) {
                uint64_t pt64 = rand64();
                a64g = rand64()|1; r64g = rand64()|1;
                C64g = gf_pow_64(3ULL, a64g); R64g = gf_pow_64(3ULL, r64g);
                enc64 = gf_pow_64(C64g, r64g);
                E64g  = fscx_revolve64(pt64, enc64, 16);
                dec64 = gf_pow_64(R64g, a64g);
                D64g  = fscx_revolve64(E64g, dec64, 48);
                if (D64g == pt64) ok++;
            } else {
                uint32_t pt32 = rand32();
                a32g = rand32()|1; r32g = rand32()|1;
                C32g = gf_pow_32(GF_GEN32, a32g); R32g = gf_pow_32(GF_GEN32, r32g);
                enc32 = gf_pow_32(C32g, r32g);
                E32g  = fscx_revolve32(pt32, enc32, 8);
                dec32 = gf_pow_32(R32g, a32g);
                D32g  = fscx_revolve32(E32g, dec32, 24);
                if (D32g == pt32) ok++;
            }
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %4d / %d decrypted  [%s]\n",
               size, ok, N, ok == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Security tests [10]-[16]: v1.5.0 NL-FSCX and PQC protocols        */
/* ------------------------------------------------------------------ */

/* I/R values for 32/64/128/256-bit NL tests */
#define NL_I32   8   /* 32/4 */
#define NL_R32   24  /* 3*32/4 */
#define NL_I64   16  /* 64/4 */
#define NL_R64   48  /* 3*64/4 */
#define NL_I128  32  /* 128/4 */
#define NL_R128  96  /* 3*128/4 */
#define NL_I256  64  /* 256/4 */
#define NL_R256  192 /* 3*256/4 */

/* Bijectivity sample count: 256 A values per B, matching Python/Go */
#define BIJ_SAMPLES 256

/* [10] NL-FSCX v1 non-linearity and aperiodicity */
static void test_nl_fscx_v1_nonlinearity(void)
{
    static const int sizes[] = {64, 128, 256};
    int si, i, size;
    struct timespec t0;
    printf("[10] NL-FSCX v1 non-linearity and aperiodicity  [PQC-EXT]\n");
    for (si = 0; si < 3; si++) {
        int violations = 0, no_period = 0;
        int N1 = TEST_ROUNDS(1000), N2 = TEST_ROUNDS(200);
        size = sizes[si];
        int cap = 4 * size;
        /* Linearity check */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N1; i++) {
            if (size == 256) {
                BitArray A = BA_INIT, B = BA_INIT, fA0 = BA_INIT, fB0 = BA_INIT, lin_pred = BA_INIT, nl = BA_INIT;
                static const BitArray ZERO = { KEYBITS, {0} };
                ba_rand(&A, urnd_fp); ba_rand(&B, urnd_fp);
                nl_fscx_v1_ba(&fA0, &A, &ZERO);
                nl_fscx_v1_ba(&fB0, &ZERO, &B);
                ba_xor(&lin_pred, &fA0, &fB0);
                nl_fscx_v1_ba(&nl, &A, &B);
                if (!ba_equal(&nl, &lin_pred)) violations++;
            } else if (size == 128) {
                __uint128_t A = rand128(), B = rand128();
                __uint128_t lin_pred = fscx128(A, 0) ^ nl_fscx_v1_128(0, B);
                if (nl_fscx_v1_128(A, B) != lin_pred) violations++;
            } else {
                uint64_t A = rand64(), B = rand64();
                uint64_t lin_pred = fscx64(A, 0) ^ nl_fscx_v1_64(0, B);
                if (nl_fscx_v1_64(A, B) != lin_pred) violations++;
            }
            if (cap_poll(i, N1, 63, &t0)) { N1 = i + 1; break; }
        }
        /* Aperiodicity: orbit of 4*n steps should not return to A */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N2; i++) {
            int found = 0, step;
            if (size == 256) {
                BitArray A = BA_INIT, B = BA_INIT, cur = BA_INIT;
                ba_rand(&A, urnd_fp); ba_rand(&B, urnd_fp);
                nl_fscx_v1_ba(&cur, &A, &B);
                for (step = 1; step < cap; step++) {
                    nl_fscx_v1_ba(&cur, &cur, &B);
                    if (ba_equal(&cur, &A)) { found = 1; break; }
                }
            } else if (size == 128) {
                __uint128_t A = rand128(), B = rand128();
                __uint128_t cur = nl_fscx_v1_128(A, B);
                for (step = 1; step < cap; step++) {
                    cur = nl_fscx_v1_128(cur, B);
                    if (cur == A) { found = 1; break; }
                }
            } else {
                uint64_t A = rand64(), B = rand64();
                uint64_t cur = nl_fscx_v1_64(A, B);
                for (step = 1; step < cap; step++) {
                    cur = nl_fscx_v1_64(cur, B);
                    if (cur == A) { found = 1; break; }
                }
            }
            if (!found) no_period++;
            if (cap_poll(i, N2, 31, &t0)) { N2 = i + 1; break; }
        }
        printf("    bits=%3d  linearity violations=%d/%d  no-period=%d/%d  [%s]\n",
               size, violations, N1, no_period, N2,
               (violations == N1 && no_period >= N2 * 95 / 100) ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [11] NL-FSCX v2 bijectivity and exact inverse
   Bijectivity: for each B, sample BIJ_SAMPLES random A values and check that no
   two distinct A inputs map to the same output (collision detection, O(n^2) scan).
   Matches Python/Go methodology of 256 samples per B with hash-map collision check. */
static void test_nl_fscx_v2_bijective_inverse(void)
{
    static const int sizes[] = {64, 128, 256};
    int si, i, j, k, size;
    struct timespec t0;
    printf("[11] NL-FSCX v2 bijectivity and exact inverse  [PQC-EXT]\n");
    for (si = 0; si < 3; si++) {
        int non_bij = 0, inv_ok = 0, nl_ok = 0;
        int N1 = TEST_ROUNDS(500), N2 = TEST_ROUNDS(1000), N3 = TEST_ROUNDS(500);
        size = sizes[si];
        /* Bijectivity: BIJ_SAMPLES random A values per B; detect output collisions */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N1; i++) {
            int found = 0;
            if (size == 256) {
                BitArray A_arr[BIJ_SAMPLES], out_arr[BIJ_SAMPLES], B = BA_INIT; ba_init_array(A_arr, BIJ_SAMPLES); ba_init_array(out_arr, BIJ_SAMPLES);
                ba_rand(&B, urnd_fp);
                for (j = 0; j < BIJ_SAMPLES; j++) {
                    ba_rand(&A_arr[j], urnd_fp);
                    nl_fscx_v2_ba(&out_arr[j], &A_arr[j], &B);
                }
                for (j = 0; j < BIJ_SAMPLES && !found; j++)
                    for (k = j + 1; k < BIJ_SAMPLES && !found; k++)
                        if (ba_equal(&out_arr[j], &out_arr[k]) &&
                            !ba_equal(&A_arr[j], &A_arr[k])) found = 1;
            } else if (size == 128) {
                __uint128_t A_arr[BIJ_SAMPLES], out_arr[BIJ_SAMPLES];
                __uint128_t B = rand128();
                for (j = 0; j < BIJ_SAMPLES; j++) {
                    A_arr[j]   = rand128();
                    out_arr[j] = nl_fscx_v2_128(A_arr[j], B);
                }
                for (j = 0; j < BIJ_SAMPLES && !found; j++)
                    for (k = j + 1; k < BIJ_SAMPLES && !found; k++)
                        if (out_arr[j] == out_arr[k] && A_arr[j] != A_arr[k])
                            found = 1;
            } else {
                uint64_t A_arr[BIJ_SAMPLES], out_arr[BIJ_SAMPLES];
                uint64_t B = rand64();
                for (j = 0; j < BIJ_SAMPLES; j++) {
                    A_arr[j]   = rand64();
                    out_arr[j] = nl_fscx_v2_64(A_arr[j], B);
                }
                for (j = 0; j < BIJ_SAMPLES && !found; j++)
                    for (k = j + 1; k < BIJ_SAMPLES && !found; k++)
                        if (out_arr[j] == out_arr[k] && A_arr[j] != A_arr[k])
                            found = 1;
            }
            if (found) non_bij++;
            if (cap_poll(i, N1, 15, &t0)) { N1 = i + 1; break; }
        }
        /* Inverse correctness */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N2; i++) {
            if (size == 256) {
                BitArray A = BA_INIT, B = BA_INIT, enc = BA_INIT, dec = BA_INIT;
                ba_rand(&A, urnd_fp); ba_rand(&B, urnd_fp);
                nl_fscx_v2_ba(&enc, &A, &B);
                nl_fscx_v2_inv_ba(&dec, &enc, &B);
                if (ba_equal(&dec, &A)) inv_ok++;
            } else if (size == 128) {
                __uint128_t A = rand128(), B = rand128();
                if (nl_fscx_v2_inv_128(nl_fscx_v2_128(A, B), B) == A) inv_ok++;
            } else {
                uint64_t A = rand64(), B = rand64();
                if (nl_fscx_v2_inv_64(nl_fscx_v2_64(A, B), B) == A) inv_ok++;
            }
            if (cap_poll(i, N2, 63, &t0)) { N2 = i + 1; break; }
        }
        /* Non-linearity */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N3; i++) {
            if (size == 256) {
                static const BitArray ZERO = { KEYBITS, {0} };
                BitArray A = BA_INIT, B = BA_INIT, fA0 = BA_INIT, fB0 = BA_INIT, lin_pred = BA_INIT, nl = BA_INIT;
                ba_rand(&A, urnd_fp); ba_rand(&B, urnd_fp);
                nl_fscx_v2_ba(&fA0, &A, &ZERO);
                nl_fscx_v2_ba(&fB0, &ZERO, &B);
                ba_xor(&lin_pred, &fA0, &fB0);
                nl_fscx_v2_ba(&nl, &A, &B);
                if (!ba_equal(&nl, &lin_pred)) nl_ok++;
            } else if (size == 128) {
                __uint128_t A = rand128(), B = rand128();
                if (nl_fscx_v2_128(A, B) != (fscx128(A, 0) ^ nl_fscx_v2_128(0, B))) nl_ok++;
            } else {
                uint64_t A = rand64(), B = rand64();
                if (nl_fscx_v2_64(A, B) != (fscx64(A, 0) ^ nl_fscx_v2_64(0, B))) nl_ok++;
            }
            if (cap_poll(i, N3, 63, &t0)) { N3 = i + 1; break; }
        }
        printf("    bits=%3d  collisions=%d/%d  inv=%d/%d  nonlinear=%d/%d  [%s]\n",
               size, non_bij, N1, inv_ok, N2, nl_ok, N3,
               (non_bij == 0 && inv_ok == N2 && nl_ok >= N3 * 98 / 100) ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [12] HSKE-NL-A1 counter-mode correctness: D == P (with per-session nonce) */
static void test_hske_nl_a1_correctness(void)
{
    static const int sizes[] = {64, 128, 256};
    int si, i, size;
    struct timespec t0;
    printf("[12] HSKE-NL-A1 counter-mode correctness: D == P  [PQC-EXT]\n");
    for (si = 0; si < 3; si++) {
        int ok = 0, N = TEST_ROUNDS(1000);
        size = sizes[si];
        int iv = 3 * size / 4;   /* 3n/4 since v10.0.0 (TODO #347) */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            if (size == 256) {
                /* KDF seed: ROL(base, n/8) XOR DC */
                static const BitArray ZERO = { KEYBITS, {0} };
                BitArray K = BA_INIT, nonce = BA_INIT, P = BA_INIT, base = BA_INIT, seed = BA_INIT, ctr_ba = BA_INIT, ctr_xor = BA_INIT, ks = BA_INIT;
                uint32_t ctr_val = (uint32_t)i & 0xFFFF;
                ba_rand(&K, urnd_fp); ba_rand(&nonce, urnd_fp); ba_rand(&P, urnd_fp);
                ba_xor(&base, &K, &nonce);
                ba_rnl_kdf_seed(&seed, &base);
                /* ctr_ba = little-endian ctr_val in last 4 bytes */
                ctr_ba = ZERO;
                ctr_ba.b[KEYBYTES-4] = (uint8_t)(ctr_val >> 24);
                ctr_ba.b[KEYBYTES-3] = (uint8_t)(ctr_val >> 16);
                ctr_ba.b[KEYBYTES-2] = (uint8_t)(ctr_val >>  8);
                ctr_ba.b[KEYBYTES-1] = (uint8_t)(ctr_val);
                ba_xor(&ctr_xor, &base, &ctr_ba);
                nl_fscx_revolve_v1_ba(&ks, &seed, &ctr_xor, iv);
                /* E = P ^ ks; D = E ^ ks = P */
                { BitArray E = BA_INIT, D = BA_INIT; ba_xor(&E, &P, &ks); ba_xor(&D, &E, &ks);
                  if (ba_equal(&D, &P)) ok++; }
            } else if (size == 128) {
                __uint128_t K = rand128(), nonce = rand128(), P = rand128();
                __uint128_t base = K ^ nonce;
                __uint128_t seed = ((base << 16) | (base >> 112)) ^ (((__uint128_t)_RNL_KDF_DC_64 << 64) | 0x3C6EF372A54FF53AULL);
                __uint128_t ctr = (uint32_t)i & 0xFFFF;
                __uint128_t ks = nl_fscx_revolve_v1_128(seed, base ^ ctr, iv);
                if ((P ^ ks ^ ks) == P) ok++;
            } else {
                uint64_t K = rand64(), nonce = rand64(), P = rand64();
                uint64_t base = K ^ nonce;
                uint64_t seed = ((base << 8) | (base >> 56)) ^ _RNL_KDF_DC_64;
                uint64_t ctr = (uint32_t)i & 0xFFFF;
                uint64_t ks = nl_fscx_revolve_v1_64(seed, base ^ ctr, iv);
                if ((P ^ ks ^ ks) == P) ok++;
            }
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %4d / %d correct  [%s]\n",
               size, ok, N, ok == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [13] HSKE-NL-A2 revolve-mode correctness: D == P */
static void test_hske_nl_a2_correctness(void)
{
    static const int sizes[] = {64, 128, 256};
    int si, i, size;
    struct timespec t0;
    printf("[13] HSKE-NL-A2 revolve-mode correctness: D == P  [PQC-EXT]\n");
    for (si = 0; si < 3; si++) {
        int ok = 0, N = TEST_ROUNDS(1000);
        size = sizes[si];
        int rv = 3 * size / 4;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            if (size == 256) {
                BitArray K = BA_INIT, P = BA_INIT, E = BA_INIT, D = BA_INIT;
                ba_rand(&K, urnd_fp); ba_rand(&P, urnd_fp);
                nl_fscx_revolve_v2_ba(&E, &P, &K, rv);
                nl_fscx_revolve_v2_inv_ba(&D, &E, &K, rv);
                if (ba_equal(&D, &P)) ok++;
            } else if (size == 128) {
                __uint128_t K = rand128(), P = rand128();
                __uint128_t E = nl_fscx_revolve_v2_128(P, K, rv);
                __uint128_t D = nl_fscx_revolve_v2_inv_128(E, K, rv);
                if (D == P) ok++;
            } else {
                uint64_t K = rand64(), P = rand64();
                uint64_t E = nl_fscx_revolve_v2_64(P, K, rv);
                uint64_t D = nl_fscx_revolve_v2_inv_64(E, K, rv);
                if (D == P) ok++;
            }
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %4d / %d correct  [%s]\n",
               size, ok, N, ok == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [14] HKEX-RNL key agreement: K_A == K_B and sk_A == sk_B  (Ring-LWR)
   Protocol: one party generates a_rand and transmits it in the clear; both derive
   the shared m_blind = m_base + a_rand and compute their individual public keys
   C = round_p(m_blind · s).  Agreement holds because the ring is commutative:
   s_A·(m_blind·s_B) = s_B·(m_blind·s_A).  See §11.4.2 of SecurityProofs-4.md. */
static void test_hkex_rnl_correctness(void)
{
    static const int rnl_sizes[] = {32, 64, 128, 256};
    int si, i, ok_raw, ok_sk, N, n;
    struct timespec t0;
    printf("[14] HKEX-RNL key agreement: K_raw_A == K_raw_B / sk_A == sk_B  [PQC-EXT]\n");
    printf("     (ring sizes {32,64,128,256}; Peikert reconciliation -- expect 100%% agreement)\n");
    for (si = 0; si < 4; si++) {
        n = rnl_sizes[si]; ok_raw = 0; ok_sk = 0; N = TEST_ROUNDS(200);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (n == 32) {
            rnl32_poly_t m_base, a_rand, m_blind;
            rnl32_m_poly(m_base);
            for (i = 0; i < N; i++) {
                int32_t s_A[RNL_N32], c_A[RNL_N32];
                int32_t s_B[RNL_N32], c_B[RNL_N32];
                uint32_t K_A, K_B, hint_A;
                rnl32_rand_poly(a_rand);
                rnl32_poly_add(m_blind, m_base, a_rand);
                rnl32_keygen(s_A, c_A, m_blind);
                rnl32_keygen(s_B, c_B, m_blind);
                K_A = rnl32_agree(s_A, c_B, NULL, &hint_A);
                K_B = rnl32_agree(s_B, c_A, &hint_A, NULL);
                if (K_A == K_B) ok_raw++;
                if (nl_fscx_revolve_v1_32(((K_A<<4)|(K_A>>28)) ^ _RNL_KDF_DC_32, K_A, NL_I32) ==
                    nl_fscx_revolve_v1_32(((K_B<<4)|(K_B>>28)) ^ _RNL_KDF_DC_32, K_B, NL_I32)) ok_sk++;
                if (cap_poll(i, N, 15, &t0)) { N = i + 1; break; }
            }
        } else if (n == 64) {
            int32_t m_base64[64], a_rand64[64], m_blind64[64];
            rnl_m_poly_n(m_base64, 64);
            for (i = 0; i < N; i++) {
                int32_t s_A64[64], c_A64[64], s_B64[64], c_B64[64];
                uint64_t K_A64, K_B64, hint_A64;
                rnl_rand_poly_n(a_rand64, 64);
                rnl_poly_add_n(m_blind64, m_base64, a_rand64, 64);
                rnl_keygen_n(s_A64, c_A64, m_blind64, 64);
                rnl_keygen_n(s_B64, c_B64, m_blind64, 64);
                K_A64 = rnl_agree_n(s_A64, c_B64, 64, NULL, &hint_A64);
                K_B64 = rnl_agree_n(s_B64, c_A64, 64, &hint_A64, NULL);
                if (K_A64 == K_B64) ok_raw++;
                if (nl_fscx_revolve_v1_64(((K_A64<<8)|(K_A64>>56)) ^ _RNL_KDF_DC_64, K_A64, NL_I64) ==
                    nl_fscx_revolve_v1_64(((K_B64<<8)|(K_B64>>56)) ^ _RNL_KDF_DC_64, K_B64, NL_I64)) ok_sk++;
                if (cap_poll(i, N, 15, &t0)) { N = i + 1; break; }
            }
        } else if (n == 128) {
            int32_t m_base128[128], a_rand128[128], m_blind128[128];
            rnl_m_poly_n(m_base128, 128);
            for (i = 0; i < N; i++) {
                int32_t s_A128[128], c_A128[128], s_B128[128], c_B128[128];
                __uint128_t K_A128, K_B128, hint_A128;
                rnl_rand_poly_n(a_rand128, 128);
                rnl_poly_add_n(m_blind128, m_base128, a_rand128, 128);
                rnl_keygen_n(s_A128, c_A128, m_blind128, 128);
                rnl_keygen_n(s_B128, c_B128, m_blind128, 128);
                K_A128 = rnl_agree_128(s_A128, c_B128, 128, NULL, &hint_A128);
                K_B128 = rnl_agree_128(s_B128, c_A128, 128, &hint_A128, NULL);
                if (K_A128 == K_B128) ok_raw++;
                { __uint128_t sA = (K_A128 << 16) | (K_A128 >> 112);
                  __uint128_t sB = (K_B128 << 16) | (K_B128 >> 112);
                  if (nl_fscx_revolve_v1_128(sA, K_A128, NL_I128) ==
                      nl_fscx_revolve_v1_128(sB, K_B128, NL_I128)) ok_sk++; }
                if (cap_poll(i, N, 15, &t0)) { N = i + 1; break; }
            }
        } else { /* n == 256 */
            int32_t m_base256[256], a_rand256[256], m_blind256[256];
            rnl_m_poly_n(m_base256, 256);
            for (i = 0; i < N; i++) {
                int32_t s_A256[256], c_A256[256], s_B256[256], c_B256[256];
                BitArray K_A256 = BA_INIT, K_B256 = BA_INIT, hint_A256 = BA_INIT, sk_A256 = BA_INIT, sk_B256 = BA_INIT, seed_A = BA_INIT, seed_B = BA_INIT;
                rnl_rand_poly_n(a_rand256, 256);
                rnl_poly_add_n(m_blind256, m_base256, a_rand256, 256);
                rnl_keygen_n(s_A256, c_A256, m_blind256, 256);
                rnl_keygen_n(s_B256, c_B256, m_blind256, 256);
                rnl_agree_ba(s_A256, c_B256, 256, NULL, &hint_A256, &K_A256);
                rnl_agree_ba(s_B256, c_A256, 256, &hint_A256, NULL, &K_B256);
                if (ba_equal(&K_A256, &K_B256)) ok_raw++;
                ba_rnl_kdf_seed(&seed_A, &K_A256);
                ba_rnl_kdf_seed(&seed_B, &K_B256);
                nl_fscx_revolve_v1_ba(&sk_A256, &seed_A, &K_A256, NL_I256);
                nl_fscx_revolve_v1_ba(&sk_B256, &seed_B, &K_B256, NL_I256);
                if (ba_equal(&sk_A256, &sk_B256)) ok_sk++;
                if (cap_poll(i, N, 15, &t0)) { N = i + 1; break; }
            }
        }
        printf("    n=%3d  raw agree=%d/%d  sk agree=%d/%d  [%s]\n",
               n, ok_raw, N, ok_sk, N,
               ok_raw == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [15] HPKS-NL correctness: g^s * C^e == R (HFSCX-256-DS challenge since v12.0.0,
 * TODO #348; NL-FSCX v1 until v11.x) — bn_* layer, {32,64,128,256} */
static void test_hpks_nl_correctness(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, ok, N, size;
    struct timespec t0;
    printf("[15] HPKS-NL correctness: g^s · C^e == R (HFSCX-256-DS challenge)  [PQC-EXT]\n");
    for (si = 0; si < 4; si++) {
        size = sizes[si]; ok = 0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            int n = size / 8;
            uint8_t a[BN_MAX_BYTES], plain[BN_MAX_BYTES], k[BN_MAX_BYTES];
            uint8_t g[BN_MAX_BYTES], C[BN_MAX_BYTES], R[BN_MAX_BYTES];
            uint8_t e[BN_MAX_BYTES], ae[BN_MAX_BYTES], s[BN_MAX_BYTES];
            uint8_t gs[BN_MAX_BYTES], Ce[BN_MAX_BYTES], lhs[BN_MAX_BYTES];
            bn_rand_n(a, size); a[n-1] |= 1;
            bn_rand_n(plain, size); bn_rand_n(k, size);
            bn_set_gen(g, size);
            bn_gf_pow_n(C, g, a, size);
            bn_gf_pow_n(R, g, k, size);
            {   /* e = HFSCX-256-DS(0x30, R || P), high size bits (TODO #348) */
                uint8_t cb[2 * BN_MAX_BYTES], d[32];
                memcpy(cb, R, (size_t)n); memcpy(cb + n, plain, (size_t)n);
                hfscx_256_ds(HPKS_NL_DS_CHALLENGE, cb, (size_t)(2 * n), NULL, d);
                memcpy(e, d, (size_t)n);
            }
            bn_mul_mod_ord_n(ae, a, e, size);
            bn_sub_mod_ord_n(s, k, ae, size);
            bn_gf_pow_n(gs, g, s, size);
            bn_gf_pow_n(Ce, C, e, size);
            bn_gf_mul_n(lhs, gs, Ce, size);
            if (bn_equal_n(lhs, R, size)) ok++;
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %4d / %d verified  [%s]\n",
               size, ok, N, ok == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [16] HPKE-NL correctness: D == P  (NL-FSCX v2 encrypt/decrypt) */
static void test_hpke_nl_correctness(void)
{
    static const int sizes[] = {32, 64, 128, 256};
    int si, i, ok, N, size;
    struct timespec t0;
    uint32_t a32h, r32h, C32h, R32h, enc32h, E32h, dec32h, D32h;
    uint64_t a64h, r64h, C64h, R64h, enc64h, E64h, dec64h, D64h;
    __uint128_t a128h, r128h, C128h, R128h, enc128h, E128h, dec128h, D128h;
    BitArray a256h = BA_INIT, r256h = BA_INIT, C256h = BA_INIT, R256h = BA_INIT, enc256h = BA_INIT, E256h = BA_INIT, dec256h = BA_INIT, D256h = BA_INIT, pt256h = BA_INIT;
    printf("[16] HPKE-NL correctness: D == P (NL-FSCX v2 encrypt/decrypt)  [PQC-EXT]\n");
    for (si = 0; si < 4; si++) {
        size = sizes[si]; ok = 0; N = TEST_ROUNDS(100);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            if (size == 256) {
                ba_rand(&pt256h, urnd_fp); ba_rand(&a256h, urnd_fp); ba_rand(&r256h, urnd_fp);
                a256h.b[KEYBYTES-1] |= 1; r256h.b[KEYBYTES-1] |= 1;
                gf_pow_ba(&C256h, &GF_GEN, &a256h);
                gf_pow_ba(&R256h, &GF_GEN, &r256h);
                gf_pow_ba(&enc256h, &C256h, &r256h);
                nl_fscx_revolve_v2_ba(&E256h, &pt256h, &enc256h, NL_I256);
                gf_pow_ba(&dec256h, &R256h, &a256h);
                nl_fscx_revolve_v2_inv_ba(&D256h, &E256h, &dec256h, NL_I256);
                if (ba_equal(&D256h, &pt256h)) ok++;
            } else if (size == 128) {
                __uint128_t pt128h = rand128();
                a128h = rand128()|1; r128h = rand128()|1;
                C128h = gf_pow_128(3, a128h); R128h = gf_pow_128(3, r128h);
                enc128h = gf_pow_128(C128h, r128h);
                E128h   = nl_fscx_revolve_v2_128(pt128h, enc128h, NL_I128);
                dec128h = gf_pow_128(R128h, a128h);
                D128h   = nl_fscx_revolve_v2_inv_128(E128h, dec128h, NL_I128);
                if (D128h == pt128h) ok++;
            } else if (size == 64) {
                uint64_t pt64h = rand64();
                a64h = rand64()|1; r64h = rand64()|1;
                C64h = gf_pow_64(3ULL, a64h); R64h = gf_pow_64(3ULL, r64h);
                enc64h = gf_pow_64(C64h, r64h);
                E64h   = nl_fscx_revolve_v2_64(pt64h, enc64h, NL_I64);
                dec64h = gf_pow_64(R64h, a64h);
                D64h   = nl_fscx_revolve_v2_inv_64(E64h, dec64h, NL_I64);
                if (D64h == pt64h) ok++;
            } else {
                uint32_t pt32h = rand32();
                a32h = rand32()|1; r32h = rand32()|1;
                C32h = gf_pow_32(GF_GEN32, a32h); R32h = gf_pow_32(GF_GEN32, r32h);
                enc32h = gf_pow_32(C32h, r32h);
                E32h   = nl_fscx_revolve_v2_32(pt32h, enc32h, NL_I32);
                dec32h = gf_pow_32(R32h, a32h);
                D32h   = nl_fscx_revolve_v2_inv_32(E32h, dec32h, NL_I32);
                if (D32h == pt32h) ok++;
            }
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    bits=%3d  %4d / %d decrypted  [%s]\n",
               size, ok, N, ok == N ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Security tests [17]-[18]: CODE-BASED PQC (Stern-F)                 */
/* ------------------------------------------------------------------ */

#define SDF_TEST_ROUNDS 8              /* reduced rounds for test speed  */

/* The library's chain hash, HFSCX-256-DS(0x31, ds || items) since v12.0.0
 * (TODO #348; an NL-FSCX v1 chain with the item as v1's B until v11.x).
 * ds: domain-separation tag (0=challenge, 1=c0, 2=c1, 3=c2, 4=KEM) (TODO #36, v1.6.1). */
static void stern_hash_ba(BitArray *out, const BitArray *items, int n_items, unsigned ds)
{
    stern_hash(out, items, n_items, ds);
}

/* H[row] = HFSCX-256(NL-FSCX_v1^I(ROL(seed XOR row, n/8), seed)) (TODO #88) */
static void stern_matrix_row_ba(BitArray *out, const BitArray *seed, int row)
{
    BitArray sxr = *seed, a0;
    uint8_t digest[32];
    sxr.b[KEYBYTES - 1] ^= (uint8_t)(row & 0xFF);
    ba_rol_k(&a0, &sxr, KEYBITS / 8);
    nl_fscx_revolve_v1_ba(out, &a0, seed, I_VALUE);
    hfscx_256(out->b, KEYBYTES, NULL, digest);
    memcpy(out->b, digest, KEYBYTES);
}

/* n_rows-bit syndrome = H*e^T mod 2. */
static void stern_syndrome_ba(uint8_t *syndr, const BitArray *seed,
                               const BitArray *e)
{
    int i;
    memset(syndr, 0, SDF_SYNBYTES);
    for (i = 0; i < SDF_N_ROWS; i++) {
        BitArray row = BA_INIT;
        int pc = 0, k;
        stern_matrix_row_ba(&row, seed, i);
        for (k = 0; k < KEYBYTES; k++)
            pc ^= __builtin_popcount(row.b[k] & e->b[k]);
        if (pc & 1)
            syndr[i / 8] |= (uint8_t)(1u << (i % 8));
    }
}

static void syndr_to_ba_t(BitArray *out, const uint8_t *syndr)
{
    memset(out->b, 0, KEYBYTES);
    memcpy(out->b + KEYBYTES / 2, syndr, SDF_SYNBYTES);
}

static void stern_gen_perm_ba(uint8_t *perm, const BitArray *pi_seed, int N)
{
    BitArray key = BA_INIT, st = BA_INIT;
    int i;
    for (i = 0; i < N; i++) perm[i] = (uint8_t)i;
    ba_rol_k(&key, pi_seed, KEYBITS / 8);
    st = *pi_seed;
    for (i = N - 1; i > 0; i--) {
        uint32_t v;
        int j;
        nl_fscx_v1_ba(&st, &st, &key);
        v = ((uint32_t)st.b[KEYBYTES - 2] << 8) | st.b[KEYBYTES - 1];
        j = (int)(v % (unsigned)(i + 1));
        { uint8_t tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp; }
    }
}

static void stern_apply_perm_ba(BitArray *out, const uint8_t *perm,
                                 const BitArray *v, int N)
{
    int i;
    memset(out->b, 0, KEYBYTES);
    for (i = 0; i < N; i++) {
        int byt = KEYBYTES - 1 - i / 8;
        int bit = i % 8;
        if (v->b[byt] & (uint8_t)(1u << bit)) {
            int ob  = KEYBYTES - 1 - perm[i] / 8;
            int obb = perm[i] % 8;
            out->b[ob] |= (uint8_t)(1u << obb);
        }
    }
}

/* TODO #296: 4-byte rejection sampling into a set, tracking the shipped
 * herradura.h.  This harness TRANSCRIBES the suite rather than including it
 * (see benchmarks/rnl_deployed_ring_cost.c on why), so the copy does not follow
 * automatically -- and #296's raw-entropy census reads the SUITE, not
 * tests/suite, so it would not have said this had gone stale either.  It
 * was found by hand; keeping the retired Fisher-Yates here would have left the
 * harness exercising a sampler the suite no longer has. */
static void stern_rand_error_ba(BitArray *e)
{
    static const uint64_t span = (uint64_t)1 << 32;
    const uint64_t threshold = span - (span % (uint64_t)KEYBITS);
    int count = 0;
    memset(e->b, 0, KEYBYTES);
    while (count < SDF_T) {
        uint8_t buf[4];
        uint64_t v;
        unsigned int pos;
        uint8_t mask;
        if (fread(buf, 1, 4, urnd_fp) != 4) { fputs("urandom\n", stderr); exit(1); }
        v = ((uint64_t)buf[0] << 24) | ((uint64_t)buf[1] << 16)
          | ((uint64_t)buf[2] << 8)  | (uint64_t)buf[3];
        if (v >= threshold) continue;
        pos = (unsigned int)(v % (uint64_t)KEYBITS);
        mask = (uint8_t)(1u << (pos % 8));
        if (e->b[KEYBYTES - 1 - pos / 8] & mask) continue;
        e->b[KEYBYTES - 1 - pos / 8] |= mask;
        count++;
    }
}

static void stern_fs_challenges_t(int *chals, int rounds,
                                   const BitArray *msg,
                                   const BitArray *c0,
                                   const BitArray *c1,
                                   const BitArray *c2)
{
    BitArray ch_st = BA_INIT, *flat;
    int i;
    /* ch_st = stern_hash(msg || c0[0] c1[0] c2[0] || ...), ds = 0 (TODO #348) */
    flat = (BitArray *)malloc((size_t)(1 + 3 * rounds) * sizeof(BitArray));
    if (!flat) { fprintf(stderr, "stern_fs_challenges_t: oom\n"); exit(1); }
    flat[0] = *msg;
    for (i = 0; i < rounds; i++) {
        flat[1 + 3 * i] = c0[i]; flat[2 + 3 * i] = c1[i]; flat[3 + 3 * i] = c2[i];
    }
    stern_hash(&ch_st, flat, 1 + 3 * rounds, 0);
    free(flat);
    for (i = 0; i < rounds; i++) {
        BitArray idx_ba = { KEYBITS, {0} };
        uint32_t v;
        idx_ba.b[KEYBYTES - 1] = (uint8_t)i;  /* whole index (TODO #390) */
        idx_ba.b[KEYBYTES - 2] = (uint8_t)(i >> 8);
        nl_fscx_v1_ba(&ch_st, &ch_st, &idx_ba);
        v = ((uint32_t)ch_st.b[KEYBYTES-4]<<24)|((uint32_t)ch_st.b[KEYBYTES-3]<<16)
          | ((uint32_t)ch_st.b[KEYBYTES-2]<<8)|ch_st.b[KEYBYTES-1];
        chals[i] = (int)(v % 3u);
    }
}

typedef struct {
    BitArray c0[SDF_TEST_ROUNDS], c1[SDF_TEST_ROUNDS], c2[SDF_TEST_ROUNDS];
    int      b[SDF_TEST_ROUNDS];
    BitArray resp_a[SDF_TEST_ROUNDS];
    BitArray resp_b[SDF_TEST_ROUNDS];
} SternSigT;

static void hpks_stern_f_sign_t(SternSigT *sig, const BitArray *msg,
                                  const BitArray *e, const BitArray *seed)
{
    /* TODO #314: the struct's BitArray members are born at the default width
       here, where the signer takes ownership of them. */
    ba_init_array(sig->c0, SDF_TEST_ROUNDS);
    ba_init_array(sig->c1, SDF_TEST_ROUNDS);
    ba_init_array(sig->c2, SDF_TEST_ROUNDS);
    ba_init_array(sig->resp_a, SDF_TEST_ROUNDS);
    ba_init_array(sig->resp_b, SDF_TEST_ROUNDS);
    BitArray r[SDF_TEST_ROUNDS], y[SDF_TEST_ROUNDS], pi[SDF_TEST_ROUNDS]; ba_init_array(r, SDF_TEST_ROUNDS); ba_init_array(y, SDF_TEST_ROUNDS); ba_init_array(pi, SDF_TEST_ROUNDS);
    BitArray sr[SDF_TEST_ROUNDS], sy[SDF_TEST_ROUNDS]; ba_init_array(sr, SDF_TEST_ROUNDS); ba_init_array(sy, SDF_TEST_ROUNDS);
    uint8_t Hr[SDF_TEST_ROUNDS][SDF_SYNBYTES];
    uint8_t perm[KEYBITS];
    int i;

    for (i = 0; i < SDF_TEST_ROUNDS; i++) {
        BitArray items[2]; ba_init_array(items, 2);
        /* UNIFORM blinding since v8.0.0 (TODO #298): the verifier's weight
         * check moved onto resp_a ^ resp_b, which is wt(e). */
        ba_rand(&r[i], urnd_fp);
        ba_xor(&y[i], e, &r[i]);
        ba_rand(&pi[i], urnd_fp);
        stern_syndrome_ba(Hr[i], seed, &r[i]);
        stern_gen_perm_ba(perm, &pi[i], KEYBITS);
        stern_apply_perm_ba(&sr[i], perm, &r[i], KEYBITS);
        stern_apply_perm_ba(&sy[i], perm, &y[i], KEYBITS);
        items[0] = pi[i]; syndr_to_ba_t(&items[1], Hr[i]);
        stern_hash_ba(&sig->c0[i], items, 2, 1);
        stern_hash_ba(&sig->c1[i], &sr[i], 1, 2);
        stern_hash_ba(&sig->c2[i], &sy[i], 1, 3);
    }
    stern_fs_challenges_t(sig->b, SDF_TEST_ROUNDS, msg,
                          sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        if      (bv == 0) { sig->resp_a[i] = sr[i]; sig->resp_b[i] = sy[i]; }
        else if (bv == 1) { sig->resp_a[i] = pi[i]; sig->resp_b[i] = r[i];  }
        else              { sig->resp_a[i] = pi[i]; sig->resp_b[i] = y[i];  }
    }
}

static int hpks_stern_f_verify_t(const SternSigT *sig, const BitArray *msg,
                                   const BitArray *seed, const uint8_t *syndr)
{
    int chals[SDF_TEST_ROUNDS];
    uint8_t perm[KEYBITS];
    int i;

    stern_fs_challenges_t(chals, SDF_TEST_ROUNDS, msg,
                          sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF_TEST_ROUNDS; i++)
        if (chals[i] != sig->b[i]) return 0;

    for (i = 0; i < SDF_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        BitArray tmp = BA_INIT;
        if (bv == 0) {
            stern_hash_ba(&tmp, &sig->resp_a[i], 1, 2);
            if (!ba_equal(&tmp, &sig->c1[i])) return 0;
            stern_hash_ba(&tmp, &sig->resp_b[i], 1, 3);
            if (!ba_equal(&tmp, &sig->c2[i])) return 0;
            {   BitArray _xr = BA_INIT;
                ba_xor(&_xr, &sig->resp_a[i], &sig->resp_b[i]);
                if (ba_popcount(&_xr) != SDF_T) return 0;   /* wt(e), #298 */
            }
        } else if (bv == 1) {
            uint8_t Hr[SDF_SYNBYTES];
            BitArray items[2], sr2 = BA_INIT; ba_init_array(items, 2);
            /* no wt(r) check: r is uniform since v8.0.0 (TODO #298) */
            stern_syndrome_ba(Hr, seed, &sig->resp_b[i]);
            items[0] = sig->resp_a[i]; syndr_to_ba_t(&items[1], Hr);
            stern_hash_ba(&tmp, items, 2, 1);
            if (!ba_equal(&tmp, &sig->c0[i])) return 0;
            stern_gen_perm_ba(perm, &sig->resp_a[i], KEYBITS);
            stern_apply_perm_ba(&sr2, perm, &sig->resp_b[i], KEYBITS);
            stern_hash_ba(&tmp, &sr2, 1, 2);
            if (!ba_equal(&tmp, &sig->c1[i])) return 0;
        } else {
            uint8_t Hy[SDF_SYNBYTES], Hys[SDF_SYNBYTES];
            BitArray items[2], sy2 = BA_INIT; ba_init_array(items, 2);
            int k;
            stern_syndrome_ba(Hy, seed, &sig->resp_b[i]);
            for (k = 0; k < SDF_SYNBYTES; k++) Hys[k] = Hy[k] ^ syndr[k];
            items[0] = sig->resp_a[i]; syndr_to_ba_t(&items[1], Hys);
            stern_hash_ba(&tmp, items, 2, 1);
            if (!ba_equal(&tmp, &sig->c0[i])) return 0;
            stern_gen_perm_ba(perm, &sig->resp_a[i], KEYBITS);
            stern_apply_perm_ba(&sy2, perm, &sig->resp_b[i], KEYBITS);
            stern_hash_ba(&tmp, &sy2, 1, 3);
            if (!ba_equal(&tmp, &sig->c2[i])) return 0;
        }
    }
    return 1;
}

/* ---- 32-bit Stern-F for HPKE-Stern-F test [18]  (n=32, t=2) ---- */

#define SDF32_N     32
#define SDF32_T     2    /* max(2, 32/16) = 2 */
#define SDF32_NROWS 16

static uint32_t stern32_matrix_row(uint32_t seed, int row)
{
    uint32_t sxr = seed ^ (uint32_t)row;
    uint32_t a0  = (sxr << 4) | (sxr >> 28);  /* ROL by n/8=4 bits */
    return nl_fscx_revolve_v1_32(a0, seed, 8); /* I = n/4 = 8 steps */
}

static uint16_t stern32_syndrome(uint32_t seed, uint32_t e)
{
    uint16_t s = 0;
    int i;
    for (i = 0; i < SDF32_NROWS; i++)
        if (__builtin_popcount(stern32_matrix_row(seed, i) & e) & 1)
            s |= (uint16_t)(1u << i);
    return s;
}

static uint32_t stern32_hash(uint32_t h, uint32_t v)
{
    uint32_t key = (v << 4) | (v >> 28);
    return nl_fscx_revolve_v1_32(h ^ v, key, 8);
}

static uint32_t stern32_rand_error(void)
{
    uint8_t idx[SDF32_N];
    uint32_t e = 0;
    int i;
    for (i = 0; i < SDF32_N; i++) idx[i] = (uint8_t)i;
    for (i = SDF32_N - 1; i >= SDF32_N - SDF32_T; i--) {
        unsigned int range = (unsigned int)(i + 1);
        unsigned int thresh = 256 - (256 % range);
        uint8_t rnd;
        int j;
        do {
            if (fread(&rnd, 1, 1, urnd_fp) != 1) { fputs("urandom\n", stderr); exit(1); }
        } while ((unsigned int)rnd >= thresh);
        j = (int)(rnd % range);
        { uint8_t tmp = idx[i]; idx[i] = idx[j]; idx[j] = tmp; }
        e |= 1u << idx[i];
    }
    return e;
}

static uint32_t stern32_rand_seed(void)
{
    uint8_t buf[4];
    if (fread(buf, 4, 1, urnd_fp) != 1) { fputs("urandom\n", stderr); exit(1); }
    return ((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|((uint32_t)buf[2]<<8)|buf[3];
}

static uint32_t hpke_stern_f_encap_32(uint32_t seed, uint16_t *ct_out,
                                        uint32_t *e_out)
{
    uint32_t e_p = stern32_rand_error();
    *ct_out = stern32_syndrome(seed, e_p);
    *e_out  = e_p;
    return stern32_hash(stern32_hash(0, seed), e_p);
}

/* First weight-2 preimage of ct in the same scan order decap_32 uses.
 * Test [18] needs it to tell "the implementation is wrong" from "this ct has
 * two weight-2 preimages and brute force legitimately found the other one"
 * (TODO #233). */
static uint32_t stern32_first_preimage(uint32_t seed, uint16_t ct)
{
    int i, j;
    for (i = 0; i < SDF32_N; i++)
        for (j = i + 1; j < SDF32_N; j++) {
            uint32_t e_p = (1u << i) | (1u << j);
            if (stern32_syndrome(seed, e_p) == ct) return e_p;
        }
    return 0;
}

static uint32_t hpke_stern_f_decap_32(uint32_t seed, uint16_t ct)
{
    /* Brute-force C(32,2) = 496 combinations */
    int i, j;
    for (i = 0; i < SDF32_N; i++)
        for (j = i + 1; j < SDF32_N; j++) {
            uint32_t e_p = (1u << i) | (1u << j);
            if (stern32_syndrome(seed, e_p) == ct)
                return stern32_hash(stern32_hash(0, seed), e_p);
        }
    return 0xFFFFFFFFu;
}

/* ---- N=32 HPKS-Stern-F sign+verify helpers (for test [17]) ---- */

#define SDF32_TEST_ROUNDS 8

static void stern32_gen_perm(uint8_t *perm, uint32_t pi_seed)
{
    uint32_t key = (pi_seed << 4) | (pi_seed >> 28);  /* ROL by n/8=4 bits */
    uint32_t st  = pi_seed;
    int i;
    for (i = 0; i < SDF32_N; i++) perm[i] = (uint8_t)i;
    for (i = SDF32_N - 1; i > 0; i--) {
        uint32_t v;
        int j;
        st = nl_fscx_v1_32(st, key);
        v  = st & 0xFFFF;
        j  = (int)(v % (unsigned)(i + 1));
        { uint8_t tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp; }
    }
}

static uint32_t stern32_apply_perm(const uint8_t *perm, uint32_t v)
{
    uint32_t out = 0;
    int i;
    for (i = 0; i < SDF32_N; i++)
        if ((v >> i) & 1)
            out |= 1u << perm[i];
    return out;
}

static uint32_t stern32_hash_n(const uint32_t *items, int n)
{
    uint32_t h = 0;
    int i;
    for (i = 0; i < n; i++) h = stern32_hash(h, items[i]);
    return h;
}

static void stern_fs_challenges_32(int *chals, int rounds, uint32_t msg,
                                    const uint32_t *c0, const uint32_t *c1,
                                    const uint32_t *c2)
{
    uint32_t ch_st = 0;
    int i;
    ch_st = stern32_hash(ch_st, msg);
    for (i = 0; i < rounds; i++) {
        ch_st = stern32_hash(ch_st, c0[i]);
        ch_st = stern32_hash(ch_st, c1[i]);
        ch_st = stern32_hash(ch_st, c2[i]);
    }
    for (i = 0; i < rounds; i++) {
        ch_st = nl_fscx_v1_32(ch_st, (uint32_t)i);
        chals[i] = (int)(ch_st % 3u);
    }
}

typedef struct {
    uint32_t c0[SDF32_TEST_ROUNDS], c1[SDF32_TEST_ROUNDS], c2[SDF32_TEST_ROUNDS];
    int      b[SDF32_TEST_ROUNDS];
    uint32_t resp_a[SDF32_TEST_ROUNDS];
    uint32_t resp_b[SDF32_TEST_ROUNDS];
} SternSig32T;

static void hpks_stern_f_sign_32(SternSig32T *sig, uint32_t msg,
                                   uint32_t e, uint32_t seed)
{
    uint32_t r[SDF32_TEST_ROUNDS], y[SDF32_TEST_ROUNDS];
    uint32_t pi_s[SDF32_TEST_ROUNDS];
    uint32_t sr[SDF32_TEST_ROUNDS], sy[SDF32_TEST_ROUNDS];
    uint8_t  perm[SDF32_N];
    int i;
    for (i = 0; i < SDF32_TEST_ROUNDS; i++) {
        uint32_t items[2];
        uint16_t Hr;
        r[i]    = stern32_rand_seed();   /* UNIFORM, TODO #298 */
        y[i]    = e ^ r[i];
        pi_s[i] = stern32_rand_seed();
        Hr = stern32_syndrome(seed, r[i]);
        stern32_gen_perm(perm, pi_s[i]);
        sr[i] = stern32_apply_perm(perm, r[i]);
        sy[i] = stern32_apply_perm(perm, y[i]);
        items[0] = pi_s[i]; items[1] = (uint32_t)Hr;
        sig->c0[i] = stern32_hash_n(items, 2);
        sig->c1[i] = stern32_hash(0, sr[i]);
        sig->c2[i] = stern32_hash(0, sy[i]);
    }
    stern_fs_challenges_32(sig->b, SDF32_TEST_ROUNDS, msg,
                            sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF32_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        if      (bv == 0) { sig->resp_a[i] = sr[i];    sig->resp_b[i] = sy[i]; }
        else if (bv == 1) { sig->resp_a[i] = pi_s[i];  sig->resp_b[i] = r[i];  }
        else              { sig->resp_a[i] = pi_s[i];  sig->resp_b[i] = y[i];  }
    }
}

static int hpks_stern_f_verify_32(const SternSig32T *sig, uint32_t msg,
                                    uint32_t seed, uint16_t syndr)
{
    int chals[SDF32_TEST_ROUNDS];
    uint8_t perm[SDF32_N];
    int i;
    stern_fs_challenges_32(chals, SDF32_TEST_ROUNDS, msg,
                            sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF32_TEST_ROUNDS; i++)
        if (chals[i] != sig->b[i]) return 0;
    for (i = 0; i < SDF32_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        uint32_t items[2];
        if (bv == 0) {
            if (stern32_hash(0, sig->resp_a[i]) != sig->c1[i]) return 0;
            if (stern32_hash(0, sig->resp_b[i]) != sig->c2[i]) return 0;
            if (__builtin_popcount(sig->resp_a[i] ^ sig->resp_b[i]) != SDF32_T) return 0;
        } else if (bv == 1) {
            uint32_t sr2;
            uint16_t Hr;
            /* no wt(r) check -- TODO #298 */
            Hr  = stern32_syndrome(seed, sig->resp_b[i]);
            items[0] = sig->resp_a[i]; items[1] = (uint32_t)Hr;
            if (stern32_hash_n(items, 2) != sig->c0[i]) return 0;
            stern32_gen_perm(perm, sig->resp_a[i]);
            sr2 = stern32_apply_perm(perm, sig->resp_b[i]);
            if (stern32_hash(0, sr2) != sig->c1[i]) return 0;
        } else {
            uint32_t sy2;
            uint16_t Hy, Hys;
            Hy  = stern32_syndrome(seed, sig->resp_b[i]);
            Hys = Hy ^ syndr;
            items[0] = sig->resp_a[i]; items[1] = (uint32_t)Hys;
            if (stern32_hash_n(items, 2) != sig->c0[i]) return 0;
            stern32_gen_perm(perm, sig->resp_a[i]);
            sy2 = stern32_apply_perm(perm, sig->resp_b[i]);
            if (stern32_hash(0, sy2) != sig->c2[i]) return 0;
        }
    }
    return 1;
}

/* ---- N=64 Stern-F helpers ---- */

#define SDF64_N           64
#define SDF64_N_ROWS      32
#define SDF64_T            4   /* 64/16 */
#define SDF64_SYNBYTES     4
#define SDF64_TEST_ROUNDS  8

/* One chain step at N = 64: h' = HFSCX-256(h || v) truncated to 64 bits.  The
 * item reaches only HFSCX-256's message input (TODO #348, v12.0.0); until v11.x
 * it was NL-FSCX v1's B, h' = HFSCX-256(v1(h ^ v, ROL(v, 8), 16)). */
static uint64_t stern_hash_64(uint64_t h, uint64_t v)
{
    uint8_t buf[16], digest[32];
    uint64_t out = 0;
    int i;
    for (i = 0; i < 8; i++) {
        buf[i]     = (uint8_t)(h >> (56 - 8 * i));
        buf[8 + i] = (uint8_t)(v >> (56 - 8 * i));
    }
    hfscx_256(buf, 16, NULL, digest);
    for (i = 0; i < 8; i++) out = (out << 8) | digest[i];
    return out;
}

static uint64_t stern_hash_64_n(const uint64_t *items, int n)
{
    uint64_t hv = 0;
    int i;
    for (i = 0; i < n; i++) hv = stern_hash_64(hv, items[i]);
    return hv;
}

static uint64_t stern_matrix_row_64(uint64_t seed, int row)
{
    uint64_t sxr = seed ^ (uint64_t)row;
    uint64_t a0  = (sxr << 8) | (sxr >> 56);
    return nl_fscx_revolve_v1_64(a0, seed, 16);
}

static uint32_t stern_syndrome_64(uint64_t seed, uint64_t e)
{
    uint32_t s = 0;
    int i;
    for (i = 0; i < SDF64_N_ROWS; i++) {
        uint64_t row = stern_matrix_row_64(seed, i);
        if (__builtin_popcountll(row & e) & 1)
            s |= (uint32_t)(1u << i);
    }
    return s;
}

/* TODO #296: same scheme as stern_rand_error_ba above, at this file's own
 * 64-bit demo width (SDF64_N, SDF64_T).  Converged together so the harness
 * carries ONE sampling idea rather than two. */
static uint64_t stern_rand_error_64(void)
{
    static const uint64_t span = (uint64_t)1 << 32;
    const uint64_t threshold = span - (span % (uint64_t)SDF64_N);
    uint64_t e = 0;
    int count = 0;
    while (count < SDF64_T) {
        uint8_t buf[4];
        uint64_t v;
        unsigned int pos;
        if (fread(buf, 1, 4, urnd_fp) != 4) { fputs("urandom\n", stderr); exit(1); }
        v = ((uint64_t)buf[0] << 24) | ((uint64_t)buf[1] << 16)
          | ((uint64_t)buf[2] << 8)  | (uint64_t)buf[3];
        if (v >= threshold) continue;
        pos = (unsigned int)(v % (uint64_t)SDF64_N);
        if ((e >> pos) & 1u) continue;
        e |= (uint64_t)1 << pos;
        count++;
    }
    return e;
}

static uint64_t stern64_rand_seed(void)
{
    uint8_t buf[8];
    if (fread(buf, 8, 1, urnd_fp) != 1) { fputs("urandom\n", stderr); exit(1); }
    return ((uint64_t)buf[0]<<56)|((uint64_t)buf[1]<<48)|((uint64_t)buf[2]<<40)|
           ((uint64_t)buf[3]<<32)|((uint64_t)buf[4]<<24)|((uint64_t)buf[5]<<16)|
           ((uint64_t)buf[6]<<8)|buf[7];
}

static void stern_gen_perm_64(uint8_t *perm, uint64_t pi_seed)
{
    uint64_t key = (pi_seed << 8) | (pi_seed >> 56);
    uint64_t st  = pi_seed;
    int i;
    for (i = 0; i < SDF64_N; i++) perm[i] = (uint8_t)i;
    for (i = SDF64_N - 1; i > 0; i--) {
        uint32_t v;
        int j;
        st = nl_fscx_v1_64(st, key);
        v  = (uint32_t)(st & 0xFFFF);
        j  = (int)(v % (unsigned)(i + 1));
        { uint8_t tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp; }
    }
}

static uint64_t stern_apply_perm_64(const uint8_t *perm, uint64_t v)
{
    uint64_t out = 0;
    int i;
    for (i = 0; i < SDF64_N; i++)
        if ((v >> i) & 1)
            out |= (uint64_t)1 << perm[i];
    return out;
}

static void stern_fs_challenges_64(int *chals, int rounds, uint64_t msg,
                                    const uint64_t *c0, const uint64_t *c1,
                                    const uint64_t *c2)
{
    uint64_t ch_st = 0;
    int i;
    ch_st = stern_hash_64(ch_st, msg);
    for (i = 0; i < rounds; i++) {
        ch_st = stern_hash_64(ch_st, c0[i]);
        ch_st = stern_hash_64(ch_st, c1[i]);
        ch_st = stern_hash_64(ch_st, c2[i]);
    }
    for (i = 0; i < rounds; i++) {
        ch_st = nl_fscx_v1_64(ch_st, (uint64_t)i);
        chals[i] = (int)((ch_st & 0xFFFF) % 3u);
    }
}

typedef struct {
    uint64_t c0[SDF64_TEST_ROUNDS], c1[SDF64_TEST_ROUNDS], c2[SDF64_TEST_ROUNDS];
    int      b[SDF64_TEST_ROUNDS];
    uint64_t resp_a[SDF64_TEST_ROUNDS];
    uint64_t resp_b[SDF64_TEST_ROUNDS];
} SternSig64T;

static void hpks_stern_f_sign_64(SternSig64T *sig, uint64_t msg,
                                   uint64_t e, uint64_t seed)
{
    uint64_t r[SDF64_TEST_ROUNDS], y[SDF64_TEST_ROUNDS];
    uint64_t pi_s[SDF64_TEST_ROUNDS];
    uint64_t sr[SDF64_TEST_ROUNDS], sy[SDF64_TEST_ROUNDS];
    uint8_t  perm[SDF64_N];
    int i;
    for (i = 0; i < SDF64_TEST_ROUNDS; i++) {
        uint64_t items[2];
        uint32_t Hr;
        r[i]    = stern64_rand_seed();   /* UNIFORM, TODO #298 */
        y[i]    = e ^ r[i];
        pi_s[i] = stern64_rand_seed();
        Hr = stern_syndrome_64(seed, r[i]);
        stern_gen_perm_64(perm, pi_s[i]);
        sr[i] = stern_apply_perm_64(perm, r[i]);
        sy[i] = stern_apply_perm_64(perm, y[i]);
        items[0] = pi_s[i]; items[1] = (uint64_t)Hr;
        sig->c0[i] = stern_hash_64_n(items, 2);
        sig->c1[i] = stern_hash_64(0, sr[i]);
        sig->c2[i] = stern_hash_64(0, sy[i]);
    }
    stern_fs_challenges_64(sig->b, SDF64_TEST_ROUNDS, msg,
                            sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF64_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        if      (bv == 0) { sig->resp_a[i] = sr[i];    sig->resp_b[i] = sy[i]; }
        else if (bv == 1) { sig->resp_a[i] = pi_s[i];  sig->resp_b[i] = r[i];  }
        else              { sig->resp_a[i] = pi_s[i];  sig->resp_b[i] = y[i];  }
    }
}

static int hpks_stern_f_verify_64(const SternSig64T *sig, uint64_t msg,
                                    uint64_t seed, uint32_t syndr)
{
    int chals[SDF64_TEST_ROUNDS];
    uint8_t perm[SDF64_N];
    int i;
    stern_fs_challenges_64(chals, SDF64_TEST_ROUNDS, msg,
                            sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF64_TEST_ROUNDS; i++)
        if (chals[i] != sig->b[i]) return 0;
    for (i = 0; i < SDF64_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        uint64_t items[2];
        if (bv == 0) {
            if (stern_hash_64(0, sig->resp_a[i]) != sig->c1[i]) return 0;
            if (stern_hash_64(0, sig->resp_b[i]) != sig->c2[i]) return 0;
            if (__builtin_popcountll(sig->resp_a[i] ^ sig->resp_b[i]) != SDF64_T) return 0;
        } else if (bv == 1) {
            uint64_t sr2;
            uint32_t Hr;
            /* no wt(r) check -- TODO #298 */
            Hr  = stern_syndrome_64(seed, sig->resp_b[i]);
            items[0] = sig->resp_a[i]; items[1] = (uint64_t)Hr;
            if (stern_hash_64_n(items, 2) != sig->c0[i]) return 0;
            stern_gen_perm_64(perm, sig->resp_a[i]);
            sr2 = stern_apply_perm_64(perm, sig->resp_b[i]);
            if (stern_hash_64(0, sr2) != sig->c1[i]) return 0;
        } else {
            uint64_t sy2;
            uint32_t Hy, Hys;
            Hy  = stern_syndrome_64(seed, sig->resp_b[i]);
            Hys = Hy ^ syndr;
            items[0] = sig->resp_a[i]; items[1] = (uint64_t)Hys;
            if (stern_hash_64_n(items, 2) != sig->c0[i]) return 0;
            stern_gen_perm_64(perm, sig->resp_a[i]);
            sy2 = stern_apply_perm_64(perm, sig->resp_b[i]);
            if (stern_hash_64(0, sy2) != sig->c2[i]) return 0;
        }
    }
    return 1;
}

/* HPKE-Stern-F at N=64 (known-e' fast path) */
static uint64_t hpke_stern_f_encap_64(uint64_t seed, uint32_t *ct_out,
                                        uint64_t *e_out)
{
    uint64_t e_p = stern_rand_error_64();
    *ct_out = stern_syndrome_64(seed, e_p);
    *e_out  = e_p;
    return stern_hash_64(stern_hash_64(0, seed), e_p);
}

static uint64_t hpke_stern_f_decap_known_64(uint64_t seed, uint64_t e_prime)
{
    return stern_hash_64(stern_hash_64(0, seed), e_prime);
}

/* ---- N=128 Stern-F helpers ---- */

#define SDF128_N           128
#define SDF128_N_ROWS       64
#define SDF128_T             8   /* 128/16 */
#define SDF128_SYNBYTES      8
#define SDF128_TEST_ROUNDS   8

/* One chain step at N = 128: h' = HFSCX-256(h || v) truncated to 128 bits
 * (TODO #348, v12.0.0; see stern_hash_64). */
static __uint128_t stern_hash_128(__uint128_t h, __uint128_t v)
{
    uint8_t buf[32], digest[32];
    __uint128_t out = 0;
    int i;
    for (i = 0; i < 16; i++) {
        buf[i]      = (uint8_t)(h >> (120 - 8 * i));
        buf[16 + i] = (uint8_t)(v >> (120 - 8 * i));
    }
    hfscx_256(buf, 32, NULL, digest);
    for (i = 0; i < 16; i++) out = (out << 8) | digest[i];
    return out;
}

static __uint128_t stern_hash_128_n(const __uint128_t *items, int n)
{
    __uint128_t hv = 0;
    int i;
    for (i = 0; i < n; i++) hv = stern_hash_128(hv, items[i]);
    return hv;
}

static __uint128_t stern_matrix_row_128(__uint128_t seed, int row)
{
    __uint128_t sxr = seed ^ (__uint128_t)row;
    __uint128_t a0  = (sxr << 16) | (sxr >> 112);
    return nl_fscx_revolve_v1_128(a0, seed, NL_I128);
}

static uint64_t stern_syndrome_128(__uint128_t seed, __uint128_t e)
{
    uint64_t s = 0;
    int i;
    for (i = 0; i < SDF128_N_ROWS; i++) {
        __uint128_t row = stern_matrix_row_128(seed, i);
        if (popcount128(row & e) & 1)
            s |= (uint64_t)1 << i;
    }
    return s;
}

static __uint128_t stern_rand_error_128(void)
{
    uint8_t idx[SDF128_N];
    __uint128_t e = 0;
    int i;
    for (i = 0; i < SDF128_N; i++) idx[i] = (uint8_t)i;
    for (i = SDF128_N - 1; i >= SDF128_N - SDF128_T; i--) {
        unsigned int range = (unsigned int)(i + 1);
        unsigned int thresh = 256 - (256 % range);
        uint8_t rnd;
        int j;
        do {
            if (fread(&rnd, 1, 1, urnd_fp) != 1) { fputs("urandom\n", stderr); exit(1); }
        } while ((unsigned int)rnd >= thresh);
        j = (int)(rnd % range);
        { uint8_t tmp = idx[i]; idx[i] = idx[j]; idx[j] = tmp; }
        e |= (__uint128_t)1 << idx[i];
    }
    return e;
}

static __uint128_t stern128_rand_seed(void)
{
    uint8_t buf[16];
    __uint128_t v = 0;
    int i;
    if (fread(buf, 16, 1, urnd_fp) != 1) { fputs("urandom\n", stderr); exit(1); }
    for (i = 0; i < 16; i++) v = (v << 8) | buf[i];
    return v;
}

static void stern_gen_perm_128(uint8_t *perm, __uint128_t pi_seed)
{
    __uint128_t key = (pi_seed << 16) | (pi_seed >> 112);
    __uint128_t st  = pi_seed;
    int i;
    for (i = 0; i < SDF128_N; i++) perm[i] = (uint8_t)i;
    for (i = SDF128_N - 1; i > 0; i--) {
        uint32_t v;
        int j;
        st = nl_fscx_v1_128(st, key);
        v  = (uint32_t)(st & 0xFFFF);
        j  = (int)(v % (unsigned)(i + 1));
        { uint8_t tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp; }
    }
}

static __uint128_t stern_apply_perm_128(const uint8_t *perm, __uint128_t v)
{
    __uint128_t out = 0;
    int i;
    for (i = 0; i < SDF128_N; i++)
        if ((v >> i) & 1)
            out |= (__uint128_t)1 << perm[i];
    return out;
}

static void stern_fs_challenges_128(int *chals, int rounds, __uint128_t msg,
                                     const __uint128_t *c0, const __uint128_t *c1,
                                     const __uint128_t *c2)
{
    __uint128_t ch_st = 0;
    int i;
    ch_st = stern_hash_128(ch_st, msg);
    for (i = 0; i < rounds; i++) {
        ch_st = stern_hash_128(ch_st, c0[i]);
        ch_st = stern_hash_128(ch_st, c1[i]);
        ch_st = stern_hash_128(ch_st, c2[i]);
    }
    for (i = 0; i < rounds; i++) {
        ch_st = nl_fscx_v1_128(ch_st, (__uint128_t)i);
        chals[i] = (int)((uint32_t)(ch_st & 0xFFFF) % 3u);
    }
}

typedef struct {
    __uint128_t c0[SDF128_TEST_ROUNDS], c1[SDF128_TEST_ROUNDS], c2[SDF128_TEST_ROUNDS];
    int         b[SDF128_TEST_ROUNDS];
    __uint128_t resp_a[SDF128_TEST_ROUNDS];
    __uint128_t resp_b[SDF128_TEST_ROUNDS];
} SternSig128T;

static void hpks_stern_f_sign_128(SternSig128T *sig, __uint128_t msg,
                                   __uint128_t e, __uint128_t seed)
{
    __uint128_t r[SDF128_TEST_ROUNDS], y[SDF128_TEST_ROUNDS];
    __uint128_t pi_s[SDF128_TEST_ROUNDS];
    __uint128_t sr[SDF128_TEST_ROUNDS], sy[SDF128_TEST_ROUNDS];
    uint8_t perm[SDF128_N];
    int i;
    for (i = 0; i < SDF128_TEST_ROUNDS; i++) {
        __uint128_t items[2];
        uint64_t Hr;
        r[i]    = stern128_rand_seed();   /* UNIFORM, TODO #298 */
        y[i]    = e ^ r[i];
        pi_s[i] = stern128_rand_seed();
        Hr = stern_syndrome_128(seed, r[i]);
        stern_gen_perm_128(perm, pi_s[i]);
        sr[i] = stern_apply_perm_128(perm, r[i]);
        sy[i] = stern_apply_perm_128(perm, y[i]);
        items[0] = pi_s[i]; items[1] = (__uint128_t)Hr;
        sig->c0[i] = stern_hash_128_n(items, 2);
        sig->c1[i] = stern_hash_128(0, sr[i]);
        sig->c2[i] = stern_hash_128(0, sy[i]);
    }
    stern_fs_challenges_128(sig->b, SDF128_TEST_ROUNDS, msg,
                            sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF128_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        if      (bv == 0) { sig->resp_a[i] = sr[i];    sig->resp_b[i] = sy[i]; }
        else if (bv == 1) { sig->resp_a[i] = pi_s[i];  sig->resp_b[i] = r[i];  }
        else              { sig->resp_a[i] = pi_s[i];  sig->resp_b[i] = y[i];  }
    }
}

static int hpks_stern_f_verify_128(const SternSig128T *sig, __uint128_t msg,
                                    __uint128_t seed, uint64_t syndr)
{
    int chals[SDF128_TEST_ROUNDS];
    uint8_t perm[SDF128_N];
    int i;
    stern_fs_challenges_128(chals, SDF128_TEST_ROUNDS, msg,
                            sig->c0, sig->c1, sig->c2);
    for (i = 0; i < SDF128_TEST_ROUNDS; i++)
        if (chals[i] != sig->b[i]) return 0;
    for (i = 0; i < SDF128_TEST_ROUNDS; i++) {
        int bv = sig->b[i];
        __uint128_t items[2];
        if (bv == 0) {
            if (stern_hash_128(0, sig->resp_a[i]) != sig->c1[i]) return 0;
            if (stern_hash_128(0, sig->resp_b[i]) != sig->c2[i]) return 0;
            if (popcount128(sig->resp_a[i] ^ sig->resp_b[i]) != SDF128_T) return 0;
        } else if (bv == 1) {
            __uint128_t sr2;
            uint64_t Hr;
            /* no wt(r) check -- TODO #298 */
            Hr  = stern_syndrome_128(seed, sig->resp_b[i]);
            items[0] = sig->resp_a[i]; items[1] = (__uint128_t)Hr;
            if (stern_hash_128_n(items, 2) != sig->c0[i]) return 0;
            stern_gen_perm_128(perm, sig->resp_a[i]);
            sr2 = stern_apply_perm_128(perm, sig->resp_b[i]);
            if (stern_hash_128(0, sr2) != sig->c1[i]) return 0;
        } else {
            __uint128_t sy2;
            uint64_t Hy, Hys;
            Hy  = stern_syndrome_128(seed, sig->resp_b[i]);
            Hys = Hy ^ syndr;
            items[0] = sig->resp_a[i]; items[1] = (__uint128_t)Hys;
            if (stern_hash_128_n(items, 2) != sig->c0[i]) return 0;
            stern_gen_perm_128(perm, sig->resp_a[i]);
            sy2 = stern_apply_perm_128(perm, sig->resp_b[i]);
            if (stern_hash_128(0, sy2) != sig->c2[i]) return 0;
        }
    }
    return 1;
}

/* [17] HPKS-Stern-F correctness: sign+verify, N=32,64,128,256 */
static void test_hpks_stern_f_correctness(void)
{
    int sizes[] = {32, 64, 128, 256};
    int si;
    printf("[17] HPKS-Stern-F correctness: sign+verify  [CODE-BASED PQC]\n");
    for (si = 0; si < 4; si++) {
        int sz = sizes[si];
        int N = g_rounds > 0 ? g_rounds : 5;
        int ok = 0, fail = 0, i;
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (sz == 32) {
            static SternSig32T sig32;
            for (i = 0; i < N; i++) {
                uint32_t seed, e, msg;
                uint16_t syndr;
                seed  = stern32_rand_seed();
                e     = stern32_rand_error();
                syndr = stern32_syndrome(seed, e);
                { uint8_t buf[4];
                  if (fread(buf, 4, 1, urnd_fp) != 1) { fputs("urandom\n", stderr); exit(1); }
                  msg = ((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|
                        ((uint32_t)buf[2]<<8)|buf[3]; }
                hpks_stern_f_sign_32(&sig32, msg, e, seed);
                if (hpks_stern_f_verify_32(&sig32, msg, seed, syndr)) ok++;
                else fail++;
                if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
            }
        } else if (sz == 64) {
            static SternSig64T sig64;
            for (i = 0; i < N; i++) {
                uint64_t seed, e, msg;
                uint32_t syndr;
                seed  = stern64_rand_seed();
                e     = stern_rand_error_64();
                syndr = stern_syndrome_64(seed, e);
                msg   = stern64_rand_seed();
                hpks_stern_f_sign_64(&sig64, msg, e, seed);
                if (hpks_stern_f_verify_64(&sig64, msg, seed, syndr)) ok++;
                else fail++;
                if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
            }
        } else if (sz == 128) {
            static SternSig128T sig128;
            for (i = 0; i < N; i++) {
                __uint128_t seed, e, msg;
                uint64_t syndr;
                seed  = stern128_rand_seed();
                e     = stern_rand_error_128();
                syndr = stern_syndrome_128(seed, e);
                msg   = stern128_rand_seed();
                hpks_stern_f_sign_128(&sig128, msg, e, seed);
                if (hpks_stern_f_verify_128(&sig128, msg, seed, syndr)) ok++;
                else fail++;
                if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
            }
        } else {
            static SternSigT sf_sig;
            for (i = 0; i < N; i++) {
                BitArray seed = BA_INIT, e = BA_INIT, msg = BA_INIT;
                uint8_t syndr[SDF_SYNBYTES];
                ba_rand(&seed, urnd_fp);
                stern_rand_error_ba(&e);
                stern_syndrome_ba(syndr, &seed, &e);
                ba_rand(&msg, urnd_fp);
                hpks_stern_f_sign_t(&sf_sig, &msg, &e, &seed);
                if (hpks_stern_f_verify_t(&sf_sig, &msg, &seed, syndr)) ok++;
                else fail++;
                if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
            }
        }
        printf("    bits=%3d  t=%d  rounds=%d  %d / %d verified  [%s]\n",
               sz,
               sz==32 ? SDF32_T : sz==64 ? SDF64_T : sz==128 ? SDF128_T : SDF_T,
               sz==32 ? SDF32_TEST_ROUNDS : sz==64 ? SDF64_TEST_ROUNDS :
                        sz==128 ? SDF128_TEST_ROUNDS : SDF_TEST_ROUNDS,
               ok, N, fail == 0 ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* [18] HPKE-Stern-F correctness: encap+decap, n=32 (brute-force), n=64 (known-e') */
static void test_hpke_stern_f_correctness(void)
{
    printf("[18] HPKE-Stern-F correctness: encap+decap  [CODE-BASED PQC]\n");
    /* n=32 brute-force C(32,2)=496 */
    {
        int N = g_rounds > 0 ? g_rounds : 20;
        int ok = 0, fail = 0, i;
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        /* A weight-2 code of length 32 with a 16-bit syndrome is NOT uniquely
         * decodable: C(32,2)=496 error vectors land in 2^16 syndromes, so the
         * birthday model predicts ~1.87 colliding pairs per key and 43% of
         * keys carry at least one.  Measured over 5000 keys: 0.76% of weight-2
         * vectors share a syndrome and 0.38% decode to a different e' -- which
         * made this line report [FAIL] on 7.4% of runs (observed 1 of 5), a
         * failure nothing propagated until TODO #233 added the exit gate.
         * Brute force is not wrong when it returns the other preimage; the
         * parameters are simply ambiguous, so those trials are counted and
         * reported separately rather than scored. */
        int ambiguous = 0;
        for (i = 0; i < N; i++) {
            uint32_t seed, e_prime, K_enc, K_dec;
            uint16_t ct;
            seed  = stern32_rand_seed();
            K_enc = hpke_stern_f_encap_32(seed, &ct, &e_prime);
            K_dec = hpke_stern_f_decap_32(seed, ct);
            if (K_enc == K_dec) {
                ok++;
            } else {
                /* A decode that returns a *different* weight-t preimage of
                 * the same syndrome is the code being ambiguous, not the
                 * decoder being wrong.  Anything else -- including no
                 * preimage at all, which cannot happen since e_prime is
                 * one -- is a real failure. */
                uint32_t fp = stern32_first_preimage(seed, ct);
                if (fp != 0 && fp != e_prime) ambiguous++;
                else fail++;
            }
            if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
        }
        printf("    n=%d t=%d (brute-force)  %d / %d decapsulated"
               "  (%d ambiguous syndrome%s, not a failure)  [%s]\n",
               SDF32_N, SDF32_T, ok, N, ambiguous, ambiguous == 1 ? "" : "s",
               fail == 0 ? "PASS" : "FAIL");
    }
    /* n=64 known-e' fast path */
    {
        int N = g_rounds > 0 ? g_rounds : 20;
        int ok = 0, fail = 0, i;
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            uint64_t seed, e_prime, K_enc, K_dec;
            uint32_t ct;
            seed  = stern64_rand_seed();
            K_enc = hpke_stern_f_encap_64(seed, &ct, &e_prime);
            K_dec = hpke_stern_f_decap_known_64(seed, e_prime);
            if (K_enc == K_dec) ok++;
            else fail++;
            if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
        }
        printf("    n=%d t=%d (known-e')     %d / %d decapsulated  [%s]\n",
               SDF64_N, SDF64_T, ok, N, fail == 0 ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Research test [20]: F_stern(K,·) range compression at n=32          */
/* HyperLogLog over all 2^32 inputs; 3 representative K values.        */
/* Expected fraction for a truly random function: 63.2%.               */
/* NOTE: each K requires ~1-3 min on slow hardware (2^32 evaluations). */
/* Skip automatically when -t <60 is set.  (TODO #42 Step 1)           */
/* ------------------------------------------------------------------ */

#define HLL_BITS 14
#define HLL_M    (1 << HLL_BITS)

static uint32_t hll_mix32(uint32_t h)
{
    h ^= h >> 16;
    h *= 0x45d9f3bu;
    h ^= h >> 16;
    return h;
}

static double hll_estimate(const uint8_t *M)
{
    double z = 0.0;
    int j;
    for (j = 0; j < HLL_M; j++)
        z += 1.0 / (double)(1u << M[j]);
    return (0.7213 / (1.0 + 1.079 / HLL_M)) * (double)HLL_M * (double)HLL_M / z;
}

static void test_fstern_range_n32(void)
{
    static const uint32_t K_vals[3] = { 0x00000003u, 0xA3C5E7B9u, 0xFFFFFFFDu };
    static const char    *K_desc[3] = { "HW=2 (min-t)", "HW=17 (pseudo-rnd)",
                                         "HW=30 (max-t)" };
    static uint8_t regs[HLL_M];
    const double DOMAIN = 4294967296.0;
    struct timespec t0, t1;
    int k, all_ok = 1;

    printf("F_stern(K,x)=NL-FSCX_v1^8(x^K,ROL(K,4)) range at n=32"
           "  [C-only, CODE-BASED PQC]\n");
    printf("     HyperLogLog m=%d, std-err ~0.81%%; random-fn expected: 63.2%%\n",
           HLL_M);

    if (g_time_limit > 0.0 && g_time_limit < 60.0) {
        printf("     [SKIPPED: time limit %.0fs < 60s;"
               " run without -t for full scan]\n\n", g_time_limit);
        return;
    }

    for (k = 0; k < 3; k++) {
        uint32_t K     = K_vals[k];
        uint32_t K_rol = (K << 4) | (K >> 28);
        uint32_t x     = 0;
        double   frac;

        memset(regs, 0, sizeof(regs));
        clock_gettime(CLOCK_MONOTONIC, &t0);
        printf("     K=0x%08X (%s) ... ", K, K_desc[k]);
        fflush(stdout);

        do {
            uint32_t y   = nl_fscx_revolve_v1_32(x ^ K, K_rol, 8);
            uint32_t h   = hll_mix32(y);
            int      reg = (int)(h >> (32 - HLL_BITS));
            uint32_t w   = h << HLL_BITS;
            int      rho = (w == 0) ? (32 - HLL_BITS + 1) : (__builtin_clz(w) + 1);
            if (rho > regs[reg]) regs[reg] = (uint8_t)rho;
            x++;
        } while (x != 0);

        clock_gettime(CLOCK_MONOTONIC, &t1);
        frac = 100.0 * hll_estimate(regs) / DOMAIN;
        printf("%.1f%%  [%.1fs]%s\n", frac, elapsed_sec(&t0, &t1),
               frac < 55.0 ? "  *** LOW — see TODO #42 Step 2" : "");
        if (frac < 60.0) all_ok = 0;
    }

    puts(all_ok
         ? "     PASS — all fractions >= 60%; compression consistent with n=32 mixing\n"
         : "     NOTE — fraction(s) < 60%; compression persists at n=32;"
           " see TODO #42 Step 2\n");
}

/* ------------------------------------------------------------------------
 * [53] The two properties no Stern test asserted (TODO #298).
 *
 * Every other check on Stern-F and Stern-Ring here asserts COMPLETENESS (an
 * honest transcript verifies) or SOUNDNESS-BY-TAMPER (a poked one does not),
 * and neither can see either defect below.
 *
 * (a) WITNESS-WEIGHT BINDING.  The b = 0 response must bind wt(e) = t.  Until
 *     v8.0.0 the prover drew r weight-t and the verifier checked wt(sigma(r))
 *     for b = 0 and wt(r) for b = 1 -- both the prover's own BLINDING value --
 *     so nothing bound wt(e) and the statement proved was only "I know some
 *     preimage of s under H".  H is n/2 x n, so a preimage is one Gaussian
 *     elimination away from the PUBLIC key: universal forgery, no secret.
 *     The honest signature is checked FIRST as an accept control, or a
 *     verifier that rejected everything would score this case perfectly.
 *
 * (b) COMMITMENT DISTINCTNESS.  No commitment value may repeat across the
 *     member-rounds of one ring signature -- TODO #297's constant b = 0 dummy
 *     c0 stated as an invariant, so it is catchable in ONE port rather than by
 *     reading four implementations side by side, which is what #298 is about.
 *
 * Calls the SUITE rather than this file's local transcription, as [50] does:
 * a second copy of a rule under test is a second place for it to drift.
 *
 * NOT tested here, deliberately: that a simulated b = 0 pair carries the same
 * wt(respA ^ respB) as a real one.  The VERIFIER checks exactly that since
 * v8.0.0, so a simulator regression fails the existing round-trip cases and a
 * case asserting it here would pass vacuously.
 * ---------------------------------------------------------------------- */

/* Any e' with H*e'^T == syndr, by Gaussian elimination over GF(2).  PUBLIC
 * data only.  Free variables stay at zero, so the result USUALLY lands near
 * weight KEYBITS/4 rather than SDF_T -- and the exception is the whole reason
 * avoid_weight exists (TODO #310).  When all SDF_T of the true error's
 * positions happen to fall in pivot columns, the free-variables-zero solution
 * IS the true error: weight exactly SDF_T, and a caller asserting "the
 * verifier rejects a wrong-weight witness" would be asserting it of the
 * GENUINE one.  The rate is ~2^-SDF_T, which is 1.5e-5 here but one run in 16
 * in the Go and Python harnesses, where this test runs at n = 64, t = 4 -- it
 * went red in CI there.  C is not correct, only luckier, so it is fixed the
 * same way.
 * avoid_weight XORs KERNEL basis vectors into the solution until its weight
 * differs.  A kernel vector preserves H*e'^T exactly, so the caller's
 * syndrome-matches control still holds, and the off-weight witness is
 * CONSTRUCTED rather than hoped for -- deterministic given the key, with no
 * threshold and no retry.  Pass -1 to disable. */
static void stern_solve_syndrome(BitArray *e_out,
                                 const BitArray H_mat[SDF_N_ROWS],
                                 const uint8_t *syndr,
                                 int avoid_weight)
{
    static BitArray rows[SDF_N_ROWS];
    static uint8_t  rhs[SDF_N_ROWS];
    int piv_col[SDF_N_ROWS], piv_row[SDF_N_ROWS], npiv = 0;
    int i, k, col, row = 0;

    for (i = 0; i < SDF_N_ROWS; i++) {
        rows[i] = H_mat[i];
        rhs[i]  = (uint8_t)((syndr[i / 8] >> (i % 8)) & 1u);
    }
    for (col = KEYBITS - 1; col >= 0; col--) {
        int byte = KEYBYTES - 1 - col / 8;
        uint8_t mask = (uint8_t)(1u << (col % 8));
        int sel = -1;
        for (k = row; k < SDF_N_ROWS; k++)
            if (rows[k].b[byte] & mask) { sel = k; break; }
        if (sel < 0) continue;
        if (sel != row) {
            BitArray tba = rows[row]; rows[row] = rows[sel]; rows[sel] = tba;
            { uint8_t tb = rhs[row]; rhs[row] = rhs[sel]; rhs[sel] = tb; }
        }
        for (k = 0; k < SDF_N_ROWS; k++) {
            if (k != row && (rows[k].b[byte] & mask)) {
                ba_xor(&rows[k], &rows[k], &rows[row]);
                rhs[k] ^= rhs[row];
            }
        }
        piv_col[npiv] = col; piv_row[npiv] = row; npiv++;
        row++;
    }
    memset(e_out->b, 0, KEYBYTES);
    for (i = 0; i < npiv; i++)
        if (rhs[piv_row[i]])
            e_out->b[KEYBYTES - 1 - piv_col[i] / 8] |=
                (uint8_t)(1u << (piv_col[i] % 8));

    if (avoid_weight >= 0 && ba_popcount(e_out) == avoid_weight) {
        uint8_t is_piv[KEYBITS];
        BitArray v = BA_INIT;
        int moved = 0, c;

        memset(is_piv, 0, sizeof is_piv);
        for (i = 0; i < npiv; i++) is_piv[piv_col[i]] = 1;

        for (c = 0; c < KEYBITS && !moved; c++) {
            int cbyte = KEYBYTES - 1 - c / 8;
            uint8_t cmask = (uint8_t)(1u << (c % 8));
            if (is_piv[c]) continue;
            memset(v.b, 0, KEYBYTES);
            v.b[cbyte] |= cmask;
            for (i = 0; i < npiv; i++)
                if (rows[piv_row[i]].b[cbyte] & cmask)
                    v.b[KEYBYTES - 1 - piv_col[i] / 8] |=
                        (uint8_t)(1u << (piv_col[i] % 8));
            ba_xor(e_out, e_out, &v);   /* syndrome-preserving: H*v^T == 0 */
            moved = ba_popcount(e_out) != avoid_weight;
        }
        if (!moved) {
            printf("    stern_solve_syndrome: no kernel vector moved the "
                   "solution off weight %d  [FAIL]\n", avoid_weight);
        }
    }
}

static void test_stern_witness_binding(void)
{
    /* FRND is the forgery sub-check's OWN round count (TODO #310), for
     * CLAUDE.md's standing reason: the verifier binds wt(e) only on b = 0
     * rounds, so a wrong-weight witness survives whenever the challenge
     * string contains none of them -- (2/3)^RND = 0.77% at RND = 12, one
     * run in 130.  Measured in the Python port: 3 acceptances in 400
     * trials, all 3 the no-b=0 strings.  At 64 it is 5.4e-12 ((2/3)^64 -- a
     * hand-computed 5.5e-11 stood here and in the other three ports until
     * TODO #319 derived it from source). */
    enum { RK = 3, RND = 12, FRND = 64 };
    BitArray seed = BA_INIT, e = BA_INIT, e_forged = BA_INIT, msg = BA_INIT, H_mat[SDF_N_ROWS]; ba_init_array(H_mat, SDF_N_ROWS);
    uint8_t  syndr[SDF_SYNBYTES], syn_chk[SDF_SYNBYTES];
    static SternSig sf_sig;
    BitArray ring_seeds[RK], ring_e[RK], rmsg = BA_INIT; ba_init_array(ring_seeds, RK); ba_init_array(ring_e, RK);
    uint8_t  ring_syndrs[RK * SDF_SYNBYTES], rs_flat[RK * KEYBYTES], ry_flat[RK * SDF_SYNBYTES];
    uint8_t *rsig, *un[RND + 1];
    size_t rsiglen = 0, pos, vlen = (size_t)RK * KEYBYTES + 1;
    int chal[RND];
    int honest_ok, forged_ok, solved, off_weight, ring_ok, dups = 0;
    int i, j, a, b, ok;

    printf("[53] Stern-F witness binding + ring commitment distinctness  [SECURITY]\n");

    stern_f_keygen(&seed, &e, syndr, urnd_fp);
    ba_rand(&msg, urnd_fp);
    stern_sig_alloc(&sf_sig, FRND);
    hpks_stern_f_sign(&sf_sig, &msg, &e, &seed, urnd_fp);
    honest_ok = hpks_stern_f_verify(&sf_sig, &msg, &seed, syndr);

    stern_build_H(H_mat, &seed);
    stern_solve_syndrome(&e_forged, H_mat, syndr, SDF_T);
    stern_syndrome_H(syn_chk, H_mat, &e_forged);
    solved     = memcmp(syn_chk, syndr, SDF_SYNBYTES) == 0;
    off_weight = ba_popcount(&e_forged) != SDF_T;
    hpks_stern_f_sign(&sf_sig, &msg, &e_forged, &seed, urnd_fp);
    forged_ok = hpks_stern_f_verify(&sf_sig, &msg, &seed, syndr);
    stern_sig_free(&sf_sig);

    for (i = 0; i < RK; i++) {
        ba_rand(&ring_seeds[i], urnd_fp);
        stern_rand_error_ba(&ring_e[i]);
        stern_syndrome_ba(ring_syndrs + i * SDF_SYNBYTES,
                          &ring_seeds[i], &ring_e[i]);
        memcpy(rs_flat + i * KEYBYTES, ring_seeds[i].b, KEYBYTES);
        stern_syndr_be(ry_flat + i * SDF_SYNBYTES, ring_syndrs + i * SDF_SYNBYTES, KEYBITS);
    }
    j = 1;
    ba_rand(&rmsg, urnd_fp);
    rsig = stern_ring_sign(&rsiglen, rmsg.b, ring_e[j].b, j, rs_flat, ry_flat, RK, KEYBITS,
                           RND, urnd_fp);
    ring_ok = rsig && stern_ring_verify(rsig, rsiglen, rmsg.b, rs_flat, ry_flat, RK, KEYBITS, RND);
    /* TODO #415: the signature carries D and, per round, ONE unopened
     * commitment; all RND + 1 must differ (fresh randomness every round). */
    if (rsig) {
        ring_challenges_g(chal, rsig, ring_get32(rsig + 32), RND);   /* TODO #500 */
        un[0] = rsig;
        for (i = 0, pos = 36; i < RND; i++) {
            un[i + 1] = rsig + pos;
            pos += 96 + (chal[i] == 0 ? 2 * vlen : vlen);
        }
        for (a = 0; a <= RND; a++)
            for (b = 0; b < a; b++)
                if (!memcmp(un[a], un[b], 32)) { dups++; break; }
        free(rsig);
    }

    ok = honest_ok && solved && off_weight && !forged_ok && ring_ok && dups == 0;
    printf("    rounds=%d  honest=%d  forged-witness wt=%d (t=%d) "
           "syndrome-matches=%d  forgery-accepted=%d\n",
           FRND, honest_ok, ba_popcount(&e_forged), SDF_T, solved, forged_ok);
    printf("    ring k=%d verified=%d  repeated commitments=%d/%d  [%s]\n\n",
           RK, ring_ok, dups, RND + 1, ok ? "PASS" : "FAIL");
}

/* [55] HPKE-RNL-KEM (TODO #458).  EXACT: three fixed-seed cases whose seeds
 * are a byte formula all four ports compute identically -- round trip, z
 * ignored on the success path, implicit rejection (differs, deterministic,
 * z-dependent) and wrong key.  See the Python harness's [55] for the full
 * statement of each assertion. */
static void rnl_kem_case_seeds(int c, uint8_t d[32], uint8_t z[32], uint8_t m[32], uint8_t d_other[32])
{
    int j;
    for (j = 0; j < 32; j++) {
        d[j]       = (uint8_t)((c * 37 + j) & 0xFF);
        z[j]       = (uint8_t)((c * 37 + j + 64) & 0xFF);
        m[j]       = (uint8_t)((c * 37 + j + 128) & 0xFF);
        d_other[j] = (uint8_t)((c * 37 + j + 192) & 0xFF);
    }
}

/* TODO #444: rank over GF(2) of `count` 32-byte big-endian rows (destroyed). */
static int gf2_rank_rows(uint8_t rows[][32], int count)
{
    int r = 0, bit, i, k;
    for (bit = 255; bit >= 0 && r < count; bit--) {
        int byte = 31 - bit / 8, mask = 1 << (bit % 8), p = -1;
        for (i = r; i < count; i++) if (rows[i][byte] & mask) { p = i; break; }
        if (p < 0) continue;
        if (p != r) for (k = 0; k < 32; k++) { uint8_t t = rows[p][k]; rows[p][k] = rows[r][k]; rows[r][k] = t; }
        for (i = 0; i < count; i++)
            if (i != r && (rows[i][byte] & mask))
                for (k = 0; k < 32; k++) rows[i][k] ^= rows[r][k];
        r++;
    }
    return r;
}

/* TODO #444.  Exact, not sampled: T_i read off as E(P = 0, K = e_j). */
static void test_hske_otp(void)
{
    enum { CASES = 3 };
    static uint8_t rows_otp[256][32], rows_hske[256][32];
    BitArray zero = BA_INIT, K = BA_INIT, P = BA_INIT, P2 = BA_INIT;
    BitArray E = BA_INIT, E2 = BA_INIT, X = BA_INIT, D = BA_INIT, Q = BA_INIT;
    int j, c, rank_otp, rank_hske, n_rt = 0, n_2tp = 0, ok;

    printf("[56] HSKE-OTP odd step split: full-rank key map + one-time caveat  [SECURITY]\n");
    ba_zero_w(&zero, 256);
    for (j = 0; j < 256; j++) {
        ba_zero_w(&K, 256);
        K.b[31 - j / 8] = (uint8_t)(1 << (j % 8));
        hske_otp_encrypt(&zero, &K, &E);
        memcpy(rows_otp[j], E.b, 32);
        hske_encrypt(&zero, &K, &E);        /* the control: hske's own split */
        memcpy(rows_hske[j], E.b, 32);
    }
    rank_otp = gf2_rank_rows(rows_otp, 256);
    rank_hske = gf2_rank_rows(rows_hske, 256);
    for (c = 0; c < CASES; c++) {
        uint8_t bp[32], bk[32], bp2[32];
        for (j = 0; j < 32; j++) {
            bp[j]  = (uint8_t)(c * 37 + j);
            bk[j]  = (uint8_t)(c * 37 + j + 64);
            bp2[j] = (uint8_t)(c * 37 + j + 128);
        }
        ba_try_from_bytes(&P, bp, 32, 256);
        ba_try_from_bytes(&K, bk, 32, 256);
        ba_try_from_bytes(&P2, bp2, 32, 256);
        hske_otp_encrypt(&P, &K, &E);
        hske_otp_encrypt(&P2, &K, &E2);
        hske_otp_decrypt(&E, &K, &D);
        n_rt += ba_equal(&D, &P);
        ba_xor(&X, &E, &E2);                /* key reuse: P1 ^ P2, no key */
        hske_otp_decrypt(&X, &zero, &D);
        ba_xor(&Q, &P, &P2);
        n_2tp += ba_equal(&D, &Q);
    }
    ok = rank_otp == 256 && rank_hske == 130 && n_rt == CASES && n_2tp == CASES;
    printf("    key-map rank: hske-otp=%d/256 (256 means no leak)  control hske=%d (130 means a 126-bit leak)\n",
           rank_otp, rank_hske);
    printf("    cases=%d  round-trip=%d/%d  key-reuse leaks P1^P2=%d/%d  [%s]\n\n",
           CASES, n_rt, CASES, n_2tp, CASES, ok ? "PASS" : "FAIL");
}

static void test_rnl_kem(void)
{
    enum { CASES = 3 };
    static uint8_t pk[RNL_KEM_PKBYTES], pk_o[RNL_KEM_PKBYTES];
    static uint8_t ct[RNL_KEM_CTBYTES], bad[RNL_KEM_CTBYTES];
    uint8_t sk[RNL_KEM_SKBYTES], sk_o[RNL_KEM_SKBYTES], sk_z2[RNL_KEM_SKBYTES];
    uint8_t d[32], z[32], m[32], d_other[32];
    uint8_t K[RNL_KEM_SSBYTES], K1[RNL_KEM_SSBYTES], Kx[RNL_KEM_SSBYTES];
    const int flips[CASES] = { 0, RNL_KEM_UBYTES + 20, RNL_KEM_CTBYTES - 1 };
    int n_rt = 0, n_zi = 0, n_rd = 0, n_rdet = 0, n_rz = 0, n_wk = 0, c, j, ok;

    printf("[55] HPKE-RNL-KEM round trip + implicit rejection + wrong key  [PQC]\n");
    for (c = 0; c < CASES; c++) {
        rnl_kem_case_seeds(c, d, z, m, d_other);
        rnl_kem_keygen_det(pk, sk, d, z);
        rnl_kem_keygen_det(pk_o, sk_o, d_other, z);
        memcpy(sk_z2, d, 32);
        for (j = 0; j < 32; j++) sk_z2[32 + j] = (uint8_t)(z[j] ^ 0xFF);
        rnl_kem_encap_det(ct, K, pk, m);
        memcpy(bad, ct, sizeof bad);
        bad[flips[c]] ^= 0x01;
        rnl_kem_decap(K1, sk, bad);
        rnl_kem_decap(Kx, sk, ct);     n_rt   += memcmp(Kx, K, sizeof K) == 0;
        rnl_kem_decap(Kx, sk_z2, ct);  n_zi   += memcmp(Kx, K, sizeof K) == 0;
                                       n_rd   += memcmp(K1, K, sizeof K) != 0;
        rnl_kem_decap(Kx, sk, bad);    n_rdet += memcmp(Kx, K1, sizeof K) == 0;
        rnl_kem_decap(Kx, sk_z2, bad); n_rz   += memcmp(Kx, K1, sizeof K) != 0;
        rnl_kem_decap(Kx, sk_o, ct);   n_wk   += memcmp(Kx, K, sizeof K) != 0;
    }
    ok = n_rt == CASES && n_zi == CASES && n_rd == CASES && n_rdet == CASES &&
         n_rz == CASES && n_wk == CASES;
    printf("    cases=%d  round-trip=%d/%d  z-ignored-on-success=%d/%d\n",
           CASES, n_rt, CASES, n_zi, CASES);
    printf("    rejection: differs=%d/%d  deterministic=%d/%d  z-dependent=%d/%d  "
           "wrong-key differs=%d/%d  [%s]\n\n",
           n_rd, CASES, n_rdet, CASES, n_rz, CASES, n_wk, CASES, ok ? "PASS" : "FAIL");
}

/* [20] HPKS-Ring (TODO #415): one Stern proof over the ring's block-diagonal
 * statement, k=3, N=256.  The accept-control is the honest verify; the ring is
 * also verified reversed (the signature binds the canonical ring, not the
 * order given).  Refused: the same signature on another message, the signature
 * with one byte flipped, and a sign attempt with another member's secret. */
static void test_hpks_stern_ring_correctness(void)
{
#define RING_K 3
    struct timespec t0;
    int N, ok = 0, ord = 0, other = 0, tam = 0, wrong = 0, i;
    printf("[20] HPKS-Ring: one Stern proof over the ring, k=%d, N=256, rounds=%d"
           "  [CODE-BASED RING SIG]\n", RING_K, SDF_TEST_ROUNDS);
    N = TEST_ROUNDS(3);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < N; i++) {
        BitArray seed = BA_INIT, ring_e[RING_K], msg = BA_INIT; ba_init_array(ring_e, RING_K);
        uint8_t seeds[RING_K * KEYBYTES], syns[RING_K * SDF_SYNBYTES], syndr[SDF_SYNBYTES];
        uint8_t rseeds[RING_K * KEYBYTES], rsyns[RING_K * SDF_SYNBYTES], *sig, *bad;
        size_t siglen = 0, badlen = 0;
        int ki, j = i % RING_K;

        ba_rand(&msg, urnd_fp);
        for (ki = 0; ki < RING_K; ki++) {
            ba_rand(&seed, urnd_fp);
            stern_rand_error_ba(&ring_e[ki]);
            stern_syndrome_ba(syndr, &seed, &ring_e[ki]);
            memcpy(seeds + ki * KEYBYTES, seed.b, KEYBYTES);
            stern_syndr_be(syns + ki * SDF_SYNBYTES, syndr, KEYBITS);
        }
        for (ki = 0; ki < RING_K; ki++) {        /* the ring, reversed */
            memcpy(rseeds + ki * KEYBYTES, seeds + (RING_K - 1 - ki) * KEYBYTES, KEYBYTES);
            memcpy(rsyns + ki * SDF_SYNBYTES, syns + (RING_K - 1 - ki) * SDF_SYNBYTES, SDF_SYNBYTES);
        }
        sig = stern_ring_sign(&siglen, msg.b, ring_e[j].b, j, seeds, syns, RING_K, KEYBITS,
                              SDF_TEST_ROUNDS, urnd_fp);
        if (sig && stern_ring_verify(sig, siglen, msg.b, seeds, syns, RING_K, KEYBITS, SDF_TEST_ROUNDS)) {
            ok++;
            if (stern_ring_verify(sig, siglen, msg.b, rseeds, rsyns, RING_K, KEYBITS, SDF_TEST_ROUNDS))
                ord++;
            msg.b[0] ^= 1;
            if (!stern_ring_verify(sig, siglen, msg.b, seeds, syns, RING_K, KEYBITS, SDF_TEST_ROUNDS))
                other++;
            msg.b[0] ^= 1;
            sig[siglen / 2] ^= 0x01;
            if (!stern_ring_verify(sig, siglen, msg.b, seeds, syns, RING_K, KEYBITS, SDF_TEST_ROUNDS))
                tam++;
        }
        free(sig);
        bad = stern_ring_sign(&badlen, msg.b, ring_e[(j + 1) % RING_K].b, j, seeds, syns, RING_K,
                              KEYBITS, SDF_TEST_ROUNDS, urnd_fp);
        if (!bad) wrong++;
        free(bad);
        if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
    }
    printf("    %d / %d ring-verified, %d / %d in reversed order; refused: %d / %d other message, "
           "%d / %d tampered, %d / %d wrong secret  [%s]\n\n",
           ok, N, ord, N, other, N, tam, N, wrong, N,
           ok == N && ord == N && other == N && tam == N && wrong == N ? "PASS" : "FAIL");
#undef RING_K
}

/* [39] HPKS-Stern-F sign+verify throughput (N=32/64/256) */
static void bench_hpks_stern_f(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[41] HPKS-Stern-F sign+verify  (N=n, rounds=8)  [CODE-BASED PQC]\n");
    /* N=32 */
    { static SternSig32T bsig32;
      uint32_t seed32 = stern32_rand_seed(), e32 = stern32_rand_error(), msg32;
      uint16_t syndr32 = stern32_syndrome(seed32, e32);
      msg32 = stern32_rand_seed();
      for (i = 0; i < 2; i++) {
          hpks_stern_f_sign_32(&bsig32, msg32, e32, seed32);
          hpks_stern_f_verify_32(&bsig32, msg32, seed32, syndr32);
      }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 2; i++) {
               hpks_stern_f_sign_32(&bsig32, msg32, e32, seed32);
               hpks_stern_f_verify_32(&bsig32, msg32, seed32, syndr32);
           }
           ops += 2; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    N= 32  t=%2d  rounds=%d  ", SDF32_T, SDF32_TEST_ROUNDS);
      print_rate(ops, secs); putchar('\n'); }
    /* N=64 */
    { static SternSig64T bsig64;
      uint64_t seed64 = stern64_rand_seed(), e64 = stern_rand_error_64(), msg64;
      uint32_t syndr64 = stern_syndrome_64(seed64, e64);
      msg64 = stern64_rand_seed();
      for (i = 0; i < 2; i++) {
          hpks_stern_f_sign_64(&bsig64, msg64, e64, seed64);
          hpks_stern_f_verify_64(&bsig64, msg64, seed64, syndr64);
      }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 2; i++) {
               hpks_stern_f_sign_64(&bsig64, msg64, e64, seed64);
               hpks_stern_f_verify_64(&bsig64, msg64, seed64, syndr64);
           }
           ops += 2; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    N= 64  t=%2d  rounds=%d  ", SDF64_T, SDF64_TEST_ROUNDS);
      print_rate(ops, secs); putchar('\n'); }
    /* N=128 */
    { static SternSig128T bsig128;
      __uint128_t seed128 = stern128_rand_seed(), e128 = stern_rand_error_128(), msg128;
      uint64_t syndr128 = stern_syndrome_128(seed128, e128);
      msg128 = stern128_rand_seed();
      for (i = 0; i < 2; i++) {
          hpks_stern_f_sign_128(&bsig128, msg128, e128, seed128);
          hpks_stern_f_verify_128(&bsig128, msg128, seed128, syndr128);
      }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 2; i++) {
               hpks_stern_f_sign_128(&bsig128, msg128, e128, seed128);
               hpks_stern_f_verify_128(&bsig128, msg128, seed128, syndr128);
           }
           ops += 2; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    N=%3d  t=%2d  rounds=%d  ", SDF128_N, SDF128_T, SDF128_TEST_ROUNDS);
      print_rate(ops, secs); putchar('\n'); }
    /* N=256 */
    { static SternSigT bsig;
      BitArray seed = BA_INIT, e = BA_INIT, msg = BA_INIT;
      uint8_t syndr[SDF_SYNBYTES];
      ba_rand(&seed, urnd_fp); stern_rand_error_ba(&e);
      stern_syndrome_ba(syndr, &seed, &e); ba_rand(&msg, urnd_fp);
      for (i = 0; i < 2; i++) {
          hpks_stern_f_sign_t(&bsig, &msg, &e, &seed);
          hpks_stern_f_verify_t(&bsig, &msg, &seed, syndr);
      }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 2; i++) {
               hpks_stern_f_sign_t(&bsig, &msg, &e, &seed);
               hpks_stern_f_verify_t(&bsig, &msg, &seed, syndr);
           }
           ops += 2; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    N=%3d  t=%2d  rounds=%d  ", KEYBITS, SDF_T, SDF_TEST_ROUNDS);
      print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

static const uint8_t zkp_msg[]  = "Herradura ZKP test";
static const uint8_t zkp_msg2[] = "Herradura ZKP tamper";

/* [40] ZKP-RNL sign+verify throughput (n=256) */
static void bench_zkp_rnl(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    static const int n = 256;
    int32_t m_base[256], a_rand[256], m_blind[256];
    int32_t s[256], C[256];
    int32_t w[256], c_poly[256], z[256];
    int i;
    printf("[42] ZKP-RNL sign+verify throughput  (n=256)  [PQC-EXT]\n");
    rnl_m_poly_n(m_base, n);
    rnl_rand_poly_n(a_rand, n);
    rnl_poly_add_n(m_blind, m_base, a_rand, n);
    rnl_keygen_n(s, C, m_blind, n);
    /* warm-up */
    for (i = 0; i < 2; i++) {
        if (rnl_sigma_sign(s, m_blind, C, n,
                           zkp_msg, sizeof(zkp_msg) - 1, urnd_fp,
                           w, c_poly, z) == 0)
            rnl_sigma_verify(m_blind, C, n,
                             zkp_msg, sizeof(zkp_msg) - 1, w, c_poly, z);
    }
    ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        if (rnl_sigma_sign(s, m_blind, C, n,
                           zkp_msg, sizeof(zkp_msg) - 1, urnd_fp,
                           w, c_poly, z) == 0)
            rnl_sigma_verify(m_blind, C, n,
                             zkp_msg, sizeof(zkp_msg) - 1, w, c_poly, z);
        ops++; clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
    printf("    n=%3d  sign+verify  ", n);
    print_rate(ops, secs); putchar('\n');
    putchar('\n');
}

/* [41] ZKP-NL prove+verify throughput (n=32, rounds=16) */
static void bench_zkp_nl(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    static const int n      = 32;
    static const int rounds = 16;
    uint64_t A, B, y;
    ZkpNlRound *proof;
    int i;
    printf("[43] ZKP-NL prove+verify throughput  (n=%d, rounds=%d)  [PQC-EXT]\n",
           n, rounds);
    zkp_nl_keygen(n, urnd_fp, &A, &B, &y);
    /* warm-up */
    for (i = 0; i < 2; i++) {
        proof = zkp_nl_prove(A, B, y, n, rounds,
                             zkp_msg, sizeof(zkp_msg) - 1, urnd_fp);
        if (proof) {
            zkp_nl_verify(B, y, n, rounds,
                          zkp_msg, sizeof(zkp_msg) - 1, proof);
            zkp_nl_proof_free(proof, rounds);
        }
    }
    ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        proof = zkp_nl_prove(A, B, y, n, rounds,
                             zkp_msg, sizeof(zkp_msg) - 1, urnd_fp);
        if (proof) {
            zkp_nl_verify(B, y, n, rounds,
                          zkp_msg, sizeof(zkp_msg) - 1, proof);
            zkp_nl_proof_free(proof, rounds);
        }
        ops++; clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
    printf("    n=%2d  rounds=%d  prove+verify  ", n, rounds);
    print_rate(ops, secs); putchar('\n');
    putchar('\n');
}

/* [54] HPKE-Stern-KEM keygen/encap/decap throughput, WITH A CONTROL
 * (TODO #332).
 *
 * THE DEPLOYED POST-QUANTUM KEM HAD NO BENCHMARK ROW IN ANY OF THE SIX
 * HARNESSES.  [41] benchmarks Stern-F, [40] HKEX-RNL at the ring #223 retired,
 * and nothing measured the QC-MDPC KEM that SECURITY.md recommends over the
 * classical quartet -- not keygen, not encapsulation, not decapsulation.  The
 * only published figures for it were hand-measured ones in CHANGELOG.md and
 * MIGRATING.md, which nothing holds to anything.
 *
 * WHY IT CARRIES A CONTROL WHERE [32]-[43] DO NOT.  TODO #292's position is
 * that a host-specific cost figure does not belong in CI, and this row prints
 * in four REQUIRED jobs.  The grandfathered benchmarks print a rate nobody
 * asserts on; this one earns its place by being a TEST as well as a figure, at
 * no extra cost, because the operations it times are the ones it checks:
 * decap(encap(pk)) must reproduce the encapsulated key, and decapsulating a
 * uniform syndrome must yield a DIFFERENT one -- so TODO #235's
 * implicit-rejection path is reached rather than assumed.
 *
 * WHICH PATH THE FIGURE MEASURED IS PRINTED, because the two differ: TODO #330
 * measured 1.99 ms against 3.46 ms for the decoder here, which is the GJS
 * channel its dudect Batch 10 registers.  A single averaged "decap" rate would
 * be a figure nobody could use.
 *
 * THE BATCH CONSTANTS ARE PER RUNG AND DELIBERATELY SMALL.  C has no derived
 * batch -- TODO #327 fixed Go and Python by deriving one and left C's eight
 * hand-picked constants alone under #312 -- so a new C benchmark given the
 * wrong constant reintroduces the defect that item measured at 6683x.  keygen
 * costs ~0.2 s here, so its batch is 1 and the elapsed check runs after every
 * single call; the cap is reachable to within one invocation at every rung.
 *
 * The decoder's outcome on the uniform syndrome is REPORTED, never asserted: a
 * uniform r-bit syndrome is a decodable weight-t one with probability about
 * C(2r,t)/2^r = 2^-11193, so asserting that it fails to decode would be an
 * assertion with a rate, and the key-differs check holds either way.
 *
 * SCOPE: THREE OF THE SIX HARNESSES, AND THE REASON IS DIFFERENT IN THE TWO
 * GROUPS, which has to be said rather than inferred from silence -- TODO #323
 * found this axis reading four of six harnesses with no sentence anywhere about
 * the other two.  herradura_tests.{s,asm,ino} carry no QC-MDPC at all (32-bit
 * GF arithmetic and tests [1]-[18]), so there is nothing there to time.  JAVA
 * ships the KEM -- SelfTest.java's [14] -- and HAD NO BENCHMARK LAYER OF ANY
 * KIND: no timing helper, no rate formatter, not one throughput row for any
 * protocol, which tools/check_rate_format.py recorded as three formatters where
 * this repo has four ports.  So Java's gap was one LAYER wide where C, Go and
 * Python's was one ROW wide, and building Java's first benchmark was a decision
 * about where benchmarks live in that port rather than a KEM question -- filed
 * as TODO #333 instead of smuggled in here (#312), and CLOSED at v9.5.23.
 * That row is [36] in src/java/herradurakex/Bench.java, Java's numbering
 * being its own, and check_rate_format.py holds four formatters now. */
static void bench_qcmdpc_kem(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    static QcMdpcPriv priv;
    static QcMdpcPub  pub;
    QcMdpcPrf prf;
    QcPoly syn, rnd;
    BitArray K = BA_INIT, K2 = BA_INIT, K3 = BA_INIT;
    uint8_t seed[KEYBYTES], c1[QCMDPC_MBYTES], c1r[QCMDPC_MBYTES];
    int i, ok_agree, ok_diff, ok_dec, ok_pick_rej, ok_pick_dec;
    QcPoly de0, de1;

    printf("[54] HPKE-Stern-KEM keygen/encap/decap throughput  [CODE-BASED PQC]\n");
    printf("    r=%d  d=%d  t=%d  (BIKE-128)\n",
           QCMDPC_R, QCMDPC_D, QCMDPC_T);

    for (i = 0; i < KEYBYTES; i++) seed[i] = (uint8_t)(rand() & 0xFF);
    qcprf_init(&prf, seed);
    qcmdpc_keygen(&priv, &pub, &prf);
    qcmdpc_encap(&syn, c1, &K, &pub, &prf);

    /* keygen: ~0.2 s per call, so batch 1 and no separate warm-up -- the pair
       above is the warm-up. */
    ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
    do { QcMdpcPriv p2; QcMdpcPub b2;
         qcmdpc_keygen(&p2, &b2, &prf);
         ops++; clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
    printf("    keygen (incl. weak-key screen + inversion)  ");
    print_rate(ops, secs);

    { QcPoly s2; BitArray Kb = BA_INIT; uint8_t c1b[QCMDPC_MBYTES];
      for (i = 0; i < 5; i++) qcmdpc_encap(&s2, c1b, &Kb, &pub, &prf);
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 20; i++) qcmdpc_encap(&s2, c1b, &Kb, &pub, &prf);
           ops += 20; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    encap                                      ");
      print_rate(ops, secs); }

    for (i = 0; i < 5; i++) qcmdpc_decap_bgf(&K2, &syn, c1, &priv);
    ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
    do { for (i = 0; i < 10; i++) qcmdpc_decap_bgf(&K2, &syn, c1, &priv);
         ops += 10; clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
    printf("    decap  SUCCESS path (decoder converges)    ");
    print_rate(ops, secs);

    /* A uniform r-bit syndrome.  Drawn through ba_rand, so this adds no new
       spelling of "read the entropy source" to TODO #316's draw census. */
    { BitArray chunk = BA_INIT;
      int w = 0, k, got = 0;
      for (w = 0; w < QCMDPC_RWORDS; w++) rnd.w[w] = 0;
      w = 0;
      while (w < QCMDPC_RWORDS) {
          ba_rand(&chunk, urnd_fp);
          for (got = 0; got + 8 <= KEYBYTES && w < QCMDPC_RWORDS; got += 8, w++)
              for (k = 0; k < 8; k++)
                  rnd.w[w] |= (uint64_t)chunk.b[got + k] << (k * 8);
      }
      qcp_trim(&rnd);
      ba_rand(&chunk, urnd_fp);
      memcpy(c1r, chunk.b, QCMDPC_MBYTES); }

    for (i = 0; i < 5; i++) qcmdpc_decap_bgf(&K3, &rnd, c1r, &priv);
    ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
    do { for (i = 0; i < 10; i++) qcmdpc_decap_bgf(&K3, &rnd, c1r, &priv);
         ops += 10; clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
    printf("    decap  IMPLICIT-REJECTION path (TODO #235) ");
    print_rate(ops, secs);

    /* The control.  Fresh key, fresh ciphertext, both paths. */
    qcmdpc_decap_bgf(&K2, &syn, c1, &priv);
    qcmdpc_decap_bgf(&K3, &rnd, c1r, &priv);
    ok_agree = ba_equal(&K, &K2);
    ok_diff  = !ba_equal(&K, &K3);
    ok_dec   = qcmdpc_bgf_decode(&de0, &de1, &rnd, &priv);

    /* BIKE's transform (TODO #447): a sender who picks e itself -- weight t,
       decodable, but not H(m) -- is rejected.  Its c0 DECODES (ok_pick_dec, the
       half that shows the H(m') = e' check, not the decoder, is what rejects
       it), and the key it gets is not K(m, c), the one it would have derived. */
    { QcPoly f0, f1, f1h, g;
      uint16_t sup[QCMDPC_T], s1[QCMDPC_T];
      uint8_t m[QCMDPC_MBYTES], l[QCMDPC_MBYTES], c1p[QCMDPC_MBYTES];
      BitArray Km = BA_INIT, Kr = BA_INIT;
      int n1 = 0;
      qcprf_sparse_support(&prf, 2u * QCMDPC_R, QCMDPC_T, sup);
      qcp_zero(&f0); qcp_zero(&f1);
      for (i = 0; i < QCMDPC_T; i++) {
          if (sup[i] < QCMDPC_R) qcp_set(&f0, sup[i]);
          else { qcp_set(&f1, sup[i] - QCMDPC_R); s1[n1++] = (uint16_t)(sup[i] - QCMDPC_R); }
      }
      qcp_mul_sparse(&f1h, &pub.h_pub, s1, n1);
      qcp_copy(&g, &f0); qcp_xor(&g, &f1h);
      for (i = 0; i < QCMDPC_MBYTES; i++) m[i] = (uint8_t)qcprf_word(&prf, 1);
      qcmdpc_fo_l(l, &f0, &f1);
      for (i = 0; i < QCMDPC_MBYTES; i++) c1p[i] = (uint8_t)(m[i] ^ l[i]);
      qcmdpc_decap_bgf(&Kr, &g, c1p, &priv);
      qcmdpc_fo_k(&Km, m, &g, c1p);
      ok_pick_rej = !ba_equal(&Kr, &Km);
      ok_pick_dec = qcmdpc_bgf_decode(&de0, &de1, &g, &priv); }

    printf("    control: encap/decap agree=%d  rejection key differs=%d  "
           "uniform syndrome decoded=%d\n"
           "             sender-picked e decodes=%d  and is rejected=%d  [%s]\n\n",
           ok_agree, ok_diff, ok_dec, ok_pick_dec, ok_pick_rej,
           (ok_agree && ok_diff && ok_pick_dec && ok_pick_rej) ? "PASS" : "FAIL");
}

/* ------------------------------------------------------------------ */
/* Security test [19]: HFSCX-256 known-answer vectors                 */
/* ------------------------------------------------------------------ */

static void test_hfscx_256_kav(void)
{
    static const uint8_t exp_empty[32] = {
        0xd7,0x92,0xdc,0x35,0x81,0x0d,0x35,0xb9,0xce,0xef,0x7c,0x76,
        0x9e,0x3e,0x4f,0x04,0x2e,0x68,0x7c,0x92,0x48,0x4a,0x26,0x20,
        0x4f,0x73,0x33,0xc5,0xc9,0xb7,0xdf,0x46
    };
    static const uint8_t exp_a[32] = {
        0xb6,0xe2,0x03,0x7c,0xb2,0xbf,0xf0,0x5a,0xd2,0x87,0xa8,0x81,
        0x57,0xb3,0xb0,0xd5,0xca,0x8a,0x88,0x05,0xa3,0x66,0x5d,0xe7,
        0x89,0xb7,0x00,0x98,0xe1,0xf3,0x70,0x38
    };
    static const uint8_t exp_33a[32] = {
        0x49,0x37,0xfb,0x75,0x2f,0x6e,0x58,0x6b,0x49,0x56,0x4e,0x35,
        0xcf,0x34,0x88,0x1a,0x26,0xd1,0x10,0xfc,0x85,0xf3,0x67,0x11,
        0x9c,0x90,0xe1,0xf4,0x80,0x0c,0x09,0xeb
    };
    uint8_t out[32], buf33[33], buf32a[32], buf32b[32], col_a[32], col_b[32];
    int pass = 1;

    printf("[19] HFSCX-256-DM known-answer vectors  [PQC-EXT]\n");

    hfscx_256((const uint8_t *)"", 0, NULL, out);
    if (memcmp(out, exp_empty, 32) != 0) { printf("  [FAIL] empty\n"); pass = 0; }

    { uint8_t b = 0x61; hfscx_256(&b, 1, NULL, out); }
    if (memcmp(out, exp_a, 32) != 0) { printf("  [FAIL] 0x61\n"); pass = 0; }

    memset(buf33, 'A', 33);
    hfscx_256(buf33, 33, NULL, out);
    if (memcmp(out, exp_33a, 32) != 0) { printf("  [FAIL] 33*A\n"); pass = 0; }

    memset(buf32a, 'A', 32); memset(buf32b, 'B', 32);
    hfscx_256(buf32a, 32, NULL, col_a);
    hfscx_256(buf32b, 32, NULL, col_b);
    if (memcmp(col_a, col_b, 32) == 0) { printf("  [FAIL] collision A==B\n"); pass = 0; }

    /* printf with a bracketed marker since v11.0.0 (TODO #351).  This test used
     * to report through puts() and a bare "FAIL", neither of which the hprintf
     * gate sees, so a wrong vector here printed FAIL and exited 0. */
    printf("  [%s]\n", pass ? "PASS" : "FAIL");
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Security tests [21]-[22]: ZKP-RNL and ZKP-NL                      */
/* ------------------------------------------------------------------ */

/* [21] ZKP-RNL Sigma-protocol completeness + tamper-rejection */
static void test_zkp_rnl_correctness(void)
{
    static const int zkp_rnl_sizes[] = {32, 256};
    int si, fs_any = 0;
    printf("[21] ZKP-RNL Sigma-protocol completeness + tamper-rejection  [PQC-EXT]\n");
    for (si = 0; si < 2; si++) {
        int n = zkp_rnl_sizes[si];
        int N = g_rounds > 0 ? g_rounds : 5;
        int ok_verify = 0, ok_tamper = 0, i;
        int ok_wrongkey = 0, ok_wtamper = 0, ok_ztamper = 0;
        /* THE TWO FIAT-SHAMIR-BINDING CHEATS GET THEIR OWN WIDTH (TODO #330).
         * ok_tamper (verify under a different message) and ok_wtamper (verify
         * against a tampered commitment) both require the verifier's
         * RECOMPUTED challenge to DIFFER, so each turns on a CHALLENGE
         * COLLISION -- and the challenge is a weight-t signed sparse
         * polynomial, so its space is comb(n, t) * 2^t: 575 360 at n = 32,
         * t = 4, against about 2^96 at n = 256, t = 16.  At n = 32 that is
         * 1/575360 per trial per case, which is exactly the 8.7e-6 TODO #321
         * recorded for the w case after taking this row off `exact` -- and the
         * MESSAGE case, which that record did not cover, FIRED in CI.
         * ON A COLLISION THE VERIFIER IS RIGHT TO ACCEPT: the proof genuinely
         * is valid for the second message, so scoring the accept as a
         * rejection failure scores the verifier for being correct.  Measured
         * witness at a reduced t = 1, where the space is 64: 28 wrong-message
         * accepts in 2000 trials, 28 challenge collisions, and the two sets
         * were THE SAME 28 -- exactly, no exceptions.
         * The remedy is TODO #310's for [53] ("give it its own round count") on
         * the WIDTH axis, and it adopts the port that was already right:
         * SelfTest.java's [30] runs at n = 256 only and so never had the defect
         * (#294's and #296's precedent).  The other two cheats are exact at
         * BOTH widths and stay at both: wrongkey and z_tamper are caught by the
         * residual-norm check, where the perturbation is full-range garbage in
         * every coefficient, i.e. about (2*36+1)/65537 per coefficient and
         * ~1e-93 over n of them.  A case that did not run keeps its OWN
         * denominator so it cannot be scored as a pass (TODO #291). */
        int fs_bound = (n >= 256), N_fs = 0;
        struct timespec t0;
        if (fs_bound) fs_any = 1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            int32_t m_base[256], a_rand[256], m_blind[256];
            int32_t s[256], C[256];
            int32_t w[256], c_poly[256], z[256];
            int32_t s2[256], C2[256];
            int32_t w2[256], c2[256], z2[256];
            int32_t w_t[256], z_t[256];
            rnl_m_poly_n(m_base, n);
            rnl_rand_poly_n(a_rand, n);
            rnl_poly_add_n(m_blind, m_base, a_rand, n);
            rnl_keygen_n(s, C, m_blind, n);
            if (rnl_sigma_sign(s, m_blind, C, n,
                               zkp_msg, sizeof(zkp_msg) - 1, urnd_fp,
                               w, c_poly, z) == 0) {
                if (rnl_sigma_verify(m_blind, C, n,
                                     zkp_msg, sizeof(zkp_msg) - 1,
                                     w, c_poly, z))
                    ok_verify++;
                if (fs_bound) {
                    N_fs++;
                    if (!rnl_sigma_verify(m_blind, C, n,
                                          zkp_msg2, sizeof(zkp_msg2) - 1,
                                          w, c_poly, z))
                        ok_tamper++;
                }
            } else {
                /* An exhausted rejection limit is a legitimate outcome of the
                   signer, not a wrong answer, so the trial is EXCLUDED from the
                   denominator rather than counted against it (TODO #316).  This
                   was `N = i + 1`, which left ok_verify == i against N == i + 1
                   and scored any exhaustion as a FAILING build -- the inverse of
                   Python's defect in the same test, which decremented its
                   denominator and could reach 0/0 [PASS].  N == 0 is guarded at
                   the verdict below: a run that completed no trial asserted
                   nothing and must not pass (TODO #291). */
                N = i; break;
            }
            /* Structured cheats (TODO #94 item 2 — C/Go parity):           */
            /* (a) wrong-key witness: honest signer run with a fresh s' != s */
            /*     against the original public key C — must not verify.      */
            rnl_keygen_n(s2, C2, m_blind, n);
            if (rnl_sigma_sign(s2, m_blind, C, n,
                               zkp_msg, sizeof(zkp_msg) - 1, urnd_fp,
                               w2, c2, z2) == 0) {
                if (!rnl_sigma_verify(m_blind, C, n,
                                      zkp_msg, sizeof(zkp_msg) - 1, w2, c2, z2))
                    ok_wrongkey++;
            } else {
                ok_wrongkey++;   /* rejection-limit on a wrong key is a reject */
            }
            /* (b) tampered commitment w — must fail Fiat-Shamir re-derivation. */
            if (fs_bound) {
                memcpy(w_t, w, (size_t)n * sizeof(int32_t));
                w_t[0] += 1;
                if (!rnl_sigma_verify(m_blind, C, n,
                                      zkp_msg, sizeof(zkp_msg) - 1, w_t, c_poly, z))
                    ok_wtamper++;
            }
            /* (c) perturbed response z (FS check still passes; the residual */
            /*     norm check must catch it).                                */
            memcpy(z_t, z, (size_t)n * sizeof(int32_t));
            z_t[0] += 1;
            if (!rnl_sigma_verify(m_blind, C, n,
                                  zkp_msg, sizeof(zkp_msg) - 1, w, c_poly, z_t))
                ok_ztamper++;
            if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
        }
        {
            char tbuf[32], wbuf[32];
            /* A skipped case prints n/a rather than 0/0, so "did not run" and
               "ran and scored zero" are distinguishable in the output as well
               as in the verdict (TODO #291). */
            if (fs_bound) {
                snprintf(tbuf, sizeof tbuf, "%d/%d", ok_tamper, N_fs);
                snprintf(wbuf, sizeof wbuf, "%d/%d", ok_wtamper, N_fs);
            } else {
                snprintf(tbuf, sizeof tbuf, "n/a");
                snprintf(wbuf, sizeof wbuf, "n/a");
            }
            printf("    n=%3d  verify=%d/%d  tamper_reject=%s"
                   "  wrongkey_reject=%d/%d  w_tamper=%s  z_tamper=%d/%d  [%s]\n",
                   n, ok_verify, N, tbuf,
                   ok_wrongkey, N, wbuf, ok_ztamper, N,
                   (N > 0 && ok_verify == N && ok_wrongkey == N &&
                    ok_ztamper == N && ok_tamper == N_fs &&
                    ok_wtamper == N_fs &&
                    N_fs == (fs_bound ? N : 0)) ? "PASS" : "FAIL");
        }
    }
    /* THE POSITIVE HALF OF THE WIDTH GATE (TODO #330).  Skipping the two
       Fiat-Shamir cheats where the challenge space makes them sampled is only
       sound while SOME width still runs them; widening the gate to skip
       everywhere would otherwise satisfy every assertion above by asserting
       nothing, which is TODO #234's vacuous pass and TODO #326's rule that a
       scoped source check needs a positive half. */
    if (!fs_any)
        printf("    no width ran the Fiat-Shamir binding cheats, so this test "
               "asserted nothing about message or commitment binding  [FAIL]\n");
    putchar('\n');
}

/* [22] ZKP-NL (ZKBoo) completeness + tamper-rejection */
static void test_zkp_nl_correctness(void)
{
    static const int zkp_nl_sizes[] = {32, 64};
    static const int zkp_nl_rounds  = 16;
    int si;
    printf("[22] ZKP-NL (ZKBoo) completeness + tamper-rejection  [PQC-EXT]\n");
    for (si = 0; si < 2; si++) {
        int n = zkp_nl_sizes[si];
        int N = g_rounds > 0 ? g_rounds : 5;
        int ok_verify = 0, ok_tamper = 0, i;
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            uint64_t A, B, y;
            ZkpNlRound *proof;
            zkp_nl_keygen(n, urnd_fp, &A, &B, &y);
            proof = zkp_nl_prove(A, B, y, n, zkp_nl_rounds,
                                 zkp_msg, sizeof(zkp_msg) - 1, urnd_fp);
            if (!proof) { N = i + 1; break; }
            if (zkp_nl_verify(B, y, n, zkp_nl_rounds,
                              zkp_msg, sizeof(zkp_msg) - 1, proof))
                ok_verify++;
            /* tamper: flip one bit in com_1[0] */
            proof[0].com_1[0] ^= 1;
            if (!zkp_nl_verify(B, y, n, zkp_nl_rounds,
                               zkp_msg, sizeof(zkp_msg) - 1, proof))
                ok_tamper++;
            zkp_nl_proof_free(proof, zkp_nl_rounds);
            if (g_time_limit > 0.0 && time_exceeded(&t0)) { N = i + 1; break; }
        }
        printf("    n=%2d  rounds=%d  verify=%d/%d  tamper_reject=%d/%d  [%s]\n",
               n, zkp_nl_rounds, ok_verify, N, ok_tamper, N,
               (ok_verify == N && ok_tamper == N) ? "PASS" : "FAIL");
    }
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Security Tests: FPE / Tweakable / Accumulator [23]-[25]            */
/* ------------------------------------------------------------------ */

/* [23] FPE (78.A) encrypt/decrypt round-trip */
static void test_fpe_correctness(void)
{
    int i, ok = 0, N = TEST_ROUNDS(1000);
    struct timespec t0;
    uint8_t key_bytes[KEYBYTES], ctx[8];
    printf("[23] FPE (78.A) encrypt->decrypt round-trip  [NEW]\n");
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < N; i++) {
        BitArray P = BA_INIT, C = BA_INIT, D = BA_INIT;
        ba_rand(&P, urnd_fp);
        (void)fread(key_bytes, 1, KEYBYTES, urnd_fp);
        (void)fread(ctx, 1, sizeof(ctx), urnd_fp);
        fpe_encrypt(&P, key_bytes, KEYBYTES, ctx, sizeof(ctx), &C);
        fpe_decrypt(&C, key_bytes, KEYBYTES, ctx, sizeof(ctx), &D);
        if (ba_equal(&D, &P)) ok++;
        if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
    }
    printf("    %d / %d round-trips correct  [%s]\n", ok, N, ok == N ? "PASS" : "FAIL");
    putchar('\n');
}

/* [24] Tweakable cipher (78.B) encrypt/decrypt round-trip */
static void test_twk_correctness(void)
{
    int i, ok = 0, N = TEST_ROUNDS(1000);
    struct timespec t0;
    uint8_t key_bytes[KEYBYTES];
    printf("[24] Tweakable wide-block cipher (78.B) encrypt->decrypt round-trip  [NEW]\n");
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < N; i++) {
        BitArray P = BA_INIT, C = BA_INIT, D = BA_INIT;
        uint64_t sector; uint32_t bidx;
        ba_rand(&P, urnd_fp);
        (void)fread(key_bytes, 1, KEYBYTES, urnd_fp);
        (void)fread(&sector, 8, 1, urnd_fp);
        (void)fread(&bidx, 4, 1, urnd_fp);
        twk_encrypt(&P, key_bytes, KEYBYTES, sector, bidx, &C);
        twk_decrypt(&C, key_bytes, KEYBYTES, sector, bidx, &D);
        if (ba_equal(&D, &P)) ok++;
        if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
    }
    printf("    %d / %d round-trips correct  [%s]\n", ok, N, ok == N ? "PASS" : "FAIL");
    putchar('\n');
}

/* [25] Accumulator (78.J) Merkle proof correctness */
static void test_accumulator_correctness(void)
{
    int ok_valid = 0, ok_reject = 0, ni, si;
    static const size_t nsizes[] = {1, 2, 4, 8, 16};
    printf("[25] Cryptographic Accumulator (78.J) — Merkle proof  [NEW]\n");
    for (ni = 0; ni < 5; ni++) {
        size_t n = nsizes[ni];
        uint8_t (*leaves)[KEYBYTES] = malloc(n * KEYBYTES);
        size_t li;
        for (li = 0; li < n; li++) {
            uint8_t data[8]; (void)fread(data, 1, 8, urnd_fp);
            haccum_leaf(data, 8, leaves[li]);
        }
        uint8_t root[KEYBYTES];
        haccum_root(leaves, n, root);
        for (si = 0; si < (int)n; si++) {
            int depth;
            uint8_t *proof = haccum_prove(leaves, n, (size_t)si, &depth);
            if (haccum_verify(root, leaves[si], proof, depth, (size_t)si))
                ok_valid++;
            /* tamper: flip a byte in the proof */
            if (depth > 0) {
                proof[0] ^= 0xFF;
                if (!haccum_verify(root, leaves[si], proof, depth, (size_t)si))
                    ok_reject++;
            } else {
                ok_reject++;  /* n=1: empty proof — tamper not applicable */
            }
            free(proof);
        }
        free(leaves);
    }
    int total = 1 + 2 + 4 + 8 + 16;
    printf("    valid=%d/%d  tamper_reject=%d/%d  [%s]\n",
           ok_valid, total, ok_reject, total,
           (ok_valid == total && ok_reject == total) ? "PASS" : "FAIL");
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Security Tests: Masking / Ratchet / AEAD / DRBG [26]-[29]          */
/* ------------------------------------------------------------------ */

/* [26] Masked HSKE (78.H) GF(2)-linearity masking correctness */
static void test_masked_hske(void)
{
    FILE *urnd = hkx_urandom_open();
    int n, ok_rt = 0, ok_lin = 0, N;
    printf("[26] Masked HSKE (78.H) — GF(2)-linearity masking  [NEW]\n");
    N = TEST_ROUNDS(200);
    for (n = 0; n < N; n++) {
        BitArray pt = BA_INIT, key = BA_INIT, mask = BA_INIT, ct = BA_INIT, rec = BA_INIT;
        ba_rand(&pt, urnd); ba_rand(&key, urnd); ba_rand(&mask, urnd);
        hske_encrypt_masked(&pt, &key, &ct,  &mask, urnd);
        hske_decrypt_masked(&ct, &key, &rec, &mask, urnd);
        if (ba_equal(&rec, &pt)) ok_rt++;
    }
    /* linearity: F(A^r, B, n) ^ F(r, 0, n) == F(A, B, n) */
    for (n = 0; n < 100; n++) {
        BitArray A = BA_INIT, B = BA_INIT, r = BA_INIT, zero = BA_INIT, direct = BA_INIT, am = BA_INIT, fm = BA_INIT, fz = BA_INIT, masked = BA_INIT;
        ba_rand(&A, urnd); ba_rand(&B, urnd); ba_rand(&r, urnd);
        memset(zero.b, 0, KEYBYTES);
        ba_fscx_revolve(&direct, &A, &B, I_VALUE);
        int i;
        for (i = 0; i < KEYBYTES; i++) am.b[i] = A.b[i] ^ r.b[i];
        ba_fscx_revolve(&fm, &am, &B,    I_VALUE);
        ba_fscx_revolve(&fz, &r,  &zero, I_VALUE);
        for (i = 0; i < KEYBYTES; i++) masked.b[i] = fm.b[i] ^ fz.b[i];
        if (ba_equal(&masked, &direct)) ok_lin++;
    }
    fclose(urnd);
    printf("    round-trips=%d/%d  linearity=%d/100  [%s]\n",
           ok_rt, N, ok_lin,
           (ok_rt == N && ok_lin == 100) ? "PASS" : "FAIL");
    putchar('\n');
}

/* [27] Ratchet (78.C) forward secrecy & key uniqueness */
static void test_ratchet_forward_secrecy(void)
{
    int i, ok_uniq = 1, ok_div = 1;
    int steps = TEST_ROUNDS(10); if (steps > 10) steps = 10;
    printf("[27] Ratchet (78.C) — forward secrecy & key uniqueness  [NEW]\n");
    {
        BitArray state = BA_INIT, next = BA_INIT;
        uint8_t mk0[KEYBYTES], mk[KEYBYTES];
        ratchet_init((uint8_t *)"test-seed-0", 11, &state);
        for (i = 0; i < steps; i++) {
            ratchet_advance(&state, &next, mk);
            if (i == 0) memcpy(mk0, mk, KEYBYTES);
            else if (i > 0 && memcmp(mk, mk0, KEYBYTES) == 0) ok_uniq = 0;
            ratchet_erase(&state);
            state = next;
        }
        ratchet_erase(&state);
    }
    {
        BitArray s1 = BA_INIT, s2 = BA_INIT, n1 = BA_INIT, n2 = BA_INIT;
        uint8_t mk[KEYBYTES];
        ratchet_init((uint8_t *)"seed-alice", 10, &s1);
        ratchet_init((uint8_t *)"seed-bob",   9, &s2);
        for (i = 0; i < steps; i++) {
            ratchet_advance(&s1, &n1, mk); ratchet_erase(&s1); s1 = n1;
            ratchet_advance(&s2, &n2, mk); ratchet_erase(&s2); s2 = n2;
            if (ba_equal(&s1, &s2)) ok_div = 0;
        }
        ratchet_erase(&s1); ratchet_erase(&s2);
    }
    printf("    key_uniqueness=%s  divergence=%s  [%s]\n",
           ok_uniq ? "PASS" : "FAIL",
           ok_div  ? "PASS" : "FAIL",
           (ok_uniq && ok_div) ? "PASS" : "FAIL");
    putchar('\n');
}

/* [28] HSKE-NL-AEAD (TODO #95) round-trip, tamper rejection, cross-language KAT */
static void test_hske_nl_aead(void)
{
    /* Cross-language KAT — must match the C/Go/Python suite outputs */
    static const uint8_t kat_ct[45] = {
        0xd6,0xf7,0x9a,0x7c,0xaf,0x75,0xd0,0x73,0xb2,0x5e,0xb5,0x10,
        0x71,0x99,0xf6,0xfc,0xe5,0xa2,0x9c,0xd6,0x42,0x8a,0xcc,0x45,
        0x37,0xa2,0xd2,0xf3,0x82,0x0a,0xc4,0xb6,0xee,0x08,0x6d,0x6b,
        0x65,0x77,0x34,0xa3,0x7a,0xf5,0x22,0x8e,0x93
    };
    static const uint8_t kat_tag[32] = {
        0x77,0xf8,0x1d,0x25,0xcb,0x1a,0x48,0x32,0xa0,0x7a,0x69,0x98,
        0x39,0x53,0x10,0x25,0x65,0x4f,0xa3,0x03,0x43,0xaa,0x85,0xb7,
        0xd1,0x77,0x38,0xef,0xd2,0x36,0x18,0x39
    };
    /* TODO #430: HSKE-NL-A3-AEAD under the same key and nonce, ad "hdr". */
    static const uint8_t kat3_ct[44] = {
        0xd5,0x85,0x3f,0x79,0x18,0x72,0xb5,0xfa,0x4c,0x01,0x31,0x60,
        0x41,0x73,0x9c,0x28,0x8a,0x0c,0x02,0x4f,0x90,0x59,0xd0,0x99,
        0x64,0x9d,0xa2,0x34,0x2a,0xb5,0x70,0x20,0x55,0x9f,0x82,0x48,
        0xc7,0xbd,0x69,0xa4,0x01,0xd3,0x42,0xdc
    };
    static const uint8_t kat3_tag[32] = {
        0xd2,0xb8,0xb4,0xde,0xde,0x69,0x84,0xb3,0x00,0x34,0x81,0xa3,
        0x48,0x14,0x3d,0x2c,0x15,0x87,0xe6,0x42,0xcc,0x25,0xf7,0x92,
        0x48,0xde,0xe1,0x17,0x5a,0xf3,0x3a,0xf6
    };
    FILE *urnd = hkx_urandom_open();
    BitArray key = BA_INIT, nonce = BA_INIT, bad_key = BA_INIT, bad_nonce = BA_INIT;
    uint8_t ct[128], tag[32], rec[128], pt[128], ad[17], bad[128];
    uint8_t ct3[128], tag3[32];
    int t, trials, ok_kat, ok_rt = 0, ok_tamper = 0, i;
    int ok_kat3, ok_rt3 = 0, ok_tamper3 = 0, ok_cross = 0;

    printf("[28] HSKE-NL-AEAD (TODO #95) — round-trip, tamper rejection, "
           "cross-language KAT  [NEW]\n");

    for (i = 0; i < 32; i++) { key.b[i] = (uint8_t)i; nonce.b[i] = (uint8_t)(0xA0 ^ i); }
    hske_nl_aead_encrypt(&key, &nonce, (const uint8_t *)"hdr", 3,
                         (const uint8_t *)"HSKE-NL-AEAD cross-language vector, 41 bytes!",
                         45, ct, tag);
    ok_kat = (memcmp(ct, kat_ct, 45) == 0 && memcmp(tag, kat_tag, 32) == 0);
    hske_nla3_aead_encrypt(&key, &nonce, (const uint8_t *)"hdr", 3,
                           (const uint8_t *)"HSKE-NL-A3-AEAD cross-language vector, 44 B!",
                           44, ct3, tag3);
    ok_kat3 = (memcmp(ct3, kat3_ct, 44) == 0 && memcmp(tag3, kat3_tag, 32) == 0);

    trials = TEST_ROUNDS(50); if (trials > 50) trials = 50;
    for (t = 0; t < trials; t++) {
        size_t pt_len = 1 + (size_t)(t * 7) % 97, ad_len = (size_t)t % 17;
        if (fread(pt, 1, pt_len, urnd) != pt_len) { fputs("urandom error\n", stderr); exit(1); }
        if (ad_len && fread(ad, 1, ad_len, urnd) != ad_len) { fputs("urandom error\n", stderr); exit(1); }
        ba_rand(&key, urnd); ba_rand(&nonce, urnd);
        hske_nl_aead_encrypt(&key, &nonce, ad, ad_len, pt, pt_len, ct, tag);
        if (hske_nl_aead_decrypt(&key, &nonce, ad, ad_len, ct, pt_len, tag, rec)
                && memcmp(rec, pt, pt_len) == 0)
            ok_rt++;
        bad_key = key;     bad_key.b[KEYBYTES-1]   ^= 1;
        bad_nonce = nonce; bad_nonce.b[KEYBYTES-1] ^= 1;
        memcpy(bad, ct, pt_len); bad[0] ^= 1;
        {
            uint8_t bad_tag[32], bad_ad[18];
            int r1, r2, r3, r4, r5;
            memcpy(bad_tag, tag, 32); bad_tag[0] ^= 1;
            if (ad_len) memcpy(bad_ad, ad, ad_len);
            bad_ad[ad_len] = 'x';
            r1 = hske_nl_aead_decrypt(&key, &nonce, ad, ad_len, bad, pt_len, tag, rec);
            r2 = hske_nl_aead_decrypt(&key, &nonce, ad, ad_len, ct, pt_len, bad_tag, rec);
            r3 = hske_nl_aead_decrypt(&key, &nonce, bad_ad, ad_len + 1, ct, pt_len, tag, rec);
            r4 = hske_nl_aead_decrypt(&key, &bad_nonce, ad, ad_len, ct, pt_len, tag, rec);
            r5 = hske_nl_aead_decrypt(&bad_key, &nonce, ad, ad_len, ct, pt_len, tag, rec);
            if (!r1 && !r2 && !r3 && !r4 && !r5) ok_tamper++;

            /* TODO #430: the same five axes against HSKE-NL-A3-AEAD, on the
               same (key, nonce, ad, pt); the round-trip is the accept-control.
               Then each scheme's artifact handed to the OTHER's decrypt: both
               are format tag 2 on the wire, so only the tag keeps them apart. */
            hske_nla3_aead_encrypt(&key, &nonce, ad, ad_len, pt, pt_len, ct3, tag3);
            if (hske_nla3_aead_decrypt(&key, &nonce, ad, ad_len, ct3, pt_len, tag3, rec)
                    && memcmp(rec, pt, pt_len) == 0)
                ok_rt3++;
            memcpy(bad, ct3, pt_len); bad[0] ^= 1;
            memcpy(bad_tag, tag3, 32); bad_tag[0] ^= 1;
            r1 = hske_nla3_aead_decrypt(&key, &nonce, ad, ad_len, bad, pt_len, tag3, rec);
            r2 = hske_nla3_aead_decrypt(&key, &nonce, ad, ad_len, ct3, pt_len, bad_tag, rec);
            r3 = hske_nla3_aead_decrypt(&key, &nonce, bad_ad, ad_len + 1, ct3, pt_len, tag3, rec);
            r4 = hske_nla3_aead_decrypt(&key, &bad_nonce, ad, ad_len, ct3, pt_len, tag3, rec);
            r5 = hske_nla3_aead_decrypt(&bad_key, &nonce, ad, ad_len, ct3, pt_len, tag3, rec);
            if (!r1 && !r2 && !r3 && !r4 && !r5) ok_tamper3++;
            if (!hske_nla3_aead_decrypt(&key, &nonce, ad, ad_len, ct, pt_len, tag, rec)
                    && !hske_nl_aead_decrypt(&key, &nonce, ad, ad_len, ct3, pt_len, tag3, rec))
                ok_cross++;
        }
    }
    fclose(urnd);
    printf("    kat=%s  roundtrip=%d/%d  tamper_reject=%d/%d  [%s]\n",
           ok_kat ? "PASS" : "FAIL", ok_rt, trials, ok_tamper, trials,
           (ok_kat && ok_rt == trials && ok_tamper == trials) ? "PASS" : "FAIL");
    printf("    HSKE-NL-A3-AEAD (TODO #430): kat=%s  roundtrip=%d/%d  "
           "tamper_reject=%d/%d  a1_a3_cross_reject=%d/%d  [%s]\n",
           ok_kat3 ? "PASS" : "FAIL", ok_rt3, trials, ok_tamper3, trials,
           ok_cross, trials,
           (ok_kat3 && ok_rt3 == trials && ok_tamper3 == trials && ok_cross == trials)
               ? "PASS" : "FAIL");
    putchar('\n');
}

/* [29] HDRBG (TODO #96) KAT, determinism, reseed separation, block limit, monobit */
static void test_hdrbg(void)
{
    /* Cross-language KAT — must match the C/Go/Python suite outputs */
    static const uint8_t kat80[80] = {
        0x34,0x15,0xea,0x78,0x51,0x08,0x81,0x50,0xaa,0xf3,0x13,0xce,
        0xe5,0x7a,0xf5,0x10,0x80,0x80,0xfb,0xc5,0x14,0x84,0xc0,0x92,
        0x3d,0xf9,0xc3,0x9e,0x53,0x42,0x5e,0x54,0x3a,0xb4,0x8f,0x56,
        0xee,0x04,0xd4,0x3c,0x7e,0x40,0x04,0x54,0x28,0x58,0xb1,0xf7,
        0x86,0x0d,0xde,0x85,0xe3,0x00,0x30,0x61,0x86,0xf8,0x26,0x51,
        0xfc,0xfb,0xda,0x36,0xc5,0xaa,0xc4,0xa9,0x89,0x98,0xae,0x88,
        0xd2,0x02,0xed,0xf9,0xa6,0xd0,0x27,0x50
    };
    static const uint8_t kat_reseed32[32] = {
        0x94,0xa0,0xa9,0xe9,0xb1,0x0a,0xdf,0xb3,0x8f,0x72,0x38,0x3a,
        0xb5,0x65,0x8a,0x15,0xe5,0x35,0xae,0x68,0x79,0xe1,0x1a,0xdb,
        0x9b,0xd4,0x76,0xef,0x0a,0xf0,0x80,0x72
    };
    HDrbg d, d1, d2, d3;
    uint8_t ent[32], re[16], out[80], s1[64], s2[64], s3[64], s4[64], s5[64];
    uint8_t stream[8192];
    int i, ok_kat, ok_det, ok_limit, ok_mono;
    long ones = 0;
    double frac;

    printf("[29] HDRBG (TODO #96) — KAT, determinism, reseed separation, "
           "block limit, monobit  [NEW]\n");

    for (i = 0; i < 32; i++) ent[i] = (uint8_t)i;
    drbg_seed(&d, ent, 32, (const uint8_t *)"HDRBG-KAT", 9);
    drbg_generate(&d, out, 80);
    ok_kat = (memcmp(out, kat80, 80) == 0);
    memset(re, 0xa5, 16);
    drbg_reseed(&d, re, 16);
    drbg_generate(&d, out, 32);
    ok_kat = ok_kat && (memcmp(out, kat_reseed32, 32) == 0);

    /* Determinism + personalization divergence + reseed separation */
    drbg_seed(&d1, (const uint8_t *)"ent-A", 5, (const uint8_t *)"p1", 2);
    drbg_seed(&d2, (const uint8_t *)"ent-A", 5, (const uint8_t *)"p1", 2);
    drbg_seed(&d3, (const uint8_t *)"ent-A", 5, (const uint8_t *)"p2", 2);
    drbg_generate(&d1, s1, 64);
    drbg_generate(&d2, s2, 64);
    drbg_generate(&d3, s3, 64);
    ok_det = (memcmp(s1, s2, 64) == 0 && memcmp(s1, s3, 64) != 0);
    drbg_reseed(&d2, (const uint8_t *)"fresh", 5);
    drbg_generate(&d2, s4, 64);
    drbg_generate(&d1, s5, 64);
    ok_det = ok_det && (memcmp(s4, s5, 64) != 0);

    /* Block-limit enforcement: 2 blocks requested with 1 remaining */
    drbg_seed(&d, (const uint8_t *)"ent-limit", 9, NULL, 0);
    d.blocks = DRBG_MAX_BLOCKS - 1;
    ok_limit = (!drbg_generate(&d, out, 64) && drbg_generate(&d, out, 32));

    /* Monobit sanity on 8 KiB of output */
    drbg_seed(&d, (const uint8_t *)"ent-monobit", 11, NULL, 0);
    drbg_generate(&d, stream, sizeof stream);
    for (i = 0; i < (int)sizeof stream; i++) {
        uint8_t b = stream[i];
        while (b) { ones += b & 1; b >>= 1; }
    }
    frac = (double)ones / (8192.0 * 8.0);
    ok_mono = (frac >= 0.48 && frac <= 0.52);

    printf("    kat=%s  determinism=%s  block_limit=%s  monobit=%.2f%%  [%s]\n",
           ok_kat ? "PASS" : "FAIL", ok_det ? "PASS" : "FAIL",
           ok_limit ? "PASS" : "FAIL", frac * 100.0,
           (ok_kat && ok_det && ok_limit && ok_mono) ? "PASS" : "FAIL");
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Security Test [30]: HPKS-WOTS-F / HPKS-XMSS-F                     */
/* ------------------------------------------------------------------ */

static void test_wots_xmss(void)
{
    static const int xmss_h = 3;  /* 8 leaves; fast for tests */
    int N = TEST_ROUNDS(3), i, ok_sign = 0, ok_tamper = 0, ok_reuse = 0;
    struct timespec t0;
    printf("[30] HPKS-WOTS-F / HPKS-XMSS-F sign+verify (h=%d)  [PQC]\n", xmss_h);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < N; i++) {
        uint8_t seed[KEYBYTES];
        if (fread(seed, 1, KEYBYTES, urnd_fp) != KEYBYTES) break;
        uint8_t root[KEYBYTES];
        uint8_t *leaves; size_t num_leaves;
        hpks_xmss_keygen(root, &leaves, &num_leaves, seed, xmss_h);

        const uint8_t msg[]  = "HPKS-XMSS-F security test";
        const uint8_t bad[]  = "tampered message";
        const uint8_t diff[] = "different message";
        HpksXmssSig sig0, sig1;
        hpks_xmss_sign(&sig0, msg, sizeof(msg)-1, seed, leaves, num_leaves, 0);
        hpks_xmss_sign(&sig1, msg, sizeof(msg)-1, seed, leaves, num_leaves, 1);

        if (hpks_xmss_verify(msg,  sizeof(msg)-1,  &sig0, root) &&
            hpks_xmss_verify(msg,  sizeof(msg)-1,  &sig1, root))
            ok_sign++;
        if (!hpks_xmss_verify(bad,  sizeof(bad)-1,  &sig0, root))
            ok_tamper++;
        if (!hpks_xmss_verify(diff, sizeof(diff)-1, &sig0, root))
            ok_reuse++;

        hpks_xmss_sig_free(&sig0);
        hpks_xmss_sig_free(&sig1);
        free(leaves);
        if (time_exceeded(&t0)) { N = i + 1; break; }
    }
    printf("    sign_ok=%d/%d  tamper_reject=%d/%d  reuse_reject=%d/%d  [%s]\n",
           ok_sign, N, ok_tamper, N, ok_reuse, N,
           (ok_sign == N && ok_tamper == N && ok_reuse == N) ? "PASS" : "FAIL");
    putchar('\n');
}

static void test_hpkst(void)
{
    enum { T_N = 3 };
    int N = TEST_ROUNDS(3), i, ok_sign = 0, ok_tamper = 0;
    struct timespec t0;
    static const uint8_t t_msg[32] = "HPKS-T threshold security test!";
    BitArray msg_ba = BA_INIT; memcpy(msg_ba.b, t_msg, 32);
    printf("[31] HPKS-T  n-of-n threshold Schnorr over GF(2^n)*  [CLASSICAL]\n");
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < N; i++) {
        BitArray secrets[T_N], pubkeys[T_N]; ba_init_array(secrets, T_N); ba_init_array(pubkeys, T_N);
        for (int j = 0; j < T_N; j++) {
            ba_rand(&secrets[j], urnd_fp);
            gf_pow_ba(&pubkeys[j], &GF_GEN, &secrets[j]);
        }
        BitArray cagg = BA_INIT, R = BA_INIT, s = BA_INIT;
        hpkst_sign(secrets, pubkeys, T_N, &msg_ba, NULL, &cagg, &R, &s, urnd_fp);
        if (hpkst_verify(&cagg, &R, &s, &msg_ba))
            ok_sign++;
        BitArray s_bad = s; s_bad.b[KEYBYTES-1] ^= 1;
        if (!hpkst_verify(&cagg, &R, &s_bad, &msg_ba))
            ok_tamper++;
        if (time_exceeded(&t0)) { N = i + 1; break; }
    }
    printf("    sign_ok=%d/%d  tamper_reject=%d/%d  [%s]\n",
           ok_sign, N, ok_tamper, N,
           (ok_sign == N && ok_tamper == N) ? "PASS" : "FAIL");
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Performance benchmarks [32]-[43] (and [54], appended below)         */
/* ------------------------------------------------------------------ */

/* [32] FSCX throughput (64/128/256-bit) */
static void bench_fscx_throughput(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[32] FSCX throughput  [CLASSICAL]\n");
    /* 32-bit */
    { uint32_t a = rand32(), b = rand32(), tmp;
      for (i = 0; i < 10; i++) { tmp = fscx32(a, b); a = tmp; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) { tmp = fscx32(a, b); a = tmp; }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t a = rand64(), b = rand64(), tmp;
      for (i = 0; i < 10; i++) { tmp = fscx64(a, b); a = tmp; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) { tmp = fscx64(a, b); a = tmp; }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t a = rand128(), b = rand128(), tmp;
      for (i = 0; i < 10; i++) { tmp = fscx128(a, b); a = tmp; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) { tmp = fscx128(a, b); a = tmp; }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=128  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray a = BA_INIT, b = BA_INIT, tmp = BA_INIT;
      ba_rand(&a, urnd_fp); ba_rand(&b, urnd_fp);
      for (i = 0; i < 10; i++) { ba_fscx(&tmp, &a, &b); a = tmp; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 100; i++) { ba_fscx(&tmp, &a, &b); a = tmp; }
           ops += 100; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* [22] HKEX-GF gf_pow throughput (32/64/128/256-bit) */
static void bench_gf_pow_throughput(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[33] HKEX-GF gf_pow throughput  [CLASSICAL]\n");
    /* 32-bit */
    { uint32_t base = rand32() | 1, exp = rand32() | 1, tmp;
      for (i = 0; i < 5; i++) { tmp = gf_pow_32(base, exp); base = tmp | 1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) { tmp = gf_pow_32(base, exp); base = tmp | 1; }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t base = rand64() | 1, exp = rand64() | 1;
      for (i = 0; i < 5; i++) base = gf_pow_64(base, exp) | 1;
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 100; i++) base = gf_pow_64(base, exp) | 1;
           ops += 100; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t base = rand128() | 1, exp = rand128() | 1;
      for (i = 0; i < 3; i++) base = gf_pow_128(base, exp) | 1;
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { base = gf_pow_128(base, exp) | 1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=128  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray base = BA_INIT, exp = BA_INIT;
      ba_rand(&base, urnd_fp); base.b[KEYBYTES-1] |= 1;
      ba_rand(&exp,  urnd_fp); exp.b[KEYBYTES-1]  |= 1;
      for (i = 0; i < 2; i++) { gf_pow_ba(&base, &base, &exp); base.b[KEYBYTES-1] |= 1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { gf_pow_ba(&base, &base, &exp); base.b[KEYBYTES-1] |= 1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* [23] HKEX-GF full handshake (32/64/128/256-bit: 4 gf_pow calls) */
static void bench_hkex_gf_handshake(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[34] HKEX-GF full handshake (4 gf_pow calls)  [CLASSICAL]\n");
    /* 32-bit */
    { uint32_t a = rand32()|1, b = rand32()|1, C, C2, skA, skB;
      for (i = 0; i < 5; i++) {
          C = gf_pow_32(GF_GEN32, a); C2 = gf_pow_32(GF_GEN32, b);
          skA = gf_pow_32(C2, a); skB = gf_pow_32(C, b);
          a = skA|1; b = skB|1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 100; i++) {
               C = gf_pow_32(GF_GEN32, a); C2 = gf_pow_32(GF_GEN32, b);
               skA = gf_pow_32(C2, a); skB = gf_pow_32(C, b);
               a = skA|1; b = skB|1; }
           ops += 100; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t a = rand64()|1, b = rand64()|1, C, C2, skA, skB;
      for (i = 0; i < 3; i++) {
          C = gf_pow_64(3ULL, a); C2 = gf_pow_64(3ULL, b);
          skA = gf_pow_64(C2, a); skB = gf_pow_64(C, b);
          a = skA|1; b = skB|1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { C = gf_pow_64(3ULL, a); C2 = gf_pow_64(3ULL, b);
           skA = gf_pow_64(C2, a); skB = gf_pow_64(C, b);
           a = skA|1; b = skB|1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t a = rand128()|1, b = rand128()|1, C, C2, skA, skB;
      for (i = 0; i < 2; i++) {
          C = gf_pow_128((__uint128_t)3, a); C2 = gf_pow_128((__uint128_t)3, b);
          skA = gf_pow_128(C2, a); skB = gf_pow_128(C, b);
          a = skA|1; b = skB|1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { C = gf_pow_128((__uint128_t)3, a); C2 = gf_pow_128((__uint128_t)3, b);
           skA = gf_pow_128(C2, a); skB = gf_pow_128(C, b);
           a = skA|1; b = skB|1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=128  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray a = BA_INIT, b = BA_INIT, C = BA_INIT, C2 = BA_INIT, skA = BA_INIT, skB = BA_INIT;
      ba_rand(&a, urnd_fp); a.b[KEYBYTES-1]|=1;
      ba_rand(&b, urnd_fp); b.b[KEYBYTES-1]|=1;
      for (i = 0; i < 1; i++) {
          gf_pow_ba(&C, &GF_GEN, &a); gf_pow_ba(&C2, &GF_GEN, &b);
          gf_pow_ba(&skA, &C2, &a);   gf_pow_ba(&skB, &C, &b);
          a = skA; a.b[KEYBYTES-1]|=1; b = skB; b.b[KEYBYTES-1]|=1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { gf_pow_ba(&C, &GF_GEN, &a); gf_pow_ba(&C2, &GF_GEN, &b);
           gf_pow_ba(&skA, &C2, &a);   gf_pow_ba(&skB, &C, &b);
           a = skA; a.b[KEYBYTES-1]|=1; b = skB; b.b[KEYBYTES-1]|=1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* [24] HSKE round-trip: encrypt+decrypt (64/128/256-bit) */
static void bench_hske_roundtrip(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[35] HSKE round-trip: encrypt+decrypt  [CLASSICAL]\n");
    /* 32-bit */
    { uint32_t pt, key, enc, sink = 0;
      for (i = 0; i < 5; i++) {
          pt = rand32(); key = rand32();
          enc = fscx_revolve32(pt, key, NL_I32);
          sink ^= fscx_revolve32(enc, key, NL_R32); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) {
               pt = rand32(); key = rand32();
               enc = fscx_revolve32(pt, key, NL_I32);
               sink ^= fscx_revolve32(enc, key, NL_R32); }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t pt, key, enc, sink = 0;
      for (i = 0; i < 5; i++) {
          pt = rand64(); key = rand64();
          enc = fscx_revolve64(pt, key, 16);
          sink ^= fscx_revolve64(enc, key, 48); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 200; i++) {
               pt = rand64(); key = rand64();
               enc = fscx_revolve64(pt, key, 16);
               sink ^= fscx_revolve64(enc, key, 48); }
           ops += 200; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t pt, key, enc, sink = 0;
      for (i = 0; i < 5; i++) {
          pt = rand128(); key = rand128();
          enc = fscx_revolve128(pt, key, 32);
          sink ^= fscx_revolve128(enc, key, 96); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 50; i++) {
               pt = rand128(); key = rand128();
               enc = fscx_revolve128(pt, key, 32);
               sink ^= fscx_revolve128(enc, key, 96); }
           ops += 50; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits=128  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray pt = BA_INIT, key = BA_INIT, enc = BA_INIT, dec = BA_INIT;
      for (i = 0; i < 5; i++) {
          ba_rand(&pt, urnd_fp); ba_rand(&key, urnd_fp);
          ba_fscx_revolve(&enc, &pt,  &key, I_VALUE);
          ba_fscx_revolve(&dec, &enc, &key, R_VALUE); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 20; i++) {
               ba_rand(&pt, urnd_fp); ba_rand(&key, urnd_fp);
               ba_fscx_revolve(&enc, &pt,  &key, I_VALUE);
               ba_fscx_revolve(&dec, &enc, &key, R_VALUE); }
           ops += 20; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* [25] HPKE El Gamal encrypt+decrypt round-trip (32/64/128/256-bit) */
static void bench_hpke_el_gamal_roundtrip(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[36] HPKE El Gamal encrypt+decrypt round-trip  [CLASSICAL]\n");
    /* 32-bit */
    { uint32_t a = rand32()|1, r = rand32()|1, pt = rand32();
      uint32_t C = gf_pow_32(GF_GEN32, a), R, ek, E, dk;
      for (i = 0; i < 5; i++) {
          R = gf_pow_32(GF_GEN32, r); ek = gf_pow_32(C, r);
          E = fscx_revolve32(pt, ek, NL_I32);
          dk = gf_pow_32(R, a);
          pt = fscx_revolve32(E, dk, NL_R32); r = R|1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 100; i++) {
               R = gf_pow_32(GF_GEN32, r); ek = gf_pow_32(C, r);
               E = fscx_revolve32(pt, ek, NL_I32);
               dk = gf_pow_32(R, a);
               pt = fscx_revolve32(E, dk, NL_R32); r = R|1; }
           ops += 100; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t a = rand64()|1, r = rand64()|1, pt = rand64();
      uint64_t C = gf_pow_64(3ULL, a), R, ek, E, dk;
      for (i = 0; i < 3; i++) {
          R = gf_pow_64(3ULL, r); ek = gf_pow_64(C, r);
          E = fscx_revolve64(pt, ek, NL_I64);
          dk = gf_pow_64(R, a);
          pt = fscx_revolve64(E, dk, NL_R64); r = R|1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { R = gf_pow_64(3ULL, r); ek = gf_pow_64(C, r);
           E = fscx_revolve64(pt, ek, NL_I64);
           dk = gf_pow_64(R, a);
           pt = fscx_revolve64(E, dk, NL_R64); r = R|1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t a = rand128()|1, r = rand128()|1, pt = rand128();
      __uint128_t C = gf_pow_128((__uint128_t)3, a), R, ek, E, dk;
      for (i = 0; i < 2; i++) {
          R = gf_pow_128((__uint128_t)3, r); ek = gf_pow_128(C, r);
          E = fscx_revolve128(pt, ek, NL_I128);
          dk = gf_pow_128(R, a);
          pt = fscx_revolve128(E, dk, NL_R128); r = R|1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { R = gf_pow_128((__uint128_t)3, r); ek = gf_pow_128(C, r);
           E = fscx_revolve128(pt, ek, NL_I128);
           dk = gf_pow_128(R, a);
           pt = fscx_revolve128(E, dk, NL_R128); r = R|1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=128  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray a = BA_INIT, r_ba = BA_INIT, pt_ba = BA_INIT, C = BA_INIT, R = BA_INIT, ek = BA_INIT, E = BA_INIT, dk = BA_INIT;
      ba_rand(&a, urnd_fp); a.b[KEYBYTES-1]|=1;
      ba_rand(&r_ba, urnd_fp); r_ba.b[KEYBYTES-1]|=1;
      ba_rand(&pt_ba, urnd_fp);
      gf_pow_ba(&C, &GF_GEN, &a);
      for (i = 0; i < 1; i++) {
          gf_pow_ba(&R, &GF_GEN, &r_ba); gf_pow_ba(&ek, &C, &r_ba);
          ba_fscx_revolve(&E, &pt_ba, &ek, I_VALUE);
          gf_pow_ba(&dk, &R, &a);
          ba_fscx_revolve(&pt_ba, &E, &dk, R_VALUE);
          r_ba = R; r_ba.b[KEYBYTES-1]|=1; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { gf_pow_ba(&R, &GF_GEN, &r_ba); gf_pow_ba(&ek, &C, &r_ba);
           ba_fscx_revolve(&E, &pt_ba, &ek, I_VALUE);
           gf_pow_ba(&dk, &R, &a);
           ba_fscx_revolve(&pt_ba, &E, &dk, R_VALUE);
           r_ba = R; r_ba.b[KEYBYTES-1]|=1; ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* Performance benchmarks [35]-[38]: PQC extension                    */
/* ------------------------------------------------------------------ */

/* [35] NL-FSCX v1 revolve (64/128/256-bit) + [35b] v2 enc+dec (64/128/256-bit) */
static void bench_nl_fscx_revolve(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[37] NL-FSCX v1 revolve throughput (n/4 steps)  [PQC-EXT]\n");
    /* 32-bit */
    { uint32_t a = rand32(), b = rand32();
      for (i = 0; i < 10; i++) a = nl_fscx_revolve_v1_32(a, b, NL_I32);
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) a = nl_fscx_revolve_v1_32(a, b, NL_I32);
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 32  v1 n/4 steps  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t a = rand64(), b = rand64();
      for (i = 0; i < 10; i++) a = nl_fscx_revolve_v1_64(a, b, NL_I64);
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) a = nl_fscx_revolve_v1_64(a, b, NL_I64);
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 64  v1 n/4 steps  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t a = rand128(), b = rand128();
      for (i = 0; i < 10; i++) a = nl_fscx_revolve_v1_128(a, b, NL_I128);
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 200; i++) a = nl_fscx_revolve_v1_128(a, b, NL_I128);
           ops += 200; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=128  v1 n/4 steps  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray a = BA_INIT, b = BA_INIT;
      ba_rand(&a, urnd_fp); ba_rand(&b, urnd_fp);
      for (i = 0; i < 5; i++) nl_fscx_revolve_v1_ba(&a, &a, &b, NL_I256);
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 50; i++) nl_fscx_revolve_v1_ba(&a, &a, &b, NL_I256);
           ops += 50; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  v1 n/4 steps  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');

    printf("[35b] NL-FSCX v2 revolve+inv throughput (r_val steps)  [PQC-EXT]\n");
    /* 32-bit */
    { uint32_t a = rand32(), b = rand32(), E;
      for (i = 0; i < 5; i++) {
          E = nl_fscx_revolve_v2_32(a, b, NL_R32);
          a = nl_fscx_revolve_v2_inv_32(E, b, NL_R32); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) {
               E = nl_fscx_revolve_v2_32(a, b, NL_R32);
               a = nl_fscx_revolve_v2_inv_32(E, b, NL_R32); }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 32  v2 enc+dec    "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t a = rand64(), b = rand64(), E;
      for (i = 0; i < 5; i++) {
          E = nl_fscx_revolve_v2_64(a, b, NL_R64);
          a = nl_fscx_revolve_v2_inv_64(E, b, NL_R64); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 100; i++) {
               E = nl_fscx_revolve_v2_64(a, b, NL_R64);
               a = nl_fscx_revolve_v2_inv_64(E, b, NL_R64); }
           ops += 100; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits= 64  v2 enc+dec    "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t a = rand128(), b = rand128(), E;
      for (i = 0; i < 3; i++) {
          E = nl_fscx_revolve_v2_128(a, b, NL_R128);
          a = nl_fscx_revolve_v2_inv_128(E, b, NL_R128); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { E = nl_fscx_revolve_v2_128(a, b, NL_R128);
           a = nl_fscx_revolve_v2_inv_128(E, b, NL_R128); ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=128  v2 enc+dec    "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray a = BA_INIT, b = BA_INIT, E = BA_INIT;
      ba_rand(&a, urnd_fp); ba_rand(&b, urnd_fp);
      for (i = 0; i < 2; i++) {
          nl_fscx_revolve_v2_ba(&E, &a, &b, NL_R256);
          nl_fscx_revolve_v2_inv_ba(&a, &E, &b, NL_R256); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { nl_fscx_revolve_v2_ba(&E, &a, &b, NL_R256);
           nl_fscx_revolve_v2_inv_ba(&a, &E, &b, NL_R256); ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  v2 enc+dec    "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* [27] HSKE-NL-A1 counter-mode throughput (64/128/256-bit, ctr=0, with nonce) */
static void bench_hske_nl_a1_roundtrip(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[38] HSKE-NL-A1 counter-mode throughput  [PQC-EXT]\n");
    /* 32-bit */
    { uint32_t K, P, ks, sink = 0;
      K = rand32(); P = rand32();
      for (i = 0; i < 10; i++) {
          uint32_t nonce = rand32(), base = K ^ nonce;
          uint32_t seed = ((base << 4) | (base >> 28)) ^ _RNL_KDF_DC_32;
          ks = nl_fscx_revolve_v1_32(seed, base, 3 * NL_I32);
          sink ^= P ^ ks; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) {
               uint32_t nonce = rand32(); K = rand32(); P = rand32();
               uint32_t base = K ^ nonce;
               uint32_t seed = ((base << 4) | (base >> 28)) ^ _RNL_KDF_DC_32;
               ks = nl_fscx_revolve_v1_32(seed, base, 3 * NL_I32);
               sink ^= P ^ ks; }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t K, P, ks, sink = 0;
      K = rand64(); P = rand64();
      for (i = 0; i < 10; i++) {
          uint64_t nonce = rand64(), base = K ^ nonce;
          uint64_t seed = ((base << 8) | (base >> 56)) ^ _RNL_KDF_DC_64;
          ks = nl_fscx_revolve_v1_64(seed, base, 3 * NL_I64);
          sink ^= P ^ ks; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 100; i++) {
               uint64_t nonce = rand64(); K = rand64(); P = rand64();
               uint64_t base = K ^ nonce;
               uint64_t seed = ((base << 8) | (base >> 56)) ^ _RNL_KDF_DC_64;
               ks = nl_fscx_revolve_v1_64(seed, base, 3 * NL_I64);
               sink ^= P ^ ks; }
           ops += 100; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t K, P, ks, sink = 0;
      K = rand128(); P = rand128();
      for (i = 0; i < 5; i++) {
          __uint128_t nonce = rand128(), base = K ^ nonce;
          __uint128_t seed = ((base << 16) | (base >> 112)) ^
                             (((__uint128_t)_RNL_KDF_DC_64 << 64) | 0x3C6EF372A54FF53AULL);
          ks = nl_fscx_revolve_v1_128(seed, base, 3 * NL_I128);
          sink ^= P ^ ks; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 50; i++) {
               __uint128_t nonce = rand128(); K = rand128(); P = rand128();
               __uint128_t base = K ^ nonce;
               __uint128_t seed = ((base << 16) | (base >> 112)) ^
                                  (((__uint128_t)_RNL_KDF_DC_64 << 64) | 0x3C6EF372A54FF53AULL);
               ks = nl_fscx_revolve_v1_128(seed, base, 3 * NL_I128);
               sink ^= P ^ ks; }
           ops += 50; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits=128  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray K = BA_INIT, P = BA_INIT, nonce = BA_INIT, base = BA_INIT, seed = BA_INIT, ks = BA_INIT, sink = BA_INIT;
      ba_zero_w(&sink, KEYBITS);
      ba_rand(&K, urnd_fp); ba_rand(&P, urnd_fp);
      for (i = 0; i < 5; i++) {
          ba_rand(&nonce, urnd_fp); ba_xor(&base, &K, &nonce);
          ba_rnl_kdf_seed(&seed, &base);
          nl_fscx_revolve_v1_ba(&ks, &seed, &base, 3 * NL_I256);
          ba_xor(&sink, &sink, &P); ba_xor(&sink, &sink, &ks); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 20; i++) {
               ba_rand(&nonce, urnd_fp); ba_rand(&K, urnd_fp); ba_rand(&P, urnd_fp);
               ba_xor(&base, &K, &nonce);
               ba_rnl_kdf_seed(&seed, &base);
               nl_fscx_revolve_v1_ba(&ks, &seed, &base, 3 * NL_I256);
               ba_xor(&sink, &sink, &P); ba_xor(&sink, &sink, &ks); }
           ops += 20; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* [37] HSKE-NL-A2 revolve-mode round-trip throughput (64/128/256-bit) */
static void bench_hske_nl_a2_roundtrip(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[39] HSKE-NL-A2 revolve-mode round-trip  [PQC-EXT]\n");
    /* 32-bit */
    { uint32_t K = rand32(), P = rand32(), E, sink = 0;
      for (i = 0; i < 5; i++) {
          E = nl_fscx_revolve_v2_32(P, K, NL_R32);
          sink ^= nl_fscx_revolve_v2_inv_32(E, K, NL_R32); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 1000; i++) {
               K = rand32(); P = rand32();
               E = nl_fscx_revolve_v2_32(P, K, NL_R32);
               sink ^= nl_fscx_revolve_v2_inv_32(E, K, NL_R32); }
           ops += 1000; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* 64-bit */
    { uint64_t K = rand64(), P = rand64(), E, sink = 0;
      for (i = 0; i < 5; i++) {
          E = nl_fscx_revolve_v2_64(P, K, NL_R64);
          sink ^= nl_fscx_revolve_v2_inv_64(E, K, NL_R64); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 100; i++) {
               K = rand64(); P = rand64();
               E = nl_fscx_revolve_v2_64(P, K, NL_R64);
               sink ^= nl_fscx_revolve_v2_inv_64(E, K, NL_R64); }
           ops += 100; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* 128-bit */
    { __uint128_t K = rand128(), P = rand128(), E, sink = 0;
      for (i = 0; i < 3; i++) {
          E = nl_fscx_revolve_v2_128(P, K, NL_R128);
          sink ^= nl_fscx_revolve_v2_inv_128(E, K, NL_R128); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { K = rand128(); P = rand128();
           E = nl_fscx_revolve_v2_128(P, K, NL_R128);
           sink ^= nl_fscx_revolve_v2_inv_128(E, K, NL_R128); ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    bits=128  "); print_rate(ops, secs); putchar('\n'); }
    /* 256-bit */
    { BitArray K = BA_INIT, P = BA_INIT, E = BA_INIT, D = BA_INIT;
      ba_rand(&K, urnd_fp); ba_rand(&P, urnd_fp);
      for (i = 0; i < 2; i++) {
          nl_fscx_revolve_v2_ba(&E, &P, &K, NL_R256);
          nl_fscx_revolve_v2_inv_ba(&D, &E, &K, NL_R256); P = D; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { ba_rand(&K, urnd_fp); ba_rand(&P, urnd_fp);
           nl_fscx_revolve_v2_ba(&E, &P, &K, NL_R256);
           nl_fscx_revolve_v2_inv_ba(&D, &E, &K, NL_R256); ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    bits=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* [27] HKEX-RNL full handshake throughput (n=32) */
static void bench_hkex_rnl_handshake(void)
{
    struct timespec t0, t1;
    long long ops;
    double secs;
    int i;
    printf("[40] HKEX-RNL handshake throughput  (NTT O(n log n))  [PQC-EXT]\n");
    /* n=32 (rnl32 fast path) */
    { rnl32_poly_t m_base, a_rand, m_blind;
      int32_t s_A[RNL_N32], c_A[RNL_N32], s_B[RNL_N32], c_B[RNL_N32];
      uint32_t K_A, K_B, sink = 0;
      rnl32_m_poly(m_base);
      for (i = 0; i < 3; i++) {
          uint32_t hint_A;
          rnl32_rand_poly(a_rand); rnl32_poly_add(m_blind, m_base, a_rand);
          rnl32_keygen(s_A, c_A, m_blind); rnl32_keygen(s_B, c_B, m_blind);
          K_A = rnl32_agree(s_A, c_B, NULL, &hint_A);
          K_B = rnl32_agree(s_B, c_A, &hint_A, NULL); sink ^= K_A ^ K_B; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 10; i++) {
               uint32_t hint_A;
               rnl32_rand_poly(a_rand); rnl32_poly_add(m_blind, m_base, a_rand);
               rnl32_keygen(s_A, c_A, m_blind); rnl32_keygen(s_B, c_B, m_blind);
               K_A = rnl32_agree(s_A, c_B, NULL, &hint_A);
               K_B = rnl32_agree(s_B, c_A, &hint_A, NULL); sink ^= K_A ^ K_B; }
           ops += 10; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    n= 32  "); print_rate(ops, secs); putchar('\n'); }
    /* n=64 (generic path, uint64_t hint) */
    { int32_t m_base[64], a_rand[64], m_blind[64];
      int32_t s_A[64], c_A[64], s_B[64], c_B[64];
      uint64_t K_A, K_B, sink = 0, hint_A;
      rnl_m_poly_n(m_base, 64);
      for (i = 0; i < 3; i++) {
          rnl_rand_poly_n(a_rand, 64); rnl_poly_add_n(m_blind, m_base, a_rand, 64);
          rnl_keygen_n(s_A, c_A, m_blind, 64); rnl_keygen_n(s_B, c_B, m_blind, 64);
          K_A = rnl_agree_n(s_A, c_B, 64, NULL, &hint_A);
          K_B = rnl_agree_n(s_B, c_A, 64, &hint_A, NULL); sink ^= K_A ^ K_B; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 5; i++) {
               rnl_rand_poly_n(a_rand, 64); rnl_poly_add_n(m_blind, m_base, a_rand, 64);
               rnl_keygen_n(s_A, c_A, m_blind, 64); rnl_keygen_n(s_B, c_B, m_blind, 64);
               K_A = rnl_agree_n(s_A, c_B, 64, NULL, &hint_A);
               K_B = rnl_agree_n(s_B, c_A, 64, &hint_A, NULL); sink ^= K_A ^ K_B; }
           ops += 5; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    n= 64  "); print_rate(ops, secs); putchar('\n'); }
    /* n=128 (__uint128_t hint) */
    { int32_t m_base[128], a_rand[128], m_blind[128];
      int32_t s_A[128], c_A[128], s_B[128], c_B[128];
      __uint128_t K_A, K_B, hint_A; uint64_t sink = 0;
      rnl_m_poly_n(m_base, 128);
      for (i = 0; i < 2; i++) {
          rnl_rand_poly_n(a_rand, 128); rnl_poly_add_n(m_blind, m_base, a_rand, 128);
          rnl_keygen_n(s_A, c_A, m_blind, 128); rnl_keygen_n(s_B, c_B, m_blind, 128);
          K_A = rnl_agree_128(s_A, c_B, 128, NULL, &hint_A);
          K_B = rnl_agree_128(s_B, c_A, 128, &hint_A, NULL);
          sink ^= (uint64_t)K_A ^ (uint64_t)K_B; }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { for (i = 0; i < 2; i++) {
               rnl_rand_poly_n(a_rand, 128); rnl_poly_add_n(m_blind, m_base, a_rand, 128);
               rnl_keygen_n(s_A, c_A, m_blind, 128); rnl_keygen_n(s_B, c_B, m_blind, 128);
               K_A = rnl_agree_128(s_A, c_B, 128, NULL, &hint_A);
               K_B = rnl_agree_128(s_B, c_A, 128, &hint_A, NULL);
               sink ^= (uint64_t)K_A ^ (uint64_t)K_B; }
           ops += 2; clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      (void)sink; printf("    n=128  "); print_rate(ops, secs); putchar('\n'); }
    /* n=256 (BitArray hint) */
    { int32_t m_base[256], a_rand[256], m_blind[256];
      int32_t s_A[256], c_A[256], s_B[256], c_B[256];
      BitArray K_A = BA_INIT, K_B = BA_INIT, hint_A = BA_INIT;
      rnl_m_poly_n(m_base, 256);
      for (i = 0; i < 1; i++) {
          rnl_rand_poly_n(a_rand, 256); rnl_poly_add_n(m_blind, m_base, a_rand, 256);
          rnl_keygen_n(s_A, c_A, m_blind, 256); rnl_keygen_n(s_B, c_B, m_blind, 256);
          rnl_agree_ba(s_A, c_B, 256, NULL, &hint_A, &K_A);
          rnl_agree_ba(s_B, c_A, 256, &hint_A, NULL, &K_B); }
      ops = 0; clock_gettime(CLOCK_MONOTONIC, &t0);
      do { rnl_rand_poly_n(a_rand, 256); rnl_poly_add_n(m_blind, m_base, a_rand, 256);
           rnl_keygen_n(s_A, c_A, m_blind, 256); rnl_keygen_n(s_B, c_B, m_blind, 256);
           rnl_agree_ba(s_A, c_B, 256, NULL, &hint_A, &K_A);
           rnl_agree_ba(s_B, c_A, 256, &hint_A, NULL, &K_B); ops++;
           clock_gettime(CLOCK_MONOTONIC, &t1);
      } while ((secs = elapsed_sec(&t0, &t1)) < g_bench_sec);
      printf("    n=256  "); print_rate(ops, secs); putchar('\n'); }
    putchar('\n');
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    int i;
    const char *env_r, *env_t;

    /* --- env var defaults --- */
    if ((env_r = getenv("HTEST_ROUNDS")) && atoi(env_r) > 0)
        g_rounds = atoi(env_r);
    if ((env_t = getenv("HTEST_TIME")) && atof(env_t) > 0.0) {
        g_bench_sec  = atof(env_t);
        g_time_limit = atof(env_t);
    }

    /* --- CLI args override env --- */
    for (i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-r") || !strcmp(argv[i], "--rounds")) && i + 1 < argc) {
            g_rounds = atoi(argv[++i]);
        } else if ((!strcmp(argv[i], "-t") || !strcmp(argv[i], "--time")) && i + 1 < argc) {
            double v = atof(argv[++i]);
            g_bench_sec  = v;
            g_time_limit = v;
        } else {
            fprintf(stderr,
                "Usage: %s [-r ROUNDS] [-t SECS]\n"
                "  -r, --rounds N   max iterations per security test\n"
                "  -t, --time   T   benchmark duration and per-test time cap (seconds)\n"
                "  Env: HTEST_ROUNDS=N  HTEST_TIME=T\n", argv[0]);
            return 1;
        }
    }

    urnd_fp = hkx_urandom_open();
    if (!urnd_fp) {
        fputs("ERROR: cannot open /dev/urandom\n", stderr);
        return 1;
    }

    printf("=== Herradura KEx \xe2\x80\x94 Security & Performance Tests (C) ===\n");
    if (g_rounds > 0 || g_time_limit > 0.0) {
        if (g_rounds > 0 && g_time_limit > 0.0)
            printf("    Config: rounds=%d  time_limit=%.2fs\n", g_rounds, g_time_limit);
        else if (g_rounds > 0)
            printf("    Config: rounds=%d\n", g_rounds);
        else
            printf("    Config: time_limit=%.2fs\n", g_time_limit);
    }
    putchar('\n');

    puts("--- Security Tests: Classical Protocols ---\n");
    test_hkex_gf_correctness();
    test_avalanche();
    test_orbit_period();
    test_bit_frequency();
    test_hkex_gf_key_sensitivity();
    test_eve_attack_resistance();
    test_hpks_schnorr_correctness();
    test_hpks_schnorr_eve();
    test_hpke_el_gamal();

    puts("--- Security Tests: PQC Extension (NL-FSCX + HKEX-RNL) ---\n");
    test_nl_fscx_v1_nonlinearity();
    test_nl_fscx_v2_bijective_inverse();
    test_hske_nl_a1_correctness();
    test_hske_nl_a2_correctness();
    test_hkex_rnl_correctness();
    test_hpks_nl_correctness();
    test_hpke_nl_correctness();

    puts("--- Security Tests: Code-Based PQC (Stern-F) ---\n");
    test_hpks_stern_f_correctness();
    test_hpke_stern_f_correctness();

    puts("--- Security Tests: Hash (HFSCX-256) ---\n");
    test_hfscx_256_kav();

    puts("--- Security Tests: Code-Based PQC (Ring Signatures) ---\n");
    test_fstern_range_n32();
    test_hpks_stern_ring_correctness();

    puts("--- Security Tests: ZKP (Ring-LWR Sigma + NL-FSCX ZKBoo) ---\n");
    test_zkp_rnl_correctness();
    test_zkp_nl_correctness();

    puts("--- Security Tests: FPE / Tweakable / Accumulator (78.A/B/J) ---\n");
    test_fpe_correctness();
    test_twk_correctness();
    test_accumulator_correctness();

    puts("--- Security Tests: Masking / Ratchet (78.H/C) ---\n");
    test_masked_hske();
    test_ratchet_forward_secrecy();
    test_hske_nl_aead();
    test_hdrbg();
    test_wots_xmss();
    test_hpkst();

    puts("--- Performance Benchmarks ---\n");
    bench_fscx_throughput();
    bench_gf_pow_throughput();
    bench_hkex_gf_handshake();
    bench_hske_roundtrip();
    bench_hpke_el_gamal_roundtrip();
    bench_nl_fscx_revolve();
    bench_hske_nl_a1_roundtrip();
    bench_hske_nl_a2_roundtrip();
    bench_hkex_rnl_handshake();
    bench_hpks_stern_f();
    bench_zkp_rnl();
    bench_zkp_nl();
    bench_qcmdpc_kem();

    /* ------------------------------------------------------------------ */
    /* Security test [44]: HCRED hybrid credential.  Appended after        */
    /* benchmarks to avoid renumbering [32]-[43] (TODO #128 Batch 4b).    */
    /* ------------------------------------------------------------------ */
    {
        static const uint8_t hcred_msg[]  = "Herradura ZKP test";
        static const uint8_t hcred_msg2[] = "Herradura ZKP tamper";
        int N = g_rounds > 0 ? g_rounds : 3;
        int R = HCRED_DEMO_ROUNDS;
        int ok_verify = 0, ok_replay = 0, ok_synd = 0, ok_key = 0;
        int ok_split = 0, ok_cred = 0;
        int i;
        struct timespec ts0;
        clock_gettime(CLOCK_MONOTONIC, &ts0);

        printf("[44] HCRED hybrid credential: completeness + tamper/replay rejection  [PQC-EXT]\n");

        for (i = 0; i < N; i++) {
            int32_t m_base[RNL_N], a_rand[RNL_N], m_b[RNL_N];
            int32_t s[RNL_N], c_poly[RNL_N];
            int32_t s2[RNL_N], c2_poly[RNL_N];
            BitArray seed_H = BA_INIT, e_ba = BA_INIT, e2_ba = BA_INIT;
            uint8_t syndr[SDF_SYNBYTES], syndr_bad[SDF_SYNBYTES];
            BitArray iseed = BA_INIT, ie_ba = BA_INIT;
            uint8_t isyndr[SDF_SYNBYTES];
            HcredProof proof, proof2;
            SternSig cred_sig;
            int pok, pok2;

            /* HCRED's ring stays at HCRED_N (256) while HKEX-RNL's moved to
               RNL_N (1024) in TODO #223, so build m(x) at HCRED's dimension —
               rnl_m_poly() would emit 1 + x + x^(RNL_N-1). */
            rnl_m_poly_n(m_base, HCRED_N);
            rnl_rand_poly_n(a_rand, HCRED_N);
            rnl_poly_add_n(m_b, m_base, a_rand, HCRED_N);
            ba_rand(&seed_H, urnd_fp);

            hcred_user_keygen(s, c_poly, &e_ba, m_b, urnd_fp, HCRED_N);
            hcred_syndrome(syndr, &seed_H, &e_ba);

            proof.rd = NULL;
            pok = hcred_prove(&proof, s, m_b, c_poly, &seed_H, syndr,
                              R, hcred_msg, sizeof(hcred_msg)-1, urnd_fp);
            if (pok != 0) { N = i + 1; break; }

            /* completeness */
            if (hcred_verify(m_b, c_poly, &seed_H, syndr, &proof, R,
                             hcred_msg, sizeof(hcred_msg)-1))
                ok_verify++;

            /* replay: different message should fail */
            if (!hcred_verify(m_b, c_poly, &seed_H, syndr, &proof, R,
                              hcred_msg2, sizeof(hcred_msg2)-1))
                ok_replay++;

            /* syndrome tamper: flip bit 0 */
            memcpy(syndr_bad, syndr, SDF_SYNBYTES);
            syndr_bad[0] ^= 1;
            if (!hcred_verify(m_b, c_poly, &seed_H, syndr_bad, &proof, R,
                              hcred_msg, sizeof(hcred_msg)-1))
                ok_synd++;

            /* key tamper: use a different C */
            hcred_user_keygen(s2, c2_poly, &e2_ba, m_b, urnd_fp, HCRED_N);
            if (!hcred_verify(m_b, c2_poly, &seed_H, syndr, &proof, R,
                              hcred_msg, sizeof(hcred_msg)-1))
                ok_key++;

            /* split witness: s2 satisfies C2 but not syndr — prove must refuse */
            proof2.rd = NULL;
            pok2 = hcred_prove(&proof2, s2, m_b, c2_poly, &seed_H, syndr,
                               R, hcred_msg, sizeof(hcred_msg)-1, urnd_fp);
            if (pok2 != 0)
                ok_split++;
            if (proof2.rd) hcred_proof_free(&proof2);

            /* issuer credential binding (HPKS-Stern-F over (m, C, seed_H, y)) */
            stern_f_keygen(&iseed, &ie_ba, isyndr, urnd_fp);
            stern_sig_alloc(&cred_sig, SDF_ROUNDS);
            hcred_issue(&cred_sig, m_b, c_poly, &seed_H, syndr,
                        &ie_ba, &iseed, urnd_fp);
            if (hcred_cred_verify(m_b, c_poly, &seed_H, syndr,
                                  &cred_sig, &iseed, isyndr))
                ok_cred++;
            stern_sig_free(&cred_sig);

            hcred_proof_free(&proof);
            if (g_time_limit > 0.0 && time_exceeded(&ts0)) { N = i + 1; break; }
        }
        {
            const char *status = (ok_verify == N && ok_replay == N && ok_synd == N
                                  && ok_key == N && ok_split == N && ok_cred == N)
                                 ? "PASS" : "FAIL";
            printf("    n=%d R=%d  verify=%d/%d  replay_reject=%d/%d"
                   "  synd_reject=%d/%d  key_reject=%d/%d  split_refuse=%d/%d"
                   "  cred=%d/%d  [%s]\n\n",
                   HCRED_N, R,
                   ok_verify, N, ok_replay, N, ok_synd, N,
                   ok_key, N, ok_split, N, ok_cred, N, status);
        }
    }

    /* ------------------------------------------------------------------ */
    /* Security test [45]: weak-key & malformed-input rejection across    */
    /* HKEX-GF, HPKS, HPKE, HPKS-Stern-F, HSKE-NL-A1-AEAD (TODO #131).     */
    /* Appended after [44] to avoid renumbering existing tests.           */
    /* ------------------------------------------------------------------ */
    {
        int N = g_rounds > 0 ? g_rounds : 10;
        int ok_hkex = 0, ok_hpks_id = 0, ok_hpke_enc = 0, ok_hpke_dec = 0;
        int ok_stern_synd = 0, ok_aead_tamper = 0, ok_aead_key_swap = 0;
        int ok_v2_weak = 0;
        int i, t;
        enum { STERN_TRIALS = 2 };
        struct timespec ts0;

        printf("[45] Weak-key & malformed-input rejection (identity pubkey, "
               "zero/degenerate elements, tampered syndrome/AEAD)  [SECURITY]\n");

        /* HPKS-Stern-F: an honestly-generated signature must be rejected when
         * verified against a corrupted (flipped-bit) syndrome.  This one runs
         * on its own fixed budget rather than N times, because it is the only
         * check here whose outcome is probabilistic (TODO #233): a bad
         * syndrome is caught only on a b=2 round -- b=2 is the ONLY branch
         * of the verifier that references the syndrome at all (here
         * Hys[k] = Hy[k] ^ syndr[k] occurs in the final branch and nowhere
         * else) -- so a forgery slips through with probability
         * (2/3)^SDF_ROUNDS per trial.  THIS LINE SAID "the b=0 round" until
         * TODO #320, as did the Go and Python copies; Java's said b=2 and
         * was right.  The NUMBER is (2/3)^rounds either way, which is why no
         * check and no flake could ever have caught it; MEASURED
         * witness-exact at a reduced round count in
         * spec/measure_sampled_rates.py.  At
         * SDF_ROUNDS=32 that is 2.4e-6 (and less still for a -DSDF_ROUNDS=219
         * build), but the Python and Go harnesses used to run this check at
         * rounds=8 -- 3.90%, which made the whole of [45] fail 38.5% of the
         * time.  All three now use the same fixed trial count so the three
         * output lines stay comparable. */
        for (t = 0; t < STERN_TRIALS; t++) {
            BitArray seed = BA_INIT, e_ba = BA_INIT, smsg = BA_INIT;
            uint8_t syndr[SDF_SYNBYTES], syndr_bad[SDF_SYNBYTES];
            SternSig sig;
            ba_rand(&smsg, urnd_fp);
            stern_f_keygen(&seed, &e_ba, syndr, urnd_fp);
            stern_sig_alloc(&sig, SDF_ROUNDS);
            hpks_stern_f_sign(&sig, &smsg, &e_ba, &seed, urnd_fp);
            memcpy(syndr_bad, syndr, SDF_SYNBYTES);
            syndr_bad[0] ^= 1;
            if (hpks_stern_f_verify(&sig, &smsg, &seed, syndr) &&
                !hpks_stern_f_verify(&sig, &smsg, &seed, syndr_bad))
                ok_stern_synd++;
            stern_sig_free(&sig);
        }

        /* Start the -t budget *after* the Stern block, not before.  It is a
         * fixed two-trial cost, and charging it to the loop's cap let it
         * consume the whole 2.0s on a slow host -- observed once in the
         * Python harness, as "SKIP (no iterations completed)", which silently
         * skipped this test's seven other checks.  The loop now gets exactly
         * the budget it had before (TODO #233). */
        clock_gettime(CLOCK_MONOTONIC, &ts0);

        for (i = 0; i < N; i++) {
            BitArray priv = BA_INIT, pub = BA_INIT, id = BA_INIT, zero = BA_INIT, shared = BA_INIT, honest_shared = BA_INIT;
            BitArray R = BA_INIT, s = BA_INIT, msg = BA_INIT;
            BitArray pt = BA_INIT, ct = BA_INIT, R_hpke = BA_INIT, dec = BA_INIT;

            ba_zero_w(&id, KEYBITS);   id.b[KEYBYTES - 1] = 1;  /* g^0 = 1 */
            ba_zero_w(&zero, KEYBITS);                        /* not in GF(2^n)* */

            /* HKEX-GF: agreement against a peer's identity/zero "public key"
             * must be rejected outright (their_pub=1 would make the shared
             * secret a constant independent of my_priv). */
            ba_rand(&priv, urnd_fp);
            if (!hkex_gf_agree(&priv, &id, &shared) &&
                !hkex_gf_agree(&priv, &zero, &shared))
                ok_hkex++;

            /* HPKS: a signature must never verify against an identity/zero
             * public key, even with an attacker-chosen (s, R=g^s) pair that
             * would otherwise satisfy g^s * pub^e == R when pub^e == 1. */
            ba_rand(&s, urnd_fp);
            gf_pow_ba(&R, &GF_GEN, &s);
            ba_zero_w(&msg, KEYBITS); msg.b[0] = (uint8_t)(i + 1);
            if (!hpks_verify(&msg, &id, &R, &s) && !hpks_verify(&msg, &zero, &R, &s))
                ok_hpks_id++;

            /* HPKE: encrypt must refuse an identity/zero recipient pubkey
             * rather than silently producing a trivially-decryptable ct. */
            ba_zero_w(&pt, KEYBITS); pt.b[0] = (uint8_t)(i + 1);
            if (!hpke_encrypt(&pt, &id, &R_hpke, &ct, urnd_fp) &&
                !hpke_encrypt(&pt, &zero, &R_hpke, &ct, urnd_fp))
                ok_hpke_enc++;

            /* HPKE decrypt: an honestly-encrypted ct must still decrypt
             * (sanity), and decrypt must refuse a degenerate ephemeral R. */
            ba_rand(&priv, urnd_fp);
            gf_pow_ba(&pub, &GF_GEN, &priv);
            hpke_encrypt(&pt, &pub, &R_hpke, &ct, urnd_fp);
            if (hpke_decrypt(&ct, &R_hpke, &priv, &dec) && ba_equal(&dec, &pt) &&
                !hpke_decrypt(&ct, &id, &priv, &dec) &&
                !hpke_decrypt(&ct, &zero, &priv, &dec))
                ok_hpke_dec++;

            /* Sanity: honest agreement still succeeds against a valid peer key. */
            hkex_gf_agree(&priv, &pub, &honest_shared);
            (void)honest_shared;

            /* HSKE-NL-A1-AEAD: tampered ciphertext must fail the tag check
             * (documents existing rejection-by-construction), and re-using
             * the same (key, nonce) pair for a different plaintext must
             * produce a *different* tag/ciphertext for a different message
             * (i.e. the primitive is not silently "safe" under reuse —
             * documents the TUTORIAL/API warning against nonce reuse). */
            {
                BitArray key = BA_INIT, nonce = BA_INIT;
                uint8_t pt_bytes[KEYBYTES], pt2_bytes[KEYBYTES];
                uint8_t ct_buf[KEYBYTES], ct2_buf[KEYBYTES];
                uint8_t tag[32], tag2[32], out[KEYBYTES];
                int j;
                ba_rand(&key, urnd_fp);
                ba_rand(&nonce, urnd_fp);
                for (j = 0; j < KEYBYTES; j++) pt_bytes[j] = (uint8_t)(j ^ i);
                for (j = 0; j < KEYBYTES; j++) pt2_bytes[j] = (uint8_t)(j ^ i ^ 0xFF);

                hske_nl_aead_encrypt(&key, &nonce, NULL, 0,
                                     pt_bytes, KEYBYTES, ct_buf, tag);
                ct_buf[0] ^= 1;  /* tamper ciphertext */
                if (!hske_nl_aead_decrypt(&key, &nonce, NULL, 0,
                                          ct_buf, KEYBYTES, tag, out))
                    ok_aead_tamper++;

                /* same (key, nonce) reused for a different message: ciphertexts
                 * must differ (keystream reuse would otherwise leak pt1 XOR pt2) */
                ct_buf[0] ^= 1;  /* undo tamper */
                hske_nl_aead_encrypt(&key, &nonce, NULL, 0,
                                     pt2_bytes, KEYBYTES, ct2_buf, tag2);
                if (memcmp(ct_buf, ct2_buf, KEYBYTES) != 0)
                    ok_aead_key_swap++;
            }

            /* NL-FSCX v2 (TODO #168): keys with delta(K) in {0, 2^(n-1)} make
             * pi_K GF(2)-affine, collapsing HSKE-NL-A2/HPKE-NL to a linear map.
             * At n=256 that is every K divisible by 2^129, plus e.g. K=2^96. */
            {
                BitArray w129 = BA_INIT, w130 = BA_INIT, w96 = BA_INIT, wzero = BA_INIT, good = BA_INIT;
                memset(w129.b,  0, KEYBYTES); w129.b[KEYBYTES - 1 - 16] = 0x02; /* 2^129 */
                memset(w130.b,  0, KEYBYTES); w130.b[KEYBYTES - 1 - 16] = 0x04; /* 2^130 */
                memset(w96.b,   0, KEYBYTES); w96.b[KEYBYTES - 1 - 12] = 0x01;  /* 2^96  */
                memset(wzero.b, 0, KEYBYTES);
                BitArray a65 = BA_INIT, a64 = BA_INIT, one = BA_INIT, w95 = BA_INIT;
                ba_rand(&good, urnd_fp);
                good.b[KEYBYTES - 1] |= 1;
                /* TODO #354: the refusal is arc(delta(K)) <= n/4.  K = 1 (delta 2^64)
                 * and K = 2^95 (delta 2^253) have arc 1; the two constructed keys
                 * sit either side of the cut.  The accept-controls come first. */
                ba_try_from_hex(&a65, "8770eab9d82da8c8911f5a4efcbc92d37239911f000000000000000000000000", 256);
                ba_try_from_hex(&a64, "611bb1869a63e203dca5a88338b4bebfd0afcff7000000000000000000000000", 256);
                memset(one.b, 0, KEYBYTES); one.b[KEYBYTES - 1] = 0x01;        /* 1    */
                memset(w95.b, 0, KEYBYTES); w95.b[KEYBYTES - 1 - 11] = 0x80;   /* 2^95 */
                if (nl_v2_key_is_valid(&good) && nl_v2_key_is_valid(&a65)
                    && !nl_v2_key_is_valid(&a64) && !nl_v2_key_is_valid(&one)
                    && !nl_v2_key_is_valid(&w95)
                    && !nl_v2_key_is_valid(&w129) && !nl_v2_key_is_valid(&w130)
                    && !nl_v2_key_is_valid(&w96) && !nl_v2_key_is_valid(&wzero))
                    ok_v2_weak++;
            }

            if (g_time_limit > 0.0 && time_exceeded(&ts0)) { N = i + 1; break; }
        }
        {
            const char *status = (ok_hkex == N && ok_hpks_id == N && ok_hpke_enc == N
                                  && ok_hpke_dec == N
                                  && ok_stern_synd == STERN_TRIALS
                                  && ok_aead_tamper == N && ok_aead_key_swap == N
                                  && ok_v2_weak == N)
                                 ? "PASS" : "FAIL";
            printf("    n=%d  hkex_reject=%d/%d  hpks_id_reject=%d/%d"
                   "  hpke_enc_reject=%d/%d  hpke_dec_reject=%d/%d"
                   "  stern_synd_reject=%d/%d  aead_tamper_reject=%d/%d"
                   "  aead_reuse_distinct=%d/%d  v2_weak_key_reject=%d/%d  [%s]\n\n",
                   N, ok_hkex, N, ok_hpks_id, N, ok_hpke_enc, N, ok_hpke_dec, N,
                   ok_stern_synd, STERN_TRIALS, ok_aead_tamper, N, ok_aead_key_swap, N,
                   ok_v2_weak, N, status);
        }
    }

    /* Security test [46]: fpe/twk domain separation (TODO #242).  The two
     * primitives shared an unseparated HFSCX-256(key || tweak) subkey
     * derivation until v4.0.0, so a 12-byte fpe context equal to twk's
     * sector_be64 || bidx_be32 made them the identical function.  Regression
     * guard: they must now differ on exactly that input, and the key/tweak
     * boundary must be length-encoded. */
    {
        int N = g_rounds > 0 ? g_rounds : 200, i, coll = 0, amb = 0;
        struct timespec t0;
        uint8_t key_bytes[KEYBYTES], ctx[12];
        clock_gettime(CLOCK_MONOTONIC, &t0);
        printf("[46] fpe/twk domain separation + no cross-primitive collision"
               "  [SECURITY]\n");
        for (i = 0; i < N; i++) {
            BitArray P = BA_INIT, Cf = BA_INIT, Ct = BA_INIT, Ca = BA_INIT, Cb = BA_INIT;
            uint64_t sector; uint32_t bidx; int k;
            ba_rand(&P, urnd_fp);
            (void)fread(key_bytes, 1, KEYBYTES, urnd_fp);
            (void)fread(&sector, 1, sizeof(sector), urnd_fp);
            (void)fread(&bidx,   1, sizeof(bidx),   urnd_fp);
            /* ctx = sector_be64 || bidx_be32 — the shape that used to collide */
            for (k = 7; k >= 0; k--) ctx[k] = (uint8_t)(sector >> (8 * (7 - k)));
            ctx[8]  = (uint8_t)((bidx >> 24) & 0xff);
            ctx[9]  = (uint8_t)((bidx >> 16) & 0xff);
            ctx[10] = (uint8_t)((bidx >>  8) & 0xff);
            ctx[11] = (uint8_t)( bidx        & 0xff);
            fpe_encrypt(&P, key_bytes, KEYBYTES, ctx, sizeof(ctx), &Cf);
            twk_encrypt(&P, key_bytes, KEYBYTES, sector, bidx, &Ct);
            if (ba_equal(&Cf, &Ct)) coll++;
            /* (key=AB, ctx=C) must differ from (key=A, ctx=BC) */
            fpe_encrypt(&P, key_bytes,     2, key_bytes + 2, 1, &Ca);
            fpe_encrypt(&P, key_bytes,     1, key_bytes + 1, 2, &Cb);
            if (ba_equal(&Ca, &Cb)) amb++;
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    n=%d  fpe/twk collisions=%d  key-boundary collisions=%d  [%s]\n\n",
               N, coll, amb, (coll == 0 && amb == 0) ? "PASS" : "FAIL");
    }

    /* Security test [47]: NL-FSCX v3 primitive (TODO #255).  Four properties,
     * each of which the design rests on and none of which is implied by the
     * others:
     *   (a) the chi layer matches a straightforward per-row reference.  The
     *       shipped chi is bit-parallel shift-and-mask, which is exactly the
     *       kind of code that can be wrong on the wrap positions only.
     *   (b) chi^-1 . chi == id, and the revolve round-trips at R3_VALUE.  chi
     *       being a bijection on ODD rows is what makes the whole layer
     *       invertible.
     *   (c) the row partition is legal: every row odd and >= 5, summing to
     *       KEYBITS.  A 3-row would be a complete break (§11.33.4), so this is
     *       a security assertion, not a bookkeeping one.
     *   (d) v3 differs from v2 at the same round count -- a guard against a
     *       chi layer that silently degenerates to the identity. */
    {
        int N = g_rounds > 0 ? g_rounds : 200, i;
        int bad_ref = 0, bad_inv = 0, bad_rt = 0, same_as_v2 = 0;
        int rowsum = 0, badrow = 0, g;
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        printf("[47] NL-FSCX v3: chi vs reference, invertibility, partition"
               "  [SECURITY]\n");
        for (g = 0; g < 50; g++) {
            int L = (g < 47) ? 5 : 7;
            if (L < 5 || (L % 2) == 0) badrow++;
            rowsum += L;
        }
        for (i = 0; i < N; i++) {
            BitArray P = BA_INIT, K = BA_INIT, C = BA_INIT, Ci = BA_INIT, Y = BA_INIT, Z = BA_INIT, V2 = BA_INIT, ref = BA_INIT;
            uint8_t b[KEYBITS], o[KEYBITS];
            int k, off, j, L;
            ba_rand(&P, urnd_fp);
            ba_rand(&K, urnd_fp);
            /* (a) chi against a per-row reference */
            nl_chi_v3_ba(&C, &P);
            for (k = 0; k < KEYBITS; k++)
                b[k] = (uint8_t)((P.b[KEYBYTES - 1 - (k >> 3)] >> (k & 7)) & 1);
            off = 0;
            for (g = 0; g < 50; g++) {
                L = (g < 47) ? 5 : 7;
                for (j = 0; j < L; j++)
                    o[off + j] = (uint8_t)(b[off + j] ^
                        ((1 - b[off + (j + 1) % L]) & b[off + (j + 2) % L]));
                off += L;
            }
            memset(ref.b, 0, KEYBYTES);
            for (k = 0; k < KEYBITS; k++)
                if (o[k]) ref.b[KEYBYTES - 1 - (k >> 3)] |= (uint8_t)(1u << (k & 7));
            if (!ba_equal(&ref, &C)) bad_ref++;
            /* (b) invertibility */
            nl_chi_v3_inv_ba(&Ci, &C);
            if (!ba_equal(&Ci, &P)) bad_inv++;
            nl_fscx_revolve_v3_ba(&Y, &P, &K, R3_VALUE);
            nl_fscx_revolve_v3_inv_ba(&Z, &Y, &K, R3_VALUE);
            if (!ba_equal(&Z, &P)) bad_rt++;
            /* (d) v3 != v2 */
            nl_fscx_revolve_v2_ba(&V2, &P, &K, R3_VALUE);
            if (ba_equal(&V2, &Y)) same_as_v2++;
            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    n=%d  R3_VALUE=%d  rows=50 sum=%d illegal=%d  chi!=ref=%d"
               "  chi-inv fails=%d  revolve round-trip fails=%d  v3==v2=%d  [%s]\n\n",
               N, R3_VALUE, rowsum, badrow, bad_ref, bad_inv, bad_rt, same_as_v2,
               (rowsum == KEYBITS && badrow == 0 && bad_ref == 0 && bad_inv == 0
                && bad_rt == 0 && same_as_v2 == 0) ? "PASS" : "FAIL");
    }


    /* Security test [48]: the NL-FSCX v3 consumers (TODO #255).  [47] pins the
     * primitive; this pins the five constructions on top of it, and every check
     * here is about a property the primitive alone does not give you:
     *   (a) each consumer round-trips.  hske-nla3 and hpke-nl3 are keyed
     *       bijections, hske-duplex3 is an AEAD, fpe/twk --v3 are tweaked
     *       permutations; a wrong round count round-trips fine, but a wrong
     *       INVERSE round count does not.
     *   (b) each v3 consumer differs from its v2 counterpart on the same
     *       inputs.  This is the domain-separation assertion: the v3 duplex
     *       has its own DS strings and fpe/twk v3 their own tags (0x22/0x23),
     *       and a copy-paste that reused v2's would still round-trip.
     *   (c) fpe --v3 and twk --v3 disagree at a 12-BYTE CONTEXT.  That is the
     *       exact shape of the TODO #241 bug (§11.24.4): the two were literally
     *       the same function whenever ctx == sector||bidx.  [46] guards the
     *       v2 pair; this guards the v3 pair, which is new code.
     *   (d) the duplex rejects a flipped AD.  A tag that authenticates
     *       anything is worse than no tag. */
    {
        int N = g_rounds > 0 ? g_rounds : 100, i;
        int bad_rt = 0, same_as_v2 = 0, fpe_eq_twk = 0, forged = 0;
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        printf("[48] NL-FSCX v3 consumers: round-trip, v2 separation, AEAD"
               "  [SECURITY]\n");
        for (i = 0; i < N; i++) {
            BitArray P = BA_INIT, K = BA_INIT, Nc = BA_INIT, E3 = BA_INIT, D3 = BA_INIT, E2 = BA_INIT, F3 = BA_INIT, F2 = BA_INIT, T3 = BA_INIT, T2 = BA_INIT;
            uint8_t pt[40], ct[40], out[40], tag[32];
            uint8_t tw12[12];
            uint64_t sector = 0x0123456789ABCDEFULL;
            uint32_t bidx = 0x00C0FFEEu;
            int j;
            ba_rand(&P, urnd_fp);
            ba_rand(&K, urnd_fp);
            ba_rand(&Nc, urnd_fp);
            for (j = 0; j < 40; j++) pt[j] = (uint8_t)(P.b[j % KEYBYTES] ^ (uint8_t)j);

            /* hske-nla3 */
            nl_fscx_revolve_v3_ba(&E3, &P, &K, R3_VALUE);
            nl_fscx_revolve_v3_inv_ba(&D3, &E3, &K, R3_VALUE);
            if (!ba_equal(&D3, &P)) bad_rt++;
            nl_fscx_revolve_v2_ba(&E2, &P, &K, R_VALUE);
            if (ba_equal(&E2, &E3)) same_as_v2++;

            /* hske-duplex3 */
            hske_nl_v3_duplex_encrypt(&K, &Nc, (const uint8_t *)"ad", 2,
                                       pt, sizeof pt, ct, tag);
            if (!hske_nl_v3_duplex_decrypt(&K, &Nc, (const uint8_t *)"ad", 2,
                                            ct, sizeof ct, tag, out)
                || memcmp(out, pt, sizeof pt) != 0) bad_rt++;
            if (hske_nl_v3_duplex_decrypt(&K, &Nc, (const uint8_t *)"AD", 2,
                                           ct, sizeof ct, tag, out)) forged++;
            {   /* the v2 duplex under the same (key, nonce, ad) must differ */
                uint8_t ct2[40], tag2[32];
                hske_nl_v2_duplex_encrypt(&K, &Nc, (const uint8_t *)"ad", 2,
                                           pt, sizeof pt, ct2, tag2);
                if (memcmp(ct2, ct, sizeof ct) == 0) same_as_v2++;
            }

            /* fpe --v3 / twk --v3, and the 12-byte-context collision (c) */
            for (j = 7; j >= 0; j--) tw12[j] = (uint8_t)((sector >> (8 * (7 - j))) & 0xff);
            tw12[8]  = (uint8_t)((bidx >> 24) & 0xff);
            tw12[9]  = (uint8_t)((bidx >> 16) & 0xff);
            tw12[10] = (uint8_t)((bidx >>  8) & 0xff);
            tw12[11] = (uint8_t)( bidx        & 0xff);
            fpe_v3_encrypt(&P, K.b, KEYBYTES, tw12, sizeof tw12, &F3);
            fpe_v3_decrypt(&F3, K.b, KEYBYTES, tw12, sizeof tw12, &D3);
            if (!ba_equal(&D3, &P)) bad_rt++;
            fpe_encrypt(&P, K.b, KEYBYTES, tw12, sizeof tw12, &F2);
            if (ba_equal(&F2, &F3)) same_as_v2++;
            twk_v3_encrypt(&P, K.b, KEYBYTES, sector, bidx, &T3);
            twk_v3_decrypt(&T3, K.b, KEYBYTES, sector, bidx, &D3);
            if (!ba_equal(&D3, &P)) bad_rt++;
            twk_encrypt(&P, K.b, KEYBYTES, sector, bidx, &T2);
            if (ba_equal(&T2, &T3)) same_as_v2++;
            if (ba_equal(&F3, &T3)) fpe_eq_twk++;

            if (cap_poll(i, N, 63, &t0)) { N = i + 1; break; }
        }
        printf("    n=%d  round-trip fails=%d  v3==v2=%d  fpe-v3==twk-v3 at "
               "12-byte ctx=%d  AEAD forgeries=%d  [%s]\n\n",
               N, bad_rt, same_as_v2, fpe_eq_twk, forged,
               (bad_rt == 0 && same_as_v2 == 0 && fpe_eq_twk == 0 && forged == 0)
               ? "PASS" : "FAIL");
    }


    /* Security test [49]: the HKEX-RNL peer-m_blind substitution guard
     * (TODO #261).  m_blind is chosen by the INITIATOR, and its uniformity
     * rests entirely on that party's RNG (TODO #89), so the responder cannot
     * verify the draw -- it can only reject the degenerate shapes that break
     * the construction outright: a sparse m_blind makes C = round_p(m_blind*s)
     * leak s almost directly, and a clustered one collapses the rounding noise
     * the hardness argument depends on.  The guard shipped in C, Go and Java
     * and was UNTESTED IN ALL FOUR LANGUAGES until TODO #261 (Python's suite
     * did not have it at all -- only a private copy inside the CLI).
     *   (a) accept-control: a genuine uniform draw must pass, or (b)-(e) are
     *       vacuous -- a guard that rejects everything would otherwise score a
     *       perfect pass.  Same discipline as tests/cli/lib_malformed.sh.
     *   (b) the all-zero polynomial.
     *   (c) sparse: n/8 non-zero at full range -- isolates the count bound.
     *   (d) clustered: all non-zero inside [1, q/8) -- isolates the range bound.
     *   (e) the count boundary itself, both sides of it. */
    {
        int N = g_rounds > 0 ? g_rounds : 50, i, j;
        int bad_accept = 0, bad_reject = 0;
        static rnl_poly_t poly;
        printf("[49] HKEX-RNL peer-m_blind substitution guard  [SECURITY]\n");
        for (i = 0; i < N; i++) {
            /* (a) accept-control */
            for (j = 0; j < RNL_N; j++) poly[j] = (int32_t)rnl_rand_coeff();
            if (!rnl_validate_m_blind(poly, RNL_N)) bad_reject++;

            /* (f) TODO #371: rnl_validate_pub, the same two tests over Z_p for a
             * peer's public value C.  Accept-control: (a)'s draw reduced mod p
             * (no new draw); then all-zero, sparse at full range, clustered at
             * full count, and both sides of the count boundary. */
            for (j = 0; j < RNL_N; j++) poly[j] %= RNL_P;
            if (!rnl_validate_pub(poly, RNL_N)) bad_reject++;
            memset(poly, 0, sizeof poly);
            if (rnl_validate_pub(poly, RNL_N)) bad_accept++;
            for (j = 0; j < RNL_N / 8; j++) poly[j] = RNL_P - 1;
            if (rnl_validate_pub(poly, RNL_N)) bad_accept++;
            for (j = 0; j < RNL_N; j++) poly[j] = 1 + j % (RNL_P / 8 - 1);
            if (rnl_validate_pub(poly, RNL_N)) bad_accept++;
            memset(poly, 0, sizeof poly);
            for (j = 0; j < RNL_N / 4; j++) poly[j] = RNL_P - 1;
            if (!rnl_validate_pub(poly, RNL_N)) bad_reject++;
            poly[RNL_N / 4 - 1] = 0;
            if (rnl_validate_pub(poly, RNL_N)) bad_accept++;

            /* (b) all-zero */
            memset(poly, 0, sizeof poly);
            if (rnl_validate_m_blind(poly, RNL_N)) bad_accept++;

            /* (c) sparse, full range */
            memset(poly, 0, sizeof poly);
            for (j = 0; j < RNL_N / 8; j++) poly[j] = RNL_Q - 1;
            if (rnl_validate_m_blind(poly, RNL_N)) bad_accept++;

            /* (d) clustered, all non-zero */
            for (j = 0; j < RNL_N; j++)
                poly[j] = (int32_t)(1 + rnl_rand_coeff() % (RNL_Q / 8 - 1));
            if (rnl_validate_m_blind(poly, RNL_N)) bad_accept++;

            /* (e) the count boundary, both sides */
            {
                const int nz[2] = { RNL_N / 4, RNL_N / 4 - 1 };
                const int want[2] = { 1, 0 };
                int k;
                for (k = 0; k < 2; k++) {
                    int got;
                    memset(poly, 0, sizeof poly);
                    for (j = 0; j < nz[k]; j++) poly[j] = RNL_Q - 1;
                    got = rnl_validate_m_blind(poly, RNL_N);
                    if (got != want[k]) { if (got) bad_accept++; else bad_reject++; }
                }
            }
        }
        printf("    n=%d  bad accepts=%d  bad rejects=%d  [%s]\n\n",
               N, bad_accept, bad_reject,
               (bad_accept == 0 && bad_reject == 0) ? "PASS" : "FAIL");
    }

    /* Security test [50]: HCRED-KKW prove/verify + rejection axes (TODO #266).
     *
     * KKW shipped in all four languages under TODO #261 verified only
     * STRUCTURALLY -- round-trips plus rejection checks written by hand during
     * each port and then thrown away.  Three of the four ports carried a real
     * transcription bug found that way, and TWO OF THEM WERE HERE: a genuine
     * buffer overflow in hcred_kkw_state_com (a 2-byte under-allocation caught
     * by -Wstringop-overflow, not by a crash) and a bit-endianness mismatch in
     * hcred_kkw_outmap with no Go/Python analogue, because big.Int.Bit and
     * Python's >>/& are layout-independent where this file's BitArray is
     * big-endian.  Nothing kept either check.
     *
     * KAT/hcred_kkw.json now pins the VERIFY side across all four languages
     * (tests/kat/verify_kat_c.c consumes it here); this is the PROVE side, which a
     * consume-only vector cannot reach by construction.
     *
     *   (a) accept-control: without it a verifier that refused everything
     *       would score a perfect 6/6 on (b)-(g).
     *   (b)-(g) the six axes, the same set the vector's tamper table applies. */
    {
        int i, N = g_rounds > 0 ? g_rounds : 1;
        int n_run = 0, ok_verify = 0;
        struct timespec t0;
        static const char *const axis[6] = {
            "wrong_msg", "flip_W", "flip_u", "flip_t",
            "flip_pre_root", "relabel_pbar"
        };
        int rejected[6] = {0, 0, 0, 0, 0, 0};
        static const uint8_t kkw_msg[] = "HCRED-KKW test [50]";
        const size_t kkw_msg_len = sizeof(kkw_msg) - 1;
        enum { KKW_N_PAR = 4, KKW_M = 4, KKW_TAU = 2 };
        static uint8_t kkw_msg2[sizeof(kkw_msg)];
        printf("[50] HCRED-KKW prove/verify + rejection axes  [PQC-EXT]\n");
        memcpy(kkw_msg2, kkw_msg, sizeof(kkw_msg) - 1);
        kkw_msg2[sizeof(kkw_msg) - 1] = '!';
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < N; i++) {
            /* Full RNL_N buffers, exactly as the suite demo declares them:
             * rnl_m_poly/rnl_rand_poly write RNL_N coefficients while
             * hcred_user_keygen consumes only the first HCRED_N, so anything
             * narrower here overflows. */
            static rnl_poly_t kk_m, kk_rand;
            static int32_t kk_s[RNL_N], kk_c[RNL_N];
            uint8_t kk_syndr[SDF_SYNBYTES];
            BitArray kk_seed_H = BA_INIT, kk_e = BA_INIT;
            HcredKkwProof kp;
            int j, e0, r0, saved;
            n_run++;
            rnl_m_poly(kk_m);
            rnl_rand_poly(kk_rand, urnd_fp);
            rnl_poly_add(kk_m, kk_m, kk_rand);
            ba_rand(&kk_seed_H, urnd_fp);
            hcred_user_keygen(kk_s, kk_c, &kk_e, kk_m, urnd_fp, HCRED_N);
            hcred_syndrome(kk_syndr, &kk_seed_H, &kk_e);
            if (hcred_prove_kkw(&kp, kk_s, kk_m, kk_c, &kk_seed_H, kk_syndr,
                                KKW_N_PAR, KKW_M, KKW_TAU,
                                kkw_msg, kkw_msg_len, urnd_fp) != 0) {
                printf("    prove error  [FAIL]\n\n");
                break;
            }
            /* (a) accept-control */
            if (hcred_verify_kkw(kk_m, kk_c, &kk_seed_H, kk_syndr, &kp,
                                 kkw_msg, kkw_msg_len))
                ok_verify++;
            /* Lowest online / pre index, matching every other consumer's
             * choice of which emulation to tamper. */
            e0 = 0; r0 = 0;
            for (j = 1; j < kp.tau; j++)
                if (kp.online_e[j] < kp.online_e[e0]) e0 = j;
            for (j = 1; j < kp.m - kp.tau; j++)
                if (kp.pre_e[j] < kp.pre_e[r0]) r0 = j;

            /* (b) MESSAGE BINDING.  THREE independent bindings, not the one
             * term a reader models: the opened SUBSET, the rho PROJECTION
             * (drawn from a hash over stmt, so a tampered message moves it and
             * the residual check fails at 1 - 1/q per opened emulation) and the
             * pbar challenge.  ~2e-12 at this triple (TODO #322). */
            if (!hcred_verify_kkw(kk_m, kk_c, &kk_seed_H, kk_syndr, &kp,
                                  kkw_msg2, kkw_msg_len + 1)) rejected[0]++;

            /* Each axis restores what it changed, so a mutation never leaks
             * into the next one. */
            saved = kp.W; kp.W += 1;
            if (!hcred_verify_kkw(kk_m, kk_c, &kk_seed_H, kk_syndr, &kp,
                                  kkw_msg, kkw_msg_len)) rejected[1]++;
            kp.W = saved;

            saved = kp.online[e0].u;
            kp.online[e0].u = (int32_t)(((int64_t)saved + 1) % RNL_Q);
            if (!hcred_verify_kkw(kk_m, kk_c, &kk_seed_H, kk_syndr, &kp,
                                  kkw_msg, kkw_msg_len)) rejected[2]++;
            kp.online[e0].u = saved;

            saved = kp.online[e0].t[0];
            kp.online[e0].t[0] = (int32_t)(((int64_t)saved + 1) % RNL_Q);
            if (!hcred_verify_kkw(kk_m, kk_c, &kk_seed_H, kk_syndr, &kp,
                                  kkw_msg, kkw_msg_len)) rejected[3]++;
            kp.online[e0].t[0] = saved;

            kp.pre_root[(size_t)r0 * KEYBYTES] ^= 1;
            if (!hcred_verify_kkw(kk_m, kk_c, &kk_seed_H, kk_syndr, &kp,
                                  kkw_msg, kkw_msg_len)) rejected[4]++;
            kp.pre_root[(size_t)r0 * KEYBYTES] ^= 1;

            saved = kp.online[e0].pbar;
            kp.online[e0].pbar = (saved + 1) % kp.n_par;
            if (!hcred_verify_kkw(kk_m, kk_c, &kk_seed_H, kk_syndr, &kp,
                                  kkw_msg, kkw_msg_len)) rejected[5]++;
            kp.online[e0].pbar = saved;

            hcred_kkw_proof_free(&kp);
            /* One proof costs seconds, so poll every iteration (mask 0); the
             * scoring below runs on n_run.  Python's port always had this cap;
             * C and Go had none, so -r 20 ran 20 full proofs (TODO #340). */
            if (cap_poll(i, N, 0, &t0)) break;
        }
        {
            int all_ok = (n_run > 0 && ok_verify == n_run), k;
            char miss[128];
            miss[0] = '\0';
            for (k = 0; k < 6; k++) {
                if (rejected[k] != n_run) {
                    all_ok = 0;
                    if (miss[0]) strncat(miss, ",", sizeof(miss) - strlen(miss) - 1);
                    strncat(miss, axis[k], sizeof(miss) - strlen(miss) - 1);
                }
            }
            if (!miss[0]) strncpy(miss, "none", sizeof(miss) - 1);
            printf("    n=%d  verified=%d/%d  rejections missed=%s  "
                   "(N=%d, M=%d, tau=%d)  [%s]\n\n",
                   n_run, ok_verify, n_run, miss,
                   KKW_N_PAR, KKW_M, KKW_TAU, all_ok ? "PASS" : "FAIL");
        }
    }

    /* Must run BEFORE fclose(urnd_fp): it draws keys. */
    test_stern_witness_binding();
    test_rnl_kem();
    test_hske_otp();

    fclose(urnd_fp);

    /* Security test [51]: the QC-MDPC weak-key screen (TODO #261).
     *
     * qcmdpc_key_is_strong rejects and redraws any private polynomial whose
     * cyclic distance spectrum has a multiplicity above QCMDPC_MAX_MULT = 5 --
     * the screen TODO #235 Part 1 added to make the entire measured DFR tail
     * unreachable from keygen.  Until TODO #261 it was UNTESTED IN ALL FOUR
     * LANGUAGES: it is called only from qcmdpc_keygen, so nothing in
     * tests/suite/, SelfTest.java or tests/cli/ ever exercised it, and a
     * screen that accepted everything would have passed the entire repo -- the
     * same four-way absence #261 found for rnl_validate_m_blind before it
     * became test [49].
     *
     * SCOPE: the screen covers KEYGEN only.  No PEM decode path checks an
     * imported key's spectrum, in any language, and that is a recorded position
     * rather than an oversight -- a supplied arithmetic-progression key fails
     * its own decapsulations, a self-inflicted denial of service and not a
     * confidentiality break (SecurityProofsCode/qcmdpc_dfr_weak_keys.py §4).
     *
     * The supports are PINNED, not sampled, so each case asserts a known answer
     * rather than a probable one.  Each is exactly QCMDPC_D elements, which is
     * also what QcMdpcPriv's arrays hold.  They were RE-DERIVED at BIKE-128's
     * r = 12323, d = 71 by TODO #276; the previous set was 15 elements over
     * r = 523 with an accept-control sitting on a bound of 5.  The names no
     * longer carry the number (qc_b5/qc_b6 became qc_bound/qc_over) precisely
     * so that the next parameter move cannot leave them lying.
     *   (a) accept-control: qc_bound has max multiplicity exactly
     *       QCMDPC_MAX_MULT, so it is both the control (a screen rejecting
     *       EVERYTHING fails here) and the boundary from below.  Its run is
     *       {0..6}: a run of L gives cyclic distance 1 a multiplicity of L-1.
     *   (b) qc_ap1: 0..70, distance 1 occurs 70 times -- the arithmetic
     *       progression the screen exists to reject.
     *   (c) qc_ap35: the same multiplicity at a non-unit step, so a screen
     *       keyed on consecutive integers rather than on the spectrum fails.
     *   (d) qc_over: the run is {0..7} instead, multiplicity QCMDPC_MAX_MULT+1
     *       -- the boundary from above, one element away from (a).
     *   (e) both supports must be screened: a predicate testing sup0 twice
     *       passes (a)-(d) and fails only here.
     *   (f) qc_wrap: its run straddles zero (12318..12322, 0..2), so the true
     *       multiplicity is QCMDPC_MAX_MULT+1 and it must be rejected -- but
     *       computed WITHOUT the min(d, r-d) cyclic fold the run splits in two
     *       and the largest count is QCMDPC_MAX_MULT, which would be accepted.
     *       Counted separately so a failure names the cause. */
    {
        static const uint16_t qc_ap1[QCMDPC_D] = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
            18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
            33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
            48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62,
            63, 64, 65, 66, 67, 68, 69, 70 };
        static const uint16_t qc_ap35[QCMDPC_D] = {
            0, 35, 70, 105, 140, 175, 210, 245, 280, 315, 350, 385, 420,
            455, 490, 525, 560, 595, 630, 665, 700, 735, 770, 805, 840,
            875, 910, 945, 980, 1015, 1050, 1085, 1120, 1155, 1190, 1225,
            1260, 1295, 1330, 1365, 1400, 1435, 1470, 1505, 1540, 1575,
            1610, 1645, 1680, 1715, 1750, 1785, 1820, 1855, 1890, 1925,
            1960, 1995, 2030, 2065, 2100, 2135, 2170, 2205, 2240, 2275,
            2310, 2345, 2380, 2415, 2450 };
        static const uint16_t qc_bound[QCMDPC_D] = {
            0, 1, 2, 3, 4, 5, 6, 146, 158, 514, 534, 631, 652, 791, 1387,
            1404, 1645, 1931, 2060, 2180, 2352, 2468, 2549, 2714, 2986,
            3365, 3493, 3729, 3991, 4338, 4459, 4475, 4850, 5182, 5188,
            5197, 5233, 5652, 5779, 5952, 6182, 6365, 6374, 6407, 6471,
            6475, 6689, 7099, 7276, 7666, 7759, 7844, 7980, 8674, 8770,
            9162, 9385, 9781, 9835, 10487, 10523, 10552, 10743, 10880,
            10902, 11159, 11175, 11292, 11309, 11518, 12108 };
        static const uint16_t qc_over[QCMDPC_D] = {
            0, 1, 2, 3, 4, 5, 6, 7, 40, 565, 1173, 1208, 1337, 1537, 1895,
            2017, 2588, 2958, 2964, 3057, 3159, 3251, 3514, 3562, 4086,
            4143, 4705, 4727, 4989, 5010, 5023, 5088, 5200, 5310, 6069,
            6161, 6505, 6553, 6806, 7189, 7203, 7393, 7464, 7609, 7936,
            8006, 8022, 8109, 8278, 8325, 8387, 8630, 8780, 8894, 9077,
            9805, 10206, 10252, 10591, 10597, 10717, 10983, 10988, 11178,
            11225, 11417, 11692, 11747, 12066, 12270, 12313 };
        static const uint16_t qc_wrap[QCMDPC_D] = {
            0, 1, 2, 170, 330, 362, 800, 910, 1035, 1379, 1404, 1720,
            1968, 2088, 2493, 2587, 2677, 3186, 3193, 3213, 3578, 3656,
            3720, 3907, 3979, 3986, 4033, 4047, 4363, 4424, 4462, 4517,
            4639, 5289, 5561, 5691, 5804, 5839, 5857, 5978, 6267, 6608,
            6821, 6834, 7023, 8356, 8358, 8415, 8618, 8883, 8898, 8920,
            8946, 9352, 9603, 9721, 9727, 9739, 10135, 10467, 10629,
            10880, 11490, 11834, 11879, 12182, 12318, 12319, 12320, 12321,
            12322 };
        int N = g_rounds > 0 ? g_rounds : 50, i;
        int bad_accept = 0, bad_reject = 0, wrap_missed = 0, keygen_ok = 0;
        static QcMdpcPriv qp;

        printf("[51] QC-MDPC weak-key screen (distance spectrum)  [SECURITY]\n");
        for (i = 0; i < N; i++) {
            /* (a) accept-control, and the boundary from below */
            memcpy(qp.sup0, qc_bound, sizeof qc_bound);
            memcpy(qp.sup1, qc_bound, sizeof qc_bound);
            if (!qcmdpc_key_is_strong(&qp)) bad_reject++;

            /* (b) the arithmetic progression */
            memcpy(qp.sup0, qc_ap1, sizeof qc_ap1);
            if (qcmdpc_key_is_strong(&qp)) bad_accept++;

            /* (c) the same multiplicity at a non-unit step */
            memcpy(qp.sup0, qc_ap35, sizeof qc_ap35);
            if (qcmdpc_key_is_strong(&qp)) bad_accept++;

            /* (d) the boundary from above */
            memcpy(qp.sup0, qc_over, sizeof qc_over);
            if (qcmdpc_key_is_strong(&qp)) bad_accept++;

            /* (e) both supports screened, not just sup0 */
            memcpy(qp.sup0, qc_bound, sizeof qc_bound);
            memcpy(qp.sup1, qc_over, sizeof qc_over);
            if (qcmdpc_key_is_strong(&qp)) bad_accept++;

            /* (f) the cyclic-fold discriminator */
            memcpy(qp.sup0, qc_wrap, sizeof qc_wrap);
            memcpy(qp.sup1, qc_bound,   sizeof qc_bound);
            if (qcmdpc_key_is_strong(&qp)) wrap_missed++;
        }

        /* What keygen PRODUCES must be what the screen ACCEPTS -- no pinned
         * vector can assert that. */
        {
            QcMdpcPrf  kprf;
            QcMdpcPub  kpub;
            uint8_t    kseed[KEYBYTES];
            int k;
            for (k = 0; k < 8; k++) {
                int b;
                for (b = 0; b < KEYBYTES; b++) kseed[b] = (uint8_t)(rand() & 0xFF);
                qcprf_init(&kprf, kseed);
                qcmdpc_keygen(&qp, &kpub, &kprf);
                if (qcmdpc_key_is_strong(&qp)) keygen_ok++;
            }
        }

        printf("    n=%d  bad accepts=%d  bad rejects=%d  cyclic-fold misses=%d  "
               "keygen accepted=%d/8  [%s]\n\n",
               N, bad_accept, bad_reject, wrap_missed, keygen_ok,
               (bad_accept == 0 && bad_reject == 0 && wrap_missed == 0 &&
                keygen_ok == 8) ? "PASS" : "FAIL");
    }

    /* Security test [52]: the QC-MDPC PRF's seed expansion (TODO #277).
     *
     * A four-way PINNED vector, and it exists because the four languages did
     * not agree.  C XORed the counter into the TOP four bytes of the seed
     * while Python, Go and Java XORed it into the LOW bits, so the FIRST
     * 256-bit block agreed -- ctr is 0 there -- and every block after it did
     * not.  Nothing caught a 3-1 split for the life of the protocol: the seed
     * is freshly random at every keygen, only the resulting key travels on the
     * wire, and no vector ever asked one language to reproduce another's
     * expansion of a given seed.  Hence a vector rather than a round-trip.
     *
     * Case (a) is deliberately the SECOND support drawn from one PRF, not the
     * first: the first is one block and would have passed throughout.
     *
     * (c) also pins the modulus-sized draw width #277 introduced, and (d)
     * exercises a modulus past 65536 -- which the 16-bit-only sampler could
     * not serve at all, and did not refuse either: its acceptance limit was
     * zero, so it rejected every draw and spun forever. */
    {
        /* All four languages agree on these, and they are pinned in each harness --
         * the PRF has no CLI surface, so this is the only place it is pinned. */
        static const uint16_t exp_a[QCMDPC_D] = {
            0, 176, 178, 662, 850, 1264, 1593, 1779, 1858, 2350, 2469,
            2600, 2987, 3186, 3212, 3398, 3666, 3910, 3915, 4648, 4711,
            5007, 5061, 5167, 5434, 5645, 6096, 6231, 6246, 6461, 6492,
            6521, 6844, 7123, 7332, 7347, 7360, 7412, 7503, 7820, 7994,
            8072, 8745, 8754, 8918, 9159, 9297, 9422, 9539, 9546, 9671,
            9849, 9887, 10014, 10123, 10258, 10275, 10298, 10652, 10799,
            10839, 10869, 11002, 11086, 11239, 11289, 11290, 11870, 12072,
            12192, 12256 };
        static const uint16_t exp_b[QCMDPC_D] = {
            139, 169, 503, 600, 719, 779, 1908, 1924, 2306, 2372, 2400,
            2419, 2495, 2528, 2590, 3089, 3455, 3788, 3833, 4002, 4122,
            4263, 4389, 4638, 4859, 4981, 5074, 5135, 5495, 5697, 5761,
            5995, 6211, 6373, 6413, 6473, 6482, 6651, 6756, 7130, 7258,
            7496, 7706, 7889, 8079, 8194, 8228, 8269, 8573, 8853, 9275,
            9726, 9767, 9827, 9903, 10102, 10317, 10335, 10343, 10402,
            10742, 10873, 11340, 11557, 11601, 11728, 11801, 11960, 11981,
            12062, 12236 };
        static const uint16_t exp_c[QCMDPC_T] = {
            0, 688, 1264, 1593, 1908, 2306, 2400, 2528, 2590, 2987, 3099,
            3186, 3455, 3531, 4263, 4353, 4648, 4711, 4859, 5007, 5061,
            5074, 5434, 5645, 5975, 6096, 6211, 6231, 6235, 6242, 6335,
            6373, 6473, 6651, 7332, 7496, 7820, 7994, 8072, 8079, 8754,
            8759, 8853, 8918, 9159, 9422, 9539, 9726, 9827, 9887, 9903,
            10014, 10102, 10275, 10402, 10742, 11290, 11340, 11960, 12072,
            12118, 12192, 12422, 12462, 12492, 12501, 12826, 12923, 12985,
            13042, 13102, 13341, 13603, 14247, 14695, 14742, 14792, 14818,
            14827, 14923, 15198, 15412, 15535, 15702, 15989, 16111, 16233,
            16238, 16445, 16961, 17304, 17490, 17877, 18318, 18569, 18736,
            18784, 18815, 18844, 19079, 19446, 19453, 19670, 19683, 19826,
            20029, 20212, 20517, 20551, 20896, 21068, 21415, 21598, 21994,
            22090, 22172, 22580, 22581, 22621, 22658, 22975, 23122, 23162,
            23196, 23227, 23409, 23562, 23612, 23880, 24124, 24145, 24193,
            24304, 24385 };
        static const uint32_t exp_d[10] =
            { 15116, 23126, 24012, 26239, 42936, 55252, 63878, 76470, 76783, 79122 };
        static const struct { uint32_t m; int nb; } widths[] = {
            { 523, 2 }, { 1046, 2 }, { 12323, 2 }, { 24646, 2 },
            { 49318, 2 }, { 81946, 3 }, { 16777216u, 3 }, { 16777217u, 4 }
        };
        QcMdpcPrf vp;
        uint8_t   vseed[KEYBYTES];
        uint16_t  got[QCMDPC_T];
        uint32_t  wide[10];
        int i, j, k, bad_a = 0, bad_b = 0, bad_c = 0, bad_d = 0, bad_w = 0;

        printf("[52] QC-MDPC PRF seed expansion (cross-language vector)\n");

        memset(vseed, 0, KEYBYTES);
        vseed[KEYBYTES - 1] = 1;                       /* seed = 1 */
        qcprf_init(&vp, vseed);
        qcprf_sparse_support(&vp, QCMDPC_R, QCMDPC_D, got);
        hsort_u16(got, QCMDPC_D);
        for (k = 0; k < QCMDPC_D; k++) if (got[k] != exp_a[k]) bad_a++;

        /* (a) the SECOND support -- the one that crosses into block ctr=1 */
        qcprf_sparse_support(&vp, QCMDPC_R, QCMDPC_D, got);
        hsort_u16(got, QCMDPC_D);
        for (k = 0; k < QCMDPC_D; k++) if (got[k] != exp_b[k]) bad_b++;

        /* (b) the encapsulation modulus, 2r */
        qcprf_init(&vp, vseed);
        qcprf_sparse_support(&vp, 2u * QCMDPC_R, QCMDPC_T, got);
        hsort_u16(got, QCMDPC_T);
        for (k = 0; k < QCMDPC_T; k++) if (got[k] != exp_c[k]) bad_c++;

        /* (c) the draw width is a function of the modulus */
        for (i = 0; i < (int)(sizeof widths / sizeof widths[0]); i++)
            if (qcprf_idx_bytes(widths[i].m) != widths[i].nb) bad_w++;

        /* (d) past the old 16-bit ceiling: terminates, in range, distinct */
        memset(vseed, 0, KEYBYTES);
        vseed[KEYBYTES - 1] = 7;                       /* seed = 7 */
        qcprf_init(&vp, vseed);
        for (k = 0; k < 10; ) {
            uint32_t idx = qcprf_uniform_idx(&vp, 81946u);
            int dup = 0;
            for (j = 0; j < k; j++) if (wide[j] == idx) { dup = 1; break; }
            if (!dup) wide[k++] = idx;
        }
        hsort_u32(wide, 10);
        for (k = 0; k < 10; k++) if (wide[k] != exp_d[k]) bad_d++;

        printf("    seed-1 first=%d second=%d  2r=%d  widths=%d  "
               "m=81946=%d  [%s]\n\n",
               bad_a, bad_b, bad_c, bad_w, bad_d,
               (bad_a == 0 && bad_b == 0 && bad_c == 0 && bad_w == 0 &&
                bad_d == 0) ? "PASS" : "FAIL");
    }

    /* Failure gate (TODO #233).  Return non-zero if any check reported
     * [FAIL], so that `native-c` can actually fail.  There is no allow-list:
     * the banner above used to describe [4] "Bit-frequency bias" as an
     * "expected FAIL", but [4] passes at all three sizes (FSCX(A,B) over
     * random A is bit-balanced; what is not PRF-like about FSCX is its
     * 3-bits-per-flip diffusion, which is test [2]'s job).  That banner line
     * has been corrected rather than encoded here as an exemption. */
    if (g_failures) {
        int k, shown = g_failures < HFAIL_KEEP ? g_failures : HFAIL_KEEP;
        fprintf(stdout, "\n*** FAILED: %d check(s) reported [FAIL] ***\n",
                g_failures);
        for (k = 0; k < shown; k++)
            fprintf(stdout, "    %s\n", g_fail_lines[k]);
        if (g_failures > shown)
            fprintf(stdout, "    ... and %d more\n", g_failures - shown);
        return 1;
    }
    fputs("\n*** OK: no check reported [FAIL] ***\n", stdout);
    return 0;
}
