/*  herradura.h — Herradura Cryptographic Suite, header-only shared library v1.9.78
    v1.9.78: HCRED — Hybrid Ring-LWR + Stern-F credential (C port; TODO #128 Batch 4b).
    v1.9.16: HPKS-Stern-Ring — OR-composed Stern ring signature (TODO #78.I).
    v1.8.8: ATOMIC_VAR_INIT removed — direct = 0 init for C23/GCC 13+ compatibility.
    v1.8.0: KDF domain constant — ba_rnl_kdf_seed: ROL(k,n/8) XOR _RNL_KDF_DC (TODO #38).
    v1.6.1: stern_hash DS parameter — closes QRO gap for Theorem 17 (TODO #36).
    v1.6.0: stern_hash HFSCX-256 finalizer — eliminates range compression (TODO #43).
    v1.5.41: rnl_lift centered rounding (TODO #37).
    v1.5.40: stern_apply_perm made branchless (mask = -(v_bit)) — TODO #41.
    v1.5.24

    Copyright (C) 2024-2026 Omar Alejandro Herrera Reyna

    This program is free software: you can redistribute it and/or modify
    it under the terms of the MIT License or the GNU General Public License
    as published by the Free Software Foundation, either version 3 of the License,
    or (at your option) any later version.

    Under the terms of the GNU General Public License, please also consider that:

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.

    Protocols: HKEX-GF, HSKE, HPKS, HPKE (classical); HSKE-NL-A1/A2, HKEX-RNL,
    HPKS-NL, HPKE-NL (NL/PQC); HPKS-Stern-F, HPKE-Stern-F (code-based PQC).
    All operate at KEYBITS=256.
*/

#ifndef HERRADURA_H
#define HERRADURA_H

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _POSIX_THREADS
#  include <pthread.h>
#else
#  include <stdatomic.h>
#endif

/* explicit_bzero is in glibc, musl and the BSDs, but not in macOS (TODO #483).
 * There, the wipe calls memset through a volatile function pointer, which the
 * compiler cannot prove is memset and so cannot drop as a dead store (the
 * OPENSSL_cleanse technique).  CI's macos job builds and runs it; defining
 * HKX_PORTABLE_BZERO forces the same path on any other system, to test it there.
 * Windows (mingw-w64, TODO #484) has no explicit_bzero either and takes the same
 * path, which keeps <windows.h> and its macros out of this header. */
#if defined(__APPLE__) || defined(_WIN32) || defined(HKX_PORTABLE_BZERO)
static void *(*const volatile hkx_memset_v)(void *, int, size_t) = memset;
static inline void hkx_explicit_bzero(void *p, size_t n) { hkx_memset_v(p, 0, n); }
#  define explicit_bzero hkx_explicit_bzero
#endif

/* The system CSPRNG as a FILE * (TODO #484).  Every C draw is an fread from a
 * handle this returns, so each port of the suite keeps one entropy path.  On
 * POSIX it is /dev/urandom.  Windows has no such device: there the handle is the
 * read end of a pipe that a thread fills from rand_s, the C runtime's interface
 * to RtlGenRandom (the system CSPRNG), using only C-runtime calls so that
 * <windows.h> stays out of this header.  If rand_s ever fails, the thread
 * closes the pipe: the reader sees a short read, which every caller already
 * treats as fatal, so no draw proceeds on partial entropy.  The pipe is not
 * inherited by child processes. */
#ifdef _WIN32
#  include <io.h>
#  include <fcntl.h>
#  include <process.h>
int __cdecl rand_s(unsigned int *r);
static void __cdecl hkx_rng_pump(void *arg)
{
    int fd = (int)(intptr_t)arg;
    unsigned int w[256];
    for (;;) {
        size_t i;
        for (i = 0; i < sizeof w / sizeof w[0]; i++)
            if (rand_s(&w[i]) != 0) break;
        if (i != sizeof w / sizeof w[0]) break;
        if (_write(fd, w, (unsigned)sizeof w) != (int)sizeof w) break;
    }
    explicit_bzero(w, sizeof w);
    _close(fd);
}
static FILE *hkx_urandom_open(void)
{
    int fds[2];
    if (_pipe(fds, 65536, _O_BINARY | _O_NOINHERIT) != 0) return NULL;
    if (_beginthread(hkx_rng_pump, 0, (void *)(intptr_t)fds[1]) == (uintptr_t)-1) {
        _close(fds[0]); _close(fds[1]);
        return NULL;
    }
    FILE *f = _fdopen(fds[0], "rb");
    if (!f) _close(fds[0]);          /* the pump's next write fails; it exits */
    return f;
}
#else
static FILE *hkx_urandom_open(void) { return fopen("/dev/urandom", "rb"); }
#endif

/* ─────────────────────────────────────────────────────────────────────────────
 * Key-size parameters
 * ───────────────────────────────────────────────────────────────────────────── */

#define KEYBITS  256
#define KEYBYTES (KEYBITS / 8)
#define I_VALUE  (KEYBITS / 4)       /* 64  for 256-bit */
#define R_VALUE  (3 * KEYBITS / 4)   /* 192 for 256-bit */
/* NL-FSCX v1's step count in its three n/4-round modes until v10.0.0: the
 * HFSCX-256 compression function, HSKE-NL-A1's keystream and MAC key, and the
 * WOTS chain step (TODO #347).  v1 costs at most 2 bits per round (an exact
 * 1/4-per-round core, TODO #346), so n/4 = 64 rounds sat exactly at the
 * 128-bit collision bar.  3n/4 puts the proven trail floor at 384, 3x that
 * bar (SecurityProofs-10.md §11.70-§11.72).  Width-variable callers use
 * 3 * nbits / 4. */
#define V1_MODE_STEPS (3 * KEYBITS / 4)  /* 192 for 256-bit */

#if KEYBYTES < 2
#  error "KEYBITS must be >= 16"
#endif
/* KEYBITS is the DEFAULT width -- what BA_INIT and the fixed-width protocols
 * (HSKE, OPRF, the hash-based signatures) run at.  The GF(2^n) family takes its
 * width from its operands since TODO #383: ba_gf_poly() looks the polynomial
 * up by width and refuses an unlisted one (BA_E_NO_POLY, BITARRAY.md 4.6), which
 * replaced this build's `#if KEYBITS != 256 #error`. */

/* ─────────────────────────────────────────────────────────────────────────────
 * BitArray — variable width, big-endian octets (TODO #314 pass 2)
 *
 * BITARRAY.md is the normative specification; this is its C port, and
 * KAT/bitarray.json is the conformance oracle both are held to.
 *
 * The width is carried WITH the value and is never passed alongside it.  That
 * is the whole point of the type: TODO #313's four-way divergence begins with
 * two ports that were handed a declared width and ignored it, which is only
 * possible when the width and the value can be separated.
 *
 * Capacity is fixed (BA_MAX_BYTES) rather than heap-allocated so that value
 * semantics, stack allocation, arrays-of-BitArray, embedding in other structs
 * and the AVR/ARM footprints all survive.  Capacity is NOT observable: every
 * operation's result depends on nbits and the active octets only.
 * ───────────────────────────────────────────────────────────────────────────── */

/* Per-port capacity (BITARRAY.md 2).  256 for passes 2-5; widening it is a
   later decision that regenerates KAT/bitarray.json. */
#define BA_MAX_BITS  256
#define BA_MAX_BYTES (BA_MAX_BITS / 8)

typedef struct {
    uint16_t nbits;               /* active width, a multiple of 8, 16..BA_MAX_BITS */
    uint8_t  b[BA_MAX_BYTES];     /* big-endian; b[0] is the most significant octet */
} BitArray;

/* Declaration initialiser.  Every BitArray is born at the default width so a
   value can never be read before its width is set — the C form of "the width is
   carried with the value". */
#define BA_INIT { KEYBITS, {0} }

/* BITARRAY.md 5 — a closed set, identical in every port. */
typedef enum {
    BA_OK = 0,
    BA_E_WIDTH,
    BA_E_MIXED_WIDTH,
    BA_E_LENGTH,
    BA_E_RANGE,
    BA_E_LOSSY,
    BA_E_HEXDIGIT,
    BA_E_NO_POLY,
    BA_E_ENTROPY
} BaStatus;

static const char *ba_status_name(BaStatus s)
{
    switch (s) {
    case BA_OK:             return "BA_OK";
    case BA_E_WIDTH:        return "E_WIDTH";
    case BA_E_MIXED_WIDTH:  return "E_MIXED_WIDTH";
    case BA_E_LENGTH:       return "E_LENGTH";
    case BA_E_RANGE:        return "E_RANGE";
    case BA_E_LOSSY:        return "E_LOSSY";
    case BA_E_HEXDIGIT:     return "E_HEXDIGIT";
    case BA_E_NO_POLY:      return "E_NO_POLY";
    case BA_E_ENTROPY:      return "E_ENTROPY";
    }
    return "E_UNKNOWN";
}

/* No operation here has a silent failure mode (BITARRAY.md 5).  The fallible
   surface is ba_try_*, which RETURNS a BaStatus and never aborts — that is what
   tests/kat/verify_bitarray_c.c exercises, since a conformance vector pins the error
   CODE and must be able to observe it.  The ba_* names keep their existing void
   signatures and call the ba_try_* form, reporting through BA_FAIL: at the
   protocol layer every one of these conditions is a BUG (a mixed width, an
   invalid width), not an input to be handled, and the suite has no error
   plumbing to thread a status through.  A consumer may define BA_FAIL before
   including this header. */
#ifndef BA_FAIL
#define BA_FAIL(code, what) do {                                              \
        fprintf(stderr, "herradura: %s in %s\n", ba_status_name(code), (what)); \
        abort();                                                              \
    } while (0)
#endif

/* Branch hint and a cold noreturn attribute for the width guard's failure arm.
   Both degrade to nothing on a compiler that lacks them -- the check is still
   correct there, only marginally slower. */
#if defined(__GNUC__) || defined(__clang__)
#  define BA_UNLIKELY(x)     __builtin_expect(!!(x), 0)
#  define BA_NORETURN_COLD   __attribute__((noreturn, cold, noinline))
#else
#  define BA_UNLIKELY(x)     (x)
#  define BA_NORETURN_COLD
#endif

/* BITARRAY.md 2: a positive multiple of 8, at least 16, at most the capacity. */
static BaStatus ba_check_width(int n)
{
    if (n <= 0 || (n % 8) != 0) return BA_E_WIDTH;
    if (n < 16)                 return BA_E_WIDTH;   /* fscx needs two octets */
    if (n > BA_MAX_BITS)        return BA_E_WIDTH;
    return BA_OK;
}

/* Active octet count.  The one place a width becomes a loop bound -- which is
   why the width is VALIDATED here and not only where it is set (TODO #324).
   ba_set_width and ba_same_width guard the WRITE path and the binary-operation
   path; a unary READ of a width that was never set had no guard at all, so a
   BitArray declared without BA_INIT reached this line with whatever the stack
   held and returned it as a loop bound.  Measured: an uninitialised local gave
   nbits = 65278, i.e. 8159 octets over a 32-octet buffer.  There are 35 call
   sites and they cannot each be audited to check before use -- ba_rand itself
   calls this function one line BEFORE its own check -- so the guarantee belongs
   at the choke point rather than at each caller.

   The check is one unsigned comparison plus one mask rather than a call to
   ba_check_width, with a cold noreturn failure arm, and it rejects exactly the
   same set -- asserted against ba_check_width over every uint16_t value by
   tools/check_ba_width_guard.c, run by tools/poison_build.sh.  COST, measured rather than assumed, and the first two
   answers were both wrong: an A/B against an otherwise byte-identical header
   put ba_fscx_revolve(i = 64) at 0.854 vs 0.742 us/op, +15%.  That was NOT the
   check.  ba_m_pow2_mul and ba_one_plus_m_pow2_mul called ba_nbytes in the LOOP
   CONDITION, so a bound every other site binds to a local was re-read per octet
   and the noreturn arm stopped the compiler hoisting it.  With those two bounds
   hoisted the guard measures 0.7460 against 0.7471 -- free -- and the hoist is
   an improvement independent of the guard.  An earlier figure of 17.5% on
   ba_gf_mul was a measurement artefact: the benchmark did not consume its
   result, so the new cold attribute let the whole loop be eliminated. */
BA_NORETURN_COLD static void ba_nbytes_bad(void)
{
    BA_FAIL(BA_E_WIDTH, "ba_nbytes");
}

/* The same count WITHOUT the check, for use ONLY where the caller has already
   validated the same BitArray in the same function.  ba_try_xor, ba_try_and,
   ba_try_or, ba_try_compare and ba_try_fscx each call ba_same_width one line
   above, and that checks BOTH operands -- so re-checking is redundant work in
   the suite's five hottest primitives (measured: +15% on ba_fscx_revolve at
   i = 64, where the check would be paid 64 times per call).  This is the guard
   placed at the boundary ONCE, not the guard weakened; every use of this form
   sits directly below a ba_same_width or ba_check_width on the same value. */
static int ba_nbytes_unchecked(const BitArray *a) { return a->nbits / 8; }

static int ba_nbytes(const BitArray *a)
{
    unsigned n = a->nbits;
    /* valid iff n is a multiple of 8 and 16 <= n <= BA_MAX_BITS */
    if (BA_UNLIKELY((n & 7u) != 0u || n - 16u > (unsigned)(BA_MAX_BITS - 16)))
        ba_nbytes_bad();
    return (int)(n / 8);
}

static BaStatus ba_try_set_width(BitArray *a, int n)
{
    BaStatus st = ba_check_width(n);
    if (st != BA_OK) return st;
    a->nbits = (uint16_t)n;
    return BA_OK;
}

static void ba_set_width(BitArray *a, int n)
{
    BaStatus st = ba_try_set_width(a, n);
    if (st != BA_OK) BA_FAIL(st, "ba_set_width");
}

/* BITARRAY.md 3: a binary operation REQUIRES equal widths.  Never coerced. */
static BaStatus ba_same_width(const BitArray *a, const BitArray *b)
{
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (ba_check_width(b->nbits) != BA_OK) return BA_E_WIDTH;
    return a->nbits == b->nbits ? BA_OK : BA_E_MIXED_WIDTH;
}

static void ba_zero_w(BitArray *dst, int n)
{
    ba_set_width(dst, n);
    memset(dst->b, 0, sizeof dst->b);
}

/* Arrays and struct members cannot carry BA_INIT, so they are initialised at
   run time.  Both forms exist for the same reason the initialiser does: a
   BitArray whose width was never set is the one thing this type must make
   impossible to read. */
static void ba_init_array(BitArray *arr, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        arr[i].nbits = KEYBITS;
        memset(arr[i].b, 0, sizeof arr[i].b);
    }
}

#define BA_ARRAY(name, count) \
    BitArray name[count]; ba_init_array(name, count); ba_init_array((name), (count))

/* ─────────────────────────────────────────────────────────────────────────────
 * BitArray primitives
 * ───────────────────────────────────────────────────────────────────────────── */

/* Fill dst with ba_nbytes(dst) random octets from urnd (/dev/urandom).
   A short read is BA_E_ENTROPY and never proceeds with partial entropy. */
static void ba_rand(BitArray *dst, FILE *urnd)
{
    size_t nb = (size_t)ba_nbytes(dst);
    if (ba_check_width(dst->nbits) != BA_OK) BA_FAIL(BA_E_WIDTH, "ba_rand");
    if (fread(dst->b, 1, nb, urnd) != nb) {
        fputs("ERROR: could not read from /dev/urandom\n", stderr);
        exit(1);
    }
}

/* dst = a XOR b at the common width.  Aliasing dst == a or dst == b is safe.
   BITARRAY.md 4.2; a width mismatch is BA_E_MIXED_WIDTH, never a coercion. */
static BaStatus ba_try_xor(BitArray *dst, const BitArray *a, const BitArray *b)
{
    int i, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) return st;
    nb = ba_nbytes_unchecked(a);   /* ba_same_width just validated */
    dst->nbits = a->nbits;
    for (i = 0; i < nb; i++)
        dst->b[i] = a->b[i] ^ b->b[i];
    return BA_OK;
}

static void ba_xor(BitArray *dst, const BitArray *a, const BitArray *b)
{
    BaStatus st = ba_try_xor(dst, a, b);
    if (st != BA_OK) BA_FAIL(st, "ba_xor");
}

/* dst = a AND b / a OR b / NOT a at the common width (BITARRAY.md 4.2). */
static BaStatus ba_try_and(BitArray *dst, const BitArray *a, const BitArray *b)
{
    int i, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) return st;
    nb = ba_nbytes_unchecked(a);   /* ba_same_width just validated */
    dst->nbits = a->nbits;
    for (i = 0; i < nb; i++) dst->b[i] = a->b[i] & b->b[i];
    return BA_OK;
}

static BaStatus ba_try_or(BitArray *dst, const BitArray *a, const BitArray *b)
{
    int i, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) return st;
    nb = ba_nbytes_unchecked(a);   /* ba_same_width just validated */
    dst->nbits = a->nbits;
    for (i = 0; i < nb; i++) dst->b[i] = a->b[i] | b->b[i];
    return BA_OK;
}

static BaStatus ba_try_not(BitArray *dst, const BitArray *a)
{
    int i, nb;
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    nb = ba_nbytes(a);
    dst->nbits = a->nbits;
    for (i = 0; i < nb; i++) dst->b[i] = (uint8_t)(a->b[i] ^ 0xFF);
    return BA_OK;
}

/* Returns 1 if a == b, 0 otherwise — WIDTH and value (BITARRAY.md 4.5).
   A width mismatch is false rather than an error: an equality test is a
   question, not an operation on a shared width. */
/* SA-08: constant-time equality — XOR-accumulate all bytes before comparing. */
static int ba_equal(const BitArray *a, const BitArray *b)
{
    uint8_t diff = 0;
    int i, nb;
    if (a->nbits != b->nbits) return 0;
    nb = ba_nbytes(a);
    for (i = 0; i < nb; i++)
        diff |= a->b[i] ^ b->b[i];
    return diff == 0;
}

/* -1 / 0 / +1, unsigned big-endian lexicographic (BITARRAY.md 4.5).  CT: scans
   every octet and folds, with no early exit. */
static BaStatus ba_try_compare(int *out, const BitArray *a, const BitArray *b)
{
    int i, nb, res = 0;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) return st;
    nb = ba_nbytes_unchecked(a);   /* ba_same_width just validated */
    for (i = 0; i < nb; i++) {
        int gt = (a->b[i] > b->b[i]);
        int lt = (a->b[i] < b->b[i]);
        int undecided = (res == 0);
        res += undecided * (gt - lt);
    }
    *out = res;
    return BA_OK;
}

/* Bit i counted from the LSB: i = 0 is the low bit of the last octet. */
static BaStatus ba_try_bit(int *out, const BitArray *a, int i)
{
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (i < 0 || i >= a->nbits) return BA_E_RANGE;
    *out = (a->b[ba_nbytes(a) - 1 - i / 8] >> (i % 8)) & 1;
    return BA_OK;
}

/* Constant-time equality for 32-byte buffers. */
/* SA-09: XOR-accumulate all bytes before comparing — no early exit. */
static int ct_eq32(const uint8_t *a, const uint8_t *b)
{
    uint8_t diff = 0;
    int i;
    for (i = 0; i < 32; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

/* Constant-time equality for KEYBYTES-byte buffers. */
/* SA-10: XOR-accumulate all bytes before comparing — no early exit. */
static int ct_eq_keybytes(const uint8_t *a, const uint8_t *b)
{
    uint8_t diff = 0;
    int i;
    for (i = 0; i < KEYBYTES; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

/* Print label + hex representation of a + newline, at a's own width. */
static void ba_print_hex(const char *label, const BitArray *a)
{
    int i, nb = ba_nbytes(a);
    printf("%s", label);
    for (i = 0; i < nb; i++)
        printf("%02x", a->b[i]);
    putchar('\n');
}

/* Popcount over the active octets (BITARRAY.md 4.5). */
static int ba_popcount(const BitArray *a)
{
    int i, nb = ba_nbytes(a), n = 0;
    for (i = 0; i < nb; i++) n += __builtin_popcount(a->b[i]);
    return n;
}

/* All active octets zero (BITARRAY.md 4.5). */
static int ba_is_zero(const BitArray *a)
{
    uint8_t acc = 0;
    int i, nb = ba_nbytes(a);
    for (i = 0; i < nb; i++) acc |= a->b[i];
    return acc == 0;
}

/* ── width change (BITARRAY.md 4.4) ─────────────────────────────────────────
   truncate keeps the HIGH bits — the big-endian PREFIX.  That rule settles
   TODO #313's split and is the representation-natural one: truncating a
   big-endian octet string is a SLICE, where low-bit truncation is arithmetic,
   and arithmetic is where the four ports diverged.  There is exactly one
   truncation, here, which is #314's reason 1 realised. */
static BaStatus ba_try_truncate(BitArray *dst, const BitArray *a, int m)
{
    BaStatus st = ba_check_width(m);
    if (st != BA_OK) return st;
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (m > a->nbits) return BA_E_WIDTH;
    memmove(dst->b, a->b, (size_t)(m / 8));
    dst->nbits = (uint16_t)m;
    return BA_OK;
}

/* extend appends zero octets on the LOW side. */
static BaStatus ba_try_extend(BitArray *dst, const BitArray *a, int m)
{
    int nb = ba_nbytes(a);
    BaStatus st = ba_check_width(m);
    if (st != BA_OK) return st;
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (m < a->nbits) return BA_E_WIDTH;
    memmove(dst->b, a->b, (size_t)nb);
    memset(dst->b + nb, 0, (size_t)(m / 8 - nb));
    dst->nbits = (uint16_t)m;
    return BA_OK;
}

/* Narrowing that would discard a set bit is BA_E_LOSSY, not a result. */
static BaStatus ba_try_resize_exact(BitArray *dst, const BitArray *a, int m)
{
    int i, nb;
    BaStatus st = ba_check_width(m);
    if (st != BA_OK) return st;
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (m >= a->nbits) return ba_try_extend(dst, a, m);
    nb = ba_nbytes(a);
    for (i = m / 8; i < nb; i++)
        if (a->b[i]) return BA_E_LOSSY;
    return ba_try_truncate(dst, a, m);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * FSCX primitives
 * ───────────────────────────────────────────────────────────────────────────── */

/* Full Surroundings Cyclic XOR:
   result = a XOR b XOR ROL(a) XOR ROL(b) XOR ROR(a) XOR ROR(b)
   Fused single-pass; requires KEYBYTES >= 2. */
static BaStatus ba_try_fscx(BitArray *result, const BitArray *a, const BitArray *b)
{
    uint8_t a_msbit, b_msbit, a_lsbit, b_lsbit;
    int i, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) return st;
    nb = ba_nbytes_unchecked(a);   /* ba_same_width just validated */

    a_msbit = a->b[0] >> 7;
    b_msbit = b->b[0] >> 7;
    a_lsbit = a->b[nb - 1] & 1;
    b_lsbit = b->b[nb - 1] & 1;

    result->nbits = a->nbits;
    result->b[0] = a->b[0] ^ b->b[0]
        ^ (uint8_t)((a->b[0] << 1) | (a->b[1] >> 7))
        ^ (uint8_t)((b->b[0] << 1) | (b->b[1] >> 7))
        ^ (uint8_t)((a->b[0] >> 1) | (a_lsbit << 7))
        ^ (uint8_t)((b->b[0] >> 1) | (b_lsbit << 7));

    for (i = 1; i < nb - 1; i++)
        result->b[i] = a->b[i] ^ b->b[i]
            ^ (uint8_t)((a->b[i] << 1) | (a->b[i + 1] >> 7))
            ^ (uint8_t)((b->b[i] << 1) | (b->b[i + 1] >> 7))
            ^ (uint8_t)((a->b[i] >> 1) | (a->b[i - 1] << 7))
            ^ (uint8_t)((b->b[i] >> 1) | (b->b[i - 1] << 7));

    result->b[nb - 1] = a->b[nb-1] ^ b->b[nb-1]
        ^ (uint8_t)((a->b[nb-1] << 1) | a_msbit)
        ^ (uint8_t)((b->b[nb-1] << 1) | b_msbit)
        ^ (uint8_t)((a->b[nb-1] >> 1) | (a->b[nb-2] << 7))
        ^ (uint8_t)((b->b[nb-1] >> 1) | (b->b[nb-2] << 7));
    return BA_OK;
}

static void ba_fscx(BitArray *result, const BitArray *a, const BitArray *b)
{
    BaStatus st = ba_try_fscx(result, a, b);
    if (st != BA_OK) BA_FAIL(st, "ba_fscx");
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Closed-form FSCX_REVOLVE (TODO #213)
 *
 * FSCX and FSCX_REVOLVE keep their definitions exactly; this is an evaluation
 * strategy, not a redefinition, and it is bit-identical to the loop it replaces.
 *
 * Identify a BitArray with a polynomial in GF(2)[x]/(x^n + 1) (n = KEYBITS,
 * bit j <-> coefficient of x^j), so ROL(v, s) = x^s * v and ROR(v, s) = x^-s * v.
 * Then FSCX(A, B) = M * (A + B) with M = 1 + x + x^(n-1), and iterating with B
 * held constant telescopes to
 *
 *     FSCX_REVOLVE(A, B, i) = M^i * A + T_i * B,   T_i = M * S_i
 *
 * In characteristic 2 squaring is the Frobenius endomorphism, so
 *
 *     M^(2^u) = 1 + x^(2^u) + x^-(2^u)
 *
 * is still a THREE-term polynomial however large u gets.  Multiplying by it is
 * two rotations and two XORs — one FSCX step with stride 2^u instead of 1 — so
 * no dense polynomial multiplication appears anywhere.  M^i costs one sparse
 * step per set bit of i; S_i = sum_{j=0..i-1} M^j costs one sparse step per bit
 * of i plus one more per set bit.  At KEYBITS=256 that is 10 sparse steps for
 * i = n/4 = 64 (encrypt) and 13 for r = 3n/4 = 192 (decrypt), against 64 and
 * 192 FSCX rounds.  S_i and T_i are named as in
 * SecurityProofsCode/fscx_revolve_corank.py.
 *
 * Only classical FSCX_REVOLVE telescopes this way.  The NL-FSCX variants are
 * non-linear by construction and stay iterative.
 * ───────────────────────────────────────────────────────────────────────────── */

/* Step count below which the plain loop beats the closed form (TODO #213).
   Measured at KEYBITS=256 with gcc -O2: the loop wins to 4 steps, the closed
   form from 8 on. */
#define FSCX_CLOSED_FORM_MIN_STEPS 8

/* dst = ROL(src, s), 0 <= s < KEYBITS.  dst must not alias src.
   Split into two straight runs rather than indexing with a modulo: byte_shift
   is < KEYBYTES, so the wrap happens exactly once and a division per byte is
   pure waste. */
static void ba_rol_bits(BitArray *dst, const BitArray *src, int s)
{
    int nb = ba_nbytes(src), byte_shift, bit_shift, i, split;

    if (ba_check_width(src->nbits) != BA_OK) BA_FAIL(BA_E_WIDTH, "ba_rol_bits");
    /* BITARRAY.md 4.3: s is reduced modulo the width first, mathematically --
       C's % can return a negative remainder and must be corrected. */
    s %= src->nbits;
    if (s < 0) s += src->nbits;
    byte_shift = s >> 3;
    bit_shift  = s & 7;
    split      = nb - byte_shift;
    dst->nbits = src->nbits;

    if (bit_shift == 0) {
        for (i = 0; i < split; i++)
            dst->b[i] = src->b[i + byte_shift];
        for (; i < nb; i++)
            dst->b[i] = src->b[i - split];
    } else {
        int rsh = 8 - bit_shift;
        for (i = 0; i < split - 1; i++)
            dst->b[i] = (uint8_t)((src->b[i + byte_shift] << bit_shift)
                                  | (src->b[i + byte_shift + 1] >> rsh));
        dst->b[split - 1] = (uint8_t)((src->b[nb - 1] << bit_shift)
                                      | (src->b[0] >> rsh));
        for (i = split; i < nb - 1; i++)
            dst->b[i] = (uint8_t)((src->b[i - split] << bit_shift)
                                  | (src->b[i - split + 1] >> rsh));
        if (split < nb)
            dst->b[nb - 1] = (uint8_t)((src->b[byte_shift - 1] << bit_shift)
                                       | (src->b[byte_shift] >> rsh));
    }
}

/* ROR(src, s) -- BITARRAY.md 4.3, defined as the opposite rotation. */
static void ba_ror_bits(BitArray *dst, const BitArray *src, int s)
{
    ba_rol_bits(dst, src, -s);
}

/* v = M^(2^u) * v = v ^ ROL(v, s) ^ ROR(v, s), with s = 2^u mod KEYBITS passed
   in already reduced.  s == 0 means M^(2^u) collapses to 1 + 1 + 1 = 1, the
   identity, so v is left alone. */
static void ba_m_pow2_mul(BitArray *v, int s)
{
    BitArray l = BA_INIT, r = BA_INIT;
    int i, nb;

    if (s == 0)
        return;
    ba_rol_bits(&l, v, s);
    ba_ror_bits(&r, v, s);
    nb = ba_nbytes(v);   /* hoisted: a loop bound is read once, not per octet */
    for (i = 0; i < nb; i++)
        v->b[i] ^= (uint8_t)(l.b[i] ^ r.b[i]);
}

/* v = (1 + M^(2^u)) * v = ROL(v, s) ^ ROR(v, s).  The constant terms cancel, so
   this is sparser still: two rotations and one XOR.  s == 0 makes the factor
   1 + 1 = 0. */
static void ba_one_plus_m_pow2_mul(BitArray *v, int s)
{
    BitArray l = BA_INIT, r = BA_INIT;
    int i, nb;

    if (s == 0) {
        memset(v->b, 0, (size_t)ba_nbytes(v));
        return;
    }
    ba_rol_bits(&l, v, s);
    ba_ror_bits(&r, v, s);
    nb = ba_nbytes(v);   /* hoisted: a loop bound is read once, not per octet */
    for (i = 0; i < nb; i++)
        v->b[i] = (uint8_t)(l.b[i] ^ r.b[i]);
}

/* FSCX_REVOLVE: iterate fscx(a, b) steps times keeping b constant.
   Evaluated in closed form — O(log steps) rotate-XOR steps, bit-identical to
   the O(steps) loop (TODO #213). */
static void ba_fscx_revolve(BitArray *result, const BitArray *a,
                             const BitArray *b, int steps)
{
    BitArray acc = BA_INIT, q = BA_INIT, s_acc = BA_INIT;
    int strides[64], nstr = 0, i, u, s, rem;

    /* Below the measured crossover the O(steps) loop is simply cheaper: the
       closed form pays a fixed setup that ~8 FSCX rounds have not yet earned
       back.  The threshold is a tuning constant, not a semantic one — both
       branches produce identical bytes.  No shipped call site lands here (every
       one uses I_VALUE = n/4 or R_VALUE = 3n/4), but ba_fscx_revolve is part of
       a header-only library that external code includes directly. */
    if (steps < FSCX_CLOSED_FORM_MIN_STEPS) {
        BitArray buf[2]; ba_init_array(buf, 2);
        int idx = 0;
        buf[0] = *a;
        for (i = 0; i < steps; i++) {
            ba_fscx(&buf[1 - idx], &buf[idx], b);
            idx ^= 1;
        }
        *result = buf[idx];
        return;
    }

    /* M^steps * A, building the stride table 2^u mod n by doubling as we
       go so nothing overflows for a large step count.  n is the operands'
       width (TODO #383: it was KEYBITS, and the accumulator below was born at
       256 bits, so a narrower closed-form call failed E_MIXED_WIDTH). */
    {
        BaStatus st = ba_same_width(a, b);
        if (st != BA_OK) BA_FAIL(st, "ba_fscx_revolve");
    }
    acc = *a;
    s = 1 % a->nbits;
    for (rem = steps; rem; rem >>= 1) {
        strides[nstr++] = s;
        if (rem & 1)
            ba_m_pow2_mul(&acc, s);
        s = (s * 2) % a->nbits;
    }

    /* S_steps * B, from the recurrence
           S_k(Y) = (1 + Y) * S_{k/2}(Y^2) + [k odd] * (Y^2)^(k/2)
       walked from the deepest level up.  With Y = M^(2^u) at level u both
       multipliers are sparse, and k at level u is just steps >> u.  s_acc
       carries S_k(Y) * B; q carries the correction (Y^2)^(k/2) * B. */
    ba_zero_w(&s_acc, a->nbits);         /* S_0 = 0 */
    q = *b;                              /* M^0 * B = B */
    for (u = nstr - 1; u >= 0; u--) {
        ba_one_plus_m_pow2_mul(&s_acc, strides[u]);
        if ((steps >> u) & 1) {
            for (i = 0; i < a->nbits / 8; i++)
                s_acc.b[i] ^= q.b[i];
            ba_m_pow2_mul(&q, strides[u]);
        }
    }

    /* result = M^steps * A + T_steps * B, with T_steps = M * S_steps */
    ba_m_pow2_mul(&s_acc, strides[0]);
    ba_xor(result, &acc, &s_acc);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * GF(2^KEYBITS) arithmetic — carryless polynomial multiplication mod p(x)
 *
 * Primitive polynomial for GF(2^256): p(x) = x^256 + x^10 + x^5 + x^2 + 1
 *   Lower 256 bits = x^10 + x^5 + x^2 + 1 = 0x0425
 *   Big-endian 32-byte repr: bytes 0..29 = 0x00, byte30 = 0x04, byte31 = 0x25
 *
 * Generator g = x+1 = 3.
 * ───────────────────────────────────────────────────────────────────────────── */

static const BitArray GF_POLY = { KEYBITS, {
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0x04,0x25
} };

static const BitArray GF_GEN = { KEYBITS, {
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0x03
} };

/* Returns 1 if a is the zero element. */
/* Shift big-endian BitArray left by 1 bit.  Returns the MSB shifted out. */
static int ba_shl1(BitArray *a)
{
    int nb = ba_nbytes(a);
    int carry = (a->b[0] >> 7) & 1;
    int i;
    for (i = 0; i < nb - 1; i++)
        a->b[i] = (uint8_t)((a->b[i] << 1) | (a->b[i + 1] >> 7));
    a->b[nb - 1] <<= 1;
    return carry;
}

/* Shift big-endian BitArray right by 1 bit (in-place).  Returns the LSB shifted out. */
static int ba_shr1(BitArray *a)
{
    int nb = ba_nbytes(a);
    int carry = a->b[nb - 1] & 1;
    int i;
    for (i = nb - 1; i > 0; i--)
        a->b[i] = (uint8_t)((a->b[i] >> 1) | (a->b[i - 1] << 7));
    a->b[0] >>= 1;
    return carry;
}

static BaStatus ba_gf_poly(BitArray *dst, int n);   /* defined with the BITARRAY.md ops */

/* dst = a * b mod poly at the operands' width (poly already looked up).
   SA-02/03: constant-time -- all branches are bitmask selects, so execution
   time is independent of either operand (the private key). */
static void gf_mul_poly_ba(BitArray *dst, const BitArray *a, const BitArray *b,
                           const BitArray *poly)
{
    BitArray r = BA_INIT, aa = BA_INIT, bb = BA_INIT;
    uint8_t bit_mask, carry_mask;
    int i, k, n = a->nbits, nb = ba_nbytes(a);
    ba_zero_w(&r, n);
    aa = *a;
    bb = *b;
    for (i = 0; i < n; i++) {
        /* CT: XOR aa into r iff LSB of bb is set */
        bit_mask = (uint8_t)(0u - (bb.b[nb - 1] & 1u));
        for (k = 0; k < nb; k++)
            r.b[k] ^= aa.b[k] & bit_mask;
        /* CT: reduce aa by poly iff its MSB is set */
        carry_mask = (uint8_t)(0u - (aa.b[0] >> 7));
        ba_shl1(&aa);
        for (k = 0; k < nb; k++)
            aa.b[k] ^= poly->b[k] & carry_mask;
        ba_shr1(&bb);
    }
    *dst = r;
}

/* The polynomial for a's width, or a hard failure: a GF(2^n) operation at a
   width with no listed polynomial is a caller bug (the CLIs screen widths at
   the PEM boundary), never a silent default (TODO #383). */
static void gf_poly_for(BitArray *poly, const BitArray *a, const char *what)
{
    BaStatus st = ba_gf_poly(poly, a->nbits);
    if (st != BA_OK) BA_FAIL(st, what);
}

/* GF(2^n) multiplication at the operands' common width: dst = a * b mod p(x). */
static void gf_mul_ba(BitArray *dst, const BitArray *a, const BitArray *b)
{
    BitArray poly = BA_INIT;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) BA_FAIL(st, "gf_mul_ba");
    gf_poly_for(&poly, a, "gf_mul_ba");
    gf_mul_poly_ba(dst, a, b, &poly);
}

/* SA-02: constant-time GF(2^n) exponentiation, n = base's width.
   Iterates exactly n times (no early exit on leading zeros) and uses CT
   select instead of a conditional call, so loop count and branch pattern are
   independent of the exponent (private key).  exp has base's width. */
static void gf_pow_ba(BitArray *dst, const BitArray *base, const BitArray *exp)
{
    BitArray r = BA_INIT, b = BA_INIT, e = BA_INIT, tmp = BA_INIT, poly = BA_INIT;
    uint8_t bit, sel;
    int i, k, n = base->nbits, nb;
    BaStatus st = ba_same_width(base, exp);
    if (st != BA_OK) BA_FAIL(st, "gf_pow_ba");
    gf_poly_for(&poly, base, "gf_pow_ba");
    nb = ba_nbytes(base);
    ba_zero_w(&r, n);
    r.b[nb - 1] = 1;   /* multiplicative identity */
    b = *base;
    e = *exp;
    for (i = 0; i < n; i++) {
        bit = e.b[nb - 1] & 1u;
        gf_mul_poly_ba(&tmp, &r, &b, &poly);   /* always compute r*b */
        sel = (uint8_t)(0u - bit);             /* 0xFF if bit set, 0x00 if not */
        for (k = 0; k < nb; k++)               /* CT select: r = bit ? tmp : r */
            r.b[k] = (r.b[k] & ~sel) | (tmp.b[k] & sel);
        gf_mul_poly_ba(&b, &b, &b, &poly);
        ba_shr1(&e);
    }
    *dst = r;
}

/* The generator g = x + 1 = 3 at width n. */
static void gf_gen_w(BitArray *g, int n)
{
    ba_zero_w(g, n);
    g->b[n / 8 - 1] = 0x03;
}

/* ord(g) at width n (TODO #423).  g = 3 generates all of GF(2^n)* at n = 64 and
 * 256 but a subgroup of index 15 at n = 32 and index 3 at n = 128 (under
 * GF_POLY), so ord(g) = (2^n - 1) / 15 = 0x11..11, (2^n - 1) / 3 = 0x55..55, or
 * 2^n - 1.  g^s depends on s mod ord(g) only: an HPKS scalar is reduced below
 * it when signed and must lie below it when verified. */
static void gf_gen_order_w(BitArray *ord, int n)
{
    int i;
    uint8_t fill = n == 32 ? 0x11 : n == 128 ? 0x55 : 0xFF;
    ba_zero_w(ord, n);
    for (i = 0; i < n / 8; i++) ord->b[i] = fill;
}

/* 1 if s < ord(g) at s's width (TODO #423).  s is a public signature value, so
 * this compares in variable time. */
static int hpks_s_below_order(const BitArray *s)
{
    BitArray ord = BA_INIT;
    int i;
    gf_gen_order_w(&ord, s->nbits);
    for (i = 0; i < s->nbits / 8; i++)
        if (s->b[i] != ord.b[i]) return s->b[i] < ord.b[i];
    return 0;
}

/* s = s mod ord(g), for s < 2^n - 1 (TODO #423): at most 14 subtractions.  The
 * result is published as the signature, so the loop may depend on it. */
static void hpks_reduce_s(BitArray *s)
{
    BitArray ord = BA_INIT;
    gf_gen_order_w(&ord, s->nbits);
    while (!hpks_s_below_order(s)) {
        int i, borrow = 0;
        for (i = s->nbits / 8 - 1; i >= 0; i--) {
            int d = (int)s->b[i] - (int)ord.b[i] - borrow;
            borrow = d < 0;
            s->b[i] = (uint8_t)(d + (borrow ? 256 : 0));
        }
    }
}

/* Returns 1 if pub is a valid, non-degenerate GF(2^KEYBITS)* public element:
 * neither the additive zero (not a group element at all) nor the
 * multiplicative identity g^0 = 1.  A pub of 1 collapses HKEX-GF/HPKS/HPKE
 * to trivially forgeable/decryptable degenerate cases — e.g. hpks_verify's
 * pub^e term becomes 1 regardless of e, so any (s, R=g^s) pair verifies
 * against any message (TODO #131). */
static int gf_pub_is_valid(const BitArray *pub)
{
    BitArray one = BA_INIT;
    if (ba_check_width(pub->nbits) != BA_OK) return 0;
    ba_zero_w(&one, pub->nbits);
    one.b[ba_nbytes(pub) - 1] = 1;
    if (ba_is_zero(pub)) return 0;
    if (ba_equal(pub, &one)) return 0;
    return 1;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 256-bit integer helpers (needed for NL-FSCX v2 and Schnorr arithmetic)
 * ───────────────────────────────────────────────────────────────────────────── */

/* BITARRAY.md 4.6: dst = (a + b) mod 2^n at the common width.  Named for what
   it computes since TODO #314 pass 6 -- it was ba_add256 and looped KEYBYTES,
   which is the shape that kept the NL-FSCX v1 round 256-only in C while Go,
   Python and Java derived the width from the operand.  Go's is AddMod2n. */
static void ba_add_mod2n(BitArray *dst, const BitArray *a, const BitArray *b)
{
    uint16_t carry = 0;
    int i, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) BA_FAIL(st, "ba_add_mod2n");
    nb = ba_nbytes(a);
    dst->nbits = a->nbits;
    for (i = nb - 1; i >= 0; i--) {
        uint16_t s = (uint16_t)a->b[i] + b->b[i] + carry;
        dst->b[i] = (uint8_t)s;
        carry = s >> 8;
    }
}

/* dst = (a - b) mod 2^n at the common width (was ba_sub256). */
static void ba_sub_mod2n(BitArray *dst, const BitArray *a, const BitArray *b)
{
    int16_t borrow = 0;
    int i, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) BA_FAIL(st, "ba_sub_mod2n");
    nb = ba_nbytes(a);
    dst->nbits = a->nbits;
    for (i = nb - 1; i >= 0; i--) {
        int16_t s = (int16_t)a->b[i] - (int16_t)b->b[i] - borrow;
        dst->b[i] = (uint8_t)(s & 0xFF);
        borrow = (s < 0) ? 1 : 0;
    }
}

/* shr1 of big-endian BitArray (right shift by 1 bit, non-destructive) */
static void ba_shr1_copy(BitArray *dst, const BitArray *src)
{
    int i, nb = ba_nbytes(src);
    dst->nbits = src->nbits;
    for (i = nb - 1; i > 0; i--)
        dst->b[i] = (uint8_t)((src->b[i] >> 1) | (src->b[i - 1] << 7));
    dst->b[0] = src->b[0] >> 1;
}

/* Cyclic left-rotation by k bits on KEYBYTES big-endian array.
   byte_shift = k/8 positions; bit_shift = k%8 bits within each byte. */
static void ba_rol_k(BitArray *dst, const BitArray *src, int k)
{
    int nb = ba_nbytes(src);
    int byte_shift = (k / 8) % nb;
    int bit_shift  = k % 8;
    int i;
    dst->nbits = src->nbits;
    if (bit_shift == 0) {
        for (i = 0; i < nb; i++)
            dst->b[i] = src->b[(i + byte_shift) % nb];
    } else {
        int rshift = 8 - bit_shift;
        for (i = 0; i < nb; i++)
            dst->b[i] = (uint8_t)((src->b[(i + byte_shift) % nb] << bit_shift)
                                | (src->b[(i + byte_shift + 1) % nb] >> rshift));
    }
}

/* ROL by n/4 bits -- the rotation the NL-FSCX v1 round and delta(B) both take.
   It was ba_rol64_256, a memcpy of a fixed 8 octets, and 64 is n/4 only at
   n = 256: that constant is what TODO #314 pass 6 had to make a function of the
   operand's width, since the other three ports already wrote it as n/4. */
static void ba_rol_quarter(BitArray *dst, const BitArray *src)
{
    ba_rol_k(dst, src, src->nbits / 4);
}

/* Low schoolbook multiply: dst = a*b mod 2^n at the common width (was
   ba_mul256).  BITARRAY.md 4.6; Go's is MulMod2n. */
static void ba_mul_mod2n(BitArray *dst, const BitArray *a, const BitArray *b)
{
    uint64_t acc[BA_MAX_BYTES];
    int i, j, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) BA_FAIL(st, "ba_mul_mod2n");
    nb = ba_nbytes(a);
    memset(acc, 0, sizeof(acc));
    for (i = 0; i < nb; i++)
        for (j = 0; j < nb - i; j++) {
            int ridx = nb - 1 - i - j;
            acc[ridx] += (uint64_t)a->b[nb - 1 - i] * b->b[nb - 1 - j];
        }
    dst->nbits = a->nbits;
    {
        uint64_t carry = 0;
        for (i = nb - 1; i >= 0; i--) {
            uint64_t s = acc[i] + carry;
            dst->b[i] = (uint8_t)s;
            carry = s >> 8;
        }
    }
}

/* dst = a*b mod (2^n - 1) at the operands' common width n (the order of
   GF(2^n)*).  Full 2n-bit schoolbook product, then (lo + hi) mod (2^n - 1),
   where hi*2^n + lo = a*b.  Width-generic since TODO #383 (was 256 only). */
static void ba_mul_mod_ord(BitArray *dst, const BitArray *a, const BitArray *b)
{
    uint8_t full[2 * BA_MAX_BYTES];   /* little-endian 2n-bit product */
    uint8_t lo[BA_MAX_BYTES];
    uint16_t carry;
    int i, j, all_ff, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) BA_FAIL(st, "ba_mul_mod_ord");
    nb = ba_nbytes(a);

    /* SA-04: removed `if (!ai) continue` — unconditional outer loop so
       execution time does not leak zero bytes in the private key scalar. */
    memset(full, 0, sizeof(full));
    for (i = 0; i < nb; i++) {
        uint8_t ai = a->b[nb - 1 - i];
        carry = 0;
        for (j = 0; j < nb; j++) {
            uint16_t prod = (uint16_t)ai * b->b[nb - 1 - j]
                            + full[i + j] + carry;
            full[i + j] = (uint8_t)prod;
            carry = prod >> 8;
        }
        {
            int k;
            /* SA-04: unconditional carry propagation — no early exit on carry==0 */
            for (k = i + nb; k < 2 * nb; k++) {
                uint16_t s = (uint16_t)full[k] + carry;
                full[k] = (uint8_t)s;
                carry = s >> 8;
            }
        }
    }
    carry = 0;
    for (i = 0; i < nb; i++) {
        uint16_t s = (uint16_t)full[i] + full[nb + i] + carry;
        lo[i] = (uint8_t)s;
        carry = s >> 8;
    }
    if (carry) {
        carry = 1;
        /* SA-04: unconditional carry propagation */
        for (i = 0; i < nb; i++) {
            uint16_t s = (uint16_t)lo[i] + carry;
            lo[i] = (uint8_t)s;
            carry = s >> 8;
        }
        if (carry) { memset(lo, 0, (size_t)nb); lo[0] = 1; }
    } else {
        /* SA-04: no early-exit break in all_ff scan */
        all_ff = 1;
        for (i = 0; i < nb; i++) all_ff &= (lo[i] == 0xFF);
        if (all_ff) memset(lo, 0, (size_t)nb);
    }
    dst->nbits = a->nbits;
    for (i = 0; i < nb; i++)
        dst->b[nb - 1 - i] = lo[i];
}

/* dst = (a - b) mod (2^n - 1) at the common width (was 256 only). */
static void ba_sub_mod_ord(BitArray *dst, const BitArray *a, const BitArray *b)
{
    int16_t borrow = 0;
    int i, all_ff, nb;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) BA_FAIL(st, "ba_sub_mod_ord");
    nb = ba_nbytes(a);
    dst->nbits = a->nbits;
    for (i = nb - 1; i >= 0; i--) {
        int16_t d = (int16_t)(uint16_t)a->b[i] - (uint16_t)b->b[i] + borrow;
        dst->b[i] = (uint8_t)d;
        borrow = d >> 8;
    }
    if (borrow) {
        /* SA-04: CT subtract-1 — propagate borrow unconditionally */
        uint16_t sub1 = 1;
        for (i = nb - 1; i >= 0; i--) {
            uint16_t d = (uint16_t)dst->b[i] - sub1;
            dst->b[i] = (uint8_t)d;
            sub1 = (d >> 8) & 1u;
        }
    }
    /* SA-04: no early-exit break in all_ff scan */
    all_ff = 1;
    for (i = 0; i < nb; i++) all_ff &= (dst->b[i] == 0xFF);
    if (all_ff) memset(dst->b, 0, (size_t)nb);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 256-bit NL-FSCX primitives
 * ───────────────────────────────────────────────────────────────────────────── */

static const BitArray ZERO_BA = { KEYBITS, {0} };
static const BitArray ONE_BA  = { KEYBITS, {
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0x01
} };

/* M^{-1} polynomial table for n=256: 256-bit bitmask split into four 64-bit words.
   Derived from GCD(1+x+x^255, x^256+1) in GF(2)[x]. */
static const uint64_t MINV256_TBL[4] = {
    UINT64_C(0xb6db6db6db6db6db),  /* k=0..63   */
    UINT64_C(0xdb6db6db6db6db6d),  /* k=64..127 */
    UINT64_C(0x6db6db6db6db6db6),  /* k=128..191 */
    UINT64_C(0xb6db6db6db6db6db)   /* k=192..255 */
};

/* M^{-1}(x).  At n = 256 the precomputed rotation table (MINV256_TBL).  At
   any other width M^(n/2-1) in closed form, fscx_revolve(x, 0, n/2-1) -- with
   B = 0 each FSCX step is just M -- which is M^-1 exactly when ord(M) divides
   n/2, i.e. at the powers of two; the M(v) = x check below refuses the rest,
   as Python's _m_inv does (TODO #356, #383). */
static void m_inv_ba(BitArray *result, const BitArray *x)
{
    BitArray r = BA_INIT, rot = BA_INIT;
    int k;
    if (x->nbits != 256) {
        BitArray z = BA_INIT, chk = BA_INIT;
        ba_zero_w(&z, x->nbits);
        ba_fscx_revolve(&r, x, &z, x->nbits / 2 - 1);
        ba_fscx(&chk, &r, &z);
        if (!ba_equal(&chk, x)) BA_FAIL(BA_E_WIDTH, "m_inv_ba (no M^-1 at this width)");
        *result = r;
        return;
    }
    r = *x;   /* k=0 term */
    for (k = 1; k < 256; k++) {
        if ((MINV256_TBL[k >> 6] >> (k & 63)) & 1) {
            ba_rol_k(&rot, x, k);
            ba_xor(&r, &r, &rot);
        }
    }
    *result = r;
}

/* NL-FSCX v1: fscx(A,B) XOR ROL((A+B) mod 2^n, n/4) */
static void nl_fscx_v1_ba(BitArray *result, const BitArray *a, const BitArray *b)
{
    BitArray f = BA_INIT, s = BA_INIT, m = BA_INIT;
    ba_fscx(&f, a, b);
    ba_add_mod2n(&s, a, b);
    ba_rol_quarter(&m, &s);
    ba_xor(result, &f, &m);
}

static void nl_fscx_revolve_v1_ba(BitArray *result, const BitArray *a,
                                   const BitArray *b, int steps)
{
    BitArray buf[2]; ba_init_array(buf, 2);
    int idx = 0, i;
    buf[0] = *a;
    for (i = 0; i < steps; i++) {
        nl_fscx_v1_ba(&buf[1 - idx], &buf[idx], b);
        idx ^= 1;
    }
    *result = buf[idx];
}

/* delta(B) = ROL(B * floor((B+1)/2) mod 2^n, n/4) */
static void nl_fscx_delta_v2_ba(BitArray *delta, const BitArray *b)
{
    BitArray b1 = BA_INIT, half = BA_INIT, prod = BA_INIT, one = BA_INIT;
    ba_zero_w(&one, b->nbits);
    one.b[b->nbits / 8 - 1] = 1;   /* 1 at b's width (TODO #383) */
    ba_add_mod2n(&b1, b, &one);
    half = b1; ba_shr1(&half);
    ba_mul_mod2n(&prod, b, &half);
    ba_rol_quarter(delta, &prod);
}

/* arc(d) = n - (longest cyclic run of zero bits in d); arc(0) = 0.  The length of
 * the shortest cyclic window holding every set bit of d (TODO #354). */
static int nl_v2_delta_arc(const BitArray *d)
{
    int n = d->nbits, f = -1, run = 0, best = 0, i;
#define NL_ARC_BIT(i) ((d->b[n / 8 - 1 - (i) / 8] >> ((i) % 8)) & 1)
    for (i = 0; i < n; i++) if (NL_ARC_BIT(i)) { f = i; break; }
    if (f < 0) return 0;
    for (i = 1; i <= n; i++) {        /* walk once round the ring from a set bit */
        if (NL_ARC_BIT((f + i) % n)) run = 0;
        else if (++run > best) best = run;
    }
#undef NL_ARC_BIT
    return n - best;
}

/* Refuses NL-FSCX v2 keys whose delta(B) has a short arc (TODO #354, v14.0.0):
 *
 *     valid  <=>  arc(delta(B)) > n/4
 *
 * arc(d) is the shortest cyclic window holding every set bit of d.  The screen
 * contains the affine class TODO #168 refused until v14.0.0: delta(B) in
 * {0, 2^(n-1)} has arc 0 or 1, and for exactly those keys the permutation
 *
 *     pi_B(A) = (fscx(A,B) + delta(B)) mod 2^n
 *
 * is GF(2)-affine (adding c is XOR iff c == 0 or c == 2^(n-1)), so HSKE-NL-A2 /
 * HPKE-NL collapse to a map a handful of known plaintexts recover.
 *
 * The wider cut is the weak class TODO #257 measured: keys whose delta has its set
 * bits in a short cyclic arc fail the per-round bar about half the time at
 * n = 19-23, longer arcs 0-3% (SecurityProofs-10.md §11.63, §11.78-§11.81).  A
 * uniformly drawn key has arc <= n/4 with probability about 2^-(3n/8), 2^-96 at
 * n = 256, so the screen never refuses a generated key in practice; what it
 * refuses is a key chosen by hand (a SESSION KEY PEM or a hex key, which anyone
 * can write), e.g. B = 1 (delta = 2^64, arc 1) or B = 2^95 (delta = 2^253).
 *
 * SCOPE.  Long-arc weak keys remain (§11.81.1: 0-2.4% of keys at n = 19-23 fail
 * with long arcs), and so do keys with tz(delta) >= 4 whose arc is long (the
 * zero-weight 3-round trails of §11.28.3: a random key loses at most 3 rounds with
 * probability 1/16).  Neither has a cheap signature.
 *
 * See SecurityProofs-7.md §11.19.2 and §11.28, SecurityProofs-10.md §11.81
 * (TODO #159, #168, #253, #354). */
static int nl_v2_key_is_valid(const BitArray *b)
{
    BitArray d = BA_INIT;
    nl_fscx_delta_v2_ba(&d, b);
    return nl_v2_delta_arc(&d) > b->nbits / 4;
}

/* NL-FSCX v2: (fscx(A,B) + delta(B)) mod 2^n */
static void nl_fscx_v2_ba(BitArray *result, const BitArray *a, const BitArray *b)
{
    BitArray f = BA_INIT, d = BA_INIT;
    ba_fscx(&f, a, b);
    nl_fscx_delta_v2_ba(&d, b);
    ba_add_mod2n(result, &f, &d);
}

/* NL-FSCX v2 inverse: A = B XOR M^{-1}((Y - delta(B)) mod 2^n) */
static void nl_fscx_v2_inv_ba(BitArray *result, const BitArray *y, const BitArray *b)
{
    BitArray d = BA_INIT, z = BA_INIT, mz = BA_INIT;
    nl_fscx_delta_v2_ba(&d, b);
    ba_sub_mod2n(&z, y, &d);
    m_inv_ba(&mz, &z);
    ba_xor(result, b, &mz);
}

/* XOR the 1-based round index into the low bytes of the state (TODO #245).
 * Without a round constant every round is the identical map F_B and the cipher
 * is F_B^steps -- the self-similarity SecurityProofs-7.md §11.25/§11.26 found
 * against.  An XOR constant leaves xdp+ exactly invariant, so TODO #214's trail
 * bounds carry over verbatim.  Wire-format breaking; see MIGRATING.md §9. */
static inline void nl_fscx_v2_rc_ba(BitArray *st, int i)
{
    int nb = st->nbits / 8;   /* the state's width (TODO #383); every width is >= 32 bits here */
    st->b[nb - 1] ^= (uint8_t)( (unsigned)i        & 0xff);
    st->b[nb - 2] ^= (uint8_t)(((unsigned)i >> 8)  & 0xff);
    st->b[nb - 3] ^= (uint8_t)(((unsigned)i >> 16) & 0xff);
    st->b[nb - 4] ^= (uint8_t)(((unsigned)i >> 24) & 0xff);
}

static void nl_fscx_revolve_v2_ba(BitArray *result, const BitArray *a,
                                   const BitArray *b, int steps)
{
    BitArray buf[2]; ba_init_array(buf, 2);
    int idx = 0, i;
    buf[0] = *a;
    for (i = 1; i <= steps; i++) {
        nl_fscx_v2_rc_ba(&buf[idx], i);
        nl_fscx_v2_ba(&buf[1 - idx], &buf[idx], b);
        idx ^= 1;
    }
    *result = buf[idx];
}

static void nl_fscx_revolve_v2_inv_ba(BitArray *result, const BitArray *y,
                                       const BitArray *b, int steps)
{
    BitArray delta = BA_INIT, buf[2]; ba_init_array(buf, 2);
    int idx = 0, i;
    nl_fscx_delta_v2_ba(&delta, b);   /* precompute once — b is constant */
    buf[0] = *y;
    for (i = steps; i >= 1; i--) {
        BitArray z = BA_INIT, mz = BA_INIT;
        ba_sub_mod2n(&z, &buf[idx], &delta);
        m_inv_ba(&mz, &z);
        ba_xor(&buf[1 - idx], b, &mz);
        nl_fscx_v2_rc_ba(&buf[1 - idx], i);   /* undo the round constant */
        idx ^= 1;
    }
    *result = buf[idx];
}

/* ─────────────────────────────────────────────────────────────────────────────
 * NL-FSCX v3 (TODO #255) — the v2 round followed by a Keccak-chi layer
 *
 * v3 is an ADDITION, not a replacement: v2 is untouched and every stored v2
 * artifact keeps working.  The round is
 *
 *     x  ->  chi( M(x ^ i ^ B) + delta(B)  mod 2^n )
 *
 * i.e. exactly nl_fscx_v2 followed by chi over a partition of the state into
 * short odd rows.  chi is bijective on a row of odd length, so the layer is a
 * bijection on the whole state and the round stays invertible; chi's inverse
 * has degree <= 4 and is applied row-wise.
 *
 * THE PARTITION: 256 = 47*5 + 3*7, the 5-rows first, so the LSB is in a 5-row.
 * Fifty rows, all odd, shortest 5.
 *
 * MINIMUM ROW LENGTH 5 IS A HARD CONSTRAINT, not a preference, and _V3_ROWS is
 * asserted against it below.  Oddness alone is NOT sufficient and 3 is odd: a
 * 3-bit row admits a correlation-1 one-round linear approximation -- exhaustive
 * over all 8 row-deltas and both carry-ins -- which is a complete break at any
 * round count.  At L=5 the worst is 0.875 and at L=7 it is 0.71875, for every
 * key at every width.  See SecurityProofs-7.md §11.33.4 and §11.34.2.
 *
 * ROUND COUNT: R3_VALUE = 5n/8 = 160, DERIVED, not inherited from v2's 3n/4.
 * chi gives the round an unconditional per-round differential trail floor of
 * 4 - log2(5) = 1.6781 bits -- the lowest active row of a pair always shares
 * its carry-in, so it always pays the same-carry cost -- and §11.30.1's
 * criterion s_diff * r >= n then needs r >= 153.  v2 has no such floor at all.
 * See SecurityProofs-7.md §11.33, §11.34 and
 * SecurityProofsCode/nl_fscx_v3_round_count.py, nl_fscx_v3_weak_keys.py.
 *
 * NO KEY CHECK.  There is deliberately no nl_v3_key_is_valid.  v2's two weak
 * classes are both artefacts of its round being linear-then-add-constant and
 * both dissolve under chi: no key makes the v3 round affine, and v3 has no
 * zero-weight round for any key.  See §11.34.4 and §11.34.7.
 *
 * Ratings: DEMO-ONLY, exactly like v2.  A wider margin is not a reduction; the
 * same two measurements (TODO #252, #254) are outstanding.
 * ───────────────────────────────────────────────────────────────────────────── */

#define R3_VALUE (5 * KEYBITS / 8)   /* 160 for 256-bit; needs KEYBITS % 8 == 0 */

/* Sponge round count for HSKE-NL-V3-Duplex (TODO #255).  DERIVED, and the
 * first duplex round count in this suite that is: the capacity is 128 bits, so
 * 128 bits is the target, and chi's proven per-round floors put the requirement
 * at r >= 128/1.6781 = 77 differential and r >= 64 linear.  I3_VALUE = 5n/16
 * clears both and is exactly half of R3_VALUE for a half-width target.  It is
 * deliberately NOT hske-duplex's I_VALUE = n/4 = 64, which was inherited rather
 * than derived and which 1.6781 bits/round would leave at 107 bits.
 * See SecurityProofs-8.md §11.34.8. */
#define I3_VALUE (5 * KEYBITS / 16)  /* 80 for 256-bit */

#if (KEYBITS % 16) != 0
#  error "NL-FSCX v3's R3_VALUE = 5n/8 and I3_VALUE = 5n/16 require KEYBITS divisible by 16"
#endif

/* Row masks for the 47*5 + 3*7 partition, as big-endian BitArray literals.
 *   _V3_TOPA / _V3_TOPB — the top bit of each 5-row / 7-row (where b_{i+1} wraps)
 *   _V3_T2A  / _V3_T2B  — the top TWO bits of each 5-row / 7-row (b_{i+2} wraps)
 *   _V3_NOTTOP / _V3_NOTTOP2 — their complements, the non-wrapping positions
 * Generated for KEYBITS=256; the #error above and the row table below keep any
 * other width from silently using them. */
#if KEYBITS != 256
#  error "NL-FSCX v3's chi row masks are only defined for KEYBITS=256"
#endif

static const uint8_t _V3_TOPA[KEYBYTES] = {
    0x00,0x00,0x04,0x21,0x08,0x42,0x10,0x84,
    0x21,0x08,0x42,0x10,0x84,0x21,0x08,0x42,
    0x10,0x84,0x21,0x08,0x42,0x10,0x84,0x21,
    0x08,0x42,0x10,0x84,0x21,0x08,0x42,0x10,
};
static const uint8_t _V3_TOPB[KEYBYTES] = {
    0x81,0x02,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
};
static const uint8_t _V3_NOTTOP[KEYBYTES] = {
    0x7E,0xFD,0xFB,0xDE,0xF7,0xBD,0xEF,0x7B,
    0xDE,0xF7,0xBD,0xEF,0x7B,0xDE,0xF7,0xBD,
    0xEF,0x7B,0xDE,0xF7,0xBD,0xEF,0x7B,0xDE,
    0xF7,0xBD,0xEF,0x7B,0xDE,0xF7,0xBD,0xEF,
};
static const uint8_t _V3_T2A[KEYBYTES] = {
    0x00,0x00,0x06,0x31,0x8C,0x63,0x18,0xC6,
    0x31,0x8C,0x63,0x18,0xC6,0x31,0x8C,0x63,
    0x18,0xC6,0x31,0x8C,0x63,0x18,0xC6,0x31,
    0x8C,0x63,0x18,0xC6,0x31,0x8C,0x63,0x18,
};
static const uint8_t _V3_T2B[KEYBYTES] = {
    0xC1,0x83,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
};
static const uint8_t _V3_NOTTOP2[KEYBYTES] = {
    0x3E,0x7C,0xF9,0xCE,0x73,0x9C,0xE7,0x39,
    0xCE,0x73,0x9C,0xE7,0x39,0xCE,0x73,0x9C,
    0xE7,0x39,0xCE,0x73,0x9C,0xE7,0x39,0xCE,
    0x73,0x9C,0xE7,0x39,0xCE,0x73,0x9C,0xE7,
};

/* dst = a << k (numeric, mod 2^KEYBITS), 0 <= k < 8.  b[0] is the MSB, so a
 * numeric left shift moves bits toward the FRONT of the array. */
static void ba_shl_k(BitArray *dst, const BitArray *a, int k)
{
    int i, nb = ba_nbytes(a);
    if (k == 0) { *dst = *a; return; }
    dst->nbits = a->nbits;
    for (i = 0; i < nb - 1; i++)
        dst->b[i] = (uint8_t)((a->b[i] << k) | (a->b[i + 1] >> (8 - k)));
    dst->b[nb - 1] = (uint8_t)(a->b[nb - 1] << k);
}

/* dst = a >> k (numeric), 0 <= k < 8. */
static void ba_shr_k(BitArray *dst, const BitArray *a, int k)
{
    int i, nb = ba_nbytes(a);
    if (k == 0) { *dst = *a; return; }
    dst->nbits = a->nbits;
    for (i = nb - 1; i > 0; i--)
        dst->b[i] = (uint8_t)((a->b[i] >> k) | (a->b[i - 1] << (8 - k)));
    dst->b[0] = (uint8_t)(a->b[0] >> k);
}

/* out = chi(x), Keccak chi over the 47*5 + 3*7 row partition.
 *
 *     out_i = b_i XOR ((NOT b_{i+1}) AND b_{i+2}),  indices cyclic WITHIN a row.
 *
 * Bit-parallel: b_{i+1} is (x >> 1) except at a row's top bit, where it wraps to
 * the row's bit 0 and is supplied by (x << 4) for a 5-row / (x << 6) for a
 * 7-row; b_{i+2} is (x >> 2) except at a row's top TWO bits, supplied by
 * (x << 3) / (x << 5).  Validated bit-exactly against a per-row reference in
 * test [47] and in benchmarks/v3_round_cost.c. */
/* The chi row partition at width n: n5 5-bit rows (from bit 0 up), then n7
 * 7-bit rows -- the partition with the fewest 7-rows, as Python's v3_rows.
 * Returns 0 if n admits none (n < 5, or n in {6, 8, 9, 11, 13}). */
static int nl_v3_rows(int n, int *n5, int *n7)
{
    int k;
    for (k = 0; 7 * k <= n; k++)
        if ((n - 7 * k) % 5 == 0) { *n5 = (n - 7 * k) / 5; *n7 = k; return 1; }
    return 0;
}

/* Bit i (LSB = 0) of a big-endian BitArray. */
#define NL_V3_BIT(a, i) (((a)->b[(a)->nbits / 8 - 1 - ((i) >> 3)] >> ((i) & 7)) & 1u)

/* chi at a width other than 256, one row at a time (TODO #383): the masks
 * below are 256-bit literals, and the narrower widths are demo widths where a
 * per-bit loop costs nothing that matters. */
static void nl_chi_v3_rows_ba(BitArray *out, const BitArray *x)
{
    int n5, n7, g, off = 0, j, nb = x->nbits / 8;
    BitArray r = BA_INIT;
    if (!nl_v3_rows(x->nbits, &n5, &n7)) BA_FAIL(BA_E_WIDTH, "nl_chi_v3 (no row partition)");
    ba_zero_w(&r, x->nbits);
    for (g = 0; g < n5 + n7; g++) {
        int L = (g < n5) ? 5 : 7;
        for (j = 0; j < L; j++) {
            unsigned b0 = NL_V3_BIT(x, off + j);
            unsigned b1 = NL_V3_BIT(x, off + (j + 1) % L);
            unsigned b2 = NL_V3_BIT(x, off + (j + 2) % L);
            unsigned o  = b0 ^ ((b1 ^ 1u) & b2);
            int i = off + j;
            r.b[nb - 1 - (i >> 3)] |= (uint8_t)(o << (i & 7));
        }
        off += L;
    }
    *out = r;
}

static void nl_chi_v3_ba(BitArray *out, const BitArray *x)
{
    BitArray s1 = BA_INIT, s2 = BA_INIT, s3 = BA_INIT, s4 = BA_INIT, s5 = BA_INIT, s6 = BA_INIT, r1 = BA_INIT, r2 = BA_INIT, t = BA_INIT;
    int i;
    if (x->nbits != 256) { nl_chi_v3_rows_ba(out, x); return; }
    ba_shr_k(&s1, x, 1);
    ba_shl_k(&s2, x, 4);
    ba_shl_k(&s3, x, 6);
    ba_shr_k(&s4, x, 2);
    ba_shl_k(&s5, x, 3);
    ba_shl_k(&s6, x, 5);
    for (i = 0; i < KEYBYTES; i++) {
        r1.b[i] = (uint8_t)((s1.b[i] & _V3_NOTTOP[i]) |
                            (s2.b[i] & _V3_TOPA[i])   |
                            (s3.b[i] & _V3_TOPB[i]));
        r2.b[i] = (uint8_t)((s4.b[i] & _V3_NOTTOP2[i]) |
                            (s5.b[i] & _V3_T2A[i])     |
                            (s6.b[i] & _V3_T2B[i]));
        t.b[i]  = (uint8_t)((uint8_t)(~r1.b[i]) & r2.b[i]);
    }
    ba_xor(out, x, &t);
}

/* chi restricted to one row is a permutation of {0,1}^L, so its inverse is a
 * table: 32 entries at L=5, 128 at L=7.  Both are generated by inverting the
 * forward row permutation and are checked against it in test [47].  This is
 * exact by construction; chi^-1 has algebraic degree <= 4 but there is no need
 * to realise it as a circuit at these row lengths. */
static const uint8_t _V3_CHI5_INV[32] = {
     0,11,22, 9,13, 4,18,15,
    26, 1, 8, 3, 5,12,30, 7,
    21,20, 2,23,16,17, 6,19,
    10,27,24,25,29,28,14,31,
};
static const uint8_t _V3_CHI7_INV[128] = {
     0,43,86,41,45, 4,82,47,
    90,33, 8,35,37,12,94,39,
    53,20,66,55,16,49,70,51,
    74,59,24,57,61,28,78,63,
    106, 1,40, 3, 5,44,110, 7,
    32,11,98, 9,13,36,102,15,
    21,52,118,23,48,17,114,19,
    122,27,56,25,29,60,126,31,
    85,84, 2,87,80,81, 6,83,
    10,91,88,89,93,92,14,95,
    64,65,22,67,69,68,18,71,
    26,75,72,73,77,76,30,79,
    42,107,104,105,109,108,46,111,
    96,97,34,99,101,100,38,103,
    117,116,54,119,112,113,50,115,
    58,123,120,121,125,124,62,127,
};

/* out = chi^-1(y), row-wise, via the two tables above.  Bit i (LSB = 0) of a
 * big-endian BitArray lives in byte KEYBYTES-1-(i/8) at bit position i%8. */
static void nl_chi_v3_inv_ba(BitArray *out, const BitArray *y)
{
    int g, off = 0, j, n5, n7, nb = y->nbits / 8;
    if (!nl_v3_rows(y->nbits, &n5, &n7)) BA_FAIL(BA_E_WIDTH, "nl_chi_v3_inv (no row partition)");
    ba_zero_w(out, y->nbits);
    for (g = 0; g < n5 + n7; g++) {
        int L = (g < n5) ? 5 : 7;
        unsigned v = 0, u;
        for (j = 0; j < L; j++) {
            int i = off + j;
            v |= (unsigned)((y->b[nb - 1 - (i >> 3)] >> (i & 7)) & 1) << j;
        }
        u = (L == 5) ? _V3_CHI5_INV[v] : _V3_CHI7_INV[v];
        for (j = 0; j < L; j++) {
            int i = off + j;
            if ((u >> j) & 1u)
                out->b[nb - 1 - (i >> 3)] |= (uint8_t)(1u << (i & 7));
        }
        off += L;
    }
}

/* NL-FSCX v3 round: chi(nl_fscx_v2(A, B)). */
static void nl_fscx_v3_ba(BitArray *result, const BitArray *a, const BitArray *b)
{
    BitArray t = BA_INIT;
    nl_fscx_v2_ba(&t, a, b);
    nl_chi_v3_ba(result, &t);
}

/* NL-FSCX v3 round inverse. */
static void nl_fscx_v3_inv_ba(BitArray *result, const BitArray *y, const BitArray *b)
{
    BitArray t = BA_INIT;
    nl_chi_v3_inv_ba(&t, y);
    nl_fscx_v2_inv_ba(result, &t, b);
}

/* The round constant is v2's, unchanged: an XOR constant leaves xdp+ exactly
 * invariant (TODO #245), and chi does not interact with that argument. */
static void nl_fscx_revolve_v3_ba(BitArray *result, const BitArray *a,
                                   const BitArray *b, int steps)
{
    BitArray buf[2]; ba_init_array(buf, 2);
    int idx = 0, i;
    buf[0] = *a;
    for (i = 1; i <= steps; i++) {
        nl_fscx_v2_rc_ba(&buf[idx], i);
        nl_fscx_v3_ba(&buf[1 - idx], &buf[idx], b);
        idx ^= 1;
    }
    *result = buf[idx];
}

static void nl_fscx_revolve_v3_inv_ba(BitArray *result, const BitArray *y,
                                       const BitArray *b, int steps)
{
    BitArray buf[2]; ba_init_array(buf, 2);
    int idx = 0, i;
    buf[0] = *y;
    for (i = steps; i >= 1; i--) {
        nl_fscx_v3_inv_ba(&buf[1 - idx], &buf[idx], b);
        nl_fscx_v2_rc_ba(&buf[1 - idx], i);   /* undo the round constant */
        idx ^= 1;
    }
    *result = buf[idx];
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HFSCX-256: Merkle-Damgård hash on NL-FSCX v1, Matyas-Meyer-Oseas compression
 * (v11.0.0, TODO #351; Davies-Meyer from v1.9.0 to v10.x)
 * ───────────────────────────────────────────────────────────────────────────── */

/* IV: "HFSCX-256/HERRADURA-SUITE\0\0\0\0\0\0\0" (32 bytes) */
static const uint8_t _HFSCX256_IV[32] = {
    'H','F','S','C','X','-','2','5','6','/','H','E','R','R','A','D',
    'U','R','A','-','S','U','I','T','E',0,0,0,0,0,0,0
};

/* NUMS constant for KDF domain separation (SHA-256 initial hash values H0..H7,
 * big-endian 32-bit words concatenated).  XOR'd into seed after ROL(K, n/8)
 * to prevent KDF degeneracy when K is rotation-periodic (TODO #38, v1.8.0). */
static const uint8_t _RNL_KDF_DC[KEYBYTES] = {
    0x6A,0x09,0xE6,0x67, 0xBB,0x67,0xAE,0x85,
    0x3C,0x6E,0xF3,0x72, 0xA5,0x4F,0xF5,0x3A,
    0x51,0x0E,0x52,0x7F, 0x9B,0x05,0x68,0x8C,
    0x1F,0x83,0xD9,0xAB, 0x5B,0xE0,0xCD,0x19
};

#define _RNL_KDF_DC_32  0x6A09E667U
#define _RNL_KDF_DC_64  0x6A09E667BB67AE85ULL

/* ba_rnl_kdf_seed: compute ROL(k, n/8) XOR _RNL_KDF_DC into dst. */
static void ba_rnl_kdf_seed(BitArray *dst, const BitArray *k)
{
    int i, nb = ba_nbytes(k);
    /* BITARRAY.md 4.6: ROL(k, n/8) XOR truncate(RNL_KDF_DC_256, n), and the
       truncation is 4.4's HIGH bits -- the big-endian PREFIX, so the constant's
       first nb octets.  That is the one truncation, in the one place, and it is
       what settles TODO #313's split (Go took the LOW octets). */
    ba_rol_k(dst, k, nb);
    for (i = 0; i < nb; i++)
        dst->b[i] ^= _RNL_KDF_DC[i];
}

/* ─────────────────────────────────────────────────────────────────────────────
 * BITARRAY.md 4 completion (TODO #314 pass 2)
 *
 * The remainder of the specified surface: conversion, general shifts, and the
 * width-indexed GF(2^n) pair.  Placed here because they need ba_rol_k and the
 * KDF constant above; tests/kat/verify_bitarray_c.c exercises all of it.
 * ───────────────────────────────────────────────────────────────────────────── */

static BaStatus ba_try_from_bytes(BitArray *dst, const uint8_t *src,
                                  size_t len, int n)
{
    BaStatus st = ba_check_width(n);
    if (st != BA_OK) return st;
    if (len != (size_t)(n / 8)) return BA_E_LENGTH;
    memcpy(dst->b, src, len);
    dst->nbits = (uint16_t)n;
    return BA_OK;
}

/* Rejects v >= 2^n rather than masking: masking is how an out-of-range
   intermediate becomes a plausible in-range value with nothing recording it. */
static BaStatus ba_try_from_uint(BitArray *dst, uint64_t v, int n)
{
    int i, nb;
    BaStatus st = ba_check_width(n);
    if (st != BA_OK) return st;
    nb = n / 8;
    if (n < 64 && v >= ((uint64_t)1 << n)) return BA_E_RANGE;
    memset(dst->b, 0, (size_t)nb);
    for (i = 0; i < 8 && i < nb; i++)
        dst->b[nb - 1 - i] = (uint8_t)(v >> (8 * i));
    dst->nbits = (uint16_t)n;
    return BA_OK;
}

static BaStatus ba_try_to_uint(uint64_t *out, const BitArray *a)
{
    int i, nb = ba_nbytes(a);
    uint64_t v = 0;
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (nb > 8) {
        for (i = 0; i < nb - 8; i++)
            if (a->b[i]) return BA_E_RANGE;      /* does not fit a uint64_t */
        i = nb - 8;
    } else {
        i = 0;
    }
    for (; i < nb; i++) v = (v << 8) | a->b[i];
    *out = v;
    return BA_OK;
}

static int _ba_hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static BaStatus ba_try_from_hex(BitArray *dst, const char *hex, int n)
{
    int i, nb, hi, lo;
    BaStatus st = ba_check_width(n);
    if (st != BA_OK) return st;
    nb = n / 8;
    if (strlen(hex) != (size_t)(n / 4)) return BA_E_LENGTH;
    for (i = 0; i < nb; i++) {
        hi = _ba_hexval(hex[2 * i]);
        lo = _ba_hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return BA_E_HEXDIGIT;
        dst->b[i] = (uint8_t)((hi << 4) | lo);
    }
    dst->nbits = (uint16_t)n;
    return BA_OK;
}

/* Writes exactly n/4 lowercase hex digits plus a NUL. */
static void ba_to_hex(char *out, const BitArray *a)
{
    int i, nb = ba_nbytes(a);
    for (i = 0; i < nb; i++)
        sprintf(out + 2 * i, "%02x", a->b[i]);
    out[2 * nb] = '\0';
}

/* Numeric shifts within the width: bits past either end are DISCARDED and
   vacated positions are ZERO.  k >= n yields zero -- stated, not assumed,
   because that expression is UB in C, a panic in Go, 0 in Python and a rotation
   in Java (BITARRAY.md 4.3). */
static BaStatus ba_try_shl(BitArray *dst, const BitArray *a, int k)
{
    int nb = ba_nbytes(a), byte_shift, bit_shift, i;
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (k < 0) return BA_E_RANGE;
    if (k >= a->nbits) { ba_zero_w(dst, a->nbits); return BA_OK; }
    byte_shift = k / 8;
    bit_shift  = k % 8;
    dst->nbits = a->nbits;
    if (bit_shift == 0) {
        for (i = 0; i < nb - byte_shift; i++) dst->b[i] = a->b[i + byte_shift];
    } else {
        for (i = 0; i < nb - byte_shift - 1; i++)
            dst->b[i] = (uint8_t)((a->b[i + byte_shift] << bit_shift)
                                  | (a->b[i + byte_shift + 1] >> (8 - bit_shift)));
        dst->b[nb - byte_shift - 1] =
            (uint8_t)(a->b[nb - 1] << bit_shift);
    }
    for (i = nb - byte_shift; i < nb; i++) dst->b[i] = 0;
    return BA_OK;
}

static BaStatus ba_try_shr(BitArray *dst, const BitArray *a, int k)
{
    int nb = ba_nbytes(a), byte_shift, bit_shift, i;
    if (ba_check_width(a->nbits) != BA_OK) return BA_E_WIDTH;
    if (k < 0) return BA_E_RANGE;
    if (k >= a->nbits) { ba_zero_w(dst, a->nbits); return BA_OK; }
    byte_shift = k / 8;
    bit_shift  = k % 8;
    dst->nbits = a->nbits;
    if (bit_shift == 0) {
        for (i = nb - 1; i >= byte_shift; i--) dst->b[i] = a->b[i - byte_shift];
    } else {
        for (i = nb - 1; i > byte_shift; i--)
            dst->b[i] = (uint8_t)((a->b[i - byte_shift] >> bit_shift)
                                  | (a->b[i - byte_shift - 1] << (8 - bit_shift)));
        dst->b[byte_shift] = (uint8_t)(a->b[0] >> bit_shift);
    }
    for (i = 0; i < byte_shift; i++) dst->b[i] = 0;
    return BA_OK;
}

/* Primitive polynomial by width (BITARRAY.md 4.6).  A width with no entry is
   BA_E_NO_POLY -- never a default.  This replaces the compile-time
   `#error "GF polynomial constants are only defined for KEYBITS=256"`. */
static BaStatus ba_gf_poly(BitArray *dst, int n)
{
    uint64_t v;
    switch (n) {
    case 32:  v = 0x00400007ULL; break;
    case 64:  v = 0x0000001BULL; break;
    case 128: v = 0x00000087ULL; break;
    case 256: v = 0x00000425ULL; break;
    default:  return BA_E_NO_POLY;
    }
    return ba_try_from_uint(dst, v, n);
}

static BaStatus ba_try_gf_mul(BitArray *dst, const BitArray *a, const BitArray *b)
{
    BitArray poly = BA_INIT, aa = BA_INIT, bb = BA_INIT, r = BA_INIT, t = BA_INIT;
    int i, k, nb, n;
    BaStatus st = ba_same_width(a, b);
    if (st != BA_OK) return st;
    n  = a->nbits;
    nb = ba_nbytes(a);
    st = ba_gf_poly(&poly, n);
    if (st != BA_OK) return st;

    /* Same schedule as gf_mul_ba, which this generalises: consume bb from the
       LSB up while doubling aa, both constant-time in the operands. */
    ba_zero_w(&r, n);
    aa = *a;
    bb = *b;
    for (i = 0; i < n; i++) {
        uint8_t bit_mask   = (uint8_t)(0u - (bb.b[nb - 1] & 1u));
        uint8_t carry_mask;
        for (k = 0; k < nb; k++) r.b[k] ^= aa.b[k] & bit_mask;
        carry_mask = (uint8_t)(0u - (aa.b[0] >> 7));
        ba_try_shl(&t, &aa, 1);
        aa = t;
        for (k = 0; k < nb; k++) aa.b[k] ^= poly.b[k] & carry_mask;
        ba_try_shr(&t, &bb, 1);
        bb = t;
    }
    *dst = r;
    return BA_OK;
}

static BaStatus ba_try_gf_pow(BitArray *dst, const BitArray *base, uint64_t e)
{
    BitArray r = BA_INIT, bb = BA_INIT, t = BA_INIT;
    int n = base->nbits;
    BaStatus st = ba_check_width(n);
    if (st != BA_OK) return st;
    st = ba_gf_poly(&t, n);                 /* width must have a polynomial */
    if (st != BA_OK) return st;
    st = ba_try_from_uint(&r, 1, n);
    if (st != BA_OK) return st;
    bb = *base;
    while (e) {
        if (e & 1) {
            st = ba_try_gf_mul(&t, &r, &bb);
            if (st != BA_OK) return st;
            r = t;
        }
        st = ba_try_gf_mul(&t, &bb, &bb);
        if (st != BA_OK) return st;
        bb = t;
        e >>= 1;
    }
    *dst = r;
    return BA_OK;
}

/* HFSCX-256: Merkle-Damgård hash built on NL-FSCX v1 with Matyas-Meyer-Oseas
 * compression: C(s,m) = F_s^{192}(m) ⊕ m, i.e. nl_fscx_revolve_v1(m, s,
 * V1_MODE_STEPS) ⊕ m (TODO #351).  The chaining value is v1's B input and the
 * message block its A input.  Until v11.0.0 it was the other way round
 * (Davies-Meyer, C_DM(s,m) = F_m^{192}(s) ⊕ s), and that let the message choose
 * B: for B in {0, 2^255} the round is affine with a nilpotent linear part, so
 * past n/2 rounds F_B is constant and a zero block was the identity --
 * H(b || 0^32) = H(0^32 || b) (SecurityProofs-10.md §11.75).  Nobody chooses
 * the chaining value.
 * Bare hash: iv = NULL.  Keyed MAC: iv = key XOR _HFSCX256_IV (32 bytes). */
/* TODO #369: HFSCX-256's compression on a 256-bit value held as four
 * big-endian uint64 words (w[0] = most significant), matching BitArray's
 * big-endian byte order.  NL-FSCX v1: v1(a, b) = fscx(a, b) ^ ROL(a + b, 64);
 * a rotation by 64 is one word. */
static void _u256_load(uint64_t w[4], const uint8_t b[32])
{
    int i, k;
    for (i = 0; i < 4; i++) {
        w[i] = 0;
        for (k = 0; k < 8; k++) w[i] = (w[i] << 8) | b[8 * i + k];
    }
}

static void _u256_store(uint8_t b[32], const uint64_t w[4])
{
    int i, k;
    for (i = 0; i < 4; i++)
        for (k = 0; k < 8; k++) b[8 * i + k] = (uint8_t)(w[i] >> (56 - 8 * k));
}

/* s <- F_s^{V1_MODE_STEPS}(m) ^ m, with v1's A = m and B = s. */
static void _hfscx256_compress(uint64_t s[4], const uint8_t blk[32])
{
    uint64_t m[4], a[4], sb[4], t[4], f[4];
    int i, step;
    _u256_load(m, blk);
    for (i = 0; i < 4; i++) {               /* B-side fscx terms are fixed */
        int nx = (i + 1) & 3, pv = (i + 3) & 3;
        sb[i] = s[i] ^ (s[i] << 1 | s[nx] >> 63) ^ (s[i] >> 1 | s[pv] << 63);
        a[i] = m[i];
    }
    for (step = 0; step < V1_MODE_STEPS; step++) {
        uint64_t carry = 0;
        for (i = 3; i >= 0; i--) {
            uint64_t x = a[i] + s[i];
            uint64_t c1 = x < a[i];
            t[i] = x + carry;
            carry = c1 | (t[i] < x);
        }
        for (i = 0; i < 4; i++) {
            int nx = (i + 1) & 3, pv = (i + 3) & 3;
            f[i] = a[i] ^ (a[i] << 1 | a[nx] >> 63) ^ (a[i] >> 1 | a[pv] << 63) ^ sb[i];
        }
        for (i = 0; i < 4; i++) a[i] = f[i] ^ t[(i + 1) & 3];
    }
    for (i = 0; i < 4; i++) s[i] = a[i] ^ m[i];
}

static void hfscx_256(const uint8_t *data, size_t len,
                      const uint8_t *iv, uint8_t out[32])
{
    const uint8_t *init = iv ? iv : _HFSCX256_IV;
    BitArray state = BA_INIT, block = BA_INIT;
    size_t padded_len, off;
    uint8_t *padded;
    uint64_t bit_len;
    int i;

    memcpy(state.b, init, 32);

    /* ISO 7816-4 padding: data || 0x80 || zeros to 32-byte boundary */
    padded_len = len + 1;
    if (padded_len % 32) padded_len += 32 - padded_len % 32;
    padded_len += 32;  /* MD-strengthening length block */

    padded = (uint8_t *)malloc(padded_len);
    if (!padded) { fprintf(stderr, "hfscx_256: out of memory\n"); exit(1); }
    if (len) memcpy(padded, data, len);
    padded[len] = 0x80;
    memset(padded + len + 1, 0, padded_len - len - 1);

    /* Length block: (bit_length_be64 XOR init) in the last 32 bytes.
     * XOR with init binds the key and prevents fixed-point collapse. */
    bit_len = (uint64_t)len * 8;
    {
        uint8_t *lb = padded + padded_len - 32;
        memcpy(lb, init, 32);
        for (i = 0; i < 8; i++)
            lb[24 + i] ^= (uint8_t)((bit_len >> (56 - 8 * i)) & 0xFF);
    }

    /* Chain each 32-byte block: C(s,m) = F_s^{192}(m) ⊕ m (Matyas-Meyer-Oseas,
     * TODO #351): the block is v1's A, the chaining value its B.
     * TODO #369: on four uint64 words (_hfscx256_compress) rather than
     * through BitArray -- bit-exact with nl_fscx_revolve_v1_ba(&state, &block,
     * &state, V1_MODE_STEPS) then ba_xor(&state, &state, &block); the HFSCX-256
     * KAT vectors and tests/cli/test_digest_matrix.sh hold it to the other ports. */
    (void)block;
    {
        uint64_t st[4];
        _u256_load(st, state.b);
        for (off = 0; off < padded_len; off += 32)
            _hfscx256_compress(st, padded + off);
        _u256_store(out, st);
    }
    free(padded);
}

/* HFSCX-256-DS: domain-separated variant — prepends a 1-byte tag before hashing.
 * ds=0x01 for generic digest, 0x02 for sign pre-hash, 0x03 for AEAD-MAC.
 * Wire-format option HFSCX-256-DS (§11.9.7 future hardening, TODO #93). */
static void hfscx_256_ds(uint8_t ds, const uint8_t *data, size_t len,
                          const uint8_t *iv, uint8_t out[32])
{
    uint8_t *buf = (uint8_t *)malloc(1 + len);
    if (!buf) { fprintf(stderr, "hfscx_256_ds: out of memory\n"); exit(1); }
    buf[0] = ds;
    if (len) memcpy(buf + 1, data, len);
    hfscx_256(buf, 1 + len, iv, out);
    free(buf);
}

/* hfscx_256_ds tags for the two sites TODO #348's second pass moved onto the
 * hash (v12.0.0).  0x01-0x03, 0x05, 0x06, 0x10-0x12, 0x20 and 0x21 are taken. */
#define HPKS_NL_DS_CHALLENGE 0x30   /* HPKS-NL / HPKS-T Schnorr challenge      */
#define HPKST_DS_NONCE_COEFF 0x34   /* HPKS-T MuSig2 nonce coefficient b (#466) */
#define STERN_DS_HASH        0x31   /* Stern-F chain hash (one ds byte follows) */

/* HPKS-NL / HPKS-T Schnorr challenge (TODO #348, v12.0.0):
 *   e = HFSCX-256-DS(0x30, R || msg), truncated to R's width (its high bits).
 * Until v11.x it was nl_fscx_revolve_v1(R, msg, n/4), which put the signer's
 * msg in v1's B.  For B in {0, 2^(n-1)} v1's round is affine with a nilpotent
 * linear part, so at >= n/2 rounds e would not depend on R at all (§11.75).
 * Here msg reaches only HFSCX-256's message input, whose v1 B is the MMO
 * chaining value. */
static void hpks_nl_challenge(BitArray *e, const BitArray *R, const BitArray *msg)
{
    uint8_t buf[2 * BA_MAX_BYTES], d[32];
    BitArray out;
    int nb;
    BaStatus st = ba_same_width(R, msg);
    if (st != BA_OK) BA_FAIL(st, "hpks_nl_challenge");
    nb = ba_nbytes_unchecked(R);   /* ba_same_width just validated */
    memcpy(buf, R->b, (size_t)nb);
    memcpy(buf + nb, msg->b, (size_t)nb);
    hfscx_256_ds(HPKS_NL_DS_CHALLENGE, buf, (size_t)(2 * nb), NULL, d);
    ba_zero_w(&out, R->nbits);
    memcpy(out.b, d, (size_t)nb);
    *e = out;
}

/* HPKS-T's MuSig2 nonce coefficient (TODO #466, v24.0.0):
 * b = HFSCX-256-DS(0x34, C_agg || R1 || R2 || msg), truncated to the width (its
 * high bits).  The session nonce is R = R1 * R2^b and signer j answers with
 * k_j1 + b*k_j2; because b hashes every signer's two commitments, a co-signer
 * who commits last cannot fix an honest signer's effective nonce, which the
 * concurrent-session ROS attack on one-nonce two-round Schnorr needs. */
static void hpkst_nonce_coeff(BitArray *b, const BitArray *C_agg, const BitArray *R1,
                              const BitArray *R2, const BitArray *msg)
{
    uint8_t buf[4 * BA_MAX_BYTES], d[32];
    BitArray out;
    int nb;
    BaStatus st = ba_same_width(C_agg, R1);
    if (st == BA_OK) st = ba_same_width(C_agg, R2);
    if (st == BA_OK) st = ba_same_width(C_agg, msg);
    if (st != BA_OK) BA_FAIL(st, "hpkst_nonce_coeff");
    nb = ba_nbytes_unchecked(C_agg);
    memcpy(buf, C_agg->b, (size_t)nb);
    memcpy(buf + nb, R1->b, (size_t)nb);
    memcpy(buf + 2 * nb, R2->b, (size_t)nb);
    memcpy(buf + 3 * nb, msg->b, (size_t)nb);
    hfscx_256_ds(HPKST_DS_NONCE_COEFF, buf, (size_t)(4 * nb), NULL, d);
    ba_zero_w(&out, C_agg->nbits);
    memcpy(out.b, d, (size_t)nb);
    *b = out;
}

/* HMAC-HFSCX-256-DM: HMAC construction over HFSCX-256-DM (§11.9.6).
 * Recommended for cross-protocol key reuse.
 * HMAC(K, D) = HFSCX-256((K^opad) || HFSCX-256((K^ipad) || D))
 * ipad = 0x36 repeated 32 bytes, opad = 0x5C repeated 32 bytes. */
static void hmac_hfscx_256(const uint8_t key[32], const uint8_t *data, size_t len,
                             uint8_t out[32])
{
    uint8_t ipad_key[32], opad_key[32], inner[32], obuf[64];
    uint8_t *ibuf;
    int i;
    for (i = 0; i < 32; i++) {
        ipad_key[i] = key[i] ^ 0x36;
        opad_key[i] = key[i] ^ 0x5C;
    }
    ibuf = (uint8_t *)malloc(32 + len);
    if (!ibuf) { fprintf(stderr, "hmac_hfscx_256: out of memory\n"); exit(1); }
    memcpy(ibuf, ipad_key, 32);
    if (len) memcpy(ibuf + 32, data, len);
    hfscx_256(ibuf, 32 + len, NULL, inner);
    free(ibuf);
    memcpy(obuf, opad_key, 32);
    memcpy(obuf + 32, inner, 32);
    hfscx_256(obuf, 64, NULL, out);
}

/* HSKE-NL-A1 CTR-mode AEAD helpers for encfile/decfile.
 * Caller computes: base = K XOR nonce; seed = ba_rnl_kdf_seed(base).
 * Block counter i is XOR'd into the four least-significant bytes of base. */
static void hske_nla1_ks_block(const BitArray *seed, const BitArray *base,
                                uint32_t i, BitArray *ks_out)
{
    BitArray base_i = *base;
    base_i.b[KEYBYTES-4] ^= (uint8_t)((i >> 24) & 0xFF);
    base_i.b[KEYBYTES-3] ^= (uint8_t)((i >> 16) & 0xFF);
    base_i.b[KEYBYTES-2] ^= (uint8_t)((i >>  8) & 0xFF);
    base_i.b[KEYBYTES-1] ^= (uint8_t)( i        & 0xFF);
    nl_fscx_revolve_v1_ba(ks_out, seed, &base_i, V1_MODE_STEPS);
}

static void hske_nla1_mac_key(const BitArray *seed, const BitArray *base,
                               BitArray *mac_key_out)
{
    BitArray seed2 = BA_INIT;
    ba_rol_k(&seed2, seed, KEYBITS / 4);
    nl_fscx_revolve_v1_ba(mac_key_out, &seed2, base, V1_MODE_STEPS);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HSKE-NL-AEAD: authenticated encryption with associated data (TODO #95)
 *
 * Encrypt-then-MAC over the HSKE-NL-A1 CTR keystream:
 *   base = K XOR nonce; seed = ba_rnl_kdf_seed(base);
 *   ct   = pt XOR ks   (hske_nla1_ks_block, truncated to pt_len);
 *   tag  = HFSCX-256-MAC(mac_key XOR IV,
 *              DS || nonce || ad_len_be8 || ad || ct_len_be8 || ct)
 * Key-committing: the tag binds mac_key (hence K and nonce) through the keyed
 * HFSCX-256-DM.  The DS prefix domain-separates the tag from the .hkx file MAC,
 * which shares the mac_key schedule.  Decryption is verify-then-decrypt with a
 * constant-time tag comparison.  Never reuse a (key, nonce) pair.
 * ───────────────────────────────────────────────────────────────────────────── */

#define _AEAD_DS     "HSKE-NL-AEAD-v1"
#define _AEAD_DS_LEN 15

static void _hske_nl_aead_be64(uint8_t *dst, uint64_t v)
{
    int j;
    for (j = 0; j < 8; j++) dst[j] = (uint8_t)((v >> (56 - 8 * j)) & 0xFF);
}

static void _hske_nl_aead_tag(const BitArray *mac_key, const BitArray *nonce,
                              const uint8_t *ad, size_t ad_len,
                              const uint8_t *ct, size_t ct_len,
                              uint8_t tag_out[32])
{
    uint8_t mac_iv[32];
    size_t len = _AEAD_DS_LEN + KEYBYTES + 8 + ad_len + 8 + ct_len, off;
    uint8_t *buf = (uint8_t *)malloc(len);
    int j;
    if (!buf) { fprintf(stderr, "hske_nl_aead: out of memory\n"); exit(1); }
    for (j = 0; j < 32; j++) mac_iv[j] = mac_key->b[j] ^ _HFSCX256_IV[j];
    memcpy(buf, _AEAD_DS, _AEAD_DS_LEN);
    off = _AEAD_DS_LEN;
    memcpy(buf + off, nonce->b, KEYBYTES);          off += KEYBYTES;
    _hske_nl_aead_be64(buf + off, (uint64_t)ad_len); off += 8;
    if (ad_len) memcpy(buf + off, ad, ad_len);
    off += ad_len;
    _hske_nl_aead_be64(buf + off, (uint64_t)ct_len); off += 8;
    if (ct_len) memcpy(buf + off, ct, ct_len);
    hfscx_256(buf, len, mac_iv, tag_out);
    free(buf);
}

static void _hske_nl_aead_xor_ks(const BitArray *seed, const BitArray *base,
                                 const uint8_t *in, size_t len, uint8_t *out)
{
    BitArray ks = BA_INIT;
    size_t off, blk, j;
    uint32_t i = 0;
    for (off = 0; off < len; off += KEYBYTES, i++) {
        blk = (len - off < KEYBYTES) ? len - off : KEYBYTES;
        hske_nla1_ks_block(seed, base, i, &ks);
        for (j = 0; j < blk; j++) out[off + j] = in[off + j] ^ ks.b[j];
    }
}

/* HSKE-NL-A1's plain (unauthenticated) counter mode:
 *   base = K XOR nonce;  seed = ba_rnl_kdf_seed(base);
 *   ks   = nl_fscx_revolve_v1(seed, base, 3n/4);  E = P XOR ks
 * Java's HerraduraNl.hskeNlA1Encrypt has always been a suite function; C, Go
 * and Python transcribed it in their CLIs (enc AND dec) until TODO #312, while
 * calling the suite for its AEAD sibling in the same branch of the same
 * command.  Argument order and the its-own-inverse decrypt follow Java.
 * Caller supplies a fresh random nonce (e.g. via ba_rand); never reuse a
 * (key, nonce) pair — E = P XOR ks makes a repeat a two-time pad outright.
 * WIDTH: variable since TODO #314 pass 6.  Every step below is taken at the
 * key's OWN width — the KDF truncation (BITARRAY.md §4.4), the v1 round's n/4
 * rotation and its n/4 step count — so C now agrees with Go, Python and Java
 * octet for octet at 32, 64, 128 and 256 bits.  That is what relaxed TODO
 * #313's refusal; this build was KEYBITS-wide throughout until it did. */
static void hske_nla1_encrypt(BitArray *ct_out, const BitArray *pt,
                              const BitArray *key, const BitArray *nonce)
{
    BitArray base = BA_INIT, seed = BA_INIT, ks = BA_INIT;
    ba_xor(&base, key, nonce);
    ba_rnl_kdf_seed(&seed, &base);
    /* 3n/4 steps (TODO #347; n/4 until v10.0.0) at the operand's OWN width,
       not the build's V1_MODE_STEPS: a build constant is what made this path
       256-only in C (TODO #314 pass 6). */
    nl_fscx_revolve_v1_ba(&ks, &seed, &base, 3 * base.nbits / 4);
    ba_xor(ct_out, pt, &ks);
}

/* Inverse of hske_nla1_encrypt — a XOR keystream is its own inverse. */
static void hske_nla1_decrypt(BitArray *pt_out, const BitArray *ct,
                              const BitArray *key, const BitArray *nonce)
{
    hske_nla1_encrypt(pt_out, ct, key, nonce);
}

/* AEAD-encrypt pt_len bytes into ct_out (same length) and tag_out (32 bytes).
 * Caller supplies a fresh random 256-bit nonce (e.g. via ba_rand). */
static void hske_nl_aead_encrypt(const BitArray *key, const BitArray *nonce,
                                 const uint8_t *ad, size_t ad_len,
                                 const uint8_t *pt, size_t pt_len,
                                 uint8_t *ct_out, uint8_t tag_out[32])
{
    BitArray base = BA_INIT, seed = BA_INIT, mac_key = BA_INIT;
    ba_xor(&base, key, nonce);
    ba_rnl_kdf_seed(&seed, &base);
    _hske_nl_aead_xor_ks(&seed, &base, pt, pt_len, ct_out);
    hske_nla1_mac_key(&seed, &base, &mac_key);
    _hske_nl_aead_tag(&mac_key, nonce, ad, ad_len, ct_out, pt_len, tag_out);
}

/* Verify-then-decrypt.  Returns 1 and writes ct_len bytes to pt_out on
 * success; returns 0 (pt_out untouched) if the tag does not authenticate. */
static int hske_nl_aead_decrypt(const BitArray *key, const BitArray *nonce,
                                const uint8_t *ad, size_t ad_len,
                                const uint8_t *ct, size_t ct_len,
                                const uint8_t tag[32], uint8_t *pt_out)
{
    BitArray base = BA_INIT, seed = BA_INIT, mac_key = BA_INIT;
    uint8_t expected[32];
    ba_xor(&base, key, nonce);
    ba_rnl_kdf_seed(&seed, &base);
    hske_nla1_mac_key(&seed, &base, &mac_key);
    _hske_nl_aead_tag(&mac_key, nonce, ad, ad_len, ct, ct_len, expected);
    if (!ct_eq32(tag, expected)) return 0;
    _hske_nl_aead_xor_ks(&seed, &base, ct, ct_len, pt_out);
    return 1;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HSKE-NL-A3-AEAD: integrity for HSKE-NL-A3 (TODO #430)
 *
 * Encrypt-then-MAC over a counter keystream from the NL-FSCX v3 permutation
 * (HSKE-NL-A3's block function), 256-bit keys only:
 *   K_enc = HFSCX-256-DS(0x33, 0x01 || K)
 *   K_mac = HFSCX-256-DS(0x33, 0x02 || K)
 *   ks_i  = nl_fscx_revolve_v3(nonce XOR i, K_enc, R3_VALUE)
 *   ct    = pt XOR ks   (truncated to pt_len)
 *   tag   = HMAC-HFSCX-256(K_mac, DS || nonce || ad_len_be8 || ad || ct_len_be8 || ct)
 * DS = "HSKE-NL-A3-AEAD-v1" differs from HSKE-NL-AEAD's and the subkeys are
 * hash outputs, so an A1 --aead tag never verifies here.  Confidentiality
 * needs v3 only as a forward PRF, under HSKE-NL-A3's own conjecture (TODO
 * #345).  Never reuse a (key, nonce) pair: a repeat is a two-time pad.
 * ───────────────────────────────────────────────────────────────────────────── */

#define _A3_AEAD_DS        "HSKE-NL-A3-AEAD-v1"
#define _A3_AEAD_DS_LEN    18
#define A3_AEAD_SUBKEY_DS  0x33   /* HFSCX-256-DS byte of the two A3-AEAD subkeys */

static void _hske_nla3_aead_subkeys(const BitArray *key, const BitArray *nonce,
                                    BitArray *k_enc, uint8_t k_mac[32])
{
    uint8_t buf[1 + KEYBYTES];
    if (key->nbits != KEYBITS) BA_FAIL(BA_E_WIDTH, "hske_nla3_aead: key");
    if (nonce->nbits != KEYBITS) BA_FAIL(BA_E_WIDTH, "hske_nla3_aead: nonce");
    memcpy(buf + 1, key->b, KEYBYTES);
    buf[0] = 0x01;
    ba_zero_w(k_enc, KEYBITS);
    hfscx_256_ds(A3_AEAD_SUBKEY_DS, buf, sizeof buf, NULL, k_enc->b);
    buf[0] = 0x02;
    hfscx_256_ds(A3_AEAD_SUBKEY_DS, buf, sizeof buf, NULL, k_mac);
    memset(buf, 0, sizeof buf);
}

static void _hske_nla3_aead_xor_ks(const BitArray *k_enc, const BitArray *nonce,
                                   const uint8_t *in, size_t len, uint8_t *out)
{
    BitArray x = BA_INIT, ks = BA_INIT;
    size_t off, blk, j;
    uint32_t i = 0;
    for (off = 0; off < len; off += KEYBYTES, i++) {
        blk = (len - off < KEYBYTES) ? len - off : KEYBYTES;
        x = *nonce;
        x.b[KEYBYTES-4] ^= (uint8_t)((i >> 24) & 0xFF);
        x.b[KEYBYTES-3] ^= (uint8_t)((i >> 16) & 0xFF);
        x.b[KEYBYTES-2] ^= (uint8_t)((i >>  8) & 0xFF);
        x.b[KEYBYTES-1] ^= (uint8_t)( i        & 0xFF);
        nl_fscx_revolve_v3_ba(&ks, &x, k_enc, R3_VALUE);
        for (j = 0; j < blk; j++) out[off + j] = in[off + j] ^ ks.b[j];
    }
}

static void _hske_nla3_aead_tag(const uint8_t k_mac[32], const BitArray *nonce,
                                const uint8_t *ad, size_t ad_len,
                                const uint8_t *ct, size_t ct_len,
                                uint8_t tag_out[32])
{
    size_t len = _A3_AEAD_DS_LEN + KEYBYTES + 8 + ad_len + 8 + ct_len, off;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) { fprintf(stderr, "hske_nla3_aead: out of memory\n"); exit(1); }
    memcpy(buf, _A3_AEAD_DS, _A3_AEAD_DS_LEN);
    off = _A3_AEAD_DS_LEN;
    memcpy(buf + off, nonce->b, KEYBYTES);          off += KEYBYTES;
    _hske_nl_aead_be64(buf + off, (uint64_t)ad_len); off += 8;
    if (ad_len) memcpy(buf + off, ad, ad_len);
    off += ad_len;
    _hske_nl_aead_be64(buf + off, (uint64_t)ct_len); off += 8;
    if (ct_len) memcpy(buf + off, ct, ct_len);
    hmac_hfscx_256(k_mac, buf, len, tag_out);
    free(buf);
}

/* AEAD-encrypt pt_len bytes into ct_out (same length) and tag_out (32 bytes).
 * Caller supplies a fresh random 256-bit nonce (e.g. via ba_rand). */
static void hske_nla3_aead_encrypt(const BitArray *key, const BitArray *nonce,
                                   const uint8_t *ad, size_t ad_len,
                                   const uint8_t *pt, size_t pt_len,
                                   uint8_t *ct_out, uint8_t tag_out[32])
{
    BitArray k_enc = BA_INIT;
    uint8_t k_mac[32];
    _hske_nla3_aead_subkeys(key, nonce, &k_enc, k_mac);
    _hske_nla3_aead_xor_ks(&k_enc, nonce, pt, pt_len, ct_out);
    _hske_nla3_aead_tag(k_mac, nonce, ad, ad_len, ct_out, pt_len, tag_out);
    memset(k_mac, 0, sizeof k_mac);
}

/* Verify-then-decrypt.  Returns 1 and writes ct_len bytes to pt_out on
 * success; returns 0 (pt_out untouched) if the tag does not authenticate. */
static int hske_nla3_aead_decrypt(const BitArray *key, const BitArray *nonce,
                                  const uint8_t *ad, size_t ad_len,
                                  const uint8_t *ct, size_t ct_len,
                                  const uint8_t tag[32], uint8_t *pt_out)
{
    BitArray k_enc = BA_INIT;
    uint8_t k_mac[32], expected[32];
    int ok;
    _hske_nla3_aead_subkeys(key, nonce, &k_enc, k_mac);
    _hske_nla3_aead_tag(k_mac, nonce, ad, ad_len, ct, ct_len, expected);
    memset(k_mac, 0, sizeof k_mac);
    ok = ct_eq32(tag, expected);
    if (ok) _hske_nla3_aead_xor_ks(&k_enc, nonce, ct, ct_len, pt_out);
    return ok;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HSKE-NL-V2-Duplex: MonkeyDuplex-style single-pass AEAD (TODO #95 Option 2)
 *
 * Sponge permutation: nl_fscx_revolve_v2(state, tweak, I_VALUE)
 * State: 256 bits; rate = KEYBYTES/2 = 16 bytes; capacity = 16 bytes.
 * tweak = HFSCX-256("NL-V2-DUPLEX-TWEAK" || key || nonce) — fixed per session.
 *
 * RESEARCH CONSTRUCTION — not for production use without further cryptanalysis.
 * Security relies on bijectivity of nl_fscx_revolve_v2 (proven) and the
 * branch-number analysis Bn(M^k)>=36 at n=64 (SecurityProofs-2.md §3.4).
 * The differential/linear profile of nl_fscx_v2 as a standalone sponge
 * permutation has not yet been rigorously analysed (see TODO #95/#99).
 * ───────────────────────────────────────────────────────────────────────────── */

#define _V2DPLEX_RATE       16
#define _V2DPLEX_DS_INIT    "NL-V2-DUPLEX-INIT"
#define _V2DPLEX_DS_TWEAK   "NL-V2-DUPLEX-TWEAK"
#define _V2DPLEX_DS_TAG     "NL-V2-DUPLEX-TAG"
#define _V2DPLEX_DS_INIT_L  17
#define _V2DPLEX_DS_TWEAK_L 18
#define _V2DPLEX_DS_TAG_L   16

/* HSKE-NL-V3-Duplex (TODO #255): the same construction over the v3 permutation
 * at I3_VALUE.  Separate domain-separation strings — deliberately the same
 * lengths — so a v2 and a v3 session under the same (key, nonce) share no
 * state, tweak or tag input. */
#define _V3DPLEX_DS_INIT    "NL-V3-DUPLEX-INIT"
#define _V3DPLEX_DS_TWEAK   "NL-V3-DUPLEX-TWEAK"
#define _V3DPLEX_DS_TAG     "NL-V3-DUPLEX-TAG"

typedef struct { uint8_t s[KEYBYTES]; BitArray tw; int v3; } _V2DState;

static void _v2dplex_perm(_V2DState *d)
{
    BitArray sa = BA_INIT, out = BA_INIT;
    memcpy(sa.b, d->s, KEYBYTES);
    if (d->v3) nl_fscx_revolve_v3_ba(&out, &sa, &d->tw, I3_VALUE);
    else       nl_fscx_revolve_v2_ba(&out, &sa, &d->tw, I_VALUE);
    memcpy(d->s, out.b, KEYBYTES);
}

static void _v2dplex_init(_V2DState *d, const BitArray *key,
                          const BitArray *nonce, int v3)
{
    uint8_t buf[_V2DPLEX_DS_TWEAK_L + KEYBYTES + KEYBYTES];
    /* state = HFSCX-256(DS_INIT || key || nonce) */
    d->v3 = v3;
    memcpy(buf, v3 ? _V3DPLEX_DS_INIT : _V2DPLEX_DS_INIT, _V2DPLEX_DS_INIT_L);
    memcpy(buf + _V2DPLEX_DS_INIT_L, key->b, KEYBYTES);
    memcpy(buf + _V2DPLEX_DS_INIT_L + KEYBYTES, nonce->b, KEYBYTES);
    hfscx_256(buf, (size_t)(_V2DPLEX_DS_INIT_L + 2 * KEYBYTES), NULL, d->s);
    /* tweak = HFSCX-256(DS_TWEAK || key || nonce) */
    memcpy(buf, v3 ? _V3DPLEX_DS_TWEAK : _V2DPLEX_DS_TWEAK, _V2DPLEX_DS_TWEAK_L);
    memcpy(buf + _V2DPLEX_DS_TWEAK_L, key->b, KEYBYTES);
    memcpy(buf + _V2DPLEX_DS_TWEAK_L + KEYBYTES, nonce->b, KEYBYTES);
    ba_set_width(&d->tw, KEYBITS);   /* TODO #314: born at the default width */
    hfscx_256(buf, (size_t)(_V2DPLEX_DS_TWEAK_L + 2 * KEYBYTES), NULL, d->tw.b);
    _v2dplex_perm(d);
    _v2dplex_perm(d);
}

static void _v2dplex_absorb_ad(_V2DState *d, const uint8_t *ad, size_t ad_len)
{
    size_t total, padded_len, off;
    size_t i;
    uint8_t *padded;
    uint8_t len_buf[8];
    size_t orig_ad_len = ad_len;

    _hske_nl_aead_be64(len_buf, (uint64_t)orig_ad_len);
    total = 8 + orig_ad_len;
    /* round up to next multiple of rate, always add at least one padding block */
    padded_len = ((total / _V2DPLEX_RATE) + 1) * _V2DPLEX_RATE;
    padded = (uint8_t *)malloc(padded_len);
    if (!padded) { fprintf(stderr, "v2_duplex: out of memory\n"); exit(1); }
    memset(padded, 0, padded_len);
    memcpy(padded, len_buf, 8);
    if (orig_ad_len) memcpy(padded + 8, ad, orig_ad_len);
    padded[total] = 0x80;   /* padding byte */

    for (off = 0; off < padded_len; off += _V2DPLEX_RATE) {
        for (i = 0; i < (size_t)_V2DPLEX_RATE; i++) d->s[i] ^= padded[off + i];
        _v2dplex_perm(d);
    }
    free(padded);
    d->s[_V2DPLEX_RATE] ^= 0x01;   /* domain separator: end of AD */
    _v2dplex_perm(d);
}

static void _v2dplex_squeeze_tag(_V2DState *d, uint8_t tag[32])
{
    uint8_t buf[KEYBYTES + _V2DPLEX_DS_TAG_L];
    d->s[_V2DPLEX_RATE] ^= 0x02;   /* domain separator: end of PT */
    _v2dplex_perm(d);
    memcpy(buf, d->s, KEYBYTES);
    memcpy(buf + KEYBYTES, d->v3 ? _V3DPLEX_DS_TAG : _V2DPLEX_DS_TAG,
           _V2DPLEX_DS_TAG_L);
    hfscx_256(buf, KEYBYTES + _V2DPLEX_DS_TAG_L, NULL, tag);
}

static void _dplex_encrypt(
    const BitArray *key, const BitArray *nonce,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct_out, uint8_t tag_out[32], int v3)
{
    _V2DState d;
    size_t off, blk, j;
    _v2dplex_init(&d, key, nonce, v3);
    _v2dplex_absorb_ad(&d, ad, ad_len);
    if (!pt_len) {
        _v2dplex_perm(&d);
    } else {
        for (off = 0; off < pt_len; off += _V2DPLEX_RATE) {
            blk = (pt_len - off < (size_t)_V2DPLEX_RATE) ? pt_len - off : _V2DPLEX_RATE;
            for (j = 0; j < blk; j++) ct_out[off + j] = d.s[j] ^ pt[off + j];
            for (j = 0; j < blk; j++) d.s[j] ^= pt[off + j];
            if (blk < (size_t)_V2DPLEX_RATE) d.s[blk] ^= 0x80;
            _v2dplex_perm(&d);
        }
    }
    _v2dplex_squeeze_tag(&d, tag_out);
}

static int _dplex_decrypt(
    const BitArray *key, const BitArray *nonce,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[32], uint8_t *pt_out, int v3)
{
    _V2DState d;
    uint8_t expected[32];
    uint8_t *tmp;
    size_t off, blk, j;

    _v2dplex_init(&d, key, nonce, v3);
    _v2dplex_absorb_ad(&d, ad, ad_len);
    tmp = ct_len ? (uint8_t *)malloc(ct_len) : NULL;
    if (ct_len && !tmp) { fprintf(stderr, "v2_duplex: out of memory\n"); exit(1); }

    if (!ct_len) {
        _v2dplex_perm(&d);
    } else {
        for (off = 0; off < ct_len; off += _V2DPLEX_RATE) {
            blk = (ct_len - off < (size_t)_V2DPLEX_RATE) ? ct_len - off : _V2DPLEX_RATE;
            for (j = 0; j < blk; j++) tmp[off + j] = d.s[j] ^ ct[off + j];  /* pt */
            for (j = 0; j < blk; j++) d.s[j] ^= tmp[off + j];               /* absorb pt */
            if (blk < (size_t)_V2DPLEX_RATE) d.s[blk] ^= 0x80;
            _v2dplex_perm(&d);
        }
    }
    _v2dplex_squeeze_tag(&d, expected);
    if (!ct_eq32(tag, expected)) { free(tmp); return 0; }
    if (tmp) { memcpy(pt_out, tmp, ct_len); free(tmp); }
    return 1;
}

/* AEAD-encrypt pt_len bytes into ct_out (same length) and tag_out (32 bytes).
 * Caller supplies a fresh random 256-bit nonce (e.g. via ba_rand). */
static void hske_nl_v2_duplex_encrypt(
    const BitArray *key, const BitArray *nonce,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct_out, uint8_t tag_out[32])
{
    _dplex_encrypt(key, nonce, ad, ad_len, pt, pt_len, ct_out, tag_out, 0);
}

/* Verify-then-decrypt.  Returns 1 on success, 0 on auth failure (pt_out untouched). */
static int hske_nl_v2_duplex_decrypt(
    const BitArray *key, const BitArray *nonce,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[32], uint8_t *pt_out)
{
    return _dplex_decrypt(key, nonce, ad, ad_len, ct, ct_len, tag, pt_out, 0);
}

/* HSKE-NL-V3-Duplex (TODO #255): identical, over nl_fscx_revolve_v3 at
 * I3_VALUE and with the v3 domain-separation strings. */
static void hske_nl_v3_duplex_encrypt(
    const BitArray *key, const BitArray *nonce,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct_out, uint8_t tag_out[32])
{
    _dplex_encrypt(key, nonce, ad, ad_len, pt, pt_len, ct_out, tag_out, 1);
}

static int hske_nl_v3_duplex_decrypt(
    const BitArray *key, const BitArray *nonce,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[32], uint8_t *pt_out)
{
    return _dplex_decrypt(key, nonce, ad, ad_len, ct, ct_len, tag, pt_out, 1);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HDRBG: forward-secure deterministic random bit generator (TODO #96)
 *
 * Fast-key-erasure pattern (Bernstein 2017) over the NL-FSCX v1 OWF:
 *   state_0     = HFSCX-256("DRBG-INIT" || len(entropy)_be8 || entropy || pers)
 *   output_i    = HFSCX-256(state_i || i_be8 || "DRBG-OUT")
 *   state_{i+1} = nl_fscx_revolve_v1(state_i, DRBG_DOMAIN, n/4)
 *   reseed      : state = HFSCX-256("DRBG-RESEED" || state || len_be8 || entropy)
 *
 * Backtracking resistance rests on the same OWF conjecture as the #78.C
 * ratchet (Theorem 16, SecurityProofs-5 §11.8.3); the superseded state is
 * erased with explicit_bzero after every block.  Collision risk of the
 * non-bijective state walk: SecurityProofsCode/nl_fscx_v1_ratchet_collision.py.
 *
 * NON-GOALS: not a NIST SP 800-90A validated DRBG — no health tests, no
 * prediction resistance, no entropy-source assessment.  It deterministically
 * expands seed material that is already full-entropy.
 * ───────────────────────────────────────────────────────────────────────────── */

static const uint8_t _DRBG_DOMAIN_BYTES[KEYBYTES] = {
    'N','L','-','F','S','C','X','-','D','R','B','G','-','V','1',0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0
};

#define DRBG_MAX_BLOCKS (1ULL << 20)  /* output blocks per (re)seed (32 MiB) */

typedef struct {
    BitArray state;
    uint64_t blocks;
} HDrbg;

static void _drbg_be64(uint8_t *dst, uint64_t v)
{
    int j;
    for (j = 0; j < 8; j++) dst[j] = (uint8_t)((v >> (56 - 8 * j)) & 0xFF);
}

/* Instantiate from full-entropy seed material (>= 32 bytes recommended). */
static void drbg_seed(HDrbg *d, const uint8_t *entropy, size_t entropy_len,
                      const uint8_t *pers, size_t pers_len)
{
    size_t len = 9 + 8 + entropy_len + pers_len;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) { fprintf(stderr, "drbg_seed: out of memory\n"); exit(1); }
    memcpy(buf, "DRBG-INIT", 9);
    _drbg_be64(buf + 9, (uint64_t)entropy_len);
    if (entropy_len) memcpy(buf + 17, entropy, entropy_len);
    if (pers_len) memcpy(buf + 17 + entropy_len, pers, pers_len);
    ba_set_width(&d->state, KEYBITS);   /* TODO #314: born at the default width */
    hfscx_256(buf, len, NULL, d->state.b);
    explicit_bzero(buf, len);
    free(buf);
    d->blocks = 0;
}

/* Generate n_bytes of output, ratcheting (and erasing) the state once per
 * 32-byte block.  Returns 1, or 0 if DRBG_MAX_BLOCKS would be exceeded
 * (reseed required; no output is produced). */
static int drbg_generate(HDrbg *d, uint8_t *out, size_t n_bytes)
{
    BitArray dom = BA_INIT, next = BA_INIT;
    uint8_t buf[KEYBYTES + 8 + 8], block[32];
    size_t off, blk;
    uint64_t n_blocks = (n_bytes + KEYBYTES - 1) / KEYBYTES;

    if (d->blocks + n_blocks > DRBG_MAX_BLOCKS) return 0;
    memcpy(dom.b, _DRBG_DOMAIN_BYTES, KEYBYTES);
    for (off = 0; off < n_bytes; off += KEYBYTES) {
        memcpy(buf, d->state.b, KEYBYTES);
        _drbg_be64(buf + KEYBYTES, d->blocks);
        memcpy(buf + KEYBYTES + 8, "DRBG-OUT", 8);
        hfscx_256(buf, KEYBYTES + 8 + 8, NULL, block);
        blk = (n_bytes - off < KEYBYTES) ? n_bytes - off : KEYBYTES;
        memcpy(out + off, block, blk);
        nl_fscx_revolve_v1_ba(&next, &d->state, &dom, I_VALUE);
        explicit_bzero(d->state.b, KEYBYTES);   /* fast key erasure */
        d->state = next;
        d->blocks++;
    }
    explicit_bzero(buf, sizeof buf);
    explicit_bzero(block, sizeof block);
    return 1;
}

/* Mix fresh entropy into the state and reset the output-block counter. */
static void drbg_reseed(HDrbg *d, const uint8_t *entropy, size_t entropy_len)
{
    size_t len = 11 + KEYBYTES + 8 + entropy_len;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) { fprintf(stderr, "drbg_reseed: out of memory\n"); exit(1); }
    memcpy(buf, "DRBG-RESEED", 11);
    memcpy(buf + 11, d->state.b, KEYBYTES);
    _drbg_be64(buf + 11 + KEYBYTES, (uint64_t)entropy_len);
    if (entropy_len) memcpy(buf + 11 + KEYBYTES + 8, entropy, entropy_len);
    hfscx_256(buf, len, NULL, d->state.b);
    explicit_bzero(buf, len);
    free(buf);
    d->blocks = 0;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HKEX-RNL: Ring-LWR key exchange helpers (n=256, negacyclic Z_q[x]/(x^n+1))
 * ───────────────────────────────────────────────────────────────────────────── */

/* Ring dimension for HKEX-RNL (TODO #223).  Deliberately NOT tied to KEYBITS:
   the ring must be 1024 to reach 128-bit security, while the derived session key
   stays KEYBITS (256).  n=256 gives only ~32 Core-SVP bits and n=512 only ~87
   (TODO #216); n=768 is unsound because x^768+1 factors over Z, so the ring
   CRT-splits and the instance projects down to ~39 bits (TODO #223).  x^1024+1
   is the 2048th cyclotomic, irreducible over Q. */
#define RNL_N  1024
#define RNL_Q  65537
/* Held at 4096 deliberately: lowering p buys security bits but costs decoding
   failures (p=1024 measures ~1 handshake in 1500), and at n=1024 security is no
   longer the binding constraint. */
#define RNL_P  4096
#define RNL_PP 4
#define RNL_ETA  1  /* CBD eta: secret coeffs from CBD(1) in {-1,0,1} mod q */

typedef int32_t rnl_poly_t[RNL_N];

/* Modular exponentiation (base^exp mod m) for NTT twiddle setup */
static uint32_t rnl_mod_pow(uint32_t base, uint32_t exp, uint32_t m)
{
    uint64_t r = 1, b = base % m;
    for (; exp; exp >>= 1) { if (exp & 1) r = r * b % m; b = b * b % m; }
    return (uint32_t)r;
}

/* Precomputed NTT twiddle tables for n=RNL_N, q=RNL_Q (lazy-initialized on first use). */
#define RNL_LOG2N 10  /* log2(1024) — must track RNL_N */
static struct {
    uint32_t psi_pow[RNL_N];          /* ψ^i for pre-twist */
    uint32_t psi_inv_pow[RNL_N];      /* ψ^{-i} for post-twist */
    uint32_t stage_w_fwd[RNL_LOG2N];  /* per-stage ω, forward NTT */
    uint32_t stage_w_inv[RNL_LOG2N];  /* per-stage ω, inverse NTT */
    uint32_t inv_n;                   /* n^{-1} mod q for INTT scaling */
} rnl_tw;

/* Secondary twiddle table for HCRED's ring, which stays at 256 while HKEX-RNL's
   moved to 1024 (TODO #223).  Only psi/psi_inv/inv_n are dimension-dependent:
   the per-stage roots are 3^((q-1)/length), a function of `length` alone, so the
   RNL_N stage tables are correct for every smaller power of two as well. */
#define RNL_ALT_N 256   /* == HCRED_N, checked by a static assert at its definition */
static struct {
    uint32_t psi_pow[RNL_ALT_N];
    uint32_t psi_inv_pow[RNL_ALT_N];
    uint32_t inv_n;
} rnl_tw_alt;

static void rnl_twiddle_do_init(void)
{
    uint32_t psi, psi_inv, pw, pw_inv, w;
    int i, s, length;
    psi     = rnl_mod_pow(3, (RNL_Q - 1) / (2 * RNL_N), RNL_Q);
    psi_inv = rnl_mod_pow(psi, RNL_Q - 2, RNL_Q);
    pw = pw_inv = 1;
    for (i = 0; i < RNL_N; i++) {
        rnl_tw.psi_pow[i]     = pw;
        rnl_tw.psi_inv_pow[i] = pw_inv;
        pw     = (uint32_t)((uint64_t)pw     * psi     % RNL_Q);
        pw_inv = (uint32_t)((uint64_t)pw_inv * psi_inv % RNL_Q);
    }
    for (s = 0, length = 2; length <= RNL_N; length <<= 1, s++) {
        w = rnl_mod_pow(3, (RNL_Q - 1) / (uint32_t)length, RNL_Q);
        rnl_tw.stage_w_fwd[s] = w;
        rnl_tw.stage_w_inv[s] = rnl_mod_pow(w, RNL_Q - 2, RNL_Q);
    }
    rnl_tw.inv_n = rnl_mod_pow((uint32_t)RNL_N, RNL_Q - 2, RNL_Q);

    psi     = rnl_mod_pow(3, (RNL_Q - 1) / (2 * RNL_ALT_N), RNL_Q);
    psi_inv = rnl_mod_pow(psi, RNL_Q - 2, RNL_Q);
    pw = pw_inv = 1;
    for (i = 0; i < RNL_ALT_N; i++) {
        rnl_tw_alt.psi_pow[i]     = pw;
        rnl_tw_alt.psi_inv_pow[i] = pw_inv;
        pw     = (uint32_t)((uint64_t)pw     * psi     % RNL_Q);
        pw_inv = (uint32_t)((uint64_t)pw_inv * psi_inv % RNL_Q);
    }
    rnl_tw_alt.inv_n = rnl_mod_pow((uint32_t)RNL_ALT_N, RNL_Q - 2, RNL_Q);
}

#ifdef _POSIX_THREADS
static pthread_once_t rnl_tw_once = PTHREAD_ONCE_INIT;
static void rnl_twiddle_init(void) { pthread_once(&rnl_tw_once, rnl_twiddle_do_init); }
#else
/* 0 = uninitialized, 1 = in progress, 2 = done */
static _Atomic int rnl_tw_state = 0;
static void rnl_twiddle_init(void)
{
    int expected = 0;
    if (atomic_load_explicit(&rnl_tw_state, memory_order_acquire) == 2) return;
    if (atomic_compare_exchange_strong_explicit(
            &rnl_tw_state, &expected, 1,
            memory_order_acq_rel, memory_order_acquire)) {
        rnl_twiddle_do_init();
        atomic_store_explicit(&rnl_tw_state, 2, memory_order_release);
    } else {
        while (atomic_load_explicit(&rnl_tw_state, memory_order_acquire) != 2) {}
    }
}
#endif

/* Fermat-prime modular multiply mod 65537 = 2^16+1.
   x = a*b; since 2^16 ≡ -1 and 2^32 ≡ 1 mod q: x ≡ lo - mid + hi (mod q).
   r ∈ [-65535, 65536] so at most one conditional add/subtract needed. */
static inline uint32_t rnl_mulmodq(uint32_t a, uint32_t b)
{
    uint64_t x = (uint64_t)a * b;
    int32_t r = (int32_t)(x & 0xFFFF)
              - (int32_t)((x >> 16) & 0xFFFF)
              + (int32_t)(x >> 32);
    if (r < 0) r += 65537;
    return (uint32_t)r;
}

/* Cooley-Tukey iterative NTT over Z_q (in-place). n must be a power of 2.
   Uses primitive root 3 (valid since q=65537 is a Fermat prime, ord(3)=q-1=2^16). */
/* inv_n is passed in rather than read from rnl_tw because the table is
   dimension-specific: HCRED runs this at 256 while HKEX-RNL runs it at RNL_N. */
static void rnl_ntt_ex(int32_t *a, int n, int q, int invert, uint32_t inv_n)
{
    int i, j = 0, length, k, s;
    uint32_t w, wn;
    const uint32_t *sw;
    rnl_twiddle_init();
    sw = invert ? rnl_tw.stage_w_inv : rnl_tw.stage_w_fwd;
    for (i = 1; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) { int32_t t = a[i]; a[i] = a[j]; a[j] = t; }
    }
    for (length = 2, s = 0; length <= n; length <<= 1, s++) {
        w = sw[s];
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
        for (i = 0; i < n; i++)
            a[i] = (int32_t)rnl_mulmodq((uint32_t)a[i], inv_n);
    }
}

/* Backwards-compatible wrapper at the HKEX-RNL dimension. */
static void rnl_ntt(int32_t *a, int n, int q, int invert)
{
    rnl_twiddle_init();
    rnl_ntt_ex(a, n, q, invert, rnl_tw.inv_n);
}

/* Negacyclic multiply: h = f*g in Z_q[x]/(x^n+1) via NTT. O(n log n).
   ψ = 3^((q-1)/(2n)) is a primitive 2n-th root; ψ^n ≡ -1 encodes the wrap. */
/* h = f*g in Z_q[x]/(x^n+1) at an explicit dimension: n = RNL_N or RNL_ALT_N
   by NTT (the two the twiddle tables cover), any other power of two below
   RNL_N by schoolbook.  Python's _rnl_poly_mul and Go's RnlPolyMul have always
   taken n; this brings C into line (TODO #223, #383). */
static void rnl_poly_mul_dim(int32_t *h, const int32_t *f, const int32_t *g, int n)
{
    int32_t fa[RNL_N], ga[RNL_N], ha[RNL_N];   /* RNL_N is the larger of the two */
    const uint32_t *psi_pow, *psi_inv_pow;
    uint32_t inv_n;
    int i;
    rnl_twiddle_init();
    if (n == RNL_ALT_N) {
        psi_pow = rnl_tw_alt.psi_pow; psi_inv_pow = rnl_tw_alt.psi_inv_pow;
        inv_n   = rnl_tw_alt.inv_n;
    } else if (n == RNL_N) {
        psi_pow = rnl_tw.psi_pow;     psi_inv_pow = rnl_tw.psi_inv_pow;
        inv_n   = rnl_tw.inv_n;
    } else if (n >= 2 && n < RNL_N && (n & (n - 1)) == 0) {
        /* The other power-of-two rings (HCRED at 32-128, TODO #383 stage 3;
           HKEX-RNL at 8-512, stage 4) have no twiddle table; the negacyclic
           product mod x^n + 1 is schoolbook here.  Every loop bound is public
           (n), so the operation count does not depend on f or g. */
        int64_t acc[RNL_N];
        int j;
        for (i = 0; i < n; i++) acc[i] = 0;
        for (i = 0; i < n; i++)
            for (j = 0; j < n; j++) {
                int64_t p = (int64_t)(uint32_t)f[i] * (uint32_t)g[j] % RNL_Q;
                if (i + j < n) acc[i + j] += p;
                else           acc[i + j - n] += RNL_Q - p;
            }
        for (i = 0; i < n; i++) h[i] = (int32_t)(acc[i] % RNL_Q);
        return;
    } else {
        /* No twiddle table for this dimension.  Falling through to the RNL_N
           table would silently produce garbage, which for a key-exchange
           primitive is worse than stopping. */
        fputs("rnl_poly_mul_dim: unsupported ring dimension\n", stderr);
        exit(1);
    }
    for (i = 0; i < n; i++) {
        fa[i] = (int32_t)rnl_mulmodq((uint32_t)f[i], psi_pow[i]);
        ga[i] = (int32_t)rnl_mulmodq((uint32_t)g[i], psi_pow[i]);
    }
    rnl_ntt_ex(fa, n, RNL_Q, 0, inv_n);
    rnl_ntt_ex(ga, n, RNL_Q, 0, inv_n);
    for (i = 0; i < n; i++)
        ha[i] = (int32_t)rnl_mulmodq((uint32_t)fa[i], (uint32_t)ga[i]);
    rnl_ntt_ex(ha, n, RNL_Q, 1, inv_n);
    for (i = 0; i < n; i++)
        h[i] = (int32_t)rnl_mulmodq((uint32_t)ha[i], psi_inv_pow[i]);
}

static void rnl_poly_mul(rnl_poly_t h, const rnl_poly_t f, const rnl_poly_t g)
{
    rnl_poly_mul_dim(h, f, g, RNL_N);
}

static void rnl_poly_add_dim(int32_t *h, const int32_t *f, const int32_t *g, int n)
{
    int i;
    for (i = 0; i < n; i++) h[i] = (f[i] + g[i]) % RNL_Q;
}

static void rnl_poly_add(rnl_poly_t h, const rnl_poly_t f, const rnl_poly_t g)
{
    rnl_poly_add_dim(h, f, g, RNL_N);
}

static void rnl_round_dim(int32_t *out, const int32_t *in, int from_q, int to_p, int n)
{
    int i;
    for (i = 0; i < n; i++)
        out[i] = (int32_t)(((int64_t)in[i] * to_p + from_q / 2) / from_q % to_p);
}

static void rnl_round(int32_t *out, const rnl_poly_t in, int from_q, int to_p)
{
    rnl_round_dim(out, in, from_q, to_p, RNL_N);
}

static void rnl_lift_dim(int32_t *out, const int32_t *in, int from_p, int to_q, int n)
{
    int i;
    for (i = 0; i < n; i++)
        out[i] = (int32_t)(((int64_t)in[i] * to_q + from_p / 2) / from_p % to_q);
}

static void rnl_lift(rnl_poly_t out, const int32_t *in, int from_p, int to_q)
{
    rnl_lift_dim(out, in, from_p, to_q, RNL_N);
}

/* m(x) = 1 + x + x^{n-1}, at ring dimension n (TODO #383 stage 4) */
static void rnl_m_poly_dim(int32_t *p, int n)
{
    memset(p, 0, (size_t)n * sizeof(int32_t));
    p[0] = p[1] = p[n - 1] = 1;
}

static void rnl_m_poly(rnl_poly_t p)
{
    rnl_m_poly_dim(p, RNL_N);
}

/* n uniform coefficients in Z_q (3-byte rejection sampling), as Python's
 * _rnl_rand_poly(n, q): same reads in the same order at every n. */
static void rnl_rand_poly_dim(int32_t *p, FILE *urnd, int n)
{
    static const uint32_t threshold = (1u << 24) - ((1u << 24) % RNL_Q);
    int i = 0;
    while (i < n) {
        uint8_t buf[3];
        if (fread(buf, 3, 1, urnd) != 1) { fputs("urandom error\n", stderr); exit(1); }
        uint32_t v = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) | buf[2];
        if (v < threshold)
            p[i++] = (int32_t)(v % RNL_Q);
    }
}

static void rnl_rand_poly(rnl_poly_t p, FILE *urnd)
{
    rnl_rand_poly_dim(p, urnd, RNL_N);
}

/* CBD(eta=1): 4 coefficients per byte — bit-pairs (0-1),(2-3),(4-5),(6-7).
   Produces {-1,0,1} with P(-1)=P(1)=1/4, P(0)=1/2; zero mean. */
/* TODO #295.  THE SAMPLER BELOW IMPLEMENTS CBD(1) AND ONLY CBD(1): the
 * bit-pair extraction (two bits per coefficient, four coefficients per byte)
 * IS eta = 1 written out, and there is no path here for any other eta.
 * Python's _rnl_cbd_poly has a general eta > 1 branch; C, Go and Java have the
 * fast path alone.  Until TODO #295 that was silent -- RNL_ETA was declared in
 * all four languages, compared by spec/check_language_parity.py's PARAMETERS
 * axis, and READ only by Python, so raising it would have moved Python's secret
 * distribution and left the other three sampling CBD(1) with every check green.
 *
 * The assertion is the fix rather than a general path, and that is a decision:
 * an eta > 1 branch in three more languages is code no deployed configuration
 * runs and no test can exercise without moving the parameter, which is how the
 * divergence it guards against would arrive in the first place.  This turns a
 * silent divergence into a build failure, and it makes the constant govern the
 * code that implements it -- which is what #295's use census checks. */
/* TODO #305 deleted a second copy of this sampler, rnl_cbd_poly, which
 * specialised rnl_cbd_poly_dim to RNL_N with its own fread and its own loop.
 * NOTHING CALLED IT -- and it was not inert: the raw-entropy census counted it
 * as an unpinned consumer, and spec/check_language_parity.py's rnl-cbd-poly
 * manifest row anchored C's cell on it, so the check that asserts C HAS a CBD
 * sampler was pointing at the dead one.  That is #295's dead-code limit with
 * the sign flipped: a duplicate is worse than an unused constant, because
 * every syntactic checker reads it as the live thing. */
_Static_assert(RNL_ETA == 1,
               "rnl_cbd_poly_dim implements CBD(1) only; raising RNL_ETA needs "
               "a general eta path here, in Go and in Java (Python has one)");

static void rnl_cbd_poly_dim(int32_t *p, FILE *urnd, int n)
{
    int i;
    uint8_t buf[(RNL_N + 3) / 4];
    size_t need = (size_t)((n + 3) / 4);
    if (fread(buf, 1, need, urnd) != need) {
        fputs("urandom error\n", stderr); exit(1);
    }
    for (i = 0; i < n; i++) {
        int off = (i & 3) * 2;
        int a = (buf[i >> 2] >> off) & 1;
        int b = (buf[i >> 2] >> (off + 1)) & 1;
        p[i] = (int32_t)((a - b + RNL_Q) % RNL_Q);
    }
}

/* Extract RNL_N bits into BitArray (coefficient >= pp/2 -> bit=1).
   Bit i maps to byte KEYBYTES-1-i/8, bit position i%8. */
static void rnl_bits_to_ba(BitArray *out, const int32_t *bits_poly)
{
    int i;
    memset(out->b, 0, KEYBYTES);
    for (i = 0; i < RNL_N && i < KEYBITS; i++) {
        if (bits_poly[i] >= RNL_PP / 2)
            out->b[KEYBYTES - 1 - i / 8] |= (uint8_t)(1u << (i % 8));
    }
}

/* Validate that m_blind plausibly came from a uniform-random draw over Z_q^n.
 * Returns 1 if valid, 0 if the polynomial looks attacker-substituted.
 * Two checks (either failing → reject):
 *   (1) non-zero coefficient count >= n/4  — catches sparse/zero-polynomial attacks
 *   (2) coefficient range (max-min) >= q/4 — catches clustered/small-value attacks
 * A truly random poly over Z_65537 has ~n nonzero coefficients and range ~q. */
static int rnl_validate_m_blind(const rnl_poly_t poly, int n)
{
    int i, nz = 0;
    int32_t mn = poly[0], mx = poly[0];
    for (i = 0; i < n; i++) {
        if (poly[i] != 0) nz++;
        if (poly[i] < mn) mn = poly[i];
        if (poly[i] > mx) mx = poly[i];
    }
    if (nz < n / 4) return 0;
    if (mx - mn < (int32_t)(RNL_Q / 4)) return 0;
    return 1;
}

/* TODO #371: the peer PUBLIC-VALUE guard -- the same two tests as
 * rnl_validate_m_blind, over Z_p instead of Z_q, applied to a peer's C (Alice's
 * public key, or C_B in Bob's response).  C = round_p(m_blind * s) is uniform
 * over Z_p for an honest party; an all-zero C makes s * C = 0 for every s, so
 * K_raw is a constant and the session key depends only on the two public
 * nonces.  A sparse or clustered C is the same collapse by degrees.  Honest
 * values clear both bounds by a wide margin (TODO #371 measured 300 genuine
 * keys and responses: >= 1022 of 1024 coefficients non-zero, range >= 4056). */
static int rnl_validate_pub(const rnl_poly_t poly, int n)
{
    int i, nz = 0;
    int32_t mn = poly[0], mx = poly[0];
    for (i = 0; i < n; i++) {
        if (poly[i] != 0) nz++;
        if (poly[i] < mn) mn = poly[i];
        if (poly[i] > mx) mx = poly[i];
    }
    if (nz < n / 4) return 0;
    if (mx - mn < (int32_t)(RNL_P / 4)) return 0;
    return 1;
}

/* Derive the HKEX-RNL session key via contributory KDF.
 * final_key = HFSCX-256(K_raw || n_A || n_B) where n_A and n_B are
 * the per-session nonces contributed by Alice and Bob respectively.
 * Both nonces must be KEYBYTES (32) bytes. Zero-valued nonces are
 * accepted (they arise when talking to older implementations). */
/* K_raw is k_len bytes: rnl_key_bits(n) / 8, which is KEYBYTES at every
 * deployed ring and n / 8 below n = KEYBITS (Python's
 * rnl_contributory_kdf(k, n_bits, ...) serialises K_raw at n_bits // 8). */
static void rnl_contributory_kdf_len(uint8_t out[KEYBYTES],
                                     const uint8_t *k_raw, size_t k_len,
                                     const uint8_t n_a[KEYBYTES],
                                     const uint8_t n_b[KEYBYTES])
{
    uint8_t buf[3 * KEYBYTES];
    if (k_len > KEYBYTES) { fputs("rnl_contributory_kdf: K_raw too wide\n", stderr); exit(1); }
    memcpy(buf,                 k_raw, k_len);
    memcpy(buf + k_len,         n_a,   KEYBYTES);
    memcpy(buf + k_len + KEYBYTES, n_b, KEYBYTES);
    hfscx_256(buf, k_len + 2 * KEYBYTES, NULL, out);
    explicit_bzero(buf, sizeof buf);
}

static void rnl_contributory_kdf(uint8_t out[KEYBYTES],
                                  const uint8_t k_raw[KEYBYTES],
                                  const uint8_t n_a[KEYBYTES],
                                  const uint8_t n_b[KEYBYTES])
{
    rnl_contributory_kdf_len(out, k_raw, KEYBYTES, n_a, n_b);
}

/* keygen: s=CBD(eta=1) private, C=round_p(m_blind * s) */
/* Keygen at an explicit ring dimension: any power of two up to RNL_N (the
   product's rule).  HCRED runs at 32-256, HKEX-RNL at RNL_N (1024) by default
   and 8-512 when a key says so -- TODO #223, #383. */
static void rnl_keygen_dim(int32_t *s_out, int32_t *c_out,
                           const int32_t *m_blind, FILE *urnd, int n)
{
    int32_t ms[RNL_N];
    rnl_cbd_poly_dim(s_out, urnd, n);
    rnl_poly_mul_dim(ms, m_blind, s_out, n);
    rnl_round_dim(c_out, ms, RNL_Q, RNL_P, n);
}

static void rnl_keygen(int32_t s_out[RNL_N], int32_t c_out[RNL_N],
                       const rnl_poly_t m_blind, FILE *urnd)
{
    rnl_keygen_dim(s_out, c_out, m_blind, urnd, RNL_N);
}

/* The raw reconciliation width at ring dimension n (Python's _rnl_key_bits):
 * KEYBITS on a ring at least that wide, n on a narrower one, which can supply
 * only n bits (2 from each of n/2 coefficients). */
static int rnl_key_bits(int n)
{
    return n >= KEYBITS ? KEYBITS : n;
}

/* 2-bit Peikert cross-rounding hint for the first n/2 coefficients, packed 2
   bits/coeff into n/8 bytes.  h[i] = floor((8*c + q/4) / q) % 4 */
static void rnl_hint_dim(uint8_t *hint, const int32_t *K_poly, int n)
{
    int i;
    memset(hint, 0, (size_t)n / 8);
    for (i = 0; i < n / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t r = (uint32_t)(((uint64_t)8 * c + RNL_Q / 4) / RNL_Q) % 4;
        hint[i / 4] |= (uint8_t)(r << ((i % 4) * 2));
    }
}

static void rnl_hint(uint8_t hint[RNL_N / 8], const rnl_poly_t K_poly)
{
    rnl_hint_dim(hint, K_poly, RNL_N);
}

/* Extract key_bits key bits: 2 bits per coefficient from key_bits/2
   coefficients, LSB-first into out->b[0 .. key_bits/8 - 1].
   b[i] = floor((4*c + (2*h+1)*(q/4)) / q) % 4 */
static void rnl_reconcile_bits_dim(BitArray *out, const int32_t *K_poly,
                                   const uint8_t *hint, int key_bits)
{
    int i;
    const uint32_t qq = RNL_Q / 4;
    memset(out->b, 0, sizeof(out->b));
    for (i = 0; i < key_bits / 2; i++) {
        uint32_t c = (uint32_t)K_poly[i];
        uint32_t h = (hint[i / 4] >> ((i % 4) * 2)) & 3u;
        uint32_t b = (uint32_t)(((uint64_t)4 * c + (uint64_t)(2*h+1) * qq) / RNL_Q) % RNL_PP;
        out->b[i / 4] |= (uint8_t)(b << ((i % 4) * 2));
    }
}

static void rnl_reconcile_bits(BitArray *out, const rnl_poly_t K_poly,
                                const uint8_t hint[RNL_N / 8])
{
    rnl_reconcile_bits_dim(out, K_poly, hint, KEYBITS);
}

/* agree: compute raw key with Peikert reconciliation.
   Reconciler path (hint_in=NULL, hint_out≠NULL): generate hint, use own hint.
   Receiver path  (hint_in≠NULL):                 use provided hint.
   SECURITY: hint_out (m_blind) is transmitted unauthenticated.  An active
   adversary who tampers with hint_in can steer the reconciled key.  HKEX-RNL
   provides key agreement only; the caller is responsible for authenticating the
   transcript (e.g. via HPKS-NL or a MAC over b_pub||m_blind) before using the
   derived key.                                                                 */
/* At ring dimension n (TODO #383 stage 4): s, c_other n coefficients; the
   hint is n/8 bytes; out receives rnl_key_bits(n) bits, LSB-first. */
static void rnl_agree_dim(BitArray *out, const int32_t *s, const int32_t *c_other,
                          const uint8_t *hint_in, uint8_t *hint_out, int n)
{
    rnl_poly_t c_lifted, k_poly;
    rnl_lift_dim(c_lifted, c_other, RNL_P, RNL_Q, n);
    rnl_poly_mul_dim(k_poly, s, c_lifted, n);
    if (!hint_in) {
        rnl_hint_dim(hint_out, k_poly, n);
        rnl_reconcile_bits_dim(out, k_poly, hint_out, rnl_key_bits(n));
    } else {
        rnl_reconcile_bits_dim(out, k_poly, hint_in, rnl_key_bits(n));
    }
    explicit_bzero(k_poly, sizeof k_poly);
}

static void rnl_agree(BitArray *out, const int32_t s[RNL_N],
                      const int32_t c_other[RNL_N],
                      const uint8_t *hint_in, uint8_t *hint_out)
{
    rnl_agree_dim(out, s, c_other, hint_in, hint_out, RNL_N);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * CODE-BASED PQC: HPKS-Stern-F / HPKE-Stern-F  (v1.5.18)
 * Stern 3-challenge ZKP + Fiat-Shamir in QROM.
 * Security: EUF-CMA <= q_H/T_SD + eps_PRF  (Theorem 17, SecurityProofs-5.md §11.8.4).
 * N=KEYBITS=256, n_rows=128, t=16, rounds=32  (production: >=206, with 8 bits of
 * grinding; TODO #500).
 * ───────────────────────────────────────────────────────────────────────────── */

#define SDF_N_ROWS          (KEYBITS / 2)  /* parity-check rows: 128             */
#define SDF_T               (KEYBITS / 16) /* error weight: 16                   */
#ifndef SDF_ROUNDS
#define SDF_ROUNDS          32             /* ZKP rounds (demo; prod >= 206);
                                             * override with -DSDF_ROUNDS=206 (or
                                             * any value >= SDF_PRODUCTION_ROUNDS)
                                             * for production soundness           */
#endif
/* rounds for 128-bit soundness: ceil((128 - STERN_GRIND_BITS) / log2(3/2)),
 * the challenge being ground by STERN_GRIND_BITS bits (TODO #500, v26.0.0;
 * 219 before, with no grinding) */
#define STERN_GRIND_BITS      8
#define SDF_PRODUCTION_ROUNDS 206
#define SDF_SYNBYTES        (SDF_N_ROWS / 8) /* syndrome bytes: 16               */

/* TODO #383 stage 2: Stern-F runs at any listed width N in {32, 64, 128, 256}
 * (Python's stern_f_keygen(n)): N/2 parity-check rows, weight t = max(2, N/16),
 * every value N bits, the chain hash truncated to its HIGH N bits.  The
 * macros above are the 256-bit values and the array bounds (N <= KEYBITS);
 * the functions below take N from their operands (seed, e, msg). */
static int stern_t(int n) { int t = n * SDF_T / KEYBITS; return t > 2 ? t : 2; }

#if SDF_ROUNDS < SDF_PRODUCTION_ROUNDS
#pragma message("WARNING: SDF_ROUNDS < SDF_PRODUCTION_ROUNDS (206). " \
    "Stern signatures have sub-128-bit soundness. For production use, " \
    "redefine SDF_ROUNDS to SDF_PRODUCTION_ROUNDS before including this header.")
#endif

/* Stern-F chain hash (TODO #348, v12.0.0):
 *   h = HFSCX-256-DS(0x31, ds || item_0 || ... || item_{k-1})
 * ds: domain-separation tag (0=challenge, 1=c0, 2=c1, 3=c2, 4=KEM) (TODO #36, v1.6.1).
 * Until v11.x each item was absorbed as h <- NL-FSCX_v1^{n/4}(h XOR v, ROL(v, n/8))
 * and the result finalized with HFSCX-256 (TODO #43).  That put the item in v1's
 * B, and a zero item (B = 0) made the round affine-nilpotent: it shrank the
 * chain state's image to 2^(n/2) points and left a commitment to a zero item
 * about n/4 bits of binding (§11.75).  The items now reach only HFSCX-256's
 * message input.  Every item is N bits wide (N = items[0]'s width). */
static void stern_hash(BitArray *out, const BitArray *items, int n_items, unsigned ds)
{
    /* Every item is N bits, N = items[0]'s width; the digest's HIGH N bits are
     * the result (Python's _stern_hash, TODO #383). */
    int nb = n_items > 0 ? ba_nbytes(&items[0]) : KEYBYTES;
    size_t len = 1 + (size_t)n_items * (size_t)nb;
    uint8_t *buf = (uint8_t *)malloc(len), digest[32];
    BitArray h = BA_INIT;
    int i;
    if (!buf) { fprintf(stderr, "stern_hash: out of memory\n"); exit(1); }
    buf[0] = (uint8_t)(ds & 0xFF);
    for (i = 0; i < n_items; i++) {
        if (ba_nbytes(&items[i]) != nb) BA_FAIL(BA_E_MIXED_WIDTH, "stern_hash");
        memcpy(buf + 1 + (size_t)i * (size_t)nb, items[i].b, (size_t)nb);
    }
    hfscx_256_ds(STERN_DS_HASH, buf, len, NULL, digest);
    free(buf);
    ba_zero_w(&h, nb * 8);
    memcpy(h.b, digest, (size_t)nb);
    *out = h;
}

/* H[row] = HFSCX-256(NL-FSCX_v1^I(ROL(seed XOR row, n/8), seed)) truncated to
 * n bits.  HFSCX-256-DM finalization removes the NL-FSCX range compression so H
 * is indistinguishable from a uniform binary matrix (TODO #88, v1.9.35). */
static void stern_matrix_row(BitArray *out, const BitArray *seed, int row)
{
    /* At the seed's width N: v1 revolve at N/4 steps (I_VALUE at 256), the
     * HFSCX-256 digest of its N/8 bytes, high N bits kept (TODO #383). */
    BitArray sxr = *seed, a0;
    uint8_t digest[32];
    int n = seed->nbits, nb = ba_nbytes(seed);
    sxr.b[nb - 1] ^= (uint8_t)(row & 0xFF);
    ba_rol_k(&a0, &sxr, n / 8);
    nl_fscx_revolve_v1_ba(out, &a0, seed, n / 4);
    hfscx_256(out->b, (size_t)nb, NULL, digest);
    memcpy(out->b, digest, (size_t)nb);
}

/* Build all N/2 rows of parity-check matrix H from seed (N = seed's width;
   H has room for SDF_N_ROWS).
   Hot paths (sign/verify) call this once and reuse H via stern_syndrome_H. */
static void stern_build_H(BitArray *H, const BitArray *seed)
{
    int i;
    for (i = 0; i < seed->nbits / 2; i++)
        stern_matrix_row(&H[i], seed, i);
}

/* Syndrome from prebuilt H: s = H*e^T mod 2, packed into syndr[N/16 bytes]
   (N = e's width; at most SDF_SYNBYTES).  H must be built at that width. */
static void stern_syndrome_H(uint8_t *syndr, const BitArray *H,
                              const BitArray *e)
{
    int i, nb = ba_nbytes(e), rows = e->nbits / 2;
    if (H[0].nbits != e->nbits) BA_FAIL(BA_E_MIXED_WIDTH, "stern_syndrome_H");
    memset(syndr, 0, (size_t)rows / 8);
    for (i = 0; i < rows; i++) {
        int pc = 0, k;
        for (k = 0; k < nb; k++)
            pc ^= __builtin_popcount(H[i].b[k] & e->b[k]);
        if (pc & 1)
            syndr[i / 8] |= (uint8_t)(1u << (i % 8));
    }
}

/* n_rows-bit syndrome s = H*e^T mod 2 packed into syndr[SDF_SYNBYTES].
   One-off wrapper; hot paths should use stern_build_H + stern_syndrome_H. */
static void stern_syndrome(uint8_t *syndr, const BitArray *seed,
                            const BitArray *e)
{
    BitArray H[SDF_N_ROWS]; ba_init_array(H, SDF_N_ROWS);
    stern_build_H(H, seed);
    stern_syndrome_H(syndr, H, e);
}

/* Pack an n/2-bit syndrome into the lower half of an n-bit BitArray (upper
 * bytes = 0). */
static void syndr_to_ba_w(BitArray *out, const uint8_t *syndr, int n)
{
    int k, nb = n / 8;
    ba_zero_w(out, n);
    /* Store syndr[k] (rows k*8..k*8+7) at byte nb-1-k so that syndrome
     * bit i lands at integer bit i, matching Python/Go's big.Int convention. */
    for (k = 0; k < nb / 2; k++)
        out->b[nb - 1 - k] = syndr[k];
}

/* The 256-bit form, kept for its callers (tests, KAT verifier, dudect). */
static void syndr_to_ba(BitArray *out, const uint8_t *syndr)
{
    syndr_to_ba_w(out, syndr, KEYBITS);
}

/* Fisher-Yates shuffle [0..N-1] driven by NL-FSCX v1 PRNG.
   Counter-mode extraction: all KEYBYTES of each state block are consumed as
   sequential 32-bit draws before the state is advanced, so no entropy is wasted.
   CT-01 (TODO #129 Batch 3): draws exactly one 32-bit word per swap and maps it
   to [0, range) via Lemire's multiply-shift (j = (v * range) >> 32) instead of
   rejection sampling. Loop count and state-advance count are now a fixed
   function of N only, independent of pi_seed -- closes the wall-clock timing
   leak dudect measured in the prior rejection-sampling version (|t|=180.85;
   SecurityProofs-7.md SS11.11). Relative modulo bias is < range/2^32, negligible
   at range <= KEYBITS. This mapping must stay bit-identical with the Go and
   Python implementations of stern_gen_perm -- signer and verifier (in any
   language) must derive the same permutation from the same pi_seed. */
static void stern_gen_perm(uint8_t *perm, const BitArray *pi_seed, int N)
{
    /* The PRNG runs at pi_seed's width (Python: n = pi_seed.size, TODO #383). */
    BitArray key = BA_INIT, st = BA_INIT;
    int i, cursor, nb = ba_nbytes(pi_seed);
    for (i = 0; i < N; i++) perm[i] = (uint8_t)i;
    ba_rol_k(&key, pi_seed, pi_seed->nbits / 8);
    st = *pi_seed;
    cursor = nb;                                /* force state advance on first draw */
    for (i = N - 1; i > 0; i--) {
        uint64_t range = (uint64_t)(i + 1);
        uint32_t v;
        int j;
        if (cursor + 4 > nb) {
            nl_fscx_v1_ba(&st, &st, &key);
            cursor = 0;
        }
        v = ((uint32_t)st.b[cursor    ] << 24) |
            ((uint32_t)st.b[cursor + 1] << 16) |
            ((uint32_t)st.b[cursor + 2] <<  8) |
             (uint32_t)st.b[cursor + 3];
        cursor += 4;
        j = (int)(((uint64_t)v * range) >> 32);
        { uint8_t tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp; }
    }
}

/* Apply permutation: out[perm[i]] = v[i] for N bits.
 * CT-03 (TODO #129 Batch 6): the write address `out->b[ob]` used to be
 * `perm[i]`-dependent -- every byte was touched exactly once, but in an
 * order and at addresses that varied with the (secret) permutation, a
 * cache/memory-access-pattern side channel dudect's wall-clock harness
 * cannot see (SecurityProofs-7.md SS11.11 Batch 2). This version instead
 * scans every candidate output position j for every input bit i and writes
 * into it with a constant-time "j == perm[i]" mask, so the sequence of
 * memory addresses touched is always [0, KEYBYTES) x N regardless of
 * perm[] or v -- fully oblivious at the cost of O(N^2) instead of O(N)
 * byte touches (N <= KEYBITS = 256, so <= 65536 masked writes per call,
 * negligible next to the surrounding Stern-F round cost). */
static void stern_apply_perm(BitArray *out, const uint8_t *perm,
                              const BitArray *v, int N)
{
    int i, j, nb = ba_nbytes(v);
    ba_zero_w(out, v->nbits);                  /* at v's width (TODO #383) */
    for (i = 0; i < N; i++) {
        int byt      = nb - 1 - i / 8;
        int bit      = i % 8;
        uint8_t vb   = (v->b[byt] >> bit) & 1u;
        uint8_t vmask = (uint8_t)(-(int8_t)vb);   /* 0x00 or 0xFF */
        uint8_t pi   = perm[i];
        for (j = 0; j < N; j++) {
            uint32_t d       = (uint32_t)(pi ^ (uint8_t)j);
            uint32_t iszero  = ((d | (0u - d)) >> 31) ^ 1u;   /* 1 if d==0 */
            uint8_t eq       = (uint8_t)(0u - iszero);        /* 0xFF or 0x00 */
            int ob  = nb - 1 - j / 8;
            int obb = j % 8;
            out->b[ob] |= eq & vmask & (uint8_t)(1u << obb);
        }
    }
}

/* Generate a weight-SDF_T error vector from /dev/urandom. */
/* TODO #296: 4-byte rejection sampling into a set, the scheme Python's
 * _csprng_weight_t and Java's csprngWeightT already used.  This was a partial
 * Fisher-Yates over a uint8_t index array drawing ONE byte per step against a
 * shrinking range, and Go's was a partial Fisher-Yates over crypto/rand.Int --
 * three distinct schemes for one primitive across four languages.  All three
 * were unbiased, so nothing was WRONG; what was wrong is that a primitive with
 * three consumption orders cannot be pinned against itself, and local
 * randomness reaching no artifact has no other check available (TODO #294).
 * Adopting an existing scheme verbatim rather than inventing a fourth is #294's
 * precedent.  The 4-byte draw also removes the uint8_t index array's hard cap
 * of n <= 256, which the byte-at-a-time draw could not have followed.
 * NOT a constant-time sampler: the draw count depends on rejections and on
 * duplicate positions.  Neither was the Fisher-Yates it replaces (its rejection
 * count varied too), and Stern's timing exposure is a recorded open position --
 * SecurityProofsCode/stern_ct_demo.py exists to say the leak is still there. */
static void stern_rand_error(BitArray *e, FILE *urnd)
{
    /* weight t = max(2, n/16) on n positions, n = e's width as the caller set
     * it (Python's _csprng_weight_t(n, t); TODO #383 stage 2) */
    static const uint64_t span = (uint64_t)1 << 32;
    const int n = e->nbits;
    const uint64_t threshold = span - (span % (uint64_t)n);
    int count = 0, t = stern_t(n), nb = n / 8;
    ba_zero_w(e, n);
    while (count < t) {
        uint8_t buf[4];
        uint64_t v;
        unsigned int pos;
        uint8_t mask;
        if (fread(buf, 1, 4, urnd) != 4) {
            fputs("urandom error\n", stderr); exit(1);
        }
        v = ((uint64_t)buf[0] << 24) | ((uint64_t)buf[1] << 16)
          | ((uint64_t)buf[2] << 8)  | (uint64_t)buf[3];
        if (v >= threshold) continue;
        pos = (unsigned int)(v % (uint64_t)n);
        mask = (uint8_t)(1u << (pos % 8));
        if (e->b[nb - 1 - pos / 8] & mask) continue;   /* already chosen */
        e->b[nb - 1 - pos / 8] |= mask;
        count++;
    }
}


/* Key generation: random seed, weight-t error e, syndrome = H*e^T. */
/* At the width N the caller gave *seed (ba_zero_w(seed, N); 256 for BA_INIT). */
static void stern_f_keygen(BitArray *seed, BitArray *e, uint8_t *syndr,
                            FILE *urnd)
{
    ba_rand(seed, urnd);
    ba_zero_w(e, seed->nbits);
    stern_rand_error(e, urnd);
    stern_syndrome(syndr, seed, e);
}

/* Grinding the Fiat-Shamir challenge (TODO #500, v26.0.0; SPEC.md §11).  The
 * challenge seed S (the short form's N-bit ch_st, the long form's 256-bit state,
 * the ring's D; len <= 32 bytes) is not used directly: the signer takes the
 * smallest 32-bit counter g whose work hash has its top STERN_GRIND_BITS bits
 * zero, and the challenges come from the seed hash of (S, g):
 *   work(S, g) = HFSCX-256-DS(0x35, 0x00 || S || g_be32)
 *   seed(S, g) = HFSCX-256-DS(0x35, 0x01 || S || g_be32)
 * Both take g, so a forger pays 2^w work hashes per challenge vector it tries
 * (SecurityProofsCode/stern_grinding_model.py). */
#define STERN_GRIND_DS 0x35
static void stern_grind_hash(uint8_t d[32], uint8_t which, const uint8_t *S, size_t len,
                             uint32_t g)
{
    uint8_t buf[1 + 32 + 4];
    if (len > 32) { fprintf(stderr, "stern_grind: seed too long\n"); exit(1); }
    buf[0] = which;
    memcpy(buf + 1, S, len);
    buf[1 + len] = (uint8_t)(g >> 24); buf[2 + len] = (uint8_t)(g >> 16);
    buf[3 + len] = (uint8_t)(g >> 8);  buf[4 + len] = (uint8_t)g;
    hfscx_256_ds(STERN_GRIND_DS, buf, 5 + len, NULL, d);
}

/* 1 iff g's work hash over S has its top STERN_GRIND_BITS bits zero. */
static int stern_grind_ok(const uint8_t *S, size_t len, uint32_t g)
{
    uint8_t d[32];
    int i, w = STERN_GRIND_BITS;
    stern_grind_hash(d, 0x00, S, len, g);
    for (i = 0; w >= 8; i++, w -= 8) if (d[i]) return 0;
    return w == 0 || (d[i] >> (8 - w)) == 0;
}

/* The 256-bit challenge seed for (S, g). */
static void stern_grind_seed(uint8_t out[32], const uint8_t *S, size_t len, uint32_t g)
{
    stern_grind_hash(out, 0x01, S, len, g);
}

/* The signer's search: the smallest counter g with stern_grind_ok(S, g). */
static uint32_t stern_grind(const uint8_t *S, size_t len)
{
    uint32_t g = 0;
    while (!stern_grind_ok(S, len, g)) {
        if (g == 0xFFFFFFFFu) { fprintf(stderr, "stern_grind: no counter\n"); exit(1); }
        g++;
    }
    return g;
}

/* Derive Fiat-Shamir challenges from message and all round commits.  With
 * search set, grind and store the counter in *grind (the signer); otherwise
 * check *grind's work first (the verifier).  Returns 0 iff that check fails. */
static int stern_fs_challenges(int *chals, int rounds,
                                const BitArray *msg,
                                const BitArray *c0,
                                const BitArray *c1,
                                const BitArray *c2,
                                uint32_t *grind, int search)
{
    BitArray ch_st = BA_INIT, *flat;
    uint8_t gs[32];
    int i, snb;

    /* ch_st = stern_hash(msg || c0[0] c1[0] c2[0] || ...), ds = 0 (TODO #348) */
    flat = (BitArray *)malloc((size_t)(1 + 3 * rounds) * sizeof(BitArray));
    if (!flat) { fprintf(stderr, "stern_fs_challenges: oom\n"); exit(1); }
    flat[0] = *msg;
    for (i = 0; i < rounds; i++) {
        flat[1 + 3 * i] = c0[i]; flat[2 + 3 * i] = c1[i]; flat[3 + 3 * i] = c2[i];
    }
    stern_hash(&ch_st, flat, 1 + 3 * rounds, 0);
    free(flat);

    /* TODO #500: ch_st becomes the high N bits of seed(ch_st, g) */
    snb = ba_nbytes(&ch_st);
    if (search) *grind = stern_grind(ch_st.b, (size_t)snb);
    else if (!stern_grind_ok(ch_st.b, (size_t)snb, *grind)) return 0;
    stern_grind_seed(gs, ch_st.b, (size_t)snb, *grind);
    memcpy(ch_st.b, gs, (size_t)snb);

    for (i = 0; i < rounds; i++) {
        BitArray idx_ba = BA_INIT;
        uint32_t v;
        int nb = ba_nbytes(msg);               /* at msg's width (TODO #383) */
        ba_zero_w(&idx_ba, msg->nbits);
        /* the whole round index, big-endian (TODO #390; was i & 0xFF) */
        idx_ba.b[nb - 1] = (uint8_t)i;
        idx_ba.b[nb - 2] = (uint8_t)(i >> 8);
        idx_ba.b[nb - 3] = (uint8_t)(i >> 16);
        idx_ba.b[nb - 4] = (uint8_t)(i >> 24);
        nl_fscx_v1_ba(&ch_st, &ch_st, &idx_ba);
        v = ((uint32_t)ch_st.b[nb - 4] << 24)
          | ((uint32_t)ch_st.b[nb - 3] << 16)
          | ((uint32_t)ch_st.b[nb - 2] << 8)
          |  ch_st.b[nb - 1];
        chals[i] = (int)(v % 3u);
    }
    return 1;
}

/* Signature structure for HPKS-Stern-F.
 *
 * The round count is per-signature, not per-build (TODO #236).  It travels on
 * the wire already -- item[1] of the DER SEQUENCE -- so a reader must take it
 * from there rather than from SDF_ROUNDS, or two builds of this header with
 * different SDF_ROUNDS cannot read each other's signatures.  SDF_ROUNDS remains
 * the *signing* default; nothing about the wire format changes.
 *
 * Allocate with stern_sig_alloc() and release with stern_sig_free(). */
typedef struct {
    int       rounds;
    uint32_t  grind;   /* the grinding counter (TODO #500) */
    BitArray *c0, *c1, *c2;
    int      *b;
    BitArray *resp_a;  /* sr (b=0) or pi_seed (b=1,2) */
    BitArray *resp_b;  /* sy (b=0) or r (b=1) or y (b=2) */
} SternSig;

/* Upper bound on a decoded round count.  Rejects absurd values before they
 * reach malloc: a hostile PEM must not be able to name 2^31 rounds and have the
 * reader try to allocate for it.  Generous next to the 219 needed for 128-bit
 * soundness, and it bounds the largest allocation at a few MiB. */
#define SDF_MAX_ROUNDS      4096

static void stern_sig_alloc(SternSig *sig, int rounds)
{
    sig->rounds = rounds;
    sig->c0     = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    sig->c1     = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    sig->c2     = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    sig->b      = (int *)     malloc((size_t)rounds * sizeof(int));
    sig->resp_a = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    sig->resp_b = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    if (!sig->c0 || !sig->c1 || !sig->c2 || !sig->b ||
        !sig->resp_a || !sig->resp_b) {
        fprintf(stderr, "stern_sig_alloc: out of memory\n"); exit(1);
    }
    ba_init_array(sig->c0, rounds);     ba_init_array(sig->c1, rounds);
    ba_init_array(sig->c2, rounds);     ba_init_array(sig->resp_a, rounds);
    ba_init_array(sig->resp_b, rounds);
}

static void stern_sig_free(SternSig *sig)
{
    free(sig->c0); free(sig->c1); free(sig->c2);
    free(sig->b);  free(sig->resp_a); free(sig->resp_b);
    sig->c0 = sig->c1 = sig->c2 = NULL;
    sig->b = NULL;
    sig->resp_a = sig->resp_b = NULL;
    sig->rounds = 0;
}

/* Sign: generate Stern commitments and Fiat-Shamir responses.
 * The caller allocates *sig with stern_sig_alloc(), whose round count this
 * follows -- pass SDF_ROUNDS for the build default. */
static void hpks_stern_f_sign(SternSig *sig, const BitArray *msg,
                               const BitArray *e, const BitArray *seed,
                               FILE *urnd)
{
    int rounds = sig->rounds;
    BitArray *r  = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    BitArray *y  = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    BitArray *pi = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    BitArray *sr = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    BitArray *sy = (BitArray *)malloc((size_t)rounds * sizeof(BitArray));
    uint8_t  *Hr = (uint8_t  *)malloc((size_t)rounds * SDF_SYNBYTES);
    BitArray H_mat[SDF_N_ROWS]; ba_init_array(H_mat, SDF_N_ROWS);
    uint8_t perm[KEYBITS];
    int i, n = seed->nbits;                    /* N from the key (TODO #383) */

    if (!r || !y || !pi || !sr || !sy || !Hr) {
        fprintf(stderr, "hpks_stern_f_sign: out of memory\n"); exit(1);
    }
    if (e->nbits != n || msg->nbits != n) BA_FAIL(BA_E_MIXED_WIDTH, "hpks_stern_f_sign");
    ba_init_array(r, rounds);  ba_init_array(y, rounds);  ba_init_array(pi, rounds);
    ba_init_array(sr, rounds); ba_init_array(sy, rounds);

    stern_build_H(H_mat, seed);

    for (i = 0; i < rounds; i++) {
        BitArray items[2]; ba_init_array(items, 2);
        /* UNIFORM r since v8.0.0 (TODO #298).  It was stern_rand_error, i.e.
         * weight-t, which put both of the verifier's weight checks on the
         * prover's own blinding value and left wt(e) unbound entirely -- see
         * hpks_stern_f_verify's b = 0 case. */
        ba_zero_w(&r[i], n);  ba_rand(&r[i], urnd);
        ba_xor(&y[i], e, &r[i]);
        ba_zero_w(&pi[i], n); ba_rand(&pi[i], urnd);
        stern_syndrome_H(Hr + i * SDF_SYNBYTES, H_mat, &r[i]);
        stern_gen_perm(perm, &pi[i], n);
        stern_apply_perm(&sr[i], perm, &r[i], n);
        stern_apply_perm(&sy[i], perm, &y[i], n);
        items[0] = pi[i]; syndr_to_ba_w(&items[1], Hr + i * SDF_SYNBYTES, n);
        stern_hash(&sig->c0[i], items, 2, 1);
        stern_hash(&sig->c1[i], &sr[i], 1, 2);
        stern_hash(&sig->c2[i], &sy[i], 1, 3);
    }

    stern_fs_challenges(sig->b, rounds, msg,
                        sig->c0, sig->c1, sig->c2, &sig->grind, 1);

    for (i = 0; i < rounds; i++) {
        int bv = sig->b[i];
        if      (bv == 0) { sig->resp_a[i] = sr[i]; sig->resp_b[i] = sy[i]; }
        else if (bv == 1) { sig->resp_a[i] = pi[i]; sig->resp_b[i] = r[i];  }
        else              { sig->resp_a[i] = pi[i]; sig->resp_b[i] = y[i];  }
    }

    free(r); free(y); free(pi); free(sr); free(sy); free(Hr);
}

/* Verify: re-derive Fiat-Shamir challenges and check all Stern responses. */
static int hpks_stern_f_verify(const SternSig *sig, const BitArray *msg,
                                const BitArray *seed, const uint8_t *syndr)
{
    int rounds = sig->rounds;
    int *chals;
    BitArray H_mat[SDF_N_ROWS]; ba_init_array(H_mat, SDF_N_ROWS);
    uint8_t perm[KEYBITS];
    int i, n = seed->nbits, t = stern_t(n);    /* N from the key (TODO #383) */

    if (rounds < 1) return 0;
    /* every value must be at the key's width: a caller that let a signature of
     * another width through would otherwise abort in stern_hash */
    if (msg->nbits != n) return 0;
    for (i = 0; i < rounds; i++)
        if (sig->c0[i].nbits != n || sig->c1[i].nbits != n || sig->c2[i].nbits != n ||
            sig->resp_a[i].nbits != n || sig->resp_b[i].nbits != n) return 0;
    chals = (int *)malloc((size_t)rounds * sizeof(int));
    if (!chals) { fprintf(stderr, "hpks_stern_f_verify: out of memory\n"); exit(1); }

    stern_build_H(H_mat, seed);

    if (!stern_fs_challenges(chals, rounds, msg, sig->c0, sig->c1, sig->c2,
                             (uint32_t *)&sig->grind, 0)) { free(chals); return 0; }
    for (i = 0; i < rounds; i++)
        if (chals[i] != sig->b[i]) { free(chals); return 0; }
    free(chals);

    for (i = 0; i < rounds; i++) {
        int bv = sig->b[i];
        BitArray tmp = BA_INIT;
        if (bv == 0) {
            BitArray xr = BA_INIT;
            stern_hash(&tmp, &sig->resp_a[i], 1, 2);
            if (!ba_equal(&tmp, &sig->c1[i])) return 0;
            stern_hash(&tmp, &sig->resp_b[i], 1, 3);
            if (!ba_equal(&tmp, &sig->c2[i])) return 0;
            /* wt(sigma(r) ^ sigma(y)) = wt(sigma(e)) = wt(e).  THIS is the
             * check that binds the witness to weight t.  Until v8.0.0 it read
             * ba_popcount(&sig->resp_a[i]), i.e. wt(sigma(r)) -- the prover's
             * own blinding value -- and the b = 1 branch checked wt(r), so
             * NOTHING bound wt(e).  The statement proved was "I know some
             * preimage of s under H", and H is n/2 x n, so a preimage is one
             * Gaussian elimination away from the PUBLIC key: universal forgery
             * (TODO #298). */
            ba_xor(&xr, &sig->resp_a[i], &sig->resp_b[i]);
            if (ba_popcount(&xr) != t) return 0;
        } else if (bv == 1) {
            uint8_t Hr[SDF_SYNBYTES];
            BitArray items[2], sr2 = BA_INIT; ba_init_array(items, 2);
            stern_syndrome_H(Hr, H_mat, &sig->resp_b[i]);
            items[0] = sig->resp_a[i]; syndr_to_ba_w(&items[1], Hr, n);
            stern_hash(&tmp, items, 2, 1);
            if (!ba_equal(&tmp, &sig->c0[i])) return 0;
            stern_gen_perm(perm, &sig->resp_a[i], n);
            stern_apply_perm(&sr2, perm, &sig->resp_b[i], n);
            stern_hash(&tmp, &sr2, 1, 2);
            if (!ba_equal(&tmp, &sig->c1[i])) return 0;
        } else {
            uint8_t Hy[SDF_SYNBYTES], Hys[SDF_SYNBYTES];
            BitArray items[2], sy2 = BA_INIT; ba_init_array(items, 2);
            int k;
            stern_syndrome_H(Hy, H_mat, &sig->resp_b[i]);
            for (k = 0; k < n / 16; k++) Hys[k] = Hy[k] ^ syndr[k];
            items[0] = sig->resp_a[i]; syndr_to_ba_w(&items[1], Hys, n);
            stern_hash(&tmp, items, 2, 1);
            if (!ba_equal(&tmp, &sig->c0[i])) return 0;
            stern_gen_perm(perm, &sig->resp_a[i], n);
            stern_apply_perm(&sy2, perm, &sig->resp_b[i], n);
            stern_hash(&tmp, &sy2, 1, 3);
            if (!ba_equal(&tmp, &sig->c2[i])) return 0;
        }
    }
    return 1;
}

/* Encapsulate: K = hash(seed, e'), ct = H*e'^T; e_out = e' (demo). */
static void hpke_stern_f_encap(BitArray *K_out, uint8_t *ct, BitArray *e_out,
                                const BitArray *seed, FILE *urnd)
{
    BitArray items[2]; ba_init_array(items, 2);
    ba_zero_w(e_out, seed->nbits);             /* at the key's N (TODO #383) */
    stern_rand_error(e_out, urnd);
    stern_syndrome(ct, seed, e_out);
    items[0] = *seed;
    items[1] = *e_out;
    stern_hash(K_out, items, 2, 4);
}

/* Decapsulate using known e' (demo only; production needs QC-MDPC decoder). */
static void hpke_stern_f_decap_known(BitArray *K_out,
                                      const BitArray *e_p,
                                      const BitArray *seed)
{
    BitArray items[2]; ba_init_array(items, 2);
    items[0] = *seed;
    items[1] = *e_p;
    stern_hash(K_out, items, 2, 4);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Stern-F long form: N > 256 (TODO #382 stage 2, v16.0.0)
 *
 * The 128-bit parameter set is N = 2304, k = N/2 = 1152, t = N/16 = 144
 * (SecurityProofsCode/stern_f_parameter_selection.py: 2^137 by BJMM, 2^106 by
 * Grover-over-Prange).  Its vectors are wider than BitArray's 256-bit capacity,
 * so this path carries them as N/8-byte big-endian strings -- integer bit i at
 * byte N/8-1-i/8, bit i%8, the wire's own form -- and keeps BitArray for the
 * 256-bit values.  The syndrome is an N-bit string too (bit i = row i, the high
 * half zero), which is how the protocol hashes it and how the PEM carries it.
 * The protocol is the short form's; the rules that change, all from Python's
 * long-form block (SPEC.md §11):
 *
 *   hash     H_ds(x...) = HFSCX-256-DS(0x31, ds || x...), all 256 bits;
 *            commitments are 256 bits.
 *   matrix   sk = H_6(seed); row i = chunk(i, 0) || ... || chunk(i, N/256-1),
 *            chunk(i, c) = HFSCX-256(i_hi || i_lo || c) with sk as the initial
 *            chaining value.
 *   perm     the short form's Fisher-Yates generator over N positions, its
 *            NL-FSCX v1 PRNG keyed by the 256-bit k = H_5(pi_seed); uint16_t
 *            entries, as N > 256.
 *   message  256 bits; the Fiat-Shamir state advances by nl_fscx_v1 at 256.
 *
 * Signatures hold their commitments and responses as the wire lays them out
 * (3 x 32 and 2 x N/8 bytes a round), so the CLI's codec is a copy.
 * ───────────────────────────────────────────────────────────────────────────── */

#define STERN_LONG_N       2304                  /* the one listed long N    */
#define STERN_L_MAXB       (STERN_LONG_N / 8)    /* 288                       */
#define STERN_L_DS_PERM    5                     /* H_5(pi_seed)              */
#define STERN_L_DS_MATRIX  6                     /* H_6(seed)                 */

static int stern_is_long(int n) { return n > KEYBITS; }

static void stern_l_check(int n)
{
    if (n <= KEYBITS || n % 256 || n > STERN_LONG_N) {
        fprintf(stderr, "Stern-F long form: N = %d (expected a multiple of 256, 512..%d)\n",
                n, STERN_LONG_N);
        exit(1);
    }
}

static void stern_l_read(uint8_t *dst, size_t len, FILE *urnd)
{
    if (fread(dst, 1, len, urnd) != len) {
        fputs("ERROR: could not read from /dev/urandom\n", stderr);
        exit(1);
    }
}

/* H_ds over two byte strings (b may be NULL): HFSCX-256-DS(0x31, ds || a || b). */
static void stern_l_hash2(BitArray *out, unsigned ds, const uint8_t *a, size_t alen,
                          const uint8_t *b, size_t blen)
{
    size_t len = 1 + alen + blen;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) { fprintf(stderr, "stern_l_hash2: out of memory\n"); exit(1); }
    buf[0] = (uint8_t)ds;
    memcpy(buf + 1, a, alen);
    if (blen) memcpy(buf + 1 + alen, b, blen);
    ba_zero_w(out, 256);
    hfscx_256_ds(STERN_DS_HASH, buf, len, NULL, out->b);
    free(buf);
}

/* The N/2 rows of H, row i at H + i * N/8.  The caller frees the result. */
static uint8_t *stern_l_build_H(const uint8_t *seed, int n)
{
    int nb = n / 8, i, c;
    uint8_t *H;
    BitArray sk = BA_INIT;
    stern_l_check(n);
    H = (uint8_t *)malloc((size_t)(n / 2) * (size_t)nb);
    if (!H) { fprintf(stderr, "stern_l_build_H: out of memory\n"); exit(1); }
    stern_l_hash2(&sk, STERN_L_DS_MATRIX, seed, (size_t)nb, NULL, 0);
    for (i = 0; i < n / 2; i++)
        for (c = 0; c < n / 256; c++) {
            uint8_t msg[3];
            msg[0] = (uint8_t)(i >> 8); msg[1] = (uint8_t)i; msg[2] = (uint8_t)c;
            hfscx_256(msg, 3, sk.b, H + (size_t)i * (size_t)nb + 32 * (size_t)c);
        }
    return H;
}

static uint64_t stern_l_load64(const uint8_t *p)
{
    uint64_t v = 0;
    int k;
    for (k = 0; k < 8; k++) v = (v << 8) | p[k];
    return v;
}

/* syn = H e^T as an N-bit string (bit i = row i). */
static void stern_l_syndrome_H(uint8_t *syn, const uint8_t *H, const uint8_t *e, int n)
{
    int nb = n / 8, i, k;
    memset(syn, 0, (size_t)nb);
    for (i = 0; i < n / 2; i++) {
        const uint8_t *row = H + (size_t)i * (size_t)nb;
        uint64_t acc = 0;
        for (k = 0; k < nb; k += 8) acc ^= stern_l_load64(row + k) & stern_l_load64(e + k);
        if (__builtin_popcountll(acc) & 1)
            syn[nb - 1 - i / 8] |= (uint8_t)(1u << (i % 8));
    }
}

static void stern_l_syndrome(uint8_t *syn, const uint8_t *seed, const uint8_t *e, int n)
{
    uint8_t *H = stern_l_build_H(seed, n);
    stern_l_syndrome_H(syn, H, e, n);
    free(H);
}

/* sigma from pi_seed: stern_gen_perm's generator, over N positions, keyed by
 * k = H_5(pi_seed) at 256 bits. */
static void stern_l_gen_perm(uint16_t *perm, const uint8_t *pi_seed, int n)
{
    BitArray k = BA_INIT, key = BA_INIT, st = BA_INIT;
    int i, cursor = 32;
    stern_l_hash2(&k, STERN_L_DS_PERM, pi_seed, (size_t)(n / 8), NULL, 0);
    ba_rol_k(&key, &k, 32);
    st = k;
    for (i = 0; i < n; i++) perm[i] = (uint16_t)i;
    for (i = n - 1; i > 0; i--) {
        uint32_t v;
        int j;
        if (cursor + 4 > 32) { nl_fscx_v1_ba(&st, &st, &key); cursor = 0; }
        v = ((uint32_t)st.b[cursor] << 24) | ((uint32_t)st.b[cursor + 1] << 16) |
            ((uint32_t)st.b[cursor + 2] << 8) | (uint32_t)st.b[cursor + 3];
        cursor += 4;
        j = (int)(((uint64_t)v * (uint64_t)(i + 1)) >> 32);
        { uint16_t t = perm[i]; perm[i] = perm[j]; perm[j] = t; }
    }
}

/* out[perm[i]] = v[i] over N bits.  Oblivious in the way stern_apply_perm is
 * (CT-03): every input bit is written into every output word under a
 * "word == perm[i] / 64" mask, so the addresses touched do not depend on the
 * permutation; at word rather than bit granularity, N^2/64 masked writes. */
static void stern_l_apply_perm(uint8_t *out, const uint16_t *perm, const uint8_t *v, int n)
{
    uint64_t w[STERN_L_MAXB / 8];
    int nw = n / 64, nb = n / 8, i, j;
    memset(w, 0, sizeof w);
    for (i = 0; i < n; i++) {
        uint64_t bit = (uint64_t)((v[nb - 1 - i / 8] >> (i % 8)) & 1u);
        uint32_t p = perm[i], pw = p >> 6, ps = p & 63u;
        for (j = 0; j < nw; j++) {
            uint32_t d = pw ^ (uint32_t)j;
            uint64_t eq = (uint64_t)0 - (uint64_t)(((d | (0u - d)) >> 31) ^ 1u);
            w[j] |= eq & (bit << ps);
        }
    }
    for (i = 0; i < nb; i++)                      /* integer bit 8i.. at byte nb-1-i */
        out[nb - 1 - i] = (uint8_t)(w[i / 8] >> (8 * (i % 8)));
}

/* Weight-N/16 error: stern_rand_error's 4-byte rejection scheme on N positions. */
static void stern_l_rand_error(uint8_t *e, int n, FILE *urnd)
{
    static const uint64_t span = (uint64_t)1 << 32;
    const uint64_t threshold = span - (span % (uint64_t)n);
    int count = 0, nb = n / 8;
    memset(e, 0, (size_t)nb);
    while (count < n / 16) {
        uint8_t buf[4];
        uint64_t v;
        unsigned pos;
        uint8_t mask;
        stern_l_read(buf, 4, urnd);
        v = ((uint64_t)buf[0] << 24) | ((uint64_t)buf[1] << 16)
          | ((uint64_t)buf[2] << 8) | (uint64_t)buf[3];
        if (v >= threshold) continue;
        pos = (unsigned)(v % (uint64_t)n);
        mask = (uint8_t)(1u << (pos % 8));
        if (e[nb - 1 - pos / 8] & mask) continue;
        e[nb - 1 - pos / 8] |= mask;
        count++;
    }
}

/* Key generation at N = n: an N-bit seed, then the error, then H e^T. */
static void stern_l_keygen(uint8_t *seed, uint8_t *e, uint8_t *syn, int n, FILE *urnd)
{
    stern_l_check(n);
    if (fread(seed, 1, (size_t)(n / 8), urnd) != (size_t)(n / 8)) {
        fputs("ERROR: could not read from /dev/urandom\n", stderr);
        exit(1);
    }
    stern_l_rand_error(e, n, urnd);
    stern_l_syndrome(syn, seed, e, n);
}

/* A long-form signature, laid out as the wire carries it:
 *   c    rounds x (c0 || c1 || c2), 32 bytes each
 *   b    rounds challenges
 *   resp rounds x (resp_a || resp_b), N/8 bytes each */
typedef struct {
    int      n, rounds;
    uint32_t grind;    /* the grinding counter (TODO #500) */
    uint8_t *c;
    int     *b;
    uint8_t *resp;
} SternLSig;

static void stern_l_sig_alloc(SternLSig *sig, int n, int rounds)
{
    sig->n = n; sig->rounds = rounds;
    sig->c    = (uint8_t *)calloc((size_t)rounds, 96);
    sig->b    = (int *)calloc((size_t)rounds, sizeof(int));
    sig->resp = (uint8_t *)calloc((size_t)rounds, 2 * (size_t)(n / 8));
    if (!sig->c || !sig->b || !sig->resp) {
        fprintf(stderr, "stern_l_sig_alloc: out of memory\n"); exit(1);
    }
}

static void stern_l_sig_free(SternLSig *sig)
{
    free(sig->c); free(sig->b); free(sig->resp);
    sig->c = sig->resp = NULL; sig->b = NULL; sig->rounds = 0;
}

/* One prover round: c (96 bytes) and the secrets sec = r || y || pi || sr || sy,
 * r and pi already drawn by the caller (in that order). */
static void stern_l_commit(uint8_t *c, uint8_t *sec, const uint8_t *H, const uint8_t *e, int n)
{
    int nb = n / 8, k;
    uint8_t *r = sec, *y = sec + nb, *pi = sec + 2 * nb, *sr = sec + 3 * nb, *sy = sec + 4 * nb;
    uint8_t hr[STERN_L_MAXB];
    uint16_t perm[STERN_LONG_N];
    BitArray h = BA_INIT;
    for (k = 0; k < nb; k++) y[k] = e[k] ^ r[k];
    stern_l_gen_perm(perm, pi, n);
    stern_l_syndrome_H(hr, H, r, n);
    stern_l_apply_perm(sr, perm, r, n);
    stern_l_apply_perm(sy, perm, y, n);
    stern_l_hash2(&h, 1, pi, (size_t)nb, hr, (size_t)nb); memcpy(c, h.b, 32);
    stern_l_hash2(&h, 2, sr, (size_t)nb, NULL, 0);        memcpy(c + 32, h.b, 32);
    stern_l_hash2(&h, 3, sy, (size_t)nb, NULL, 0);        memcpy(c + 64, h.b, 32);
}

static void stern_l_respond(uint8_t *resp, int b, const uint8_t *sec, int n)
{
    int nb = n / 8;
    const uint8_t *a = b == 0 ? sec + 3 * nb : sec + 2 * nb;       /* sr | pi        */
    const uint8_t *v = b == 0 ? sec + 4 * nb : b == 1 ? sec : sec + nb;  /* sy | r | y */
    memcpy(resp, a, (size_t)nb);
    memcpy(resp + nb, v, (size_t)nb);
}

/* st = H_0(msg || c), c = ncommit x 96 bytes in signing order. */
static void stern_l_fs_state(BitArray *st, const uint8_t msg[32], const uint8_t *c,
                             size_t ncommit)
{
    stern_l_hash2(st, 0, msg, 32, c, 96 * ncommit);
}

static int stern_l_next_challenge(BitArray *st, int i)
{
    BitArray idx = BA_INIT;
    uint32_t v;
    ba_zero_w(&idx, 256);
    idx.b[31] = (uint8_t)i; idx.b[30] = (uint8_t)(i >> 8);
    idx.b[29] = (uint8_t)(i >> 16); idx.b[28] = (uint8_t)(i >> 24);
    nl_fscx_v1_ba(st, st, &idx);
    v = ((uint32_t)st->b[28] << 24) | ((uint32_t)st->b[29] << 16) |
        ((uint32_t)st->b[30] << 8) | (uint32_t)st->b[31];
    return (int)(v % 3u);
}

/* The verifier's check of one round against H and the N-bit syndrome. */
static int stern_l_check_round(int b, const uint8_t *c, const uint8_t *resp,
                               const uint8_t *H, const uint8_t *syn, int n)
{
    int nb = n / 8, k, w = 0;
    const uint8_t *a = resp, *v = resp + nb;
    uint8_t hv[STERN_L_MAXB], sv[STERN_L_MAXB];
    uint16_t perm[STERN_LONG_N];
    BitArray h = BA_INIT;
    if (b == 0) {
        stern_l_hash2(&h, 2, a, (size_t)nb, NULL, 0);
        if (memcmp(h.b, c + 32, 32)) return 0;
        stern_l_hash2(&h, 3, v, (size_t)nb, NULL, 0);
        if (memcmp(h.b, c + 64, 32)) return 0;
        for (k = 0; k < nb; k++) w += __builtin_popcount((unsigned)(a[k] ^ v[k]));
        return w == n / 16;                 /* binds wt(e) (TODO #298) */
    }
    if (b != 1 && b != 2) return 0;
    stern_l_syndrome_H(hv, H, v, n);
    if (b == 2) for (k = 0; k < nb; k++) hv[k] ^= syn[k];
    stern_l_hash2(&h, 1, a, (size_t)nb, hv, (size_t)nb);
    if (memcmp(h.b, c, 32)) return 0;
    stern_l_gen_perm(perm, a, n);
    stern_l_apply_perm(sv, perm, v, n);
    stern_l_hash2(&h, b == 1 ? 2u : 3u, sv, (size_t)nb, NULL, 0);
    return !memcmp(h.b, c + (b == 1 ? 32 : 64), 32);
}

/* Sign a 256-bit msg; *sig comes from stern_l_sig_alloc(sig, n, rounds). */
static void hpks_stern_l_sign(SternLSig *sig, const uint8_t msg[32], const uint8_t *e,
                              const uint8_t *seed, FILE *urnd)
{
    int n = sig->n, nb = n / 8, i;
    uint8_t *H = stern_l_build_H(seed, n);
    uint8_t *sec = (uint8_t *)malloc((size_t)sig->rounds * 5 * (size_t)nb);
    BitArray st = BA_INIT;
    if (!sec) { fprintf(stderr, "hpks_stern_l_sign: out of memory\n"); exit(1); }
    for (i = 0; i < sig->rounds; i++) {
        uint8_t *s = sec + (size_t)i * 5 * nb;           /* r, then pi */
        if (fread(s, 1, (size_t)nb, urnd) != (size_t)nb ||
            fread(s + 2 * nb, 1, (size_t)nb, urnd) != (size_t)nb) {
            fputs("ERROR: could not read from /dev/urandom\n", stderr);
            exit(1);
        }
        stern_l_commit(sig->c + 96 * (size_t)i, s, H, e, n);
    }
    stern_l_fs_state(&st, msg, sig->c, (size_t)sig->rounds);
    sig->grind = stern_grind(st.b, 32);                  /* TODO #500 */
    stern_grind_seed(st.b, st.b, 32, sig->grind);
    for (i = 0; i < sig->rounds; i++) {
        sig->b[i] = stern_l_next_challenge(&st, i);
        stern_l_respond(sig->resp + (size_t)i * 2 * nb, sig->b[i], sec + (size_t)i * 5 * nb, n);
    }
    free(sec); free(H);
}

static int hpks_stern_l_verify(const SternLSig *sig, const uint8_t msg[32],
                               const uint8_t *seed, const uint8_t *syn)
{
    int n = sig->n, nb = n / 8, i, ok = 1;
    uint8_t *H;
    BitArray st = BA_INIT;
    if (sig->rounds < 1) return 0;
    stern_l_fs_state(&st, msg, sig->c, (size_t)sig->rounds);
    if (!stern_grind_ok(st.b, 32, sig->grind)) return 0;   /* TODO #500: the work first */
    stern_grind_seed(st.b, st.b, 32, sig->grind);
    for (i = 0; i < sig->rounds; i++)
        if (stern_l_next_challenge(&st, i) != sig->b[i]) return 0;
    H = stern_l_build_H(seed, n);
    for (i = 0; i < sig->rounds && ok; i++)
        ok = stern_l_check_round(sig->b[i], sig->c + 96 * (size_t)i,
                                 sig->resp + (size_t)i * 2 * nb, H, syn, n);
    free(H);
    return ok;
}

/* Long-form demo KEM: K = H_4(seed, e') (256 bits), ct = H e'^T, e' out. */
static void hpke_stern_l_decap_known(BitArray *K, const uint8_t *e_p, const uint8_t *seed, int n)
{
    stern_l_hash2(K, 4, seed, (size_t)(n / 8), e_p, (size_t)(n / 8));
}

static void hpke_stern_l_encap(BitArray *K, uint8_t *ct, uint8_t *e_p, const uint8_t *seed,
                               int n, FILE *urnd)
{
    stern_l_rand_error(e_p, n, urnd);
    stern_l_syndrome(ct, seed, e_p, n);
    hpke_stern_l_decap_known(K, e_p, seed, n);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HPKS-Ring: ONE Stern proof over a block-diagonal statement (TODO #415, v20.0.0)
 *
 * Replaces the OR-composition of k Stern proofs (TODO #78.I), which was
 * existentially forgeable with no member's key: it split each round's challenge
 * across the members mod 3, and a party without the witness answers two of
 * Stern's three challenges, so two keyless members covered every residue.
 * Here each round has ONE challenge for one statement only a member's key
 * satisfies.  SPEC.md §11.2 is normative; Python's hpks_stern_ring_sign is the
 * reference, and KAT/operation_replay.json pins both widths in all four ports.
 *
 *   statement  H~ = diag([H_1|s_1], ..., [H_k|s_k]) in canonical member order
 *              (members sorted by seed || syndrome, duplicates refused);
 *              z = (x_1..x_k ; c), c a k-bit indicator, H~ z = 0 and z in S =
 *              { one c_p = 1, wt(x_p) = t, every other x_q = 0 }.
 *   group      Pi = (tau in S_k, pi_i in S_n): Pi(z) puts pi_i(x_i) at block
 *              tau(i) and c's bit i at tau(i).
 *   round      draws r's k blocks, r's indicator (ceil(k/8) bytes, masked to k
 *              bits), pi_seed, salt1, salt2 -- 32 bytes each -- in that order;
 *              c0 = H_1(pi_seed || H~ r), c1 = H_2(salt1 || Pi r),
 *              c2 = H_3(salt2 || Pi y), y = r + z.
 *   wire       D = H_0(0x02 || n || k || rounds || msg || ring || c0 c1 c2 ...),
 *              then per round the unopened commitment and the opening:
 *              b=0: c0 salt1 salt2 Pi(r) Pi(y);  b=1: c2 pi_seed salt1 r;
 *              b=2: c1 pi_seed salt2 y.  Trits come from H_6(D || ctr) bytes,
 *              255 rejected.  H_tag(x) = HFSCX-256-DS(0x32, tag || x).
 * Every vector is big-endian bytes: an n-bit block n/8, a syndrome n/16 (the
 * caller converts herradura.h's little-endian syndr[] with stern_syndr_be).
 * ───────────────────────────────────────────────────────────────────────────── */

#define RING_DS          0x32
#define RING_VERSION     2
#define RING_MAX_MEMBERS 1024
#define RING_T_CH  0
#define RING_T_C0  1
#define RING_T_C1  2
#define RING_T_C2  3
#define RING_T_TAU 4
#define RING_T_PI  5
#define RING_T_XOF 6

static void *ring_xmalloc(size_t n)
{
    void *p = calloc(n ? n : 1, 1);
    if (!p) { fprintf(stderr, "hpks-ring: out of memory\n"); exit(1); }
    return p;
}

/* H_tag(a || b) = HFSCX-256-DS(0x32, tag || a || b) */
static void ring_h(uint8_t out[32], unsigned tag, const uint8_t *a, size_t alen,
                   const uint8_t *b, size_t blen)
{
    uint8_t *buf = (uint8_t *)ring_xmalloc(1 + alen + blen);
    buf[0] = (uint8_t)tag;
    if (alen) memcpy(buf + 1, a, alen);
    if (blen) memcpy(buf + 1 + alen, b, blen);
    hfscx_256_ds(RING_DS, buf, 1 + alen + blen, NULL, out);
    free(buf);
}

/* stern_gen_perm's generator over N positions, keyed by 32 bytes (uint16_t
 * entries: N reaches 2304 for a block and 1024 for the member shuffle). */
static void stern_perm_from_key(uint16_t *perm, const uint8_t key32[32], int N)
{
    BitArray k = BA_INIT, key = BA_INIT, st = BA_INIT;
    int i, cursor = 32;
    ba_zero_w(&k, 256);
    memcpy(k.b, key32, 32);
    ba_rol_k(&key, &k, 32);
    st = k;
    for (i = 0; i < N; i++) perm[i] = (uint16_t)i;
    for (i = N - 1; i > 0; i--) {
        uint32_t v;
        int j;
        if (cursor + 4 > 32) { nl_fscx_v1_ba(&st, &st, &key); cursor = 0; }
        v = ((uint32_t)st.b[cursor] << 24) | ((uint32_t)st.b[cursor + 1] << 16) |
            ((uint32_t)st.b[cursor + 2] << 8) | (uint32_t)st.b[cursor + 3];
        cursor += 4;
        j = (int)(((uint64_t)v * (uint64_t)(i + 1)) >> 32);
        { uint16_t t = perm[i]; perm[i] = perm[j]; perm[j] = t; }
    }
}

/* out[perm[i]] = v[i] over n bits, n any multiple of 8 up to STERN_LONG_N;
 * oblivious at word granularity, as stern_l_apply_perm. */
static void ring_apply_perm(uint8_t *out, const uint16_t *perm, const uint8_t *v, int n)
{
    uint64_t w[STERN_L_MAXB / 8];
    int nw = (n + 63) / 64, nb = n / 8, i, j;
    memset(w, 0, sizeof w);
    for (i = 0; i < n; i++) {
        uint64_t bit = (uint64_t)((v[nb - 1 - i / 8] >> (i % 8)) & 1u);
        uint32_t p = perm[i], pw = p >> 6, ps = p & 63u;
        for (j = 0; j < nw; j++) {
            uint32_t d = pw ^ (uint32_t)j;
            uint64_t eq = (uint64_t)0 - (uint64_t)(((d | (0u - d)) >> 31) ^ 1u);
            w[j] |= eq & (bit << ps);
        }
    }
    for (i = 0; i < nb; i++)
        out[nb - 1 - i] = (uint8_t)(w[i / 8] >> (8 * (i % 8)));
}

/* herradura.h's short-form syndr[] (bit i at syndr[i/8] bit i%8) as the ring's
 * big-endian n/16 bytes. */
static void stern_syndr_be(uint8_t *be, const uint8_t *syndr, int n)
{
    int i, sb = n / 16;
    for (i = 0; i < sb; i++) be[sb - 1 - i] = syndr[i];
}

static int ring_n_ok(int n)
{
    return n == 32 || n == 64 || n == 128 || n == 256 ||
           (n > KEYBITS && n % 256 == 0 && n <= STERN_LONG_N);
}

typedef struct {
    int n, k, nb, sb, kb;
    size_t vlen, menc;   /* one vector's bytes; one member's encoding (nb + sb) */
    uint8_t *enc;        /* k members, canonical order */
    uint8_t *H;          /* k matrices of n/2 rows x nb bytes */
    int *pos;            /* caller's index -> canonical index */
} SternRing;

static void stern_ring_free(SternRing *R)
{
    free(R->enc); free(R->H); free(R->pos);
    R->enc = R->H = NULL; R->pos = NULL;
}

/* 0 on a bad width, size or member, or a repeated member. */
static int stern_ring_init(SternRing *R, const uint8_t *seeds, const uint8_t *syns, int k, int n)
{
    int i, a, *ord;
    memset(R, 0, sizeof *R);
    if (!ring_n_ok(n) || k < 1 || k > RING_MAX_MEMBERS) return 0;
    R->n = n; R->k = k; R->nb = n / 8; R->sb = n / 16; R->kb = (k + 7) / 8;
    R->menc = (size_t)R->nb + (size_t)R->sb;
    R->vlen = (size_t)k * (size_t)R->nb + (size_t)R->kb;
    ord = (int *)ring_xmalloc(sizeof(int) * (size_t)k);
    for (i = 0; i < k; i++) ord[i] = i;
    for (i = 1; i < k; i++)            /* insertion sort on seed || syndrome */
        for (a = i; a > 0; a--) {
            const uint8_t *sa = seeds + (size_t)ord[a - 1] * R->nb, *sb_ = seeds + (size_t)ord[a] * R->nb;
            int c = memcmp(sa, sb_, (size_t)R->nb);
            if (c == 0)
                c = memcmp(syns + (size_t)ord[a - 1] * R->sb, syns + (size_t)ord[a] * R->sb, (size_t)R->sb);
            if (c <= 0) break;
            { int t = ord[a]; ord[a] = ord[a - 1]; ord[a - 1] = t; }
        }
    R->enc = (uint8_t *)ring_xmalloc((size_t)k * R->menc);
    R->pos = (int *)ring_xmalloc(sizeof(int) * (size_t)k);
    for (i = 0; i < k; i++) {
        memcpy(R->enc + (size_t)i * R->menc, seeds + (size_t)ord[i] * R->nb, (size_t)R->nb);
        memcpy(R->enc + (size_t)i * R->menc + R->nb, syns + (size_t)ord[i] * R->sb, (size_t)R->sb);
        R->pos[ord[i]] = i;
    }
    free(ord);
    for (i = 0; i + 1 < k; i++)
        if (memcmp(R->enc + (size_t)i * R->menc, R->enc + (size_t)(i + 1) * R->menc, R->menc) == 0) {
            stern_ring_free(R); return 0;
        }
    R->H = (uint8_t *)ring_xmalloc((size_t)k * (size_t)(n / 2) * (size_t)R->nb);
    for (i = 0; i < k; i++) {
        uint8_t *dst = R->H + (size_t)i * (size_t)(n / 2) * (size_t)R->nb;
        const uint8_t *seed = R->enc + (size_t)i * R->menc;
        if (n > KEYBITS) {
            uint8_t *Hl = stern_l_build_H(seed, n);
            memcpy(dst, Hl, (size_t)(n / 2) * (size_t)R->nb);
            free(Hl);
        } else {
            BitArray sd = BA_INIT, Hs[SDF_N_ROWS];
            int r;
            ba_init_array(Hs, SDF_N_ROWS);
            ba_zero_w(&sd, n);
            memcpy(sd.b, seed, (size_t)R->nb);
            stern_build_H(Hs, &sd);
            for (r = 0; r < n / 2; r++) memcpy(dst + (size_t)r * R->nb, Hs[r].b, (size_t)R->nb);
        }
    }
    return 1;
}

/* s = H_i x as n/16 big-endian bytes (bit i = row i) */
static void ring_syn(uint8_t *s, const SternRing *R, int i, const uint8_t *x)
{
    const uint8_t *H = R->H + (size_t)i * (size_t)(R->n / 2) * (size_t)R->nb;
    int row, b;
    memset(s, 0, (size_t)R->sb);
    for (row = 0; row < R->n / 2; row++) {
        int pc = 0;
        const uint8_t *h = H + (size_t)row * R->nb;
        for (b = 0; b < R->nb; b++) pc ^= __builtin_popcount(h[b] & x[b]);
        if (pc & 1) s[R->sb - 1 - row / 8] |= (uint8_t)(1u << (row % 8));
    }
}

static int ring_ind_bit(const SternRing *R, const uint8_t *v, int i)
{
    const uint8_t *c = v + (size_t)R->k * R->nb;
    return (c[R->kb - 1 - i / 8] >> (i % 8)) & 1;
}

/* out = H~ v, k * n/16 bytes */
static void ring_htilde(uint8_t *out, const SternRing *R, const uint8_t *v)
{
    int i, b;
    for (i = 0; i < R->k; i++) {
        uint8_t *s = out + (size_t)i * R->sb;
        ring_syn(s, R, i, v + (size_t)i * R->nb);
        if (ring_ind_bit(R, v, i)) {
            const uint8_t *si = R->enc + (size_t)i * R->menc + R->nb;
            for (b = 0; b < R->sb; b++) s[b] ^= si[b];
        }
    }
}

/* tau (k entries) and pi_0..pi_{k-1} (n entries each) from pi_seed */
static void ring_perms(uint16_t *tau, uint16_t *pis, const SternRing *R, const uint8_t pi_seed[32])
{
    uint8_t key[32], ib[2];
    int i;
    ring_h(key, RING_T_TAU, pi_seed, 32, NULL, 0);
    stern_perm_from_key(tau, key, R->k);
    for (i = 0; i < R->k; i++) {
        ib[0] = (uint8_t)(i >> 8); ib[1] = (uint8_t)i;
        ring_h(key, RING_T_PI, pi_seed, 32, ib, 2);
        stern_perm_from_key(pis + (size_t)i * R->n, key, R->n);
    }
}

static void ring_apply(uint8_t *out, const SternRing *R, const uint16_t *tau, const uint16_t *pis,
                       const uint8_t *v)
{
    int i;
    uint8_t *oc = out + (size_t)R->k * R->nb;
    memset(oc, 0, (size_t)R->kb);
    for (i = 0; i < R->k; i++) {
        ring_apply_perm(out + (size_t)tau[i] * R->nb, pis + (size_t)i * R->n,
                        v + (size_t)i * R->nb, R->n);
        if (ring_ind_bit(R, v, i))
            oc[R->kb - 1 - tau[i] / 8] |= (uint8_t)(1u << (tau[i] % 8));
    }
}

/* the indicator's bits at or above k are zero */
static int ring_ind_canonical(const SternRing *R, const uint8_t *v)
{
    int top = 8 * R->kb - R->k;
    return top == 0 || (v[(size_t)R->k * R->nb] >> (8 - top)) == 0;
}

/* u + v in S: one indicator bit p, block p of weight t, every other block 0 */
static int ring_in_S(const SternRing *R, const uint8_t *u, const uint8_t *v)
{
    int i, b, p = -1, count = 0, t = stern_t(R->n), ok = 1;
    for (i = 0; i < R->k; i++)
        if (ring_ind_bit(R, u, i) ^ ring_ind_bit(R, v, i)) { p = i; count++; }
    if (count != 1) return 0;
    for (i = 0; i < R->k; i++) {
        int w = 0;
        for (b = 0; b < R->nb; b++)
            w += __builtin_popcount((unsigned)(u[(size_t)i * R->nb + b] ^ v[(size_t)i * R->nb + b]));
        ok &= (i == p) ? (w == t) : (w == 0);
    }
    return ok;
}

static void ring_challenges(int *b, const uint8_t D[32], int rounds)
{
    uint8_t blk[32], ctr[4];
    uint32_t c = 0;
    int got = 0, i;
    while (got < rounds) {
        ctr[0] = (uint8_t)(c >> 24); ctr[1] = (uint8_t)(c >> 16);
        ctr[2] = (uint8_t)(c >> 8);  ctr[3] = (uint8_t)c;
        ring_h(blk, RING_T_XOF, D, 32, ctr, 4);
        for (i = 0; i < 32 && got < rounds; i++)
            if (blk[i] != 255) b[got++] = blk[i] % 3;
        c++;
    }
}

/* D over the header, message, ring and every round's c0 c1 c2 (rounds * 96 bytes) */
static void ring_digest(uint8_t D[32], const SternRing *R, int rounds, const uint8_t msg[32],
                        const uint8_t *commits)
{
    size_t rlen = (size_t)R->k * R->menc, len = 7 + 32 + rlen + 96 * (size_t)rounds;
    uint8_t *buf = (uint8_t *)ring_xmalloc(len);
    buf[0] = RING_VERSION;
    buf[1] = (uint8_t)(R->n >> 8); buf[2] = (uint8_t)R->n;
    buf[3] = (uint8_t)(R->k >> 8); buf[4] = (uint8_t)R->k;
    buf[5] = (uint8_t)(rounds >> 8); buf[6] = (uint8_t)rounds;
    memcpy(buf + 7, msg, 32);
    memcpy(buf + 39, R->enc, rlen);
    memcpy(buf + 39 + rlen, commits, 96 * (size_t)rounds);
    ring_h(D, RING_T_CH, buf, len, NULL, 0);
    free(buf);
}

/* The ring's challenges for digest D and grinding counter g (TODO #500): the
 * expander runs over seed(D, g), not D. */
static void ring_challenges_g(int *b, const uint8_t D[32], uint32_t g, int rounds)
{
    uint8_t gs[32];
    stern_grind_seed(gs, D, 32, g);
    ring_challenges(b, gs, rounds);
}

static uint32_t ring_get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* The byte length of a ring signature whose digest is D and grinding counter g:
 * D, the 4-byte counter, then per round the unopened commitment and opening. */
static size_t stern_ring_sig_len(const uint8_t D[32], uint32_t g, int k, int n, int rounds)
{
    size_t vlen = (size_t)k * (size_t)(n / 8) + (size_t)((k + 7) / 8), len = 36;
    int *b, i;
    if (rounds < 1 || rounds > 0xFFFF) return 0;
    b = (int *)ring_xmalloc(sizeof(int) * (size_t)rounds);
    ring_challenges_g(b, D, g, rounds);
    for (i = 0; i < rounds; i++) len += 96 + (b[i] == 0 ? 2 * vlen : vlen);
    free(b);
    return len;
}

/* Ring-sign the 32-byte message as the caller's member j (secret e, n/8 bytes).
 * seeds: k * n/8 bytes, syns: k * n/16 big-endian bytes, any order.  Returns a
 * malloc'd signature of *siglen bytes, or NULL on a bad ring, width, round
 * count, index, or a secret that is not member j's key. */
static uint8_t *stern_ring_sign(size_t *siglen, const uint8_t msg[32], const uint8_t *e, int j,
                                const uint8_t *seeds, const uint8_t *syns, int k, int n,
                                int rounds, FILE *urnd)
{
    SternRing R;
    int i, jj, w = 0, *b;
    uint8_t *st, *commits, *z, *sig, *hs, *out, syn[STERN_L_MAXB];
    uint16_t *tau, *pis;
    size_t vl, per, pos;
    if (rounds < 1 || rounds > 0xFFFF || j < 0 || j >= k) return NULL;
    if (!stern_ring_init(&R, seeds, syns, k, n)) return NULL;
    jj = R.pos[j];
    for (i = 0; i < R.nb; i++) w += __builtin_popcount(e[i]);
    ring_syn(syn, &R, jj, e);
    if (w != stern_t(n) || memcmp(syn, R.enc + (size_t)jj * R.menc + R.nb, (size_t)R.sb) != 0) {
        stern_ring_free(&R); return NULL;
    }
    vl = R.vlen;
    per = 4 * vl + 96;                 /* r, y, u, v, pi_seed, salt1, salt2 */
    z = (uint8_t *)ring_xmalloc(vl);
    memcpy(z + (size_t)jj * R.nb, e, (size_t)R.nb);
    z[(size_t)k * R.nb + R.kb - 1 - jj / 8] |= (uint8_t)(1u << (jj % 8));
    st = (uint8_t *)ring_xmalloc(per * (size_t)rounds);
    commits = (uint8_t *)ring_xmalloc(96 * (size_t)rounds);
    hs = (uint8_t *)ring_xmalloc((size_t)k * R.sb);
    tau = (uint16_t *)ring_xmalloc(sizeof(uint16_t) * (size_t)k);
    pis = (uint16_t *)ring_xmalloc(sizeof(uint16_t) * (size_t)k * (size_t)n);
    for (i = 0; i < rounds; i++) {
        uint8_t *r = st + per * (size_t)i, *y = r + vl, *u = y + vl, *v = u + vl;
        uint8_t *ps = v + vl, *s1 = ps + 32, *s2 = s1 + 32, *c = commits + 96 * (size_t)i;
        size_t a;
        int top = 8 * R.kb - k;
        if (fread(r, 1, vl, urnd) != vl || fread(ps, 1, 32, urnd) != 32 ||
            fread(s1, 1, 32, urnd) != 32 || fread(s2, 1, 32, urnd) != 32) {
            fputs("ERROR: could not read from /dev/urandom\n", stderr);
            exit(1);
        }
        if (top) r[(size_t)k * R.nb] &= (uint8_t)(0xFFu >> top);
        for (a = 0; a < vl; a++) y[a] = r[a] ^ z[a];
        ring_perms(tau, pis, &R, ps);
        ring_apply(u, &R, tau, pis, r);
        ring_apply(v, &R, tau, pis, y);
        ring_htilde(hs, &R, r);
        ring_h(c, RING_T_C0, ps, 32, hs, (size_t)k * R.sb);
        ring_h(c + 32, RING_T_C1, s1, 32, u, vl);
        ring_h(c + 64, RING_T_C2, s2, 32, v, vl);
    }
    {
        uint8_t D[32];
        uint32_t g;
        ring_digest(D, &R, rounds, msg, commits);
        g = stern_grind(D, 32);                          /* TODO #500 */
        *siglen = stern_ring_sig_len(D, g, k, n, rounds);
        sig = (uint8_t *)ring_xmalloc(*siglen);
        memcpy(sig, D, 32);
        sig[32] = (uint8_t)(g >> 24); sig[33] = (uint8_t)(g >> 16);
        sig[34] = (uint8_t)(g >> 8);  sig[35] = (uint8_t)g;
        b = (int *)ring_xmalloc(sizeof(int) * (size_t)rounds);
        ring_challenges_g(b, D, g, rounds);
    }
    pos = 36;
    for (i = 0; i < rounds; i++) {
        uint8_t *r = st + per * (size_t)i, *y = r + vl, *u = y + vl, *v = u + vl;
        uint8_t *ps = v + vl, *s1 = ps + 32, *s2 = s1 + 32, *c = commits + 96 * (size_t)i;
        out = sig + pos;
        if (b[i] == 0) {
            memcpy(out, c, 32); memcpy(out + 32, s1, 32); memcpy(out + 64, s2, 32);
            memcpy(out + 96, u, vl); memcpy(out + 96 + vl, v, vl);
            pos += 96 + 2 * vl;
        } else {
            memcpy(out, b[i] == 1 ? c + 64 : c + 32, 32);
            memcpy(out + 32, ps, 32);
            memcpy(out + 64, b[i] == 1 ? s1 : s2, 32);
            memcpy(out + 96, b[i] == 1 ? r : y, vl);
            pos += 96 + vl;
        }
    }
    memset(st, 0, per * (size_t)rounds);       /* r and y carry e */
    memset(z, 0, vl);
    free(st); free(commits); free(z); free(hs); free(tau); free(pis); free(b);
    stern_ring_free(&R);
    return sig;
}

/* 1 iff sig (siglen bytes) is a ring signature on msg by some member of the
 * ring (any order) at this width and round count. */
static int stern_ring_verify(const uint8_t *sig, size_t siglen, const uint8_t msg[32],
                             const uint8_t *seeds, const uint8_t *syns, int k, int n, int rounds)
{
    SternRing R;
    int i, ok = 1, *b;
    uint8_t *commits, *hs, *pw, D[32];
    uint16_t *tau, *pis;
    size_t vl, pos = 36;
    if (rounds < 1 || rounds > 0xFFFF || !sig || siglen < 36) return 0;
    if (!stern_grind_ok(sig, 32, ring_get32(sig + 32))) return 0;   /* TODO #500: the work first */
    if (!stern_ring_init(&R, seeds, syns, k, n)) return 0;
    if (siglen != stern_ring_sig_len(sig, ring_get32(sig + 32), k, n, rounds)) {
        stern_ring_free(&R); return 0;
    }
    vl = R.vlen;
    b = (int *)ring_xmalloc(sizeof(int) * (size_t)rounds);
    ring_challenges_g(b, sig, ring_get32(sig + 32), rounds);
    commits = (uint8_t *)ring_xmalloc(96 * (size_t)rounds);
    hs = (uint8_t *)ring_xmalloc((size_t)k * R.sb);
    pw = (uint8_t *)ring_xmalloc(vl);
    tau = (uint16_t *)ring_xmalloc(sizeof(uint16_t) * (size_t)k);
    pis = (uint16_t *)ring_xmalloc(sizeof(uint16_t) * (size_t)k * (size_t)n);
    for (i = 0; i < rounds && ok; i++) {
        const uint8_t *un = sig + pos, *a = un + 32, *c = un + 64, *w = un + 96;
        uint8_t *cm = commits + 96 * (size_t)i;
        if (b[i] == 0) {
            const uint8_t *w2 = w + vl;
            ok = ring_ind_canonical(&R, w) && ring_ind_canonical(&R, w2) && ring_in_S(&R, w, w2);
            memcpy(cm, un, 32);
            ring_h(cm + 32, RING_T_C1, a, 32, w, vl);
            ring_h(cm + 64, RING_T_C2, c, 32, w2, vl);
            pos += 96 + 2 * vl;
        } else {
            ok = ring_ind_canonical(&R, w);
            ring_htilde(hs, &R, w);
            ring_h(cm, RING_T_C0, a, 32, hs, (size_t)k * R.sb);
            ring_perms(tau, pis, &R, a);
            ring_apply(pw, &R, tau, pis, w);
            if (b[i] == 1) {
                ring_h(cm + 32, RING_T_C1, c, 32, pw, vl);
                memcpy(cm + 64, un, 32);
            } else {
                memcpy(cm + 32, un, 32);
                ring_h(cm + 64, RING_T_C2, c, 32, pw, vl);
            }
            pos += 96 + vl;
        }
    }
    if (ok) {
        ring_digest(D, &R, rounds, msg, commits);
        ok = memcmp(D, sig, 32) == 0;
    }
    free(b); free(commits); free(hs); free(pw); free(tau); free(pis);
    stern_ring_free(&R);
    return ok;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Protocol Layer — high-level wrappers for library callers
 *
 * These thin functions assemble the low-level primitives into the four named
 * Herradura protocols.  Include herradura.h in any C translation unit, compile
 * with -O2, and call these directly — no separate library build step needed.
 *
 *   hkex_gf_pubkey / hkex_gf_agree   — HKEX-GF key exchange
 *   hske_encrypt   / hske_decrypt     — HSKE symmetric encryption
 *   hske_otp_encrypt / hske_otp_decrypt — HSKE at the odd step split (one-time key)
 *   hpks_sign      / hpks_verify      — HPKS Schnorr signature
 *   hpks_nl_sign                      — HPKS-NL Schnorr (HFSCX-256-DS challenge)
 *   hpke_encrypt   / hpke_decrypt     — HPKE El Gamal encryption
 *
 * For PQC-hardened protocols use: hpks_stern_f_sign / hpks_stern_f_verify
 * (Stern ZKP, code-based), rnl_keygen / rnl_agree (Ring-LWR), and the
 * NL-FSCX revolve primitives directly — they are already protocol-level.
 *
 * See docs/TUTORIAL.md for complete usage examples.
 * ───────────────────────────────────────────────────────────────────────────── */

/* HKEX-GF: derive public key pub = g^priv in GF(2^n)*, n = priv's width. */
static inline void hkex_gf_pubkey(const BitArray *priv, BitArray *pub)
{
    BitArray g = BA_INIT;
    gf_gen_w(&g, priv->nbits);
    gf_pow_ba(pub, &g, priv);
}

/* HKEX-GF: derive shared secret shared = their_pub^my_priv in GF(2^KEYBITS)*.
 * Returns 0 and leaves *shared unset if their_pub is the identity or zero
 * element (TODO #131: such a peer key collapses the shared secret to a
 * constant independent of my_priv). Returns 1 on success. */
static inline int hkex_gf_agree(const BitArray *my_priv,
                                  const BitArray *their_pub,
                                  BitArray *shared)
{
    if (!gf_pub_is_valid(their_pub)) return 0;
    gf_pow_ba(shared, their_pub, my_priv);
    return 1;
}

/* HSKE: encrypt pt -> ct using key (I_VALUE steps). */
static inline void hske_encrypt(const BitArray *pt, const BitArray *key,
                                 BitArray *ct)
{
    ba_fscx_revolve(ct, pt, key, I_VALUE);
}

/* HSKE: decrypt ct -> pt using key (R_VALUE steps). */
static inline void hske_decrypt(const BitArray *ct, const BitArray *key,
                                 BitArray *pt)
{
    ba_fscx_revolve(pt, ct, key, R_VALUE);
}

/* HSKE-OTP (TODO #444): HSKE at the odd step split (n/4 + 1, 3n/4 - 1), which
 * is (65, 191) at n = 256.  The key map T_i then has full rank, so the 126
 * plaintext functionals the even split (64, 192) leaks are gone and one-time
 * use is Shannon-perfect (SecurityProofs-1.md 1.3.2, Corollary 4.3).  Still
 * affine in the key: a known plaintext or a reused key breaks it outright.
 * DEMO-ONLY.  The ciphertext records the step count (format tag 5). */
#define HSKE_OTP_I(n) ((n) / 4 + 1)
#define HSKE_OTP_R(n) (3 * (n) / 4 - 1)
static inline void hske_otp_encrypt(const BitArray *pt, const BitArray *key,
                                    BitArray *ct)
{
    ba_fscx_revolve(ct, pt, key, HSKE_OTP_I(pt->nbits));
}

static inline void hske_otp_decrypt(const BitArray *ct, const BitArray *key,
                                    BitArray *pt)
{
    ba_fscx_revolve(pt, ct, key, HSKE_OTP_R(ct->nbits));
}

/* HPKS: sign msg with private key priv.
 * Outputs commitment R = g^k and scalar s = (k - priv*e) mod ord.
 * Send (R, s) to the verifier along with the message. */
static inline void hpks_sign(const BitArray *msg, const BitArray *priv,
                               BitArray *R_out, BitArray *s_out, FILE *urnd)
{
    BitArray k = BA_INIT, e = BA_INIT, ae = BA_INIT, g = BA_INIT;
    int n = priv->nbits;   /* every value below is at the key's width (TODO #383) */
    ba_zero_w(&k, n);
    gf_gen_w(&g, n);
    ba_rand(&k, urnd);
    gf_pow_ba(R_out, &g, &k);
    ba_fscx_revolve(&e, R_out, msg, n / 4);
    ba_mul_mod_ord(&ae, priv, &e);
    ba_sub_mod_ord(s_out, &k, &ae);
    hpks_reduce_s(s_out);                /* TODO #423: below ord(g) */
}

/* HPKS-NL: sign msg with private key priv, using hpks_nl_challenge (HFSCX-256-DS
 * over R || msg since v12.0.0, TODO #348; NL-FSCX v1 until v11.x) in place of
 * the classical fscx_revolve one.  Same Schnorr arithmetic
 * as hpks_sign; only the derivation of e differs.  TODO #308 added it so the
 * `sign --algo hpks-nl` path in herradura_cli.c calls a named suite operation
 * instead of transcribing the signer (and its nonce draw) inline. */
static inline void hpks_nl_sign(const BitArray *msg, const BitArray *priv,
                                  BitArray *R_out, BitArray *s_out, FILE *urnd)
{
    BitArray k = BA_INIT, e = BA_INIT, ae = BA_INIT, g = BA_INIT;
    ba_zero_w(&k, priv->nbits);
    gf_gen_w(&g, priv->nbits);
    ba_rand(&k, urnd);
    gf_pow_ba(R_out, &g, &k);
    hpks_nl_challenge(&e, R_out, msg);
    ba_mul_mod_ord(&ae, priv, &e);
    ba_sub_mod_ord(s_out, &k, &ae);
    hpks_reduce_s(s_out);                /* TODO #423: below ord(g) */
}

/* HPKS: verify Schnorr signature (R, s) on msg under public key pub.
 * Returns 1 if valid, 0 otherwise. Rejects a degenerate pub (identity/zero)
 * outright: pub=1 would make pub^e == 1 for any e, so any (s, R=g^s) pair
 * would trivially verify against any message (TODO #131). */
static inline int hpks_verify(const BitArray *msg, const BitArray *pub,
                                const BitArray *R, const BitArray *s)
{
    BitArray e = BA_INIT, gs = BA_INIT, Ce = BA_INIT, lhs = BA_INIT, g = BA_INIT;
    if (!gf_pub_is_valid(pub)) return 0;
    if (pub->nbits != R->nbits || pub->nbits != s->nbits || pub->nbits != msg->nbits) return 0;
    if (!hpks_s_below_order(s)) return 0;   /* TODO #423: s + ord(g) is the same g^s */
    gf_gen_w(&g, pub->nbits);
    ba_fscx_revolve(&e, R, msg, pub->nbits / 4);
    gf_pow_ba(&gs, &g, s);
    gf_pow_ba(&Ce, pub, &e);
    gf_mul_ba(&lhs, &gs, &Ce);
    return ba_equal(&lhs, R);
}

/* HPKE: encrypt pt for the holder of private key corresponding to pub.
 * Outputs ephemeral R (send alongside ciphertext) and ciphertext ct.
 * Returns 0 and writes nothing if pub is the identity/zero element (TODO
 * #131: enc_key = pub^r would be a constant independent of r, making the
 * ciphertext trivially decryptable by anyone). Returns 1 on success. */
static inline int hpke_encrypt(const BitArray *pt, const BitArray *pub,
                                 BitArray *R_out, BitArray *ct_out, FILE *urnd)
{
    BitArray r = BA_INIT, enc_key = BA_INIT, g = BA_INIT;
    if (!gf_pub_is_valid(pub)) return 0;
    ba_zero_w(&r, pub->nbits);
    gf_gen_w(&g, pub->nbits);
    ba_rand(&r, urnd);
    gf_pow_ba(R_out, &g, &r);
    gf_pow_ba(&enc_key, pub, &r);
    ba_fscx_revolve(ct_out, pt, &enc_key, pub->nbits / 4);
    return 1;
}

/* HPKE: decrypt ciphertext ct using private key priv and sender's ephemeral R.
 * Returns 0 and writes nothing if R is the identity/zero element (same
 * degenerate-key rationale as hpke_encrypt, TODO #131). Returns 1 on success. */
static inline int hpke_decrypt(const BitArray *ct, const BitArray *R,
                                 const BitArray *priv, BitArray *pt_out)
{
    BitArray dec_key = BA_INIT;
    if (!gf_pub_is_valid(R)) return 0;
    gf_pow_ba(&dec_key, R, priv);
    ba_fscx_revolve(pt_out, ct, &dec_key, 3 * R->nbits / 4);
    return 1;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * ZKP-RNL  Ring-LWR Σ-protocol (Lyubashevsky / Fiat-Shamir)
 * SecurityProofs-7.md §11.10.2
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * A proof-of-knowledge for the relation { (m,C_p ; s) : C_p = round_p(m·s) }
 * in Z_q[x]/(x^n+1).  Proof = (w, c, z); accepted iff:
 *   ‖z‖∞ ≤ γ−t  and  round_p(m·z) ≈ w + c·lift(C_p)  (within slack).
 *
 * Parameters are chosen per polynomial dimension n; for n = RNL_N = 256 the
 * NTT-based rnl_poly_mul is used; for smaller n a naive O(n²) multiply is used.
 * ───────────────────────────────────────────────────────────────────────────── */

#define SIGMA_MAX_ATTEMPTS 1000

static void sigma_params(int n, int *g_out, int *t_out)
{
    *t_out = (n <= 32) ? 4 : (n <= 64) ? 8 : (n <= 128) ? 12 : 16;
    *g_out = (n <= 32) ? 4096 : 8192;
}

/* O(n²) negacyclic poly mul in Z_q[x]/(x^n+1).  Used when n ≠ RNL_N. */
static void sigma_poly_mul_n(int32_t *h, const int32_t *f, const int32_t *g, int n, int q)
{
    int i, j;
    int64_t *tmp = (int64_t *)calloc((size_t)n, sizeof(int64_t));
    if (!tmp) { fputs("sigma_poly_mul_n OOM\n", stderr); exit(1); }
    for (i = 0; i < n; i++) {
        int64_t fi = (uint32_t)f[i];
        for (j = 0; j < n; j++) {
            int k = (i + j) % n;
            int64_t v = fi * (uint32_t)g[j] % q;
            tmp[k] = (i + j >= n) ? (tmp[k] - v + q) % q : (tmp[k] + v) % q;
        }
    }
    for (i = 0; i < n; i++) h[i] = (int32_t)tmp[i];
    free(tmp);
}

/* Serialize n poly coefficients as n×4 big-endian bytes (lower u32 each). */
static void sigma_poly_bytes(uint8_t *out, const int32_t *p, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        uint32_t v = (uint32_t)p[i];
        out[i*4+0] = (uint8_t)(v >> 24); out[i*4+1] = (uint8_t)(v >> 16);
        out[i*4+2] = (uint8_t)(v >>  8); out[i*4+3] = (uint8_t)v;
    }
}

/* Fiat-Shamir: derive a sparse ternary challenge polynomial c from (m, C_p, w, msg).
 * t nonzero coefficients in {1, q-1}.  Matches Python _sigma_challenge exactly. */
static void sigma_challenge(const int32_t *m, const int32_t *Cp, const int32_t *w,
                            int n, int q, int t, const uint8_t *msg, size_t mlen,
                            int32_t *c_out)
{
    uint8_t seed[32];
    /* Hash: 4B n | n×4B m | n×4B C | n×4B w | msg */
    size_t bl = 4 + (size_t)n * 12 + mlen;
    uint8_t *buf = (uint8_t *)malloc(bl);
    if (!buf) { fputs("sigma_challenge OOM\n", stderr); exit(1); }
    buf[0] = (uint8_t)((uint32_t)n >> 24); buf[1] = (uint8_t)((uint32_t)n >> 16);
    buf[2] = (uint8_t)((uint32_t)n >>  8); buf[3] = (uint8_t)n;
    sigma_poly_bytes(buf + 4,          m, n);
    sigma_poly_bytes(buf + 4 + n * 4, Cp, n);
    sigma_poly_bytes(buf + 4 + n * 8,  w, n);
    if (mlen) memcpy(buf + 4 + n * 12, msg, mlen);
    hfscx_256(buf, bl, NULL, seed);
    free(buf);

    /* Position expansion: seed||"pos"||4B_idx → sample t distinct positions in [0,n) */
    int *pos = (int *)malloc((size_t)t * sizeof(int));
    if (!pos) { fputs("sigma_challenge pos OOM\n", stderr); exit(1); }
    uint8_t ext[39], h[32];
    memcpy(ext, seed, 32); memcpy(ext + 32, "pos", 3);
    int np = 0, idx = 0;
    while (np < t) {
        ext[35] = (uint8_t)(idx >> 24); ext[36] = (uint8_t)(idx >> 16);
        ext[37] = (uint8_t)(idx >>  8); ext[38] = (uint8_t)idx;
        hfscx_256(ext, 39, NULL, h);
        uint32_t v = (uint32_t)(((uint32_t)h[0]<<24|(uint32_t)h[1]<<16|
                                  (uint32_t)h[2]<<8|h[3]) % (uint32_t)n);
        int dup = 0, k;
        for (k = 0; k < np; k++) if (pos[k] == (int)v) { dup = 1; break; }
        if (!dup) pos[np++] = (int)v;
        idx++;
    }
    /* Sign expansion: seed||"sgn"||4B_k → ±1 per position */
    memset(c_out, 0, (size_t)n * sizeof(int32_t));
    memcpy(ext + 32, "sgn", 3);
    for (int k = 0; k < t; k++) {
        ext[35] = (uint8_t)(k >> 24); ext[36] = (uint8_t)(k >> 16);
        ext[37] = (uint8_t)(k >>  8); ext[38] = (uint8_t)k;
        hfscx_256(ext, 39, NULL, h);
        c_out[pos[k]] = (h[0] & 1) ? (int32_t)(q - 1) : 1;
    }
    free(pos);
}

/* ZKP-RNL prover.
 * s, m, Cp: n-element arrays in Z_q.  w_out, c_out, z_out: caller-allocated, n each.
 * Returns 0 on success, -1 if SIGMA_MAX_ATTEMPTS exhausted. */
static int rnl_sigma_sign(const int32_t *s, const int32_t *m, const int32_t *Cp,
                          int n, const uint8_t *msg, size_t mlen, FILE *urnd,
                          int32_t *w_out, int32_t *c_out, int32_t *z_out)
{
    int gamma, t;
    sigma_params(n, &gamma, &t);
    int bound = gamma - t, q = RNL_Q;
    int64_t hq = q / 2;
    uint32_t range = (uint32_t)(2 * gamma + 1);
    uint32_t thresh = (1u << 24) - (1u << 24) % range;

    int32_t *y   = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *y_q = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *my  = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *ct  = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *cs  = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    if (!y || !y_q || !my || !ct || !cs) { fputs("OOM\n", stderr); exit(1); }

    int ok = 0, attempt, i;
    for (attempt = 0; attempt < SIGMA_MAX_ATTEMPTS; attempt++) {
        for (i = 0; i < n; i++) {
            uint32_t v;
            do { uint8_t b[3];
                 if (fread(b, 1, 3, urnd) != 3) { fputs("urandom\n", stderr); exit(1); }
                 v = ((uint32_t)b[0] << 16) | ((uint32_t)b[1] << 8) | b[2];
            } while (v >= thresh);
            y[i] = (int32_t)(v % range) - gamma;
        }
        for (i = 0; i < n; i++) y_q[i] = (int32_t)(((int64_t)y[i] % q + q) % q);

        if (n == RNL_N) rnl_poly_mul(my, m, y_q);
        else            sigma_poly_mul_n(my, m, y_q, n, q);

        for (i = 0; i < n; i++)
            w_out[i] = (my[i] > (int32_t)hq) ? (int32_t)(my[i] - q) : my[i];

        sigma_challenge(m, Cp, w_out, n, q, t, msg, mlen, ct);

        if (n == RNL_N) rnl_poly_mul(cs, ct, s);
        else            sigma_poly_mul_n(cs, ct, s, n, q);

        int ok2 = 1;
        for (i = 0; i < n; i++) {
            int32_t csi = (cs[i] > (int32_t)hq) ? (int32_t)(cs[i] - q) : cs[i];
            z_out[i] = y[i] + csi;
            if (z_out[i] > bound || z_out[i] < -bound) ok2 = 0;
        }
        if (ok2) { memcpy(c_out, ct, (size_t)n * sizeof(int32_t)); ok = 1; break; }
    }
    free(y); free(y_q); free(my); free(ct); free(cs);
    return ok ? 0 : -1;
}

/* ZKP-RNL verifier.  Returns 1 if proof is valid, 0 otherwise. */
static int rnl_sigma_verify(const int32_t *m, const int32_t *Cp,
                            int n, const uint8_t *msg, size_t mlen,
                            const int32_t *w, const int32_t *c, const int32_t *z)
{
    int gamma, t;
    sigma_params(n, &gamma, &t);
    int bound = gamma - t, q = RNL_Q, p = RNL_P, i, valid = 1;
    int64_t hq = q / 2, slack = (int64_t)t * (q / (2 * p) + 1);

    for (i = 0; i < n; i++) if (z[i] > bound || z[i] < -bound) return 0;

    int32_t *cc  = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *z_q = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *lft = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *mz  = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *cL  = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    int32_t *w_q = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    if (!cc || !z_q || !lft || !mz || !cL || !w_q) { fputs("OOM\n", stderr); exit(1); }

    sigma_challenge(m, Cp, w, n, q, t, msg, mlen, cc);
    for (i = 0; i < n; i++) if (cc[i] != c[i]) { valid = 0; goto vdone; }

    for (i = 0; i < n; i++) z_q[i] = (int32_t)(((int64_t)z[i]  % q + q) % q);
    for (i = 0; i < n; i++) lft[i] = (int32_t)((((int64_t)Cp[i] * q) + p/2) / p % q);
    for (i = 0; i < n; i++) w_q[i] = (int32_t)(((int64_t)w[i]  % q + q) % q);

    if (n == RNL_N) { rnl_poly_mul(mz, m, z_q); rnl_poly_mul(cL, c, lft); }
    else            { sigma_poly_mul_n(mz, m, z_q, n, q); sigma_poly_mul_n(cL, c, lft, n, q); }

    for (i = 0; i < n; i++) {
        int64_t d = ((int64_t)mz[i] - cL[i] - w_q[i] + 2LL * q) % q;
        if (d > hq) d -= q;
        if (d > slack || d < -slack) { valid = 0; break; }
    }
vdone:
    free(cc); free(z_q); free(lft); free(mz); free(cL); free(w_q);
    return valid;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * ZKP-NL  NL-FSCX ZKBoo (MPC-in-the-head, 3-party Boolean circuit)
 * SecurityProofs-7.md §11.10.3
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * Proves knowledge of A s.t. nl_fscx_v1(A, B) = y (n ≤ ZKP_NL_MAX_N bits).
 * Circuit: F1(A, B) = FSCX(A,B)  XOR  ROL_{n/4}((A+B) mod 2^n).
 * The carry chain of (A+B) contributes n−1 AND gates (each 3-party shared).
 * Soundness: (2/3)^R; R = ZKP_NL_PROD_ROUNDS gives 128-bit security.
 * ───────────────────────────────────────────────────────────────────────────── */

#define ZKP_NL_DEFAULT_N    8
#define ZKP_NL_DEMO_ROUNDS  4
#define ZKP_NL_PROD_ROUNDS  219
#define ZKP_NL_MAX_N        64

typedef struct {
    uint8_t  com_0[32], com_1[32], com_2[32];
    uint8_t  e;          /* hidden party index 0,1,2 */
    uint8_t *view_p1;    /* heap: view of party (e+1)%3 */
    uint8_t *view_p2;    /* heap: view of party (e+2)%3 */
    size_t   view_len;
} ZkpNlRound;

static void zkp_nl_proof_free(ZkpNlRound *proof, int rounds)
{
    int j;
    if (!proof) return;
    for (j = 0; j < rounds; j++) { free(proof[j].view_p1); free(proof[j].view_p2); }
    free(proof);
}

/* n-bit cyclic left-rotate (n ≤ 64). */
static uint64_t zkp_nl_rol(uint64_t x, int r, int n)
{
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;
    r = ((r % n) + n) % n;
    return r ? ((x << r) | (x >> (n - r))) & mask : x & mask;
}

/* Commitment: HFSCX-256( j(4B) || p(1B) || view ), over the party's WHOLE packed
 * view, share || tape || out_share || gate bytes (TODO #409; before v19.0.0 it
 * covered the tape and output share alone, leaving the share and gate bytes
 * free to change after the challenge). */
static void zkp_nl_commit(uint8_t out[32], int j, int p,
                          const uint8_t *view, size_t view_len)
{
    uint8_t buf[4 + 1 + 8 + 32 + 8 + ZKP_NL_MAX_N];
    buf[0]=(uint8_t)(j>>24); buf[1]=(uint8_t)(j>>16); buf[2]=(uint8_t)(j>>8); buf[3]=(uint8_t)j;
    buf[4] = (uint8_t)p;
    memcpy(buf + 5, view, view_len);
    hfscx_256(buf, 5 + view_len, NULL, out);
}

/* The Fiat-Shamir seed of a ZKBoo proof (TODO #409): HFSCX-256 over every
 * round's three commitments, then every round's three output shares (nb bytes
 * each, party order), then B, y and msg -- the ZKB++ transcript's order. */
static void zkp_nl_ch_seed(uint8_t seed[32], const uint8_t *coms, const uint64_t *outs,
                           int rounds, int nb, uint64_t B, uint64_t y,
                           const uint8_t *msg, size_t mlen)
{
    size_t cb = (size_t)rounds*3*32, ob = (size_t)rounds*3*(size_t)nb;
    size_t ch_len = cb + ob + 2*(size_t)nb + mlen, o;
    uint8_t *ch_buf = (uint8_t *)malloc(ch_len);
    int t, k;
    if (!ch_buf) { fputs("OOM\n", stderr); exit(1); }
    memcpy(ch_buf, coms, cb);
    for (t = 0; t < rounds*3; t++)
        for (k = 0; k < nb; k++)
            ch_buf[cb + (size_t)t*nb + k] = (uint8_t)(outs[t] >> (8*(nb-1-k)));
    o = cb + ob;
    for (k = 0; k < nb; k++) ch_buf[o+k]    = (uint8_t)(B >> (8*(nb-1-k)));
    for (k = 0; k < nb; k++) ch_buf[o+nb+k] = (uint8_t)(y >> (8*(nb-1-k)));
    if (mlen) memcpy(ch_buf + o + 2*nb, msg, mlen);
    hfscx_256(ch_buf, ch_len, NULL, seed);
    free(ch_buf);
}

/* One PRG bit from tape and gate index. */
static int zkp_nl_prg_bit(const uint8_t tape[32], int gate_id)
{
    uint8_t buf[36], h[32];
    memcpy(buf, tape, 32);
    buf[32]=(uint8_t)(gate_id>>24); buf[33]=(uint8_t)(gate_id>>16);
    buf[34]=(uint8_t)(gate_id>>8);  buf[35]=(uint8_t)gate_id;
    hfscx_256(buf, 36, NULL, h);
    return h[0] & 1;
}

/* 3-party ZKBoo evaluation of nl_fscx_v1(A, B).
 * shares: XOR shares of A.  tapes: per-party 32-byte tape.  B: public constant.
 * Fills out0/out1/out2 (XOR shares of F1(A,B)) and gv0/gv1/gv2 (gate views, n-1 bytes each). */
static void zkp_nl_eval_3p(
    uint64_t s0, uint64_t s1, uint64_t s2,
    const uint8_t *t0, const uint8_t *t1, const uint8_t *t2,
    uint64_t B, int n,
    uint64_t *out0, uint64_t *out1, uint64_t *out2,
    uint8_t *gv0, uint8_t *gv1, uint8_t *gv2)
{
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;
    uint64_t sh[3] = { s0, s1, s2 };
    const uint8_t *tp[3] = { t0, t1, t2 };
    uint8_t *gv[3] = { gv0, gv1, gv2 };
    uint64_t carry[ZKP_NL_MAX_N + 1][3];
    int i, p;
    memset(carry, 0, sizeof(carry));

    for (i = 0; i < n - 1; i++) {
        int Bi = (int)((B >> i) & 1);
        int ai[3], ci[3], ri[3], ao[3];
        for (p = 0; p < 3; p++) {
            ai[p] = (int)((sh[p] >> i) & 1); ci[p] = (int)carry[i][p];
            ri[p] = zkp_nl_prg_bit(tp[p], i);
        }
        for (p = 0; p < 3; p++) {
            int p1 = (p + 1) % 3;
            ao[p] = (ai[p]&ci[p]) ^ (ai[p]&ci[p1]) ^ (ai[p1]&ci[p]) ^ ri[p] ^ ri[p1];
            gv[p][i] = (uint8_t)(ai[p] | (ci[p] << 1) | (ao[p] << 2));
        }
        for (p = 0; p < 3; p++)
            carry[i+1][p] = (uint64_t)((Bi & ai[p]) ^ ao[p] ^ (Bi & ci[p]));
    }

    uint64_t sum_s[3] = {0, 0, 0};
    for (i = 0; i < n; i++) {
        int Bi = (int)((B >> i) & 1);
        for (p = 0; p < 3; p++) {
            int sb = (int)((sh[p] >> i) & 1) ^ Bi ^ (int)carry[i][p];
            sum_s[p] ^= (uint64_t)sb << i;
        }
    }

    uint64_t rot_s[3], lin_s[3];
    uint64_t Bc = (B ^ zkp_nl_rol(B,1,n) ^ zkp_nl_rol(B,n-1,n)) & mask;
    for (p = 0; p < 3; p++) {
        rot_s[p] = zkp_nl_rol(sum_s[p], n/4, n);
        lin_s[p] = (sh[p] ^ zkp_nl_rol(sh[p],1,n) ^ zkp_nl_rol(sh[p],n-1,n)) & mask;
    }
    lin_s[0] ^= Bc;

    *out0 = (lin_s[0] ^ rot_s[0]) & mask;
    *out1 = (lin_s[1] ^ rot_s[1]) & mask;
    *out2 = (lin_s[2] ^ rot_s[2]) & mask;
}

/* Pack one party's view: share(nb) || tape(32) || out_share(nb) || gate_bytes(n-1). */
static void zkp_nl_pack_view(uint8_t *buf, uint64_t share, const uint8_t tape[32],
                              uint64_t out_share, const uint8_t *gate_bytes, int n, int nb)
{
    int k;
    for (k = 0; k < nb; k++) buf[k] = (uint8_t)(share >> (8*(nb-1-k)));
    memcpy(buf + nb, tape, 32);
    for (k = 0; k < nb; k++) buf[nb+32+k] = (uint8_t)(out_share >> (8*(nb-1-k)));
    if (n > 1) memcpy(buf + nb + 32 + nb, gate_bytes, (size_t)(n-1));
}

/* Unpack a view buffer; returns pointers into buf for tape and gate_bytes. */
static void zkp_nl_unpack_view(const uint8_t *buf, int n, int nb,
                                uint64_t *share_out, const uint8_t **tape_out,
                                uint64_t *out_share_out, const uint8_t **gv_out)
{
    int k; uint64_t v = 0;
    for (k = 0; k < nb; k++) v = (v << 8) | buf[k];
    *share_out = v;
    *tape_out  = buf + nb;
    v = 0;
    for (k = 0; k < nb; k++) v = (v << 8) | buf[nb+32+k];
    *out_share_out = v;
    *gv_out        = buf + nb + 32 + nb;
}

/* Direct evaluation of nl_fscx_v1(A, B) as a scalar (for keygen). */
static uint64_t zkp_nl_f1(uint64_t A, uint64_t B, int n)
{
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;
    uint64_t lin = (A ^ B ^ zkp_nl_rol(A,1,n) ^ zkp_nl_rol(B,1,n)
                    ^ zkp_nl_rol(A,n-1,n) ^ zkp_nl_rol(B,n-1,n)) & mask;
    return (lin ^ zkp_nl_rol((A+B)&mask, n/4, n)) & mask;
}

/* Generate a ZKP-NL keypair (n ≤ ZKP_NL_MAX_N).
 * A is the private witness; (B, y) is the public statement. */
static void zkp_nl_keygen(int n, FILE *urnd, uint64_t *A_out, uint64_t *B_out, uint64_t *y_out)
{
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;
    int nb = (n + 7) / 8, k;
    uint64_t A = 0, B = 0;
    uint8_t rb;
    for (k = 0; k < nb; k++) {
        if (fread(&rb, 1, 1, urnd) != 1) { fputs("urandom\n", stderr); exit(1); }
        A = (A << 8) | rb;
    }
    for (k = 0; k < nb; k++) {
        if (fread(&rb, 1, 1, urnd) != 1) { fputs("urandom\n", stderr); exit(1); }
        B = (B << 8) | rb;
    }
    A &= mask; B &= mask;
    *A_out = A; *B_out = B; *y_out = zkp_nl_f1(A, B, n);
}

/* Prove knowledge of A s.t. F1(A, B) = y.
 * Returns a heap-allocated array of `rounds` ZkpNlRound structs; free with zkp_nl_proof_free. */
static ZkpNlRound *zkp_nl_prove(uint64_t A, uint64_t B, uint64_t y, int n, int rounds,
                                 const uint8_t *msg, size_t mlen, FILE *urnd)
{
    int nb = (n + 7) / 8;
    size_t gv_stride = (n > 1) ? (size_t)(n-1) : 1;
    size_t view_len  = (size_t)(2*nb) + 32 + (n > 1 ? (size_t)(n-1) : 0);
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;

    ZkpNlRound *proof = (ZkpNlRound *)malloc((size_t)rounds * sizeof(ZkpNlRound));
    uint8_t  *all_coms = (uint8_t *)malloc((size_t)rounds * 3 * 32);
    uint64_t *all_sh   = (uint64_t *)malloc((size_t)rounds * 3 * sizeof(uint64_t));
    uint8_t  *all_tp   = (uint8_t *)malloc((size_t)rounds * 3 * 32);
    uint64_t *all_out  = (uint64_t *)malloc((size_t)rounds * 3 * sizeof(uint64_t));
    uint8_t  *all_gv   = (uint8_t *)malloc((size_t)rounds * 3 * gv_stride);
    if (!proof||!all_coms||!all_sh||!all_tp||!all_out||!all_gv)
        { fputs("zkp_nl_prove OOM\n", stderr); exit(1); }
    memset(all_gv, 0, (size_t)rounds * 3 * gv_stride);

    int j, p, k;
    /* Phase 1: generate shares, tapes, evaluate circuit, commit. */
    for (j = 0; j < rounds; j++) {
        uint64_t s0 = 0, s1 = 0;
        uint8_t rb;
        for (k = 0; k < nb; k++) {
            if (fread(&rb,1,1,urnd)!=1){fputs("urandom\n",stderr);exit(1);} s0=(s0<<8)|rb;
        }
        for (k = 0; k < nb; k++) {
            if (fread(&rb,1,1,urnd)!=1){fputs("urandom\n",stderr);exit(1);} s1=(s1<<8)|rb;
        }
        s0 &= mask; s1 &= mask;
        uint64_t s2 = (A ^ s0 ^ s1) & mask;
        all_sh[j*3+0] = s0; all_sh[j*3+1] = s1; all_sh[j*3+2] = s2;
        for (p = 0; p < 3; p++)
            if (fread(all_tp+(j*3+p)*32, 1, 32, urnd) != 32)
                { fputs("urandom tape\n", stderr); exit(1); }

        zkp_nl_eval_3p(s0, s1, s2,
                        all_tp+(j*3+0)*32, all_tp+(j*3+1)*32, all_tp+(j*3+2)*32,
                        B, n,
                        &all_out[j*3+0], &all_out[j*3+1], &all_out[j*3+2],
                        all_gv+(j*3+0)*gv_stride,
                        all_gv+(j*3+1)*gv_stride,
                        all_gv+(j*3+2)*gv_stride);

        for (p = 0; p < 3; p++) {
            uint8_t vbuf[8 + 32 + 8 + ZKP_NL_MAX_N];
            zkp_nl_pack_view(vbuf, all_sh[j*3+p], all_tp+(j*3+p)*32,
                             all_out[j*3+p], all_gv+(j*3+p)*gv_stride, n, nb);
            zkp_nl_commit(all_coms+(j*3+p)*32, j, p, vbuf, view_len);
        }
    }

    /* Phase 2: the Fiat-Shamir challenge seed (zkp_nl_ch_seed). */
    uint8_t ch_seed[32];
    zkp_nl_ch_seed(ch_seed, all_coms, all_out, rounds, nb, B, y, msg, mlen);

    /* Phase 3: derive per-round challenges and pack views. */
    for (j = 0; j < rounds; j++) {
        uint8_t ext[36], h[32];
        memcpy(ext, ch_seed, 32);
        ext[32]=(uint8_t)(j>>24); ext[33]=(uint8_t)(j>>16);
        ext[34]=(uint8_t)(j>>8);  ext[35]=(uint8_t)j;
        hfscx_256(ext, 36, NULL, h);
        int e = h[0] % 3, p1 = (e+1)%3, p2 = (e+2)%3;

        memcpy(proof[j].com_0, all_coms+(j*3+0)*32, 32);
        memcpy(proof[j].com_1, all_coms+(j*3+1)*32, 32);
        memcpy(proof[j].com_2, all_coms+(j*3+2)*32, 32);
        proof[j].e        = (uint8_t)e;
        proof[j].view_len = view_len;
        proof[j].view_p1  = (uint8_t *)malloc(view_len);
        proof[j].view_p2  = (uint8_t *)malloc(view_len);
        if (!proof[j].view_p1 || !proof[j].view_p2)
            { fputs("OOM view\n", stderr); exit(1); }

        zkp_nl_pack_view(proof[j].view_p1, all_sh[j*3+p1], all_tp+(j*3+p1)*32,
                          all_out[j*3+p1], all_gv+(j*3+p1)*gv_stride, n, nb);
        zkp_nl_pack_view(proof[j].view_p2, all_sh[j*3+p2], all_tp+(j*3+p2)*32,
                          all_out[j*3+p2], all_gv+(j*3+p2)*gv_stride, n, nb);
    }
    free(all_coms); free(all_sh); free(all_tp); free(all_out); free(all_gv);
    return proof;
}

/* Party `party`'s output share from its input share and carry bits: the linear
 * tail of zkp_nl_eval_3p.  Both verifiers recompute revealed shares with it
 * (ZKB++ always, ZKBoo since TODO #409). */
static uint64_t zkpp_out_share(int party, uint64_t share, const int *carries,
                                uint64_t B, int n)
{
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;
    uint64_t sum_s = 0;
    uint64_t rot, lin;
    int i;
    for (i = 0; i < n; i++) {
        int bit_i = (int)((share >> i) & 1) ^ (int)((B >> i) & 1) ^ carries[i];
        sum_s ^= (uint64_t)bit_i << i;
    }
    rot = zkp_nl_rol(sum_s, n/4, n);
    lin = (share ^ zkp_nl_rol(share,1,n) ^ zkp_nl_rol(share,n-1,n)) & mask;
    if (party == 0)
        lin ^= (B ^ zkp_nl_rol(B,1,n) ^ zkp_nl_rol(B,n-1,n)) & mask;
    return (lin ^ rot) & mask;
}

/* Verify a ZKBoo proof.  Returns 1 if valid, 0 otherwise.
 *
 * TODO #409: before v19.0.0 this checked only bit 2 of p1's gate bytes and the
 * two commitments, which covered the tape and output share alone; it never
 * related the output shares to y, so a proof made from ANY A verified.  It now
 * checks, per round: every gate byte of both revealed views exactly
 * (a_i | c_i << 1 | ao_i << 2, nothing above), both output shares against the
 * views, both commitments over the whole view; and, through the Fiat-Shamir
 * seed, which binds all three output shares, that the hidden party's share is
 * y ^ out_p1 ^ out_p2. */
static int zkp_nl_verify(uint64_t B, uint64_t y, int n, int rounds,
                          const uint8_t *msg, size_t mlen, ZkpNlRound *proof)
{
    if (n <= 0 || n > ZKP_NL_MAX_N || rounds <= 0 || rounds > 4096) return 0;
    int nb = (n + 7) / 8, j, k, ok = 1;
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;
    size_t view_len = (size_t)(2*nb) + 32 + (size_t)(n - 1);
    uint8_t  *coms = (uint8_t *)malloc((size_t)rounds * 3 * 32);
    uint64_t *outs = (uint64_t *)malloc((size_t)rounds * 3 * sizeof(uint64_t));
    if (!coms || !outs) { fputs("OOM\n", stderr); exit(1); }

    for (j = 0; j < rounds && ok; j++) {
        int e = proof[j].e, p1 = (e+1)%3, p2 = (e+2)%3, i;
        uint64_t sh_p1, sh_p2, out_p1, out_p2;
        const uint8_t *tp_p1, *tp_p2, *gv_p1, *gv_p2;
        int car1[ZKP_NL_MAX_N], car2[ZKP_NL_MAX_N], c1 = 0, c2 = 0;
        const uint8_t *pc[3] = { proof[j].com_0, proof[j].com_1, proof[j].com_2 };
        uint8_t c_p1[32], c_p2[32];

        if (e < 0 || e > 2 || proof[j].view_len != view_len) { ok = 0; break; }
        zkp_nl_unpack_view(proof[j].view_p1, n, nb, &sh_p1, &tp_p1, &out_p1, &gv_p1);
        zkp_nl_unpack_view(proof[j].view_p2, n, nb, &sh_p2, &tp_p2, &out_p2, &gv_p2);
        if ((sh_p1 | sh_p2 | out_p1 | out_p2) & ~mask) { ok = 0; break; }

        car1[0] = car2[0] = 0;
        for (i = 0; i < n - 1; i++) {
            int a1 = (int)((sh_p1 >> i) & 1), a2 = (int)((sh_p2 >> i) & 1);
            int Bi = (int)((B >> i) & 1);
            int r1 = zkp_nl_prg_bit(tp_p1, i), r2 = zkp_nl_prg_bit(tp_p2, i);
            int and1 = (a1&c1) ^ (a1&c2) ^ (a2&c1) ^ r1 ^ r2;
            int and2 = (gv_p2[i] >> 2) & 1;
            if (gv_p1[i] != (uint8_t)(a1 | (c1 << 1) | (and1 << 2)) ||
                gv_p2[i] != (uint8_t)(a2 | (c2 << 1) | (and2 << 2))) { ok = 0; break; }
            c1 = (Bi&a1) ^ and1 ^ (Bi&c1);
            c2 = (Bi&a2) ^ and2 ^ (Bi&c2);
            car1[i+1] = c1; car2[i+1] = c2;
        }
        if (!ok) break;
        if (zkpp_out_share(p1, sh_p1, car1, B, n) != out_p1 ||
            zkpp_out_share(p2, sh_p2, car2, B, n) != out_p2) { ok = 0; break; }

        zkp_nl_commit(c_p1, j, p1, proof[j].view_p1, view_len);
        zkp_nl_commit(c_p2, j, p2, proof[j].view_p2, view_len);
        if (!ct_eq32(c_p1, pc[p1]) || !ct_eq32(c_p2, pc[p2])) { ok = 0; break; }

        for (k = 0; k < 3; k++) memcpy(coms + (j*3+k)*32, pc[k], 32);
        outs[j*3+e]  = (y ^ out_p1 ^ out_p2) & mask;
        outs[j*3+p1] = out_p1;
        outs[j*3+p2] = out_p2;
    }

    if (ok) {
        uint8_t ch_seed[32];
        zkp_nl_ch_seed(ch_seed, coms, outs, rounds, nb, B, y, msg, mlen);
        for (j = 0; j < rounds; j++) {
            uint8_t ext[36], h[32];
            memcpy(ext, ch_seed, 32);
            ext[32]=(uint8_t)(j>>24); ext[33]=(uint8_t)(j>>16);
            ext[34]=(uint8_t)(j>>8);  ext[35]=(uint8_t)j;
            hfscx_256(ext, 36, NULL, h);
            if (h[0] % 3 != (int)proof[j].e) { ok = 0; break; }
        }
    }
    free(coms); free(outs);
    return ok;
}

/* ─── ZKB++ compact encoding (Chase et al. 2017) ─────────────────────────── */
#define ZKPP_SEED_BYTES 16

typedef struct {
    uint8_t  com_e[32];
    uint8_t  e;
    uint8_t  out_e[8];   /* nb bytes: nb = ceil(n/8), n <= ZKP_NL_MAX_N */
    uint8_t  seed_p1[ZKPP_SEED_BYTES];
    uint8_t  seed_p2[ZKPP_SEED_BYTES];
    uint8_t *gates_p2;   /* heap: ceil((n-1)/8) bytes, bit-packed AND-gate outputs of p2 */
    size_t   gates_len;
    uint8_t  share2[8];  /* party-2 offset share (nb bytes meaningful) */
    int      has_share2; /* 1 if e != 2, 0 if e == 2 */
} ZkpNlPpRound;

static void zkp_nl_pp_proof_free(ZkpNlPpRound *proof, int rounds)
{
    int j;
    if (!proof) return;
    for (j = 0; j < rounds; j++) free(proof[j].gates_p2);
    free(proof);
}

/* Derive (share, tape) from a ZKPP_SEED_BYTES-byte seed. */
static void zkpp_derive(const uint8_t *seed, int nb,
                        uint64_t *share_out, uint8_t tape_out[32])
{
    uint8_t buf[ZKPP_SEED_BYTES + 5], h[32];
    int k;
    memcpy(buf, seed, ZKPP_SEED_BYTES);
    memcpy(buf + ZKPP_SEED_BYTES, "share", 5);
    hfscx_256(buf, ZKPP_SEED_BYTES + 5, NULL, h);
    *share_out = 0;
    for (k = 0; k < nb; k++) *share_out = (*share_out << 8) | h[k];
    memcpy(buf + ZKPP_SEED_BYTES, "tape", 4);
    hfscx_256(buf, ZKPP_SEED_BYTES + 4, NULL, tape_out);
}

/* ZKB++ view commitment. */
static void zkpp_commit(int j, int party,
                        const uint8_t *seed,
                        const uint8_t *share2_bytes, int share2_len,
                        const uint8_t *gate_bits, size_t gate_len,
                        uint64_t out_share, int nb,
                        uint8_t out_com[32])
{
    size_t tlen = 4 + 1 + ZKPP_SEED_BYTES + (size_t)share2_len + gate_len + (size_t)nb;
    uint8_t *buf = (uint8_t *)malloc(tlen);
    uint8_t *wp;
    int k;
    if (!buf) { fputs("zkpp_commit OOM\n", stderr); exit(1); }
    wp = buf;
    wp[0]=(uint8_t)(j>>24); wp[1]=(uint8_t)(j>>16); wp[2]=(uint8_t)(j>>8); wp[3]=(uint8_t)j;
    wp[4] = (uint8_t)party; wp += 5;
    memcpy(wp, seed, ZKPP_SEED_BYTES); wp += ZKPP_SEED_BYTES;
    if (share2_len > 0) { memcpy(wp, share2_bytes, (size_t)share2_len); wp += share2_len; }
    if (gate_len > 0)   { memcpy(wp, gate_bits, gate_len); wp += gate_len; }
    for (k = 0; k < nb; k++) wp[k] = (uint8_t)(out_share >> (8*(nb-1-k)));
    hfscx_256(buf, tlen, NULL, out_com);
    free(buf);
}

/* Bit-pack n_gates AND-gate output bits (bit 2 of each gate view byte), LSB-first. */
static void zkpp_pack_gate_bits(const uint8_t *gv, int n_gates, uint8_t *out, size_t out_len)
{
    int k;
    memset(out, 0, out_len);
    for (k = 0; k < n_gates; k++)
        out[k >> 3] |= (uint8_t)(((gv[k] >> 2) & 1) << (k & 7));
}

/* Extract bit k from packed gate array. */
static int zkpp_get_gate_bit(const uint8_t *packed, int k)
{
    return (packed[k >> 3] >> (k & 7)) & 1;
}

/* ZKB++ prover. Returns heap-allocated array of rounds; free with zkp_nl_pp_proof_free. */
static ZkpNlPpRound *zkp_nl_pp_prove(uint64_t A, uint64_t B, uint64_t y,
                                      int n, int rounds,
                                      const uint8_t *msg, size_t mlen, FILE *urnd)
{
    int nb = (n + 7) / 8;
    size_t gates_len = (size_t)((n > 1 ? n-1 : 1) + 7) / 8;
    uint64_t mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;
    size_t gv_stride = (size_t)(n > 1 ? n-1 : 1);
    ZkpNlPpRound *proof;
    uint8_t *com_block, *out_block;
    uint8_t *ch_buf, ch_seed[32];
    int j, p, k;
    size_t off;

    /* per-round scratch */
    typedef struct {
        uint8_t  seeds[3][ZKPP_SEED_BYTES];
        uint64_t shares[3];
        uint8_t  tapes[3][32];
        uint64_t out[3];
        uint8_t  gv[3][63]; /* gv_stride = n-1 <= 63 */
        uint8_t  gate_bits[3][8];
        uint8_t  s2_bytes[8];
        uint8_t  coms[3][32];
    } RndData;
    RndData *rd;

    proof    = (ZkpNlPpRound *)malloc((size_t)rounds * sizeof(ZkpNlPpRound));
    com_block = (uint8_t *)malloc((size_t)rounds * 3 * 32);
    out_block = (uint8_t *)malloc((size_t)rounds * 3 * (size_t)nb);
    rd        = (RndData *)malloc((size_t)rounds * sizeof(RndData));
    if (!proof || !com_block || !out_block || !rd)
        { fputs("zkp_nl_pp_prove OOM\n", stderr); exit(1); }
    memset(rd, 0, (size_t)rounds * sizeof(RndData));

    for (j = 0; j < rounds; j++) {
        RndData *r = &rd[j];
        uint64_t s0, s1, s2;
        uint8_t tmpbuf[ZKPP_SEED_BYTES + 4];

        if (fread(r->seeds[0], 1, ZKPP_SEED_BYTES, urnd) != ZKPP_SEED_BYTES ||
            fread(r->seeds[1], 1, ZKPP_SEED_BYTES, urnd) != ZKPP_SEED_BYTES ||
            fread(r->seeds[2], 1, ZKPP_SEED_BYTES, urnd) != ZKPP_SEED_BYTES)
            { fputs("urandom seed\n", stderr); exit(1); }

        zkpp_derive(r->seeds[0], nb, &s0, r->tapes[0]); s0 &= mask;
        zkpp_derive(r->seeds[1], nb, &s1, r->tapes[1]); s1 &= mask;
        s2 = (A ^ s0 ^ s1) & mask;
        r->shares[0] = s0; r->shares[1] = s1; r->shares[2] = s2;

        /* party 2's tape = HFSCX-256(seed2 || "tape") */
        memcpy(tmpbuf, r->seeds[2], ZKPP_SEED_BYTES);
        memcpy(tmpbuf + ZKPP_SEED_BYTES, "tape", 4);
        hfscx_256(tmpbuf, ZKPP_SEED_BYTES + 4, NULL, r->tapes[2]);

        /* Evaluate circuit */
        zkp_nl_eval_3p(s0, s1, s2,
                       r->tapes[0], r->tapes[1], r->tapes[2],
                       B, n,
                       &r->out[0], &r->out[1], &r->out[2],
                       r->gv[0], r->gv[1], r->gv[2]);

        /* Pack AND-gate bits */
        for (p = 0; p < 3; p++) {
            if (n > 1) zkpp_pack_gate_bits(r->gv[p], n-1, r->gate_bits[p], gates_len);
            else r->gate_bits[p][0] = 0;
        }
        for (k = 0; k < nb; k++) r->s2_bytes[k] = (uint8_t)(s2 >> (8*(nb-1-k)));

        /* Compute commitments */
        for (p = 0; p < 3; p++) {
            const uint8_t *s2b = (p == 2) ? r->s2_bytes : NULL;
            int s2bl = (p == 2) ? nb : 0;
            zkpp_commit(j, p, r->seeds[p], s2b, s2bl,
                        r->gate_bits[p], gates_len, r->out[p], nb, r->coms[p]);
            memcpy(com_block + (j*3+p)*32, r->coms[p], 32);
            for (k = 0; k < nb; k++)
                out_block[(j*3+p)*nb+k] = (uint8_t)(r->out[p] >> (8*(nb-1-k)));
        }
    }

    /* Fiat-Shamir: HFSCX-256(com_block || out_block || B_nb || y_nb || msg) */
    {
        size_t ch_len = (size_t)rounds*3*32 + (size_t)rounds*3*(size_t)nb + 2*(size_t)nb + mlen;
        ch_buf = (uint8_t *)malloc(ch_len);
        if (!ch_buf) { fputs("OOM\n", stderr); exit(1); }
        memcpy(ch_buf, com_block, (size_t)rounds*3*32);
        memcpy(ch_buf + rounds*3*32, out_block, (size_t)rounds*3*(size_t)nb);
        off = (size_t)rounds*3*32 + (size_t)rounds*3*(size_t)nb;
        for (k = 0; k < nb; k++) ch_buf[off+k]    = (uint8_t)(B >> (8*(nb-1-k)));
        for (k = 0; k < nb; k++) ch_buf[off+nb+k] = (uint8_t)(y >> (8*(nb-1-k)));
        if (mlen) memcpy(ch_buf + off + 2*nb, msg, mlen);
        hfscx_256(ch_buf, ch_len, NULL, ch_seed);
        free(ch_buf);
    }

    /* Assign per-round challenges */
    for (j = 0; j < rounds; j++) {
        uint8_t ext[36], h[32];
        RndData *r = &rd[j];
        int e, p1, p2;
        memcpy(ext, ch_seed, 32);
        ext[32]=(uint8_t)(j>>24); ext[33]=(uint8_t)(j>>16);
        ext[34]=(uint8_t)(j>>8);  ext[35]=(uint8_t)j;
        hfscx_256(ext, 36, NULL, h);
        e = h[0] % 3; p1 = (e+1)%3; p2 = (e+2)%3;

        memcpy(proof[j].com_e, r->coms[e], 32);
        proof[j].e = (uint8_t)e;
        for (k = 0; k < nb; k++)
            proof[j].out_e[k] = (uint8_t)(r->out[e] >> (8*(nb-1-k)));
        memcpy(proof[j].seed_p1, r->seeds[p1], ZKPP_SEED_BYTES);
        memcpy(proof[j].seed_p2, r->seeds[p2], ZKPP_SEED_BYTES);
        proof[j].gates_p2 = (uint8_t *)malloc(gates_len);
        if (!proof[j].gates_p2) { fputs("OOM\n", stderr); exit(1); }
        memcpy(proof[j].gates_p2, r->gate_bits[p2], gates_len);
        proof[j].gates_len = gates_len;
        if (e != 2) {
            for (k = 0; k < nb; k++) proof[j].share2[k] = r->s2_bytes[k];
            proof[j].has_share2 = 1;
        } else {
            proof[j].has_share2 = 0;
        }
    }
    free(com_block); free(out_block); free(rd);
    (void)gv_stride;
    return proof;
}

/* ZKB++ verifier. Returns 1 if valid, 0 otherwise. */
static int zkp_nl_pp_verify(uint64_t B, uint64_t y, int n, int rounds,
                             const uint8_t *msg, size_t mlen, ZkpNlPpRound *proof)
{
    int nb, j, k, i, pp;
    size_t gates_len;
    uint64_t mask;
    uint8_t *com_block, *out_block, *ch_buf, ch_seed[32];
    size_t off;

    if (n <= 0 || n > ZKP_NL_MAX_N || rounds <= 0 || rounds > 4096) return 0;
    nb = (n + 7) / 8;
    gates_len = (size_t)((n > 1 ? n-1 : 1) + 7) / 8;
    mask = (n >= 64) ? UINT64_MAX : (1ULL << n) - 1ULL;

    com_block = (uint8_t *)malloc((size_t)rounds * 3 * 32);
    out_block = (uint8_t *)malloc((size_t)rounds * 3 * (size_t)nb);
    if (!com_block || !out_block) { fputs("OOM\n", stderr); exit(1); }

    for (j = 0; j < rounds; j++) {
        int e, p1, p2;
        uint64_t share_p1, share_p2;
        uint8_t tape_p1[32], tape_p2[32], tmpbuf[ZKPP_SEED_BYTES+4];
        int carries_p1[ZKP_NL_MAX_N+1], carries_p2[ZKP_NL_MAX_N+1];
        int c1, c2;
        uint8_t gates_p1_bits[8];
        uint64_t out_p1, out_p2, out_e_val;
        uint8_t com_p1[32], com_p2[32];
        uint8_t coms[3][32];
        uint64_t outs[3];
        uint8_t s2b[8];

        e = (int)proof[j].e;
        if (e < 0 || e > 2) { free(com_block); free(out_block); return 0; }
        p1 = (e+1)%3; p2 = (e+2)%3;

        /* Rebuild shares and tapes for p1 and p2 */
        if (p1 == 2) {
            if (!proof[j].has_share2) { free(com_block); free(out_block); return 0; }
            share_p1 = 0;
            for (k = 0; k < nb; k++) share_p1 = (share_p1 << 8) | proof[j].share2[k];
            share_p1 &= mask;
            memcpy(tmpbuf, proof[j].seed_p1, ZKPP_SEED_BYTES);
            memcpy(tmpbuf + ZKPP_SEED_BYTES, "tape", 4);
            hfscx_256(tmpbuf, ZKPP_SEED_BYTES + 4, NULL, tape_p1);
        } else {
            zkpp_derive(proof[j].seed_p1, nb, &share_p1, tape_p1);
            share_p1 &= mask;
        }
        if (p2 == 2) {
            if (!proof[j].has_share2) { free(com_block); free(out_block); return 0; }
            share_p2 = 0;
            for (k = 0; k < nb; k++) share_p2 = (share_p2 << 8) | proof[j].share2[k];
            share_p2 &= mask;
            memcpy(tmpbuf, proof[j].seed_p2, ZKPP_SEED_BYTES);
            memcpy(tmpbuf + ZKPP_SEED_BYTES, "tape", 4);
            hfscx_256(tmpbuf, ZKPP_SEED_BYTES + 4, NULL, tape_p2);
        } else {
            zkpp_derive(proof[j].seed_p2, nb, &share_p2, tape_p2);
            share_p2 &= mask;
        }

        /* Recompute p1's AND gates; track both carry chains */
        memset(carries_p1, 0, sizeof(carries_p1));
        memset(carries_p2, 0, sizeof(carries_p2));
        memset(gates_p1_bits, 0, sizeof(gates_p1_bits));
        c1 = 0; c2 = 0;
        for (i = 0; i < n-1; i++) {
            int a1 = (int)((share_p1 >> i) & 1);
            int a2 = (int)((share_p2 >> i) & 1);
            int Bi = (int)((B >> i) & 1);
            int r1 = zkp_nl_prg_bit(tape_p1, i);
            int r2 = zkp_nl_prg_bit(tape_p2, i);
            int and_p1 = (a1&c1) ^ (a1&c2) ^ (a2&c1) ^ r1 ^ r2;
            int gate_p2_bit = zkpp_get_gate_bit(proof[j].gates_p2, i);
            gates_p1_bits[i >> 3] |= (uint8_t)(and_p1 << (i & 7));
            c1 = (Bi*a1) ^ and_p1 ^ (Bi*c1);
            c2 = (Bi*a2) ^ gate_p2_bit ^ (Bi*c2);
            carries_p1[i+1] = c1;
            carries_p2[i+1] = c2;
        }

        out_p1 = zkpp_out_share(p1, share_p1, carries_p1, B, n);
        out_p2 = zkpp_out_share(p2, share_p2, carries_p2, B, n);
        out_e_val = 0;
        for (k = 0; k < nb; k++) out_e_val = (out_e_val << 8) | proof[j].out_e[k];
        out_e_val &= mask;

        if (((out_e_val ^ out_p1 ^ out_p2) & mask) != (y & mask)) {
            free(com_block); free(out_block); return 0;
        }

        /* Recompute opened commitments */
        memset(s2b, 0, sizeof(s2b));
        if (proof[j].has_share2) memcpy(s2b, proof[j].share2, (size_t)nb);
        {
            const uint8_t *s2bptr = (p1 == 2) ? s2b : NULL;
            int s2blen = (p1 == 2) ? nb : 0;
            zkpp_commit(j, p1, proof[j].seed_p1, s2bptr, s2blen,
                        gates_p1_bits, gates_len, out_p1, nb, com_p1);
        }
        {
            const uint8_t *s2bptr = (p2 == 2) ? s2b : NULL;
            int s2blen = (p2 == 2) ? nb : 0;
            zkpp_commit(j, p2, proof[j].seed_p2, s2bptr, s2blen,
                        proof[j].gates_p2, gates_len, out_p2, nb, com_p2);
        }

        memcpy(coms[e],  proof[j].com_e, 32);
        memcpy(coms[p1], com_p1,         32);
        memcpy(coms[p2], com_p2,         32);
        outs[e] = out_e_val; outs[p1] = out_p1; outs[p2] = out_p2;
        for (pp = 0; pp < 3; pp++) {
            memcpy(com_block + (j*3+pp)*32, coms[pp], 32);
            for (k = 0; k < nb; k++)
                out_block[(j*3+pp)*nb+k] = (uint8_t)(outs[pp] >> (8*(nb-1-k)));
        }
    }

    /* Recompute Fiat-Shamir challenge */
    {
        size_t ch_len = (size_t)rounds*3*32 + (size_t)rounds*3*(size_t)nb + 2*(size_t)nb + mlen;
        ch_buf = (uint8_t *)malloc(ch_len);
        if (!ch_buf) { fputs("OOM\n", stderr); exit(1); }
        memcpy(ch_buf, com_block, (size_t)rounds*3*32);
        memcpy(ch_buf + rounds*3*32, out_block, (size_t)rounds*3*(size_t)nb);
        off = (size_t)rounds*3*32 + (size_t)rounds*3*(size_t)nb;
        for (k = 0; k < nb; k++) ch_buf[off+k]    = (uint8_t)(B >> (8*(nb-1-k)));
        for (k = 0; k < nb; k++) ch_buf[off+nb+k] = (uint8_t)(y >> (8*(nb-1-k)));
        if (mlen) memcpy(ch_buf + off + 2*nb, msg, mlen);
        hfscx_256(ch_buf, ch_len, NULL, ch_seed);
        free(ch_buf);
    }
    free(com_block); free(out_block);

    /* Verify per-round challenges */
    for (j = 0; j < rounds; j++) {
        uint8_t ext[36], h[32];
        memcpy(ext, ch_seed, 32);
        ext[32]=(uint8_t)(j>>24); ext[33]=(uint8_t)(j>>16);
        ext[34]=(uint8_t)(j>>8);  ext[35]=(uint8_t)j;
        hfscx_256(ext, 36, NULL, h);
        if (h[0] % 3 != (int)proof[j].e) return 0;
    }
    return 1;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 78.J — Cryptographic Accumulator (Merkle tree on HFSCX-256) (TODO #78.J)
 *
 * Domain-separated leaf and node hashes prevent second-preimage cross-layer
 * collisions (0x00 for leaves, 0x01 for interior nodes — RFC 6962 convention).
 *
 * haccum_leaf(data, dlen, out)       HFSCX-256(0x00 || data)
 * haccum_node(left, right, out)      HFSCX-256(0x01 || left || right)
 * haccum_root(hashes, n, out)        builds Merkle tree; pads to next pow-of-2
 * haccum_prove(hashes, n, idx, &d)   returns sibling-hash path (malloc'd)
 * haccum_verify(root, leaf, pth, d, idx)  verifies membership
 * ─────────────────────────────────────────────────────────────────────────── */

static inline void haccum_leaf(const uint8_t *data, size_t dlen,
                                uint8_t out[KEYBYTES])
{
    uint8_t *buf = (uint8_t *)malloc(1 + dlen);
    if (!buf) { fprintf(stderr, "haccum_leaf: out of memory\n"); exit(1); }
    buf[0] = 0x00;
    if (dlen) memcpy(buf + 1, data, dlen);
    hfscx_256(buf, 1 + dlen, NULL, out);
    free(buf);
}

static inline void haccum_node(const uint8_t left[KEYBYTES],
                                const uint8_t right[KEYBYTES],
                                uint8_t out[KEYBYTES])
{
    uint8_t buf[1 + 2 * KEYBYTES];
    buf[0] = 0x01;
    memcpy(buf + 1,           left,  KEYBYTES);
    memcpy(buf + 1 + KEYBYTES, right, KEYBYTES);
    hfscx_256(buf, sizeof(buf), NULL, out);
}

static void haccum_root(const uint8_t (*leaf_hashes)[KEYBYTES], size_t n,
                         uint8_t out[KEYBYTES])
{
    size_t sz = 1, i;
    uint8_t (*nodes)[KEYBYTES];
    while (sz < n) sz <<= 1;
    nodes = (uint8_t (*)[KEYBYTES])malloc(sz * KEYBYTES);
    if (!nodes) { fprintf(stderr, "haccum_root: out of memory\n"); exit(1); }
    for (i = 0; i < n;  i++) memcpy(nodes[i], leaf_hashes[i], KEYBYTES);
    for (     ; i < sz; i++) memset(nodes[i], 0,               KEYBYTES);
    while (sz > 1) {
        for (i = 0; i < sz / 2; i++)
            haccum_node(nodes[2*i], nodes[2*i+1], nodes[i]);
        sz /= 2;
    }
    memcpy(out, nodes[0], KEYBYTES);
    free(nodes);
}

/* Returns a flat array of (depth * KEYBYTES) bytes; caller must free(). */
static uint8_t *haccum_prove(const uint8_t (*leaf_hashes)[KEYBYTES], size_t n,
                              size_t idx, int *depth_out)
{
    size_t sz = 1, i;
    int d = 0;
    uint8_t (*nodes)[KEYBYTES];
    uint8_t *path;
    size_t cur = idx;
    while (sz < n) { sz <<= 1; d++; }
    *depth_out = d;
    nodes = (uint8_t (*)[KEYBYTES])malloc(sz * KEYBYTES);
    if (!nodes) return NULL;
    for (i = 0; i < n;  i++) memcpy(nodes[i], leaf_hashes[i], KEYBYTES);
    for (     ; i < sz; i++) memset(nodes[i], 0,               KEYBYTES);
    path = (uint8_t *)malloc((size_t)d * KEYBYTES);
    if (!path) { free(nodes); return NULL; }
    d = 0;
    while (sz > 1) {
        size_t sib = cur ^ 1;
        memcpy(path + (size_t)d * KEYBYTES, nodes[sib], KEYBYTES);
        d++;
        for (i = 0; i < sz / 2; i++)
            haccum_node(nodes[2*i], nodes[2*i+1], nodes[i]);
        sz /= 2; cur >>= 1;
    }
    free(nodes);
    return path;
}

static int haccum_verify(const uint8_t root[KEYBYTES],
                          const uint8_t leaf_hash[KEYBYTES],
                          const uint8_t *proof, int depth, size_t idx)
{
    uint8_t cur[KEYBYTES], next[KEYBYTES];
    int d;
    memcpy(cur, leaf_hash, KEYBYTES);
    for (d = 0; d < depth; d++) {
        const uint8_t *sib = proof + (size_t)d * KEYBYTES;
        if (idx % 2 == 0) haccum_node(cur, sib, next);
        else               haccum_node(sib, cur, next);
        memcpy(cur, next, KEYBYTES);
        idx >>= 1;
    }
    return ct_eq_keybytes(cur, root);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 78.A — Format-Preserving Encryption (FPE) (TODO #78.A)
 *
 * Bijective encryption on {0,1}^256: nl_fscx_revolve_v2 at R_VALUE steps with
 * subkey B = HFSCX-256-DS(FPE_DS, len(key) || key || context).  Same
 * (key, context, plaintext) always yields the same ciphertext — suitable for
 * deterministic / searchable encryption.  Include a nonce in context for
 * IND-CPA (e.g. record_id||nonce).
 *
 * NOT format-preserving in the SP 800-38G (FF1/FF3-1) sense despite the name:
 * there is no radix and no domain, only a 256-bit block.  See SECURITY.md's
 * FPE row and SecurityProofs-7.md §11.24.2.
 * ─────────────────────────────────────────────────────────────────────────── */

/* ── Subkey derivation shared by FPE and TWK (TODO #242) ──
 * Until v4.0.0 both derived B as the bare HFSCX-256(key || tweak), which had two
 * defects TODO #241 measured (SecurityProofs-7.md §11.24): no domain separation
 * between the two primitives, so a 12-byte fpe context equal to twk's
 * sector||bidx produced the identical subkey and each subcommand decrypted the
 * other's output; and an unencoded key/tweak boundary, so (key=AB, ctx=C) and
 * (key=A, ctx=BC) collided.  Both are fixed by a per-primitive tag in
 * hfscx_256_ds's namespace plus an 8-byte big-endian key length.
 * Wire-format breaking; see MIGRATING.md §8. */
#define FPE_DS 0x20   /* domain-separation tag: FPE subkey                    */
#define TWK_DS 0x21   /* domain-separation tag: tweakable wide-block subkey   */
#define FPE_V3_DS 0x22 /* ... the same, over NL-FSCX v3 (TODO #255)           */
#define TWK_V3_DS 0x23

/* B = HFSCX-256-DS(ds, len(key)_be8 || key || tweak), rejected to a
 * non-degenerate NL-FSCX v2 subkey.  The rejection loop is defence in depth and
 * effectively never taken: the degenerate class is ~2^-129 of the space and B is
 * a hash output an attacker cannot steer without the key.  Rehashing keeps the
 * derivation deterministic and total. */
static inline void fpe_twk_derive_b(uint8_t ds,
                                     const uint8_t *key, size_t klen,
                                     const uint8_t *tweak, size_t tlen,
                                     BitArray *B)
{
    uint8_t *tbuf = (uint8_t *)malloc(8 + klen + tlen);
    uint8_t h[KEYBYTES];
    int i;
    if (!tbuf) { fprintf(stderr, "fpe/twk: out of memory\n"); exit(1); }
    for (i = 7; i >= 0; i--) tbuf[i] = (uint8_t)((uint64_t)klen >> (8 * (7 - i)));
    if (klen) memcpy(tbuf + 8,        key,   klen);
    if (tlen) memcpy(tbuf + 8 + klen, tweak, tlen);
    hfscx_256_ds(ds, tbuf, 8 + klen + tlen, NULL, h);
    free(tbuf);
    memcpy(B->b, h, KEYBYTES);
    while (!nl_v2_key_is_valid(B)) {
        hfscx_256_ds(ds, h, KEYBYTES, NULL, h);
        memcpy(B->b, h, KEYBYTES);
    }
}

static inline void fpe_derive_b(const uint8_t *key, size_t klen,
                                 const uint8_t *ctx, size_t clen,
                                 BitArray *B)
{
    fpe_twk_derive_b(FPE_DS, key, klen, ctx, clen, B);
}

static inline void fpe_encrypt(const BitArray *pt,
                                const uint8_t *key, size_t klen,
                                const uint8_t *ctx, size_t clen,
                                BitArray *ct)
{
    BitArray B = BA_INIT;
    fpe_derive_b(key, klen, ctx, clen, &B);
    nl_fscx_revolve_v2_ba(ct, pt, &B, R_VALUE);
}

static inline void fpe_decrypt(const BitArray *ct,
                                const uint8_t *key, size_t klen,
                                const uint8_t *ctx, size_t clen,
                                BitArray *pt)
{
    BitArray B = BA_INIT;
    fpe_derive_b(key, klen, ctx, clen, &B);
    nl_fscx_revolve_v2_inv_ba(pt, ct, &B, R_VALUE);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 78.B — Tweakable Wide-Block Cipher (disk / file encryption) (TODO #78.B)
 *
 * Each block gets a unique subkey
 * B = HFSCX-256-DS(TWK_DS, len(key) || key || sector_be64 || bidx_be32),
 * solving the determinism limitation of HSKE-NL-A2 (TODO #12).
 * Encrypt sector s, block i: C = nl_fscx_revolve_v2(P, B(s,i), R_VALUE).
 * ─────────────────────────────────────────────────────────────────────────── */

static inline void twk_derive_b(const uint8_t *key, size_t klen,
                                  uint64_t sector, uint32_t bidx,
                                  BitArray *B)
{
    uint8_t tw[12];
    int i;
    for (i = 7; i >= 0; i--) { tw[i] = (uint8_t)(sector & 0xff); sector >>= 8; }
    tw[8]  = (uint8_t)((bidx >> 24) & 0xff);
    tw[9]  = (uint8_t)((bidx >> 16) & 0xff);
    tw[10] = (uint8_t)((bidx >>  8) & 0xff);
    tw[11] = (uint8_t)( bidx        & 0xff);
    fpe_twk_derive_b(TWK_DS, key, klen, tw, sizeof tw, B);
}

static inline void twk_encrypt(const BitArray *block,
                                 const uint8_t *key, size_t klen,
                                 uint64_t sector, uint32_t bidx,
                                 BitArray *ct)
{
    BitArray B = BA_INIT;
    twk_derive_b(key, klen, sector, bidx, &B);
    nl_fscx_revolve_v2_ba(ct, block, &B, R_VALUE);
}

static inline void twk_decrypt(const BitArray *ct,
                                 const uint8_t *key, size_t klen,
                                 uint64_t sector, uint32_t bidx,
                                 BitArray *block)
{
    BitArray B = BA_INIT;
    twk_derive_b(key, klen, sector, bidx, &B);
    nl_fscx_revolve_v2_inv_ba(block, ct, &B, R_VALUE);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 78.A / 78.B over NL-FSCX v3  (TODO #255)
 *
 * Same constructions, same shape, v3 in place of v2 at R3_VALUE steps.
 *
 * NO REJECTION LOOP, deliberately.  fpe_twk_derive_b rehashes past v2's
 * affine-degenerate subkeys; v3 has no such class at all (SecurityProofs-8.md
 * §11.34.4), so a loop here would reject ~2^-129 of subkeys for a degeneracy
 * the primitive does not have, while implying the rest had been screened for
 * one that it does.  The derivation is a single hash.
 *
 * The tags 0x22/0x23 are distinct from 0x20/0x21, so the same (key, tweak)
 * never yields the same subkey for the v2 and v3 variants.
 * ─────────────────────────────────────────────────────────────────────────── */

static inline void fpe_twk_v3_derive_b(uint8_t ds,
                                        const uint8_t *key, size_t klen,
                                        const uint8_t *tweak, size_t tlen,
                                        BitArray *B)
{
    uint8_t *tbuf = (uint8_t *)malloc(8 + klen + tlen);
    int i;
    if (!tbuf) { fprintf(stderr, "fpe/twk v3: out of memory\n"); exit(1); }
    for (i = 7; i >= 0; i--) tbuf[i] = (uint8_t)((uint64_t)klen >> (8 * (7 - i)));
    if (klen) memcpy(tbuf + 8,        key,   klen);
    if (tlen) memcpy(tbuf + 8 + klen, tweak, tlen);
    hfscx_256_ds(ds, tbuf, 8 + klen + tlen, NULL, B->b);
    free(tbuf);
}

static inline void fpe_v3_encrypt(const BitArray *pt,
                                   const uint8_t *key, size_t klen,
                                   const uint8_t *ctx, size_t clen,
                                   BitArray *ct)
{
    BitArray B = BA_INIT;
    fpe_twk_v3_derive_b(FPE_V3_DS, key, klen, ctx, clen, &B);
    nl_fscx_revolve_v3_ba(ct, pt, &B, R3_VALUE);
}

static inline void fpe_v3_decrypt(const BitArray *ct,
                                   const uint8_t *key, size_t klen,
                                   const uint8_t *ctx, size_t clen,
                                   BitArray *pt)
{
    BitArray B = BA_INIT;
    fpe_twk_v3_derive_b(FPE_V3_DS, key, klen, ctx, clen, &B);
    nl_fscx_revolve_v3_inv_ba(pt, ct, &B, R3_VALUE);
}

static inline void twk_v3_derive_b(const uint8_t *key, size_t klen,
                                    uint64_t sector, uint32_t bidx,
                                    BitArray *B)
{
    uint8_t tw[12];
    int i;
    for (i = 7; i >= 0; i--) { tw[i] = (uint8_t)(sector & 0xff); sector >>= 8; }
    tw[8]  = (uint8_t)((bidx >> 24) & 0xff);
    tw[9]  = (uint8_t)((bidx >> 16) & 0xff);
    tw[10] = (uint8_t)((bidx >>  8) & 0xff);
    tw[11] = (uint8_t)( bidx        & 0xff);
    fpe_twk_v3_derive_b(TWK_V3_DS, key, klen, tw, sizeof tw, B);
}

static inline void twk_v3_encrypt(const BitArray *block,
                                   const uint8_t *key, size_t klen,
                                   uint64_t sector, uint32_t bidx,
                                   BitArray *ct)
{
    BitArray B = BA_INIT;
    twk_v3_derive_b(key, klen, sector, bidx, &B);
    nl_fscx_revolve_v3_ba(ct, block, &B, R3_VALUE);
}

static inline void twk_v3_decrypt(const BitArray *ct,
                                   const uint8_t *key, size_t klen,
                                   uint64_t sector, uint32_t bidx,
                                   BitArray *block)
{
    BitArray B = BA_INIT;
    twk_v3_derive_b(key, klen, sector, bidx, &B);
    nl_fscx_revolve_v3_inv_ba(block, ct, &B, R3_VALUE);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 78.H — Masking-Friendly FSCX (Boolean masking via GF(2) linearity)
 *
 * FSCX(A⊕r, B, steps) ⊕ FSCX(r, 0, steps) = FSCX(A, B, steps)
 * because M = I⊕ROL⊕ROR is GF(2)-linear, so M^steps(A⊕r) = M^steps(A)⊕M^steps(r).
 *
 * The caller supplies a uniform random mask r; no secret bits of A are
 * exposed in any intermediate value computed by this function.
 *
 * hske_encrypt_masked / hske_decrypt_masked generate their own mask internally
 * and return it in *mask_out so the caller can use or erase it.
 * ───────────────────────────────────────────────────────────────────────────── */

/* fscx_revolve_masked: compute FSCX(A,B,steps) without exposing A.
 * mask must be a uniform random BitArray (caller-supplied).
 * out  = FSCX(A⊕mask, B, steps) ⊕ FSCX(mask, 0, steps)
 *      = FSCX(A, B, steps)  [by GF(2)-linearity of M^steps]. */
static inline void fscx_revolve_masked(const BitArray *A, const BitArray *B,
                                        const BitArray *mask, int steps,
                                        BitArray *out)
{
    BitArray am = BA_INIT, zero = BA_INIT, fm = BA_INIT, fz = BA_INIT;
    int i;
    memset(zero.b, 0, KEYBYTES);
    for (i = 0; i < KEYBYTES; i++) am.b[i] = A->b[i] ^ mask->b[i];
    ba_fscx_revolve(&fm, &am,   B,     steps);
    ba_fscx_revolve(&fz, mask, &zero,  steps);
    for (i = 0; i < KEYBYTES; i++) out->b[i] = fm.b[i] ^ fz.b[i];
}

/* hske_encrypt_masked: HSKE encrypt with internal mask generation.
 * Writes ciphertext to *ct and the mask used to *mask_out (caller must
 * erase mask_out after use). */
static inline void hske_encrypt_masked(const BitArray *pt, const BitArray *key,
                                        BitArray *ct, BitArray *mask_out,
                                        FILE *urnd)
{
    ba_rand(mask_out, urnd);
    fscx_revolve_masked(pt, key, mask_out, I_VALUE, ct);
}

/* hske_decrypt_masked: HSKE decrypt with internal mask generation. */
static inline void hske_decrypt_masked(const BitArray *ct, const BitArray *key,
                                        BitArray *pt, BitArray *mask_out,
                                        FILE *urnd)
{
    ba_rand(mask_out, urnd);
    fscx_revolve_masked(ct, key, mask_out, R_VALUE, pt);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 78.C — Forward-Secret Unidirectional Ratchet
 *
 * state_{i+1} = nl_fscx_revolve_v1(state_i, RATCHET_DOMAIN, 1)
 * msg_key_i   = hfscx_256(state_i || 0x01)   [32 bytes, caller frees]
 *
 * Because nl_fscx_v1 is non-bijective, knowing state_{i+1} does not reveal
 * state_i (one-way by Theorem 16 OWF conjecture).  The caller MUST erase
 * state_i after calling ratchet_advance.
 *
 * RATCHET_DOMAIN = first 32 bytes of "NL-FSCX-RATCHET-V1\0" repeated.
 * ───────────────────────────────────────────────────────────────────────────── */

static const uint8_t _RATCHET_DOMAIN_BYTES[KEYBYTES] = {
    /* b'NL-FSCX-RATCHET-V1\x00' repeated, truncated to 32 bytes */
    'N','L','-','F','S','C','X','-','R','A','T','C','H','E','T','-',
    'V','1','\0','N','L','-','F','S','C','X','-','R','A','T','C','H'
};

/* ratchet_init: derive initial state from seed via HFSCX-256(seed || 0x02). */
static inline void ratchet_init(const uint8_t *seed, size_t slen, BitArray *state)
{
    uint8_t *buf = (uint8_t *)malloc(slen + 1);
    if (!buf) { fprintf(stderr, "ratchet_init: out of memory\n"); exit(1); }
    memcpy(buf, seed, slen);
    buf[slen] = 0x02;
    hfscx_256(buf, slen + 1, NULL, state->b);
    free(buf);
}

/* ratchet_advance: advance state by one step.
 * Writes next state to *new_state and 32-byte message key to msg_key[KEYBYTES].
 * Caller MUST call ratchet_erase(state) immediately after. */
static inline void ratchet_advance(const BitArray *state,
                                    BitArray *new_state,
                                    uint8_t msg_key[KEYBYTES])
{
    static const BitArray *domain = NULL;
    static BitArray dom_ba;
    uint8_t buf[KEYBYTES + 1];

    if (!domain) {
        ba_set_width(&dom_ba, KEYBITS);   /* TODO #314: statics zero-init to nbits 0 */
        memcpy(dom_ba.b, _RATCHET_DOMAIN_BYTES, KEYBYTES);
        domain = &dom_ba;
    }
    /* msg_key = HFSCX-256(state || 0x01) */
    memcpy(buf, state->b, KEYBYTES);
    buf[KEYBYTES] = 0x01;
    hfscx_256(buf, KEYBYTES + 1, NULL, msg_key);
    /* new_state = nl_fscx_revolve_v1(state, DOMAIN, 1) */
    nl_fscx_revolve_v1_ba(new_state, state, domain, 1);
}

/* ratchet_erase: zero-fill state (explicit, not optimised away). */
static inline void ratchet_erase(BitArray *state)
{
    explicit_bzero(state->b, KEYBYTES);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 80 — Oblivious PRF (OPRF) over GF(2^n)*  (TODO #80; n = 32, 64, 128 or 256
 * since TODO #385 -- every function runs at its operands' width)
 * Protocol: 2HashDH — F(k, x) = gf_pow(H(x), k)
 *   Client blinds: alpha = H(x)^r   (r random, gcd(r, ORD) == 1)
 *   Server evals:  beta  = alpha^k
 *   Client unblinds: F   = beta^{r^{-1} mod ORD}
 * ───────────────────────────────────────────────────────────────────────────── */

/* ba_cmp256: return -1, 0, +1 for a<b, a==b, a>b (big-endian). */
static int ba_cmp256(const BitArray *a, const BitArray *b)
{
    int i;
    for (i = 0; i < KEYBYTES; i++) {
        if (a->b[i] < b->b[i]) return -1;
        if (a->b[i] > b->b[i]) return  1;
    }
    return 0;
}

/* 33-byte (257-bit) big-endian integer helpers used only by ba_modinv_ord. */
static int _ba33_cmp(const uint8_t *a, const uint8_t *b)
{
    int i;
    for (i = 0; i < 33; i++) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return  1;
    }
    return 0;
}
static int _ba33_iszero(const uint8_t *a)
{
    int i;
    for (i = 0; i < 33; i++) if (a[i]) return 0;
    return 1;
}

/* ba_modinv_ord: compute dst = a^{-1} mod (2^n-1) via binary extended GCD,
   at a's width n (TODO #385; it was 2^KEYBITS-1 only).
   Requires gcd(a, ORD) == 1; result is undefined if gcd != 1.
   ORD = 2^n-1 is n/8 all-0xFF bytes.
   Uses 33-byte (257-bit) big-endian arrays for the Bezout coefficients to
   avoid overflow when adding ORD to make them positive; an n-bit value sits
   in the low n/8 bytes, so the same arithmetic serves every width. */
static void ba_modinv_ord(BitArray *dst, const BitArray *a)
{
    uint8_t ORD33[33];
    const int nb = ba_nbytes(a), off = 33 - nb;
    memset(ORD33, 0, sizeof ORD33);
    memset(ORD33 + off, 0xFF, (size_t)nb);
    /* 257-bit big-endian unsigned arithmetic helpers (inline, avoiding recursion) */
#define ADD33(dst33, a33, b33) do { \
        uint16_t _c = 0; int _i; \
        for (_i = 32; _i >= 0; _i--) { \
            uint16_t _s = (uint16_t)(a33)[_i] + (b33)[_i] + _c; \
            (dst33)[_i] = (uint8_t)_s; _c = _s >> 8; \
        } \
    } while(0)
#define SUB33(dst33, a33, b33) do { \
        int16_t _bor = 0; int _i; \
        for (_i = 32; _i >= 0; _i--) { \
            int16_t _s = (int16_t)(a33)[_i] - (int16_t)(b33)[_i] - _bor; \
            (dst33)[_i] = (uint8_t)_s; _bor = (_s < 0) ? 1 : 0; \
        } \
    } while(0)
#define SHR1_33(arr) do { \
        int _i; \
        for (_i = 32; _i > 0; _i--) \
            (arr)[_i] = (uint8_t)(((arr)[_i] >> 1) | ((arr)[_i-1] << 7)); \
        (arr)[0] >>= 1; \
    } while(0)
#define IS_ODD33(arr)  ((arr)[32] & 1u)

    /* non-macro helpers for CMP33 and IS_ZERO33 to avoid GNU statement-expr */
#define CMP33(a33, b33) _ba33_cmp(a33, b33)
#define IS_ZERO33(arr)  _ba33_iszero(arr)


    /* u, v: 33-byte big-endian integers (u = a, v = ORD) */
    uint8_t u[33], v[33], x1[33], x2[33], tmp[33];
    int i;

    /* u = a (zero-extend to 33 bytes) */
    memset(u, 0, 33);
    memcpy(u + off, a->b, (size_t)nb);
    /* v = ORD */
    memcpy(v, ORD33, 33);
    /* x1 = 1, x2 = 0 */
    memset(x1, 0, 33); x1[32] = 1;
    memset(x2, 0, 33);

    /* Binary extended GCD: invariant a*x1 ≡ u (mod ORD), a*x2 ≡ v (mod ORD) */
    for (i = 0; i < 2 * a->nbits + 64; i++) {
        if (IS_ZERO33(u)) break;

        if (!IS_ODD33(u)) {
            SHR1_33(u);
            if (IS_ODD33(x1)) { ADD33(tmp, x1, ORD33); memcpy(x1, tmp, 33); }
            SHR1_33(x1);
            continue;
        }
        if (!IS_ODD33(v)) {
            SHR1_33(v);
            if (IS_ODD33(x2)) { ADD33(tmp, x2, ORD33); memcpy(x2, tmp, 33); }
            SHR1_33(x2);
            continue;
        }
        if (CMP33(u, v) >= 0) {
            SUB33(u, u, v);
            /* x1 = (x1 - x2) mod ORD: if x1 < x2, add ORD first */
            if (CMP33(x1, x2) < 0) { ADD33(tmp, x1, ORD33); memcpy(x1, tmp, 33); }
            SUB33(x1, x1, x2);
        } else {
            SUB33(v, v, u);
            if (CMP33(x2, x1) < 0) { ADD33(tmp, x2, ORD33); memcpy(x2, tmp, 33); }
            SUB33(x2, x2, x1);
        }
    }
    /* At exit: if u != 0, gcd was found via u; coefficient is x1.
       Otherwise v == gcd (should be 1) and x2 is the inverse. */
    dst->nbits = a->nbits;
    if (!IS_ZERO33(u))
        memcpy(dst->b, u + off, (size_t)nb);  /* fallback: shouldn't happen if gcd==1 */
    else
        memcpy(dst->b, x2 + off, (size_t)nb);

    /* Reduce mod ORD: if result is all-0xFF (== ORD), set to 0
       (ORD ≡ 0 mod ORD; this can't be a valid inverse of any element != 0) */
    { int all_ff = 1;
      for (i = 0; i < nb; i++) all_ff &= (dst->b[i] == 0xFF);
      if (all_ff) memset(dst->b, 0, (size_t)nb);
    }

#undef ADD33
#undef SUB33
#undef SHR1_33
#undef CMP33
#undef IS_ZERO33
#undef IS_ODD33
}

/* _oprf_is_one / _oprf_is_ord: x == 1 / x == 2^n - 1 at x's width n. */
static int _oprf_is_one(const BitArray *x)
{
    int i, nb = ba_nbytes(x), acc = 0;
    for (i = 0; i < nb - 1; i++) acc |= x->b[i];
    return acc == 0 && x->b[nb - 1] == 1;
}
static int _oprf_is_ord(const BitArray *x)
{
    int i, nb = ba_nbytes(x), all_ff = 1;
    for (i = 0; i < nb; i++) all_ff &= (x->b[i] == 0xFF);
    return all_ff;
}

/* oprf_hash_to_field: HFSCX-256(data) → non-zero element of GF(2^n)*, n =
   dst->nbits.  Below 256 bits it is the digest's HIGH n bits (BITARRAY.md
   4.4's truncation, as the Stern-F hash and HCRED's issuer message; TODO #385). */
static void oprf_hash_to_field(BitArray *dst, const uint8_t *data, size_t dlen)
{
    uint8_t h[KEYBYTES];
    int nb = ba_nbytes(dst);
    hfscx_256(data, dlen, NULL, h);
    memcpy(dst->b, h, (size_t)nb);
    if (ba_is_zero(dst))
        dst->b[nb - 1] = 1;   /* map 0 → 1 (negligible probability) */
}

/* oprf_keygen: fill key with a random element of [2, 2^n-2], n = key->nbits.
   urnd must be an open handle to /dev/urandom (or equivalent).  TODO #385:
   2^n-1 is refused too, as Python, Go and Java refuse it (k = ORD is k = 0
   in the exponent: F would be 1 for every input).  Unreachable at 256 bits by
   chance (p = 2^-256), reachable at 32 (2^-32). */
static void oprf_keygen(BitArray *key, FILE *urnd)
{
    do { ba_rand(key, urnd); } while (ba_is_zero(key) || _oprf_is_one(key) || _oprf_is_ord(key));
}

/* oprf_blind: client step — hash x and blind with random scalar r.
   Outputs r (blinding scalar, keep secret) and alpha = H(x)^r.
   gcd(r, ORD) == 1 is ensured by verifying r * r^{-1} == 1 mod ORD and retrying.
   ORD = 2^256-1 factors include 3, 5, 17, 257, 641 — ~50% of random values are coprime.
   Expected retries: ~2 attempts on average. */
static void oprf_blind(const uint8_t *x, size_t xlen,
                       BitArray *r_out, BitArray *alpha_out, FILE *urnd)
{
    BitArray hx = BA_INIT, r_inv = BA_INIT, check = BA_INIT;
    hx.nbits = r_out->nbits;   /* TODO #385: the caller sets the width */
    oprf_hash_to_field(&hx, x, xlen);
    /* TODO #296: this was a do/while whose zero-or-one rejection used `continue`
     * -- which in a do/while jumps to the CONDITION, not to the top of the body.
     * A rejected draw therefore re-tested the PREVIOUS iteration's `check`, and
     * on the first iteration that object is uninitialised stack.  Reaching it
     * needs a 256-bit draw of exactly 0 or 1 (p = 2^-255), so no run against
     * /dev/urandom ever took the branch and the sanitizers job could not see it;
     * a fixed stream reaches it on purpose, and valgrind then reports the
     * conditional jump.  Had the garbage compared equal to 1, oprf_blind would
     * have returned r = 1 -- alpha = H(x), the blinding gone and the client's
     * input in the clear.  A for(;;) with an explicit break removes the class,
     * and is the shape Go, Python and Java already had. */
    for (;;) {
        ba_rand(r_out, urnd);
        if (ba_is_zero(r_out) || _oprf_is_one(r_out)) continue;
        /* verify gcd(r, ORD) == 1 by checking r * r^{-1} == 1 mod ORD */
        ba_modinv_ord(&r_inv, r_out);
        ba_mul_mod_ord(&check, r_out, &r_inv);
        if (_oprf_is_one(&check)) break;
    }
    gf_pow_ba(alpha_out, &hx, r_out);
}

/* oprf_eval: server step — compute beta = alpha^k. */
static void oprf_eval(BitArray *beta, const BitArray *alpha, const BitArray *k)
{
    gf_pow_ba(beta, alpha, k);
}

/* oprf_unblind: client step — recover F(k,x) = beta^{r^{-1} mod ORD}. */
static void oprf_unblind(BitArray *F, const BitArray *beta, const BitArray *r)
{
    BitArray r_inv = BA_INIT;
    ba_modinv_ord(&r_inv, r);
    gf_pow_ba(F, beta, &r_inv);
}

/* oprf_direct: direct PRF evaluation F(k, x) = H(x)^k (server-only, not oblivious). */
static void oprf_direct(BitArray *F, const uint8_t *x, size_t xlen, const BitArray *k)
{
    BitArray hx = BA_INIT;
    hx.nbits = k->nbits;       /* TODO #385: at the key's width */
    oprf_hash_to_field(&hx, x, xlen);
    gf_pow_ba(F, &hx, k);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * aPAKE: augmented PAKE using HKEX-RNL + ZKBoo (NL-FSCX) + OPRF  (TODO #80)
 *
 * Registration:
 *   F       = oprf_direct(password, oprf_key)
 *   zkp_A   = lower 32 bits of hfscx_256(F.b || "ZKP-A")
 *   B       = random 32-bit integer
 *   y       = zkp_nl_f1(zkp_A, B, 32)           [one NL-FSCX v1 step at n=32]
 *   record  = { salt[32], B, y }                 [stored on server; no password]
 *
 * Login (both-sides demo):
 *   Recompute zkp_A from password; fast-reject if nl_fscx_v1(zkp_A, B) != y
 *   Ephemeral HKEX-RNL key agreement → K_raw_c, K_raw_s
 *   Client: ZKBoo proof of zkp_A bound to K_raw_c
 *   Server: ZKBoo verify using K_raw_s
 *   Session key = hfscx_256(rnl_kdf(K_raw_c) || "PAKE-SESSION-v1")
 *
 * Demo parameters: HPAKE_ZKP_N=32, HPAKE_ROUNDS=16
 *   Production: HPAKE_ROUNDS >= 219 for 128-bit soundness.
 * ───────────────────────────────────────────────────────────────────────────── */

#define HPAKE_ZKP_N    32   /* ZKBoo witness width (demo; production: 256)     */
#define HPAKE_ROUNDS   16   /* ZKBoo rounds (demo; production: >= 219)         */

typedef struct {
    uint8_t  salt[32];
    uint32_t B;
    uint32_t y;
} HpakeRecord;

/* Derive 32-bit ZKBoo witness: lower 4 bytes of hfscx_256(oprf_out || "ZKP-A").
   oprf_out is the OPRF output at the key's width, len = n/8 bytes (TODO #385). */
static uint32_t _hpake_zkp_witness(const uint8_t *oprf_out, size_t len)
{
    uint8_t buf[KEYBYTES + 5], h[KEYBYTES];
    memcpy(buf, oprf_out, len);
    memcpy(buf + len, "ZKP-A", 5);
    hfscx_256(buf, len + 5, NULL, h);
    return ((uint32_t)h[28] << 24) | ((uint32_t)h[29] << 16)
         | ((uint32_t)h[30] <<  8) |  (uint32_t)h[31];
}

/* KDF for HKEX-RNL channel: nl_fscx_revolve_v1(ba_rnl_kdf_seed(K), K, n/4). */
static void _hpake_rnl_kdf(uint8_t out[KEYBYTES], const BitArray *K_raw)
{
    BitArray seed = BA_INIT, sk = BA_INIT;
    ba_rnl_kdf_seed(&seed, K_raw);
    nl_fscx_revolve_v1_ba(&sk, &seed, K_raw, KEYBITS / 4);
    memcpy(out, sk.b, KEYBYTES);
}

/* hpake_register: create a server-side record for (password, oprf_key). */
static void hpake_register(HpakeRecord *rec,
                            const uint8_t *password, size_t pwlen,
                            const BitArray *oprf_key, FILE *urnd)
{
    uint8_t b_bytes[4];
    BitArray F = BA_INIT;
    if (fread(rec->salt, 1, 32, urnd) != 32) { fputs("urnd fail\n", stderr); exit(1); }
    oprf_direct(&F, password, pwlen, oprf_key);
    uint32_t zkp_A = _hpake_zkp_witness(F.b, (size_t)ba_nbytes(&F));
    if (fread(b_bytes, 1, 4, urnd) != 4)     { fputs("urnd fail\n", stderr); exit(1); }
    rec->B = ((uint32_t)b_bytes[0] << 24) | ((uint32_t)b_bytes[1] << 16)
           | ((uint32_t)b_bytes[2] <<  8) |  (uint32_t)b_bytes[3];
    rec->y = (uint32_t)zkp_nl_f1((uint64_t)zkp_A, (uint64_t)rec->B, HPAKE_ZKP_N);
}

/* hpake_login_demo: run both sides of the aPAKE login.
   Returns 1 and fills session_key[KEYBYTES] on success; returns 0 on wrong password. */
static int hpake_login_demo(uint8_t session_key[KEYBYTES],
                             const HpakeRecord *rec,
                             const uint8_t *password, size_t pwlen,
                             const BitArray *oprf_key, FILE *urnd)
{
    BitArray F = BA_INIT;
    oprf_direct(&F, password, pwlen, oprf_key);
    uint32_t zkp_A = _hpake_zkp_witness(F.b, (size_t)ba_nbytes(&F));

    /* Fast reject: wrong password won't satisfy the ZKBoo statement */
    if ((uint32_t)zkp_nl_f1((uint64_t)zkp_A, (uint64_t)rec->B, HPAKE_ZKP_N) != rec->y)
        return 0;

    /* Ephemeral HKEX-RNL with contributory nonces (n_A from client, n_B from server) */
    rnl_poly_t m_base, a_rand, m_blind, s_c, C_c, s_s, C_s;
    rnl_m_poly(m_base);
    rnl_rand_poly(a_rand, urnd);
    rnl_poly_add(m_blind, m_base, a_rand);
    rnl_keygen(s_c, C_c, m_blind, urnd);
    rnl_keygen(s_s, C_s, m_blind, urnd);

    uint8_t pake_n_A[KEYBYTES], pake_n_B[KEYBYTES];
    if (fread(pake_n_A, 1, KEYBYTES, urnd) != KEYBYTES) return 0;
    if (fread(pake_n_B, 1, KEYBYTES, urnd) != KEYBYTES) return 0;

    BitArray K_raw_c = BA_INIT, K_raw_s = BA_INIT;
    uint8_t hint[RNL_N / 8];
    rnl_agree(&K_raw_c, s_c, C_s, NULL, hint);  /* client: reconciler */
    rnl_agree(&K_raw_s, s_s, C_c, hint, NULL);  /* server: receiver  */

    /* Apply contributory KDF to both sides */
    uint8_t K_kdf_c[KEYBYTES], K_kdf_s[KEYBYTES];
    rnl_contributory_kdf(K_kdf_c, K_raw_c.b, pake_n_A, pake_n_B);
    rnl_contributory_kdf(K_kdf_s, K_raw_s.b, pake_n_A, pake_n_B);

    /* ZKBoo: client proves knowledge of zkp_A bound to session channel */
    uint8_t auth_c[KEYBYTES + 12], auth_s[KEYBYTES + 12];
    memcpy(auth_c, K_kdf_c, KEYBYTES);  memcpy(auth_c + KEYBYTES, "PAKE-AUTH-v1", 12);
    memcpy(auth_s, K_kdf_s, KEYBYTES);  memcpy(auth_s + KEYBYTES, "PAKE-AUTH-v1", 12);

    ZkpNlRound *proof = zkp_nl_prove((uint64_t)zkp_A, (uint64_t)rec->B, (uint64_t)rec->y,
                                      HPAKE_ZKP_N, HPAKE_ROUNDS,
                                      auth_c, sizeof auth_c, urnd);
    int ok = zkp_nl_verify((uint64_t)rec->B, (uint64_t)rec->y,
                            HPAKE_ZKP_N, HPAKE_ROUNDS,
                            auth_s, sizeof auth_s, proof);
    zkp_nl_proof_free(proof, HPAKE_ROUNDS);
    if (!ok) return 0;

    /* Session key: hfscx_256(kdf(K_kdf_c) || "PAKE-SESSION-v1") */
    uint8_t kdf_bytes[KEYBYTES], sk_in[KEYBYTES + 15];
    BitArray K_kdf_c_ba = BA_INIT; memcpy(K_kdf_c_ba.b, K_kdf_c, KEYBYTES);
    _hpake_rnl_kdf(kdf_bytes, &K_kdf_c_ba);
    explicit_bzero(pake_n_A, KEYBYTES); explicit_bzero(pake_n_B, KEYBYTES);
    explicit_bzero(K_kdf_c, KEYBYTES); explicit_bzero(K_kdf_s, KEYBYTES);
    memcpy(sk_in, kdf_bytes, KEYBYTES);
    memcpy(sk_in + KEYBYTES, "PAKE-SESSION-v1", 15);
    hfscx_256(sk_in, sizeof sk_in, NULL, session_key);
    return 1;
}

/* Generator as BitArray alias (value 3, same as GF_GEN). */
#define GF_GEN_BA GF_GEN

/* dst = (a + b) mod (2^256-1) */
static void ba_add_mod_ord(BitArray *dst, const BitArray *a, const BitArray *b)
{
    uint16_t carry = 0;
    int i, all_ff;
    for (i = KEYBYTES - 1; i >= 0; i--) {
        uint16_t s = (uint16_t)a->b[i] + (uint16_t)b->b[i] + carry;
        dst->b[i] = (uint8_t)s;
        carry = s >> 8;
    }
    if (carry) {
        /* wrapped: add 1 (because 2^256 mod (2^256-1) = 1) */
        uint16_t add1 = 1;
        for (i = KEYBYTES - 1; i >= 0; i--) {
            uint16_t s = (uint16_t)dst->b[i] + add1;
            dst->b[i] = (uint8_t)s;
            add1 = s >> 8;
            if (!add1) break;
        }
    }
    /* 2^256-1 is the identity for addition mod ord; map it to 0 */
    all_ff = 1;
    for (i = 0; i < KEYBYTES; i++) all_ff &= (dst->b[i] == 0xFF);
    if (all_ff) memset(dst->b, 0, KEYBYTES);
}

/* Aliases used by hpkst_sign */
#define _ba_mod_mul_ord ba_mul_mod_ord
#define _ba_mod_sub_ord ba_sub_mod_ord
#define _ba_mod_add_ord ba_add_mod_ord

/* ─────────────────────────────────────────────────────────────────────────────
 * 98 — HPKS-T: Threshold / Aggregate Schnorr over GF(2^n)* (TODO #98)
 *
 * n-of-n MuSig2 (two nonces per signer, TODO #466) with HFSCX-256-DS challenge.
 * μ_j = HFSCX-256(L || C_j_bytes) mod ord  (rogue-key binding)
 * C_agg = Π C_j^{μ_j}
 * Sign:   R1 = Π g^{k_j1};  R2 = Π g^{k_j2};  b = hpkst_nonce_coeff(C_agg, R1, R2, msg);
 *         R = R1 · R2^b;  e = hpks_nl_challenge(R, msg) = HFSCX-256-DS(0x30, R || msg);
 *         s_j = (k_j1 + b·k_j2 − a_j·μ_j·e) mod ord;  s = Σ s_j mod ord
 * Verify: g^s · C_agg^e == R  (identical to single-party HPKS-NL verify)
 * ─────────────────────────────────────────────────────────────────────────── */

/* Compute μ_j = HFSCX-256(L_bytes, llen || C_j.b) mod ord, result in mu_out.
 * ord = 2^KEYBITS − 1 treated as a big-endian KEYBYTES-byte value. */
static void _hpkst_mu_coeff(const uint8_t *L_bytes, size_t llen,
                              const BitArray *C_j, uint8_t mu_out[KEYBYTES])
{
    uint8_t *buf = (uint8_t *)malloc(llen + KEYBYTES);
    if (!buf) { fprintf(stderr, "_hpkst_mu_coeff: oom\n"); exit(1); }
    memcpy(buf, L_bytes, llen);
    memcpy(buf + llen, C_j->b, KEYBYTES);
    hfscx_256(buf, llen + KEYBYTES, NULL, mu_out);
    free(buf);
    /* mu mod ord: ord = 0xFF...FF (all ones); result is already in [0,2^n-1].
     * If all-zero, set to 1. */
    int all_zero = 1;
    for (int i = 0; i < KEYBYTES; i++) if (mu_out[i]) { all_zero = 0; break; }
    if (all_zero) mu_out[KEYBYTES-1] = 1;
}

/* Compute C_agg = Π C_j^{μ_j} with key-aggregation coefficients.
 * pubkeys: array of n BitArrays.  mu_out: array of n uint8_t[KEYBYTES] (caller allocs).
 * L_bytes must be the sorted concatenation of all pubkey bytes. */
static void _hpkst_aggregate(const BitArray *pubkeys, size_t n,
                               const uint8_t *L_bytes, size_t llen,
                               uint8_t (*mu_out)[KEYBYTES],
                               BitArray *C_agg)
{
    memset(C_agg->b, 0, KEYBYTES);
    C_agg->b[KEYBYTES-1] = 1;  /* start at 1 */
    for (size_t j = 0; j < n; j++) {
        _hpkst_mu_coeff(L_bytes, llen, &pubkeys[j], mu_out[j]);
        BitArray mu_ba = BA_INIT, Cj_pow = BA_INIT;
        memcpy(mu_ba.b, mu_out[j], KEYBYTES);
        gf_pow_ba(&Cj_pow, &pubkeys[j], &mu_ba);
        gf_mul_ba(C_agg, C_agg, &Cj_pow);
    }
}

/* Build sorted L_bytes from pubkeys array. Caller frees result. */
static uint8_t *_hpkst_build_L(const BitArray *pubkeys, size_t n, size_t *llen_out)
{
    /* collect and sort KEYBYTES-byte representations */
    uint8_t (*sorted)[KEYBYTES] = (uint8_t (*)[KEYBYTES])malloc(n * KEYBYTES);
    if (!sorted) { fprintf(stderr, "_hpkst_build_L: oom\n"); exit(1); }
    for (size_t j = 0; j < n; j++) memcpy(sorted[j], pubkeys[j].b, KEYBYTES);
    /* bubble sort (small n) */
    for (size_t i = 0; i < n; i++)
        for (size_t j = i+1; j < n; j++)
            if (memcmp(sorted[i], sorted[j], KEYBYTES) > 0) {
                uint8_t tmp[KEYBYTES];
                memcpy(tmp, sorted[i], KEYBYTES);
                memcpy(sorted[i], sorted[j], KEYBYTES);
                memcpy(sorted[j], tmp, KEYBYTES);
            }
    *llen_out = n * KEYBYTES;
    return (uint8_t *)sorted;
}

/* HPKS-T n-of-n sign.
 * secrets[n]: private scalars (BitArray, each < ord).
 * pubkeys[n]: corresponding public keys C_j = g^{a_j}.
 * msg:        message BitArray (HFSCX-256-DS challenge input).
 * Outputs: C_agg, R, s.
 * Caller may supply the per-signer random nonces in nonces_in[2n] (fresh
 * BitArrays; signer j's pair is nonces_in[2j], nonces_in[2j+1], TODO #466).
 * Pass NULL for nonces to generate internally from /dev/urandom. */
static void hpkst_sign(const BitArray *secrets, const BitArray *pubkeys, size_t n,
                        const BitArray *msg, const BitArray *nonces_in,
                        BitArray *C_agg_out, BitArray *R_out, BitArray *s_out,
                        FILE *urnd)
{
    size_t llen;
    uint8_t *L_bytes = _hpkst_build_L(pubkeys, n, &llen);
    uint8_t (*mu)[KEYBYTES] = (uint8_t (*)[KEYBYTES])malloc(n * KEYBYTES);
    if (!mu) { fprintf(stderr, "hpkst_sign: oom\n"); exit(1); }

    _hpkst_aggregate(pubkeys, n, L_bytes, llen, mu, C_agg_out);

    /* Per-signer nonce pairs (TODO #466): k_j1 = nonces[2j], k_j2 = nonces[2j+1] */
    BitArray *nonces = (BitArray *)malloc(2 * n * sizeof(BitArray));
    if (!nonces) { fprintf(stderr, "hpkst_sign: oom\n"); exit(1); }
    ba_init_array(nonces, (int)(2 * n));
    for (size_t j = 0; j < 2 * n; j++) {
        if (nonces_in) nonces[j] = nonces_in[j];
        else           ba_rand(&nonces[j], urnd);
    }

    /* R1 = Π g^{k_j1}, R2 = Π g^{k_j2}, b, R = R1 · R2^b */
    BitArray R1 = BA_INIT, R2 = BA_INIT, b = BA_INIT, R2b = BA_INIT;
    R1.b[KEYBYTES-1] = 1; R2.b[KEYBYTES-1] = 1;
    for (size_t j = 0; j < n; j++) {
        BitArray R_j = BA_INIT;
        gf_pow_ba(&R_j, &GF_GEN_BA, &nonces[2 * j]);
        gf_mul_ba(&R1, &R1, &R_j);
        gf_pow_ba(&R_j, &GF_GEN_BA, &nonces[2 * j + 1]);
        gf_mul_ba(&R2, &R2, &R_j);
    }
    hpkst_nonce_coeff(&b, C_agg_out, &R1, &R2, msg);
    gf_pow_ba(&R2b, &R2, &b);
    gf_mul_ba(R_out, &R1, &R2b);

    /* e = HFSCX-256-DS(0x30, R || msg) (TODO #348; v1(R, msg, n/4) until v11.x) */
    BitArray e = BA_INIT;
    hpks_nl_challenge(&e, R_out, msg);

    /* s = Σ (k_j − a_j·μ_j·e) mod ord */
    /* Use 512-bit intermediate to avoid overflow: keep mod ord per step */
    uint64_t s_acc[KEYBYTES/8] = {0};  /* simple big-int accumulator */
    /* For simplicity use BitArray arithmetic mod ord (already defined): */
    memset(s_out->b, 0, KEYBYTES);
    for (size_t j = 0; j < n; j++) {
        /* mu_j as BitArray */
        BitArray mu_ba = BA_INIT;
        memcpy(mu_ba.b, mu[j], KEYBYTES);
        /* a_j * mu_j mod ord (integer multiply mod 2^n-1) */
        /* Use gf_mul for GF multiply? No — this is integer multiply mod ord. */
        /* Compute via Python-style: (a_j.uint * mu_j.uint * e.uint) mod ord */
        /* We need big-integer multiply mod ord.  Use a helper. */
        /* Strategy: compute via ba_mod_mul helper below. */
        /* s_j = (k_j - a_j*mu_j*e) mod ord */
        /* Since all values fit in KEYBYTES bytes and ord = 2^n-1, we implement
         * the modular multiply as:  a * b mod (2^n-1)  via the identity
         * a * b mod (2^n-1) = ((a*b) >> n) + (a*b & (2^n-1))  iterated. */
        /* For correctness we use __int128 for n=32; for n=256 we need a
         * proper big-int.  Use OpenSSL BN or manual implementation.
         * Since herradura.h has no OpenSSL dep, implement a simple 256-bit
         * multiply-mod-ord using the schoolbook method. */

        /* ---- ba_mod_mul: multiply two KEYBITS-wide values mod 2^KEYBITS-1 ---- */
        /* result = (a * b) mod (2^n - 1) */
        /* We compute via repeated doubling and reduction. */
        /* a_j * mu_ba mod ord */
        BitArray am = BA_INIT;
        _ba_mod_mul_ord(&am, &secrets[j], &mu_ba);
        /* am * e mod ord */
        BitArray ame = BA_INIT;
        _ba_mod_mul_ord(&ame, &am, &e);
        /* s_j = (k_j1 + b*k_j2 - ame) mod ord (TODO #466) */
        BitArray bk = BA_INIT, kk = BA_INIT, s_j = BA_INIT;
        _ba_mod_mul_ord(&bk, &b, &nonces[2 * j + 1]);
        _ba_mod_add_ord(&kk, &nonces[2 * j], &bk);
        _ba_mod_sub_ord(&s_j, &kk, &ame);
        /* s_out += s_j mod ord */
        BitArray tmp = BA_INIT;
        _ba_mod_add_ord(&tmp, s_out, &s_j);
        *s_out = tmp;
    }

    free(nonces);
    free(mu);
    free(L_bytes);
}

/* Verify a threshold HPKS-NL signature — identical to single-party verify. */
static int hpkst_verify(const BitArray *C_agg, const BitArray *R,
                         const BitArray *s, const BitArray *msg)
{
    BitArray e = BA_INIT, gs = BA_INIT, Ce = BA_INIT, lhs = BA_INIT;
    hpks_nl_challenge(&e, R, msg);
    gf_pow_ba(&gs, &GF_GEN_BA, s);
    gf_pow_ba(&Ce, C_agg, &e);
    gf_mul_ba(&lhs, &gs, &Ce);
    return ba_equal(&lhs, R);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * 97 — HPKS-WOTS-F / HPKS-XMSS-F — Hash-based signatures (TODO #97/#102)
 *
 * Hash chain step: h(x) = nl_fscx_revolve_v1(ROL(x, n/8), x, 3n/4)  (TODO #347)
 * Winternitz w=16: ℓ_msg=64 nibbles, ℓ_cs=3, ℓ=67 total chains.
 * XMSS: 2^H Merkle leaves; leaf = haccum_leaf(pk_0 || … || pk_{ℓ-1}).
 * ─────────────────────────────────────────────────────────────────────────── */

#define WOTS_W     16
#define WOTS_LOG2W  4
/* TODO #295: WOTS_LOG2W used to be declared and read by nothing -- the four
   places its value appears were written as the literals `4` and `0xF`, and the
   comment on this line spelled out the derivation instead of performing it.
   Java's Wots.java already wrote `L1 = N / LOG2W`; C and Go did not, so the
   constant named the Winternitz digit width without governing it, in a
   parameter that sets the signature's wire size. */
#define WOTS_L1    (KEYBITS / WOTS_LOG2W)   /* 64 */
#define WOTS_L2     3   /* checksum digits in base-16 */
#define WOTS_L     67   /* total chain count */

/* Single hash-chain step: h(x) = nl_fscx_revolve_v1(ROL(x, n/8), x, 3n/4). */
static inline void _wots_h_ba(BitArray *out, const BitArray *x)
{
    BitArray rotx = BA_INIT;
    ba_rol_k(&rotx, x, KEYBITS / 8);
    nl_fscx_revolve_v1_ba(out, &rotx, x, V1_MODE_STEPS);
}

/* Apply _wots_h_ba `steps` times in-place. */
static inline void _wots_chain_ba(BitArray *x, int steps)
{
    BitArray tmp = BA_INIT;
    for (int i = 0; i < steps; i++) { _wots_h_ba(&tmp, x); *x = tmp; }
}

/* Derive WOTS SK chain seed from master_seed (32 bytes), leaf_idx, chain_idx. */
static inline void _wots_leaf_seed(BitArray *out,
                                   const uint8_t master_seed[KEYBYTES],
                                   uint32_t leaf_idx, uint16_t chain_idx)
{
    uint8_t buf[KEYBYTES + 6], h[KEYBYTES];
    memcpy(buf, master_seed, KEYBYTES);
    buf[KEYBYTES+0] = (leaf_idx >> 24) & 0xFF;
    buf[KEYBYTES+1] = (leaf_idx >> 16) & 0xFF;
    buf[KEYBYTES+2] = (leaf_idx >>  8) & 0xFF;
    buf[KEYBYTES+3] =  leaf_idx        & 0xFF;
    buf[KEYBYTES+4] = (chain_idx >> 8) & 0xFF;
    buf[KEYBYTES+5] =  chain_idx       & 0xFF;
    hfscx_256(buf, sizeof buf, NULL, h);
    memcpy(out->b, h, KEYBYTES);
}

/* WOTS-F keygen: fills sk[WOTS_L] and pk[WOTS_L]. */
static inline void hpks_wots_keygen(BitArray sk[WOTS_L], BitArray pk[WOTS_L],
                                    const uint8_t master_seed[KEYBYTES],
                                    uint32_t leaf_idx)
{
    for (int i = 0; i < WOTS_L; i++) {
        _wots_leaf_seed(&sk[i], master_seed, leaf_idx, (uint16_t)i);
        pk[i] = sk[i];
        _wots_chain_ba(&pk[i], WOTS_W - 1);
    }
}

/* Encode 32-byte msg_hash as WOTS_L base-16 digits with checksum. */
static inline void _wots_msg_to_digits(int digits[WOTS_L],
                                        const uint8_t msg_hash[KEYBYTES])
{
    for (int i = 0; i < WOTS_L1; i++)
        digits[i] = (msg_hash[i/2] >> (WOTS_LOG2W * (1 - (i%2)))) & (WOTS_W - 1);
    int cs = 0;
    for (int i = 0; i < WOTS_L1; i++) cs += (WOTS_W - 1 - digits[i]);
    for (int i = 0; i < WOTS_L2; i++)
        digits[WOTS_L1 + i] = (cs >> (WOTS_LOG2W * (WOTS_L2 - 1 - i))) & (WOTS_W - 1);
}

/* WOTS-F sign: sig[i] = h^(w-1-d_i)(sk[i]). */
static inline void hpks_wots_sign(BitArray sig[WOTS_L],
                                   const uint8_t msg[/* any */], size_t mlen,
                                   const uint8_t master_seed[KEYBYTES],
                                   uint32_t leaf_idx)
{
    uint8_t msg_hash[KEYBYTES];
    hfscx_256(msg, mlen, NULL, msg_hash);
    int digits[WOTS_L];
    _wots_msg_to_digits(digits, msg_hash);
    BitArray sk[WOTS_L], pk_unused[WOTS_L]; ba_init_array(sk, WOTS_L); ba_init_array(pk_unused, WOTS_L);
    hpks_wots_keygen(sk, pk_unused, master_seed, leaf_idx);
    for (int i = 0; i < WOTS_L; i++) {
        sig[i] = sk[i];
        _wots_chain_ba(&sig[i], WOTS_W - 1 - digits[i]);
    }
}

/* Recover WOTS pk from (msg, sig): pk_i = h^{d_i}(sig_i). */
static inline void hpks_wots_recover_pk(BitArray recovered[WOTS_L],
                                         const uint8_t msg[], size_t mlen,
                                         const BitArray sig[WOTS_L])
{
    uint8_t msg_hash[KEYBYTES];
    hfscx_256(msg, mlen, NULL, msg_hash);
    int digits[WOTS_L];
    _wots_msg_to_digits(digits, msg_hash);
    for (int i = 0; i < WOTS_L; i++) {
        recovered[i] = sig[i];
        _wots_chain_ba(&recovered[i], digits[i]);
    }
}

/* WOTS-F verify: 1 if h^{d_i}(sig_i) == pk_i for all i. */
static inline int hpks_wots_verify(const uint8_t msg[], size_t mlen,
                                    const BitArray sig[WOTS_L],
                                    const BitArray pk[WOTS_L])
{
    BitArray recovered[WOTS_L]; ba_init_array(recovered, WOTS_L);
    hpks_wots_recover_pk(recovered, msg, mlen, sig);
    for (int i = 0; i < WOTS_L; i++)
        if (!ba_equal(&recovered[i], &pk[i])) return 0;
    return 1;
}

/* Serialise WOTS pk to byte array (WOTS_L * KEYBYTES bytes). */
static inline void _wots_pk_bytes(uint8_t *out, const BitArray pk[WOTS_L])
{
    for (int i = 0; i < WOTS_L; i++)
        memcpy(out + i * KEYBYTES, pk[i].b, KEYBYTES);
}

/* HPKS-XMSS-F signature. auth_path is a flat malloc'd buffer: depth*KEYBYTES. */
typedef struct {
    uint32_t  leaf_idx;
    BitArray  wots_sig[WOTS_L];
    uint8_t  *auth_path;   /* depth * KEYBYTES contiguous sibling hashes */
    int       depth;
} HpksXmssSig;

/* XMSS-F keygen: builds 2^h leaf hashes from master_seed.
 * Outputs: root[KEYBYTES], flat_leaves (2^h * KEYBYTES, caller frees), num_leaves.
 * flat_leaves is used as the contiguous array required by haccum_prove/verify. */
static void hpks_xmss_keygen(uint8_t root[KEYBYTES],
                              uint8_t **flat_leaves_out, size_t *num_leaves_out,
                              const uint8_t master_seed[KEYBYTES], int h)
{
    size_t num = (size_t)1 << h;
    uint8_t (*flat)[KEYBYTES] = (uint8_t (*)[KEYBYTES])malloc(num * KEYBYTES);
    if (!flat) { fprintf(stderr, "hpks_xmss_keygen: oom\n"); exit(1); }
    for (size_t idx = 0; idx < num; idx++) {
        BitArray sk[WOTS_L], pk[WOTS_L]; ba_init_array(sk, WOTS_L); ba_init_array(pk, WOTS_L);
        hpks_wots_keygen(sk, pk, master_seed, (uint32_t)idx);
        uint8_t pk_bytes[WOTS_L * KEYBYTES];
        _wots_pk_bytes(pk_bytes, pk);
        haccum_leaf(pk_bytes, WOTS_L * KEYBYTES, flat[idx]);
    }
    haccum_root(flat, num, root);
    *flat_leaves_out = (uint8_t *)flat;
    *num_leaves_out  = num;
}

/* XMSS-F sign: fills sig. sig->auth_path is malloc'd inside (caller frees via
 * hpks_xmss_sig_free). flat_leaves is the array returned by hpks_xmss_keygen. */
static void hpks_xmss_sign(HpksXmssSig *sig,
                             const uint8_t msg[], size_t mlen,
                             const uint8_t master_seed[KEYBYTES],
                             const uint8_t *flat_leaves, size_t num_leaves,
                             uint32_t leaf_idx)
{
    sig->leaf_idx  = leaf_idx;
    ba_init_array(sig->wots_sig, WOTS_L);
    hpks_wots_sign(sig->wots_sig, msg, mlen, master_seed, leaf_idx);
    int depth;
    sig->auth_path = haccum_prove((const uint8_t (*)[KEYBYTES])flat_leaves,
                                   num_leaves, (size_t)leaf_idx, &depth);
    sig->depth     = depth;
}

/* Free auth_path inside an HpksXmssSig. */
static inline void hpks_xmss_sig_free(HpksXmssSig *sig)
{
    free(sig->auth_path);
    sig->auth_path = NULL;
}

/* XMSS-F verify: 1 if valid. */
static int hpks_xmss_verify(const uint8_t msg[], size_t mlen,
                              const HpksXmssSig *sig,
                              const uint8_t root[KEYBYTES])
{
    BitArray recovered[WOTS_L]; ba_init_array(recovered, WOTS_L);
    hpks_wots_recover_pk(recovered, msg, mlen, sig->wots_sig);
    uint8_t pk_bytes[WOTS_L * KEYBYTES];
    _wots_pk_bytes(pk_bytes, recovered);
    uint8_t leaf_hash[KEYBYTES];
    haccum_leaf(pk_bytes, WOTS_L * KEYBYTES, leaf_hash);
    return haccum_verify(root, leaf_hash, sig->auth_path, sig->depth,
                         (size_t)sig->leaf_idx);
}

/* ===========================================================================
 * HCRED — Hybrid Ring-LWR + Stern-F credential   (TODO #128 Batch 4b)
 * SecurityProofs-7.md §11.10.8–§11.10.10
 *
 * Single unified ZKBoo-(2,3) MPCitH circuit over Z_q proving for ONE witness
 * s ∈ {-1,0,1}^n: ternary constraint, code-syndrome, and LWR rounding.
 *
 * Byte-compatible with the Python/Go suite: 3B/coeff serialisation, identical
 * HFSCX-256 domain strings, counter-mode tape, Fiat-Shamir trit derivation.
 * Fixed n = HCRED_N = 256.  This was `#define HCRED_N RNL_N` until TODO #223
 * moved the HKEX-RNL ring to 1024; HCRED's remaining constants (HCRED_ROW_BITS,
 * HCRED_EPS_BITS, and the sizes derived from them) are tuned for n = 256, and
 * HCRED's own parameter security is tracked separately from HKEX-RNL's, so it is
 * pinned here rather than following the ring.
 * =========================================================================== */

#define HCRED_N          256   /* pinned; do NOT re-tie to RNL_N (TODO #223) */
/* The alternate NTT twiddle table (RNL_ALT_N, declared far above because it sits
   with the other ring helpers) exists precisely to serve HCRED's dimension. */
typedef char hcred_n_matches_rnl_alt_n[(HCRED_N == RNL_ALT_N) ? 1 : -1];
#define HCRED_ROWS       (HCRED_N / 2)
#define HCRED_ROW_BITS   9
#define HCRED_NB         (HCRED_ROWS * HCRED_ROW_BITS)
#define HCRED_EPS_BITS   5
#define HCRED_EPS_OFF    16
#define HCRED_ND         (HCRED_N * HCRED_EPS_BITS)
#define HCRED_W_MAX      91
#define HCRED_DEMO_ROUNDS 4
/* Bytes in the 3-party serialised outputs for one proof round */
#define HCRED_ROUND_OUTS_SER 28809

/* HCRED at runtime n (TODO #383 stage 3).  HCRED_N is the default and the
 * LARGEST width: every array below is sized for it, and the constants above
 * are its values.  A narrower credential runs the same circuit at n = 32, 64
 * or 128, its width read from its operands (seed_H's nbits, the proof's n),
 * with Python's _hcred_params rules:
 *   rows = n/2;  row_bits = bit length of n (an integer row sum lies in [0, n]);
 *   w_max = n/4 + floor(sqrt(3n)) -- Python's int(n/4 + 4*sqrt(3n/16)), exact
 *   here because 3n is never a perfect square at a power of two.
 * HCRED-KKW stays at HCRED_N in C (not wired to any CLI). */
static int hcred_n_ok(int n) { return n == 32 || n == 64 || n == 128 || n == 256; }
static int hcred_row_bits(int n) { int b = 0; while ((1 << b) <= n) b++; return b; }
static int hcred_w_max(int n)
{
    int r = 0;
    while ((r + 1) * (r + 1) <= 3 * n) r++;
    return n / 4 + r;
}
static int hcred_nb(int n) { return (n / 2) * hcred_row_bits(n); }
static int hcred_nd(int n) { return n * HCRED_EPS_BITS; }
static size_t hcred_round_outs_ser(int n)
{
    return (size_t)9 * (size_t)(2 * n + hcred_nb(n) + hcred_nd(n) + 1 + n);
}
typedef char hcred_row_bits_at_n[(HCRED_ROW_BITS == 9 && HCRED_W_MAX == 91 &&
                                  HCRED_ROUND_OUTS_SER == 9 * (2 * HCRED_N + HCRED_NB
                                                               + HCRED_ND + 1 + HCRED_N))
                                 ? 1 : -1];

typedef struct {
    int32_t ter[3][HCRED_N];
    int32_t bit[3][HCRED_NB];
    int32_t del_sh[3][HCRED_ND];
    int32_t wsh[3];
    int32_t s_out[3][HCRED_ROWS];
    int32_t y_out[3][HCRED_ROWS];
    int32_t rnd[3][HCRED_N];
} HcredOuts;

typedef struct {
    uint8_t   coms[3][KEYBYTES];
    uint8_t   seed_c[KEYBYTES];
    uint8_t   seed_c1[KEYBYTES];
    int32_t   a1[HCRED_N];
    int32_t   b1[HCRED_N];
    int32_t   g1[HCRED_NB];
    int32_t   h1[HCRED_ND];
    int32_t   aux_s[HCRED_N];
    int32_t   aux_b[HCRED_NB];
    int32_t   aux_d[HCRED_ND];
    int       has_aux;
    HcredOuts outs;
} HcredRound;

typedef struct {
    int        n;        /* the credential's width (TODO #383 stage 3) */
    int        W;
    int        rounds;
    HcredRound *rd;
} HcredProof;

/* Serialize n int32_t coefficients as 3 bytes each (big-endian, mod RNL_Q). */
static void hcred_ser(uint8_t *dst, const int32_t *vec, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        uint32_t v = (uint32_t)(((vec[i] % (int32_t)RNL_Q) + (int32_t)RNL_Q) % (int32_t)RNL_Q);
        dst[3*i]   = (uint8_t)(v >> 16);
        dst[3*i+1] = (uint8_t)(v >> 8);
        dst[3*i+2] = (uint8_t)(v);
    }
}

/* Counter-mode HFSCX-256 tape producing uniform draws in Z_{RNL_Q} (17-bit
   windows, rejection-sampled).  Mirrors Python _HcredTape / Go hcredTape. */
typedef struct {
    uint8_t  seed[KEYBYTES];
    uint32_t ctr;
    uint8_t  buf[KEYBYTES];
    int      pos;
} HcredTape;

static void hcred_tape_init(HcredTape *t, const uint8_t seed[KEYBYTES])
{
    memcpy(t->seed, seed, KEYBYTES);
    t->ctr = 0;
    t->pos = KEYBYTES; /* force refill on first draw */
}

static int32_t hcred_tape_draw(HcredTape *t)
{
    uint8_t msg[10 + KEYBYTES + 4];
    for (;;) {
        uint32_t v;
        if (t->pos + 3 > KEYBYTES) {
            memcpy(msg, "HCRED-tape", 10);
            memcpy(msg + 10, t->seed, KEYBYTES);
            msg[10+KEYBYTES]   = (uint8_t)(t->ctr >> 24);
            msg[10+KEYBYTES+1] = (uint8_t)(t->ctr >> 16);
            msg[10+KEYBYTES+2] = (uint8_t)(t->ctr >> 8);
            msg[10+KEYBYTES+3] = (uint8_t)(t->ctr);
            hfscx_256(msg, sizeof msg, NULL, t->buf);
            t->ctr++;
            t->pos = 0;
        }
        v = ((uint32_t)t->buf[t->pos] << 16 |
             (uint32_t)t->buf[t->pos+1] << 8 |
             (uint32_t)t->buf[t->pos+2]) & 0x1FFFFu;
        t->pos += 3;
        if (v < (uint32_t)RNL_Q)
            return (int32_t)v;
    }
}

static void hcred_tape_draws(HcredTape *t, int32_t *out, int k)
{
    int i;
    for (i = 0; i < k; i++)
        out[i] = hcred_tape_draw(t);
}

/* Statement hash: H(HCRED-stmt || n_4B || ser(m) || ser(c) || seed_H || y_BE || msg).
   y_BE: syndrome bytes in big-endian order (reversed vs C's LSB-first layout). */
/* The width is seed_H's (TODO #383 stage 3): n = seed_H->nbits, n/8 seed bytes,
   (n/2)/8 syndrome bytes. */
static void hcred_stmt_hash(uint8_t out[KEYBYTES],
                             const int32_t m_poly[HCRED_N],
                             const int32_t c_poly[HCRED_N],
                             const BitArray *seed_H,
                             const uint8_t syndr[SDF_SYNBYTES],
                             const uint8_t *msg, size_t msg_len)
{
    const int n = seed_H->nbits, seedb = ba_nbytes(seed_H), synb = n / 16;
    size_t sz = 10 + 4 + 3*(size_t)n + 3*(size_t)n + (size_t)seedb + (size_t)synb + msg_len;
    uint8_t *buf = (uint8_t *)malloc(sz);
    size_t off = 0;
    int k;
    if (!buf) { fprintf(stderr, "hcred_stmt_hash: OOM\n"); exit(1); }
    memcpy(buf + off, "HCRED-stmt", 10); off += 10;
    buf[off++] = (uint8_t)(n >> 24); buf[off++] = (uint8_t)(n >> 16);
    buf[off++] = (uint8_t)(n >> 8);  buf[off++] = (uint8_t)n;          /* n BE */
    hcred_ser(buf + off, m_poly, n); off += 3*(size_t)n;
    hcred_ser(buf + off, c_poly, n); off += 3*(size_t)n;
    memcpy(buf + off, seed_H->b, (size_t)seedb); off += (size_t)seedb;
    /* Python/Go serialise y as a big-endian integer: byte k = syndr[synb-1-k] */
    for (k = 0; k < synb; k++)
        buf[off++] = syndr[synb - 1 - k];
    if (msg && msg_len)
        memcpy(buf + off, msg, msg_len);
    hfscx_256(buf, sz, NULL, out);
    free(buf);
}

/* φ_A: positive-support bitmap of s — bit i set iff s_poly[i] == 1. */
static void hcred_phi(BitArray *e_out, const int32_t s_poly[HCRED_N], int n)
{
    int i, nb;
    ba_zero_w(e_out, n);
    nb = ba_nbytes(e_out);
    for (i = 0; i < n; i++)
        if (s_poly[i] == 1)
            e_out->b[nb-1-i/8] |= (uint8_t)(1u << (i%8));
}

/* User key generation: s ← CBD(1), C = round(m·s), e = φ(s).
 *
 * SCREENS THE WEIGHT, because the VERIFIER does and no prover did (TODO #335).
 * hcred_verify rejects unless 1 <= W <= HCRED_W_MAX, where W = popcount(φ(s))
 * and HCRED_W_MAX is a one-sided 4σ bound on Binomial(HCRED_N, 1/4) — so an
 * unscreened key whose weight landed in that tail produced an HONEST proof that
 * its own verifier refused, with no error anywhere: numbered test [44] printed
 * `verify=0/1  [FAIL]`.  The bound is a MODEL and the model is right (measured
 * mean/sd 64.54/7.01 at n=256 against the predicted 64.00/6.93), so the rate is
 * exact arithmetic and not a sample: 6.5e-5 here, and 2.6e-4 at the n=32 demo
 * width the other ports also run.  All four ports enforced the same window and
 * none screened for it, which is why no cross-port check could see it.
 *
 * Screening at KEYGEN rather than failing at prove time follows
 * qcmdpc_keygen's weak-key screen: a credential key that cannot present is
 * useless, so the right place to refuse it is where it is made, and the rate
 * becomes ZERO rather than smaller.  It costs one extra draw in about 15 000
 * here and removes at most 6.5e-5 of the key space. */
static void hcred_user_keygen(int32_t s_out[HCRED_N], int32_t c_out[HCRED_N],
                               BitArray *e_out, const int32_t m_poly[HCRED_N],
                               FILE *urnd, int n)
{
    int w;
    if (!hcred_n_ok(n)) { fprintf(stderr, "hcred_user_keygen: unsupported n=%d\n", n); exit(1); }
    for (;;) {
        rnl_keygen_dim(s_out, c_out, m_poly, urnd, n);
        hcred_phi(e_out, s_out, n);
        w = ba_popcount(e_out);
        if (w >= 1 && w <= hcred_w_max(n)) return;
    }
}

/* Code syndrome y = H·e^T mod 2, packed into syndr[SDF_SYNBYTES]. */
static void hcred_syndrome(uint8_t syndr[SDF_SYNBYTES],
                            const BitArray *seed_H, const BitArray *e)
{
    BitArray H[SDF_N_ROWS]; ba_init_array(H, SDF_N_ROWS);
    stern_build_H(H, seed_H);
    stern_syndrome_H(syndr, H, e);
}

/* Compute (W, beta, delta) from the secret witness s.
   Returns 0 on success, -1 if syndrome check fails, -2 if LWR range check fails. */
static int _hcred_witness(int *W_out, int32_t beta[HCRED_NB], int32_t delta[HCRED_ND],
                           const int32_t s_poly[HCRED_N],
                           const int32_t m_poly[HCRED_N], const int32_t c_poly[HCRED_N],
                           const BitArray H[SDF_N_ROWS], const uint8_t syndr[SDF_SYNBYTES])
{
    BitArray e_ba = BA_INIT;
    int32_t ms[RNL_N], lift_c[RNL_N];
    const int32_t q = RNL_Q, hq = (int32_t)(RNL_Q / 2);
    const int n = H[0].nbits, rows = n / 2, rb = hcred_row_bits(n);
    int i, r, t, W = 0;

    int syndrome_ok = 1, range_ok = 1;

    hcred_phi(&e_ba, s_poly, n);
    for (i = 0; i < n; i++)
        if (s_poly[i] == 1) W++;
    *W_out = W;

    rnl_poly_mul_dim(ms, m_poly, s_poly, n);
    rnl_lift_dim(lift_c, c_poly, RNL_P, RNL_Q, n);

    /* CT-02 (TODO #129 Batch 5): both loops below always run to completion
     * instead of returning as soon as a row/coefficient fails -- a failure
     * accumulates into a flag checked once after the loop. The prior
     * early-return made the iteration count depend on the (secret) witness
     * s_poly/e_ba, the same shape as the already-fixed SA-08 finding
     * (SecurityProofs-7.md SS11.11 records it as a low-severity finding since
     * this function only ever runs on the prover's own internally-consistent
     * witness, never on externally-timeable input, but fixing it is cheap). */
    for (r = 0; r < rows; r++) {
        int sr = 0, kb, syndr_bit;
        for (kb = 0; kb < n / 8; kb++)
            sr += __builtin_popcount(H[r].b[kb] & e_ba.b[kb]);
        syndr_bit = (syndr[r/8] >> (r%8)) & 1;
        syndrome_ok &= ((sr & 1) == syndr_bit);
        for (t = 0; t < rb; t++)
            beta[r * rb + t] = (sr >> t) & 1;
    }
    if (!syndrome_ok) return -1;

    for (i = 0; i < n; i++) {
        int32_t d = (int32_t)((((int64_t)ms[i] - lift_c[i]) % q + q) % q);
        int32_t v;
        if (d > hq) d -= q;
        v = d + HCRED_EPS_OFF;
        range_ok &= (v >= 0 && v < (1 << HCRED_EPS_BITS));
        /* Clamp so the bit-decomposition below never shifts/indexes an
         * out-of-range v; delta[] is discarded by the caller when
         * range_ok is false, so the clamped bits are never used. */
        if (v < 0) v = 0;
        if (v >= (1 << HCRED_EPS_BITS)) v = (1 << HCRED_EPS_BITS) - 1;
        for (t = 0; t < HCRED_EPS_BITS; t++)
            delta[i * HCRED_EPS_BITS + t] = (v >> t) & 1;
    }
    if (!range_ok) return -2;
    return 0;
}

/* Serialize one round's outputs (3 parties) into buf (must be
   hcred_round_outs_ser(n) bytes). */
static void _hcred_outs_ser(uint8_t *buf, const HcredOuts *outs, int n)
{
    const int nb = hcred_nb(n), nd = hcred_nd(n), rows = n / 2;
    size_t off = 0;
    int j;
    for (j = 0; j < 3; j++) {
        hcred_ser(buf+off, outs->ter[j],   n);    off += 3*(size_t)n;
        hcred_ser(buf+off, outs->bit[j],   nb);   off += 3*(size_t)nb;
        hcred_ser(buf+off, outs->del_sh[j],nd);   off += 3*(size_t)nd;
        hcred_ser(buf+off, &outs->wsh[j],  1);    off += 3;
        hcred_ser(buf+off, outs->s_out[j], rows); off += 3*(size_t)rows;
        hcred_ser(buf+off, outs->y_out[j], rows); off += 3*(size_t)rows;
        hcred_ser(buf+off, outs->rnd[j],   n);    off += 3*(size_t)n;
    }
}

/* Compute one party's linear output shares.
   All array args are n-element; outs fields written at party index j. */
static void _hcred_party_out(HcredOuts *outs, int j,
                              const int32_t a_j[HCRED_N],
                              const int32_t b_j[HCRED_N],
                              const int32_t g_j[HCRED_NB],
                              const int32_t h_j[HCRED_ND],
                              const int32_t shS_j[HCRED_N],
                              const int32_t shB_j[HCRED_NB],
                              const int32_t shD_j[HCRED_ND],
                              const int32_t m_poly[HCRED_N],
                              const BitArray H[SDF_N_ROWS])
{
    const int64_t q = RNL_Q, inv2 = (RNL_Q + 1) / 2;
    const int n = H[0].nbits, nbyt = n / 8, rows = n / 2, rb = hcred_row_bits(n);
    const int nb = hcred_nb(n), nd = hcred_nd(n);
    int32_t eJ[HCRED_N], ms_j[RNL_N];
    int32_t wsh = 0;
    int i, r, t;

    for (i = 0; i < n; i++) {
        int64_t sum = (int64_t)a_j[i] + shS_j[i];
        eJ[i] = (int32_t)((sum % q * inv2) % q);
    }
    for (i = 0; i < n; i++)
        outs->ter[j][i] = (int32_t)(((int64_t)b_j[i] - shS_j[i] + q) % q);
    for (i = 0; i < nb; i++)
        outs->bit[j][i] = (int32_t)(((int64_t)g_j[i] - shB_j[i] + q) % q);
    for (i = 0; i < nd; i++)
        outs->del_sh[j][i] = (int32_t)(((int64_t)h_j[i] - shD_j[i] + q) % q);
    for (i = 0; i < n; i++)
        wsh = (int32_t)(((int64_t)wsh + eJ[i]) % q);
    outs->wsh[j] = wsh;
    for (r = 0; r < rows; r++) {
        int32_t acc = 0, dec = 0;
        for (i = 0; i < n; i++)
            if ((H[r].b[nbyt-1-i/8] >> (i%8)) & 1u)
                acc = (int32_t)(((int64_t)acc + eJ[i]) % q);
        for (t = 0; t < rb; t++)
            dec = (int32_t)((dec + (int64_t)(1<<t) * shB_j[r*rb+t]) % q);
        outs->s_out[j][r] = (int32_t)(((int64_t)acc - dec + q) % q);
        outs->y_out[j][r] = (int32_t)(shB_j[r*rb] % q);
    }
    rnl_poly_mul_dim(ms_j, m_poly, shS_j, n);
    for (i = 0; i < n; i++) {
        int32_t dec = 0;
        for (t = 0; t < HCRED_EPS_BITS; t++)
            dec = (int32_t)((dec + (int64_t)(1<<t) * shD_j[i*HCRED_EPS_BITS+t]) % q);
        outs->rnd[j][i] = (int32_t)(((int64_t)ms_j[i] - dec + q) % q);
    }
}

/* Compute commitment for party j in round ri (stmt-bound), at width n. */
static void _hcred_commit(uint8_t out[KEYBYTES], int n, int j, int ri,
                           const uint8_t stmt[KEYBYTES],
                           const uint8_t seed[KEYBYTES],
                           const int32_t aux_s[HCRED_N],
                           const int32_t aux_b[HCRED_NB],
                           const int32_t aux_d[HCRED_ND],
                           const int32_t a_j[HCRED_N],
                           const int32_t b_j[HCRED_N],
                           const int32_t g_j[HCRED_NB],
                           const int32_t h_j[HCRED_ND],
                           const HcredOuts *outs)
{
    const int nb = hcred_nb(n), nd = hcred_nd(n), rows = n / 2;
    size_t sz = 9 + KEYBYTES + 3 + KEYBYTES
                + (j == 2 ? 3*(size_t)(n + nb + nd) : 0)
                + 3*(size_t)(n + n + nb + nd)
                + 3*(size_t)(n + nb + nd)
                + 3*(size_t)(1 + rows + rows + n);
    uint8_t *buf = (uint8_t *)malloc(sz);
    size_t off = 0;
    if (!buf) { fprintf(stderr, "_hcred_commit: OOM\n"); exit(1); }
    memcpy(buf+off, "HCRED-com", 9); off += 9;
    memcpy(buf+off, stmt, KEYBYTES);  off += KEYBYTES;
    buf[off++] = (uint8_t)j;
    buf[off++] = (uint8_t)(ri >> 8);
    buf[off++] = (uint8_t)(ri);
    memcpy(buf+off, seed, KEYBYTES);  off += KEYBYTES;
    if (j == 2) {
        hcred_ser(buf+off, aux_s, n);  off += 3*(size_t)n;
        hcred_ser(buf+off, aux_b, nb); off += 3*(size_t)nb;
        hcred_ser(buf+off, aux_d, nd); off += 3*(size_t)nd;
    }
    hcred_ser(buf+off, a_j, n);        off += 3*(size_t)n;
    hcred_ser(buf+off, b_j, n);        off += 3*(size_t)n;
    hcred_ser(buf+off, g_j, nb);       off += 3*(size_t)nb;
    hcred_ser(buf+off, h_j, nd);       off += 3*(size_t)nd;
    hcred_ser(buf+off, outs->ter[j],    n);    off += 3*(size_t)n;
    hcred_ser(buf+off, outs->bit[j],    nb);   off += 3*(size_t)nb;
    hcred_ser(buf+off, outs->del_sh[j], nd);   off += 3*(size_t)nd;
    hcred_ser(buf+off, &outs->wsh[j],   1);    off += 3;
    hcred_ser(buf+off, outs->s_out[j],  rows); off += 3*(size_t)rows;
    hcred_ser(buf+off, outs->y_out[j],  rows); off += 3*(size_t)rows;
    hcred_ser(buf+off, outs->rnd[j],    n);    off += 3*(size_t)n;
    hfscx_256(buf, off, NULL, out);
    free(buf);
}

/* Derive challenge trits from FS hash. */
static void _hcred_challenges(int *chals, int rounds,
                               const uint8_t stmt[KEYBYTES],
                               const uint8_t *coms_ser, size_t coms_len,
                               const uint8_t *outs_ser,  size_t outs_len)
{
    size_t seed_len = 8 + KEYBYTES + coms_len + outs_len;
    uint8_t *seed_buf = (uint8_t *)malloc(seed_len);
    uint8_t seed[KEYBYTES];
    uint8_t trit_msg[10 + KEYBYTES + 4], blk[KEYBYTES];
    uint32_t ctr = 0;
    int n_out = 0, kb;

    if (!seed_buf) { fprintf(stderr, "_hcred_challenges: OOM\n"); exit(1); }
    memcpy(seed_buf,                          "HCRED-ch",  8);
    memcpy(seed_buf + 8,                       stmt,        KEYBYTES);
    memcpy(seed_buf + 8 + KEYBYTES,            coms_ser,    coms_len);
    memcpy(seed_buf + 8 + KEYBYTES + coms_len, outs_ser,    outs_len);
    hfscx_256(seed_buf, seed_len, NULL, seed);
    free(seed_buf);

    memcpy(trit_msg, "HCRED-trit", 10);
    memcpy(trit_msg + 10, seed, KEYBYTES);
    while (n_out < rounds) {
        trit_msg[10+KEYBYTES]   = (uint8_t)(ctr >> 24);
        trit_msg[10+KEYBYTES+1] = (uint8_t)(ctr >> 16);
        trit_msg[10+KEYBYTES+2] = (uint8_t)(ctr >> 8);
        trit_msg[10+KEYBYTES+3] = (uint8_t)(ctr);
        hfscx_256(trit_msg, sizeof trit_msg, NULL, blk);
        ctr++;
        for (kb = 0; kb < KEYBYTES && n_out < rounds; kb++)
            if (blk[kb] < 252)
                chals[n_out++] = blk[kb] % 3;
    }
}

/* Per-round exec scratch (all 3 parties' share data, a/b/g/h masks). */
typedef struct {
    uint8_t  seeds[3][KEYBYTES];
    int32_t  shS2[HCRED_N];
    int32_t  shB2[HCRED_NB];
    int32_t  shD2[HCRED_ND];
    int32_t  a[3][HCRED_N];
    int32_t  b_arr[3][HCRED_N];
    int32_t  g[3][HCRED_NB];
    int32_t  h_arr[3][HCRED_ND];
} _HcredExec;

/* TODO #261: the KKW preprocessing-model transcript variant is ported
   below as hcred_prove_kkw/hcred_verify_kkw (search "HCRED-KKW", right
   after hcred_proof_free), alongside this ZKBoo-(2,3) path -- both prove
   the same statement/circuit.  Go, Java and Python all have it too now --
   asymmetry #1 (TODO #261) is closed in all four languages. */

/* Prove credential presentation (ZKBoo-(2,3) MPCitH, rounds repetitions).
   Returns 0 on success, negative on error. */
static int hcred_prove(HcredProof *proof,
                       const int32_t s_poly[HCRED_N],
                       const int32_t m_poly[HCRED_N],
                       const int32_t c_poly[HCRED_N],
                       const BitArray *seed_H,
                       const uint8_t syndr[SDF_SYNBYTES],
                       int rounds,
                       const uint8_t *msg, size_t msg_len,
                       FILE *urnd)
{
    int32_t *beta, *delta;
    int W, ri, j, i;
    uint8_t stmt[KEYBYTES];
    BitArray H[SDF_N_ROWS]; ba_init_array(H, SDF_N_ROWS);
    _HcredExec *execs;
    uint8_t *coms_ser, *outs_ser;
    int32_t *shS_all, *shB_all, *shD_all;
    int32_t *R1_all, *R2_all, *R3_all, *R4_all;
    int *chals;
    size_t coms_total, outs_total;
    const int64_t q = RNL_Q;
    const int n = seed_H->nbits, rows = n / 2, rb = hcred_row_bits(n);
    const int nb = hcred_nb(n), nd = hcred_nd(n);
    const size_t outs_per = hcred_round_outs_ser(n);
    (void)rows; (void)rb;

    if (!hcred_n_ok(n)) return -1;
    beta  = (int32_t *)malloc(nb * sizeof(int32_t));
    delta = (int32_t *)malloc(nd * sizeof(int32_t));
    if (!beta || !delta) { free(beta); free(delta); return -1; }

    stern_build_H(H, seed_H);
    if (_hcred_witness(&W, beta, delta, s_poly, m_poly, c_poly, H, syndr) != 0) {
        free(beta); free(delta); return -2;
    }
    hcred_stmt_hash(stmt, m_poly, c_poly, seed_H, syndr, msg, msg_len);

    proof->n = n;
    proof->W = W;
    proof->rounds = rounds;
    proof->rd = (HcredRound *)calloc((size_t)rounds, sizeof(HcredRound));

    coms_total = (size_t)rounds * 3 * KEYBYTES;
    outs_total = (size_t)rounds * outs_per;

    execs    = (_HcredExec *)malloc((size_t)rounds * sizeof(_HcredExec));
    coms_ser = (uint8_t *)malloc(coms_total);
    outs_ser = (uint8_t *)malloc(outs_total);
    shS_all  = (int32_t *)malloc(3 * n  * sizeof(int32_t));
    shB_all  = (int32_t *)malloc(3 * nb * sizeof(int32_t));
    shD_all  = (int32_t *)malloc(3 * nd * sizeof(int32_t));
    R1_all   = (int32_t *)malloc(3 * n  * sizeof(int32_t));
    R2_all   = (int32_t *)malloc(3 * n  * sizeof(int32_t));
    R3_all   = (int32_t *)malloc(3 * nb * sizeof(int32_t));
    R4_all   = (int32_t *)malloc(3 * nd * sizeof(int32_t));
    chals    = NULL;

    if (!proof->rd || !execs || !coms_ser || !outs_ser || !shS_all ||
        !shB_all || !shD_all || !R1_all || !R2_all || !R3_all || !R4_all)
        goto prove_fail;

    for (ri = 0; ri < rounds; ri++) {
        _HcredExec *ex = &execs[ri];
        HcredRound *rd = &proof->rd[ri];
        HcredTape tp[3];
        int k;

        for (j = 0; j < 3; j++) {
            if (fread(ex->seeds[j], 1, KEYBYTES, urnd) != KEYBYTES)
                goto prove_fail;
            hcred_tape_init(&tp[j], ex->seeds[j]);
        }
        /* Draw shS, shB, shD from tapes 0 and 1; derive party 2 from secrets */
        for (j = 0; j < 2; j++) {
            hcred_tape_draws(&tp[j], shS_all + j*n,  n);
            hcred_tape_draws(&tp[j], shB_all + j*nb, nb);
            hcred_tape_draws(&tp[j], shD_all + j*nd, nd);
        }
        for (i = 0; i < n; i++)
            shS_all[2*n+i] = (int32_t)((((int64_t)s_poly[i]
                - shS_all[i] - shS_all[n+i]) % q + q) % q);
        for (i = 0; i < nb; i++)
            shB_all[2*nb+i] = (int32_t)((((int64_t)beta[i]
                - shB_all[i] - shB_all[nb+i]) % q + q) % q);
        for (i = 0; i < nd; i++)
            shD_all[2*nd+i] = (int32_t)((((int64_t)delta[i]
                - shD_all[i] - shD_all[nd+i]) % q + q) % q);
        memcpy(ex->shS2, shS_all + 2*n,  n  * sizeof(int32_t));
        memcpy(ex->shB2, shB_all + 2*nb, nb * sizeof(int32_t));
        memcpy(ex->shD2, shD_all + 2*nd, nd * sizeof(int32_t));
        /* Draw R1..R4 from all 3 tapes */
        for (j = 0; j < 3; j++) {
            hcred_tape_draws(&tp[j], R1_all + j*n,  n);
            hcred_tape_draws(&tp[j], R2_all + j*n,  n);
            hcred_tape_draws(&tp[j], R3_all + j*nb, nb);
            hcred_tape_draws(&tp[j], R4_all + j*nd, nd);
        }
        /* Compute a[j] = shS[j]^2 + shS[k]*shS[j] + shS[j]*shS[k] + R1[j] - R1[k] mod q */
        for (j = 0; j < 3; j++) {
            int32_t *shSj = shS_all + j*n;
            k = (j + 1) % 3;
            int32_t *shSk = shS_all + k*n;
            int32_t *R1j  = R1_all  + j*n;
            int32_t *R1k  = R1_all  + k*n;
            for (i = 0; i < n; i++) {
                int64_t v = (int64_t)shSj[i]*shSj[i] + (int64_t)shSk[i]*shSj[i]
                          + (int64_t)shSj[i]*shSk[i] + R1j[i] - R1k[i];
                ex->a[j][i] = (int32_t)((v % q + q) % q);
            }
        }
        /* Compute b[j], g[j], h[j] */
        for (j = 0; j < 3; j++) {
            int32_t *shSj = shS_all + j*n;
            k = (j + 1) % 3;
            int32_t *shSk = shS_all + k*n;
            int32_t *shBj = shB_all + j*nb;
            int32_t *shBk = shB_all + k*nb;
            int32_t *shDj = shD_all + j*nd;
            int32_t *shDk = shD_all + k*nd;
            int32_t *R2j  = R2_all  + j*n;
            int32_t *R2k  = R2_all  + k*n;
            int32_t *R3j  = R3_all  + j*nb;
            int32_t *R3k  = R3_all  + k*nb;
            int32_t *R4j  = R4_all  + j*nd;
            int32_t *R4k  = R4_all  + k*nd;
            for (i = 0; i < n; i++) {
                int64_t v = (int64_t)ex->a[j][i]*shSj[i]
                          + (int64_t)ex->a[k][i]*shSj[i]
                          + (int64_t)ex->a[j][i]*shSk[i]
                          + R2j[i] - R2k[i];
                ex->b_arr[j][i] = (int32_t)((v % q + q) % q);
            }
            for (i = 0; i < nb; i++) {
                int64_t v = (int64_t)shBj[i]*shBj[i]
                          + (int64_t)shBk[i]*shBj[i]
                          + (int64_t)shBj[i]*shBk[i]
                          + R3j[i] - R3k[i];
                ex->g[j][i] = (int32_t)((v % q + q) % q);
            }
            for (i = 0; i < nd; i++) {
                int64_t v = (int64_t)shDj[i]*shDj[i]
                          + (int64_t)shDk[i]*shDj[i]
                          + (int64_t)shDj[i]*shDk[i]
                          + R4j[i] - R4k[i];
                ex->h_arr[j][i] = (int32_t)((v % q + q) % q);
            }
        }
        /* Compute outputs and commits */
        for (j = 0; j < 3; j++)
            _hcred_party_out(&rd->outs, j,
                ex->a[j], ex->b_arr[j], ex->g[j], ex->h_arr[j],
                shS_all + j*n, shB_all + j*nb, shD_all + j*nd,
                m_poly, H);
        for (j = 0; j < 3; j++) {
            _hcred_commit(rd->coms[j], n, j, ri, stmt, ex->seeds[j],
                          ex->shS2, ex->shB2, ex->shD2,
                          ex->a[j], ex->b_arr[j], ex->g[j], ex->h_arr[j], &rd->outs);
            memcpy(coms_ser + (size_t)ri*3*KEYBYTES + (size_t)j*KEYBYTES,
                   rd->coms[j], KEYBYTES);
        }
        _hcred_outs_ser(outs_ser + (size_t)ri * outs_per, &rd->outs, n);
    }

    chals = (int *)malloc((size_t)rounds * sizeof(int));
    if (!chals) goto prove_fail;
    _hcred_challenges(chals, rounds, stmt, coms_ser, coms_total, outs_ser, outs_total);

    for (ri = 0; ri < rounds; ri++) {
        _HcredExec *ex = &execs[ri];
        HcredRound *rd = &proof->rd[ri];
        int c   = chals[ri];
        int cp1 = (c + 1) % 3;
        memcpy(rd->seed_c,  ex->seeds[c],    KEYBYTES);
        memcpy(rd->seed_c1, ex->seeds[cp1],  KEYBYTES);
        memcpy(rd->a1, ex->a[cp1],     n  * sizeof(int32_t));
        memcpy(rd->b1, ex->b_arr[cp1], n  * sizeof(int32_t));
        memcpy(rd->g1, ex->g[cp1],     nb * sizeof(int32_t));
        memcpy(rd->h1, ex->h_arr[cp1], nd * sizeof(int32_t));
        rd->has_aux = (c == 2 || cp1 == 2) ? 1 : 0;
        if (rd->has_aux) {
            memcpy(rd->aux_s, ex->shS2, n  * sizeof(int32_t));
            memcpy(rd->aux_b, ex->shB2, nb * sizeof(int32_t));
            memcpy(rd->aux_d, ex->shD2, nd * sizeof(int32_t));
        }
    }

    free(beta); free(delta);
    free(execs); free(coms_ser); free(outs_ser); free(chals);
    free(shS_all); free(shB_all); free(shD_all);
    free(R1_all); free(R2_all); free(R3_all); free(R4_all);
    return 0;

prove_fail:
    free(beta); free(delta);
    free(proof->rd); proof->rd = NULL;
    free(execs); free(coms_ser); free(outs_ser); free(chals);
    free(shS_all); free(shB_all); free(shD_all);
    free(R1_all); free(R2_all); free(R3_all); free(R4_all);
    return -1;
}

/* Verify a credential-presentation proof.  Returns 1 if valid, 0 if not. */
static int hcred_verify(const int32_t m_poly[HCRED_N],
                         const int32_t c_poly[HCRED_N],
                         const BitArray *seed_H,
                         const uint8_t syndr[SDF_SYNBYTES],
                         const HcredProof *proof, int rounds,
                         const uint8_t *msg, size_t msg_len)
{
    uint8_t stmt[KEYBYTES];
    BitArray H[SDF_N_ROWS]; ba_init_array(H, SDF_N_ROWS);
    int32_t lift_c[RNL_N];
    uint8_t *coms_ser, *outs_ser;
    int *chals;
    /* per-round verification locals (heap-allocated once, reused) */
    int32_t *shSC, *shBC, *shDC, *shSC1, *shBC1, *shDC1;
    int32_t *R1C, *R2C, *R3C, *R4C, *R1C1, *R2C1, *R3C1, *R4C1;
    int32_t *aC, *bC, *gC, *hC, *eJ, *ms_j;
    size_t coms_total, outs_total;
    const int64_t q = RNL_Q, inv2 = (RNL_Q + 1) / 2;
    int result = 1, ri, j, i, r, t, pi;
    const int n = seed_H->nbits, rows = n / 2, rb = hcred_row_bits(n);
    const int nb = hcred_nb(n), nd = hcred_nd(n);
    const size_t outs_per = hcred_round_outs_ser(n);

    /* The proof's width must be the statement's (TODO #383 stage 3). */
    if (!hcred_n_ok(n) || proof->n != n)
        return 0;
    if (proof->W < 1 || proof->W > hcred_w_max(n) || proof->rounds != rounds)
        return 0;

    hcred_stmt_hash(stmt, m_poly, c_poly, seed_H, syndr, msg, msg_len);

    coms_total = (size_t)rounds * 3 * KEYBYTES;
    outs_total = (size_t)rounds * outs_per;
    coms_ser = (uint8_t *)malloc(coms_total);
    outs_ser = (uint8_t *)malloc(outs_total);
    if (!coms_ser || !outs_ser) { free(coms_ser); free(outs_ser); return 0; }

    for (ri = 0; ri < rounds; ri++) {
        const HcredRound *rd = &proof->rd[ri];
        for (j = 0; j < 3; j++)
            memcpy(coms_ser + (size_t)ri*3*KEYBYTES + (size_t)j*KEYBYTES, rd->coms[j], KEYBYTES);
        _hcred_outs_ser(outs_ser + (size_t)ri * outs_per, &rd->outs, n);
    }

    stern_build_H(H, seed_H);
    rnl_lift_dim(lift_c, c_poly, RNL_P, RNL_Q, n);

    chals = (int *)malloc((size_t)rounds * sizeof(int));
    if (!chals) { free(coms_ser); free(outs_ser); return 0; }
    _hcred_challenges(chals, rounds, stmt, coms_ser, coms_total, outs_ser, outs_total);

    shSC  = (int32_t *)malloc(n  * sizeof(int32_t));
    shBC  = (int32_t *)malloc(nb * sizeof(int32_t));
    shDC  = (int32_t *)malloc(nd * sizeof(int32_t));
    shSC1 = (int32_t *)malloc(n  * sizeof(int32_t));
    shBC1 = (int32_t *)malloc(nb * sizeof(int32_t));
    shDC1 = (int32_t *)malloc(nd * sizeof(int32_t));
    R1C   = (int32_t *)malloc(n  * sizeof(int32_t));
    R2C   = (int32_t *)malloc(n  * sizeof(int32_t));
    R3C   = (int32_t *)malloc(nb * sizeof(int32_t));
    R4C   = (int32_t *)malloc(nd * sizeof(int32_t));
    R1C1  = (int32_t *)malloc(n  * sizeof(int32_t));
    R2C1  = (int32_t *)malloc(n  * sizeof(int32_t));
    R3C1  = (int32_t *)malloc(nb * sizeof(int32_t));
    R4C1  = (int32_t *)malloc(nd * sizeof(int32_t));
    aC    = (int32_t *)malloc(n  * sizeof(int32_t));
    bC    = (int32_t *)malloc(n  * sizeof(int32_t));
    gC    = (int32_t *)malloc(nb * sizeof(int32_t));
    hC    = (int32_t *)malloc(nd * sizeof(int32_t));
    eJ    = (int32_t *)malloc(n  * sizeof(int32_t));
    ms_j  = (int32_t *)malloc(RNL_N    * sizeof(int32_t));
    if (!shSC || !shBC || !shDC || !shSC1 || !shBC1 || !shDC1 ||
        !R1C || !R2C || !R3C || !R4C || !R1C1 || !R2C1 || !R3C1 || !R4C1 ||
        !aC || !bC || !gC || !hC || !eJ || !ms_j) {
        result = 0; goto verify_out;
    }

    for (ri = 0; ri < rounds && result; ri++) {
        const HcredRound *rd = &proof->rd[ri];
        const HcredOuts  *outs = &rd->outs;
        HcredTape tC, tC1;
        const int32_t *a3[3], *b3[3], *g3[3], *h3[3];
        const int32_t *shS3[3], *shB3[3], *shD3[3];
        int parties[2];
        int c = chals[ri], cp1 = (c + 1) % 3;

        /* --- output-sum constraints --- */
        for (i = 0; i < n && result; i++)
            if (((int64_t)outs->ter[0][i]+outs->ter[1][i]+outs->ter[2][i]) % q != 0) result = 0;
        for (i = 0; i < nb && result; i++)
            if (((int64_t)outs->bit[0][i]+outs->bit[1][i]+outs->bit[2][i]) % q != 0) result = 0;
        for (i = 0; i < nd && result; i++)
            if (((int64_t)outs->del_sh[0][i]+outs->del_sh[1][i]+outs->del_sh[2][i]) % q != 0) result = 0;
        if (result && ((int64_t)outs->wsh[0]+outs->wsh[1]+outs->wsh[2]) % q != proof->W % q) result = 0;
        for (r = 0; r < rows && result; r++) {
            int syndr_bit = (syndr[r/8] >> (r%8)) & 1;
            if (((int64_t)outs->s_out[0][r]+outs->s_out[1][r]+outs->s_out[2][r]) % q != 0) result = 0;
            if (result && (int)(((int64_t)outs->y_out[0][r]+outs->y_out[1][r]+outs->y_out[2][r]) % q) != syndr_bit) result = 0;
        }
        for (i = 0; i < n && result; i++) {
            int32_t want = (int32_t)(((int64_t)lift_c[i] - HCRED_EPS_OFF + q) % q);
            if ((int32_t)(((int64_t)outs->rnd[0][i]+outs->rnd[1][i]+outs->rnd[2][i]) % q) != want) result = 0;
        }
        if (!result) break;
        /* The aux block is there exactly when an opened party is party 2: a
         * block the challenge does not open would be a second encoding of the
         * same proof, unread (TODO #408). */
        if ((c == 2 || cp1 == 2) != (rd->has_aux != 0)) { result = 0; break; }

        /* --- reconstruct tapes --- */
        hcred_tape_init(&tC,  rd->seed_c);
        hcred_tape_init(&tC1, rd->seed_c1);
        if (c != 2) {
            hcred_tape_draws(&tC, shSC, n);
            hcred_tape_draws(&tC, shBC, nb);
            hcred_tape_draws(&tC, shDC, nd);
        } else {
            memcpy(shSC, rd->aux_s, n  * sizeof(int32_t));
            memcpy(shBC, rd->aux_b, nb * sizeof(int32_t));
            memcpy(shDC, rd->aux_d, nd * sizeof(int32_t));
        }
        if (cp1 != 2) {
            hcred_tape_draws(&tC1, shSC1, n);
            hcred_tape_draws(&tC1, shBC1, nb);
            hcred_tape_draws(&tC1, shDC1, nd);
        } else {
            memcpy(shSC1, rd->aux_s, n  * sizeof(int32_t));
            memcpy(shBC1, rd->aux_b, nb * sizeof(int32_t));
            memcpy(shDC1, rd->aux_d, nd * sizeof(int32_t));
        }
        hcred_tape_draws(&tC,  R1C,  n);  hcred_tape_draws(&tC,  R2C,  n);
        hcred_tape_draws(&tC,  R3C,  nb); hcred_tape_draws(&tC,  R4C,  nd);
        hcred_tape_draws(&tC1, R1C1, n);  hcred_tape_draws(&tC1, R2C1, n);
        hcred_tape_draws(&tC1, R3C1, nb); hcred_tape_draws(&tC1, R4C1, nd);

        /* --- recompute a_C, b_C, g_C, h_C --- */
        for (i = 0; i < n; i++) {
            int64_t v = (int64_t)shSC[i]*shSC[i] + (int64_t)shSC1[i]*shSC[i]
                      + (int64_t)shSC[i]*shSC1[i] + R1C[i] - R1C1[i];
            aC[i] = (int32_t)((v % q + q) % q);
        }
        for (i = 0; i < n; i++) {
            int64_t v = (int64_t)aC[i]*shSC[i] + (int64_t)rd->a1[i]*shSC[i]
                      + (int64_t)aC[i]*shSC1[i] + R2C[i] - R2C1[i];
            bC[i] = (int32_t)((v % q + q) % q);
        }
        for (i = 0; i < nb; i++) {
            int64_t v = (int64_t)shBC[i]*shBC[i] + (int64_t)shBC1[i]*shBC[i]
                      + (int64_t)shBC[i]*shBC1[i] + R3C[i] - R3C1[i];
            gC[i] = (int32_t)((v % q + q) % q);
        }
        for (i = 0; i < nd; i++) {
            int64_t v = (int64_t)shDC[i]*shDC[i] + (int64_t)shDC1[i]*shDC[i]
                      + (int64_t)shDC[i]*shDC1[i] + R4C[i] - R4C1[i];
            hC[i] = (int32_t)((v % q + q) % q);
        }
        /* Build per-party pointers */
        a3[c] = aC;    a3[cp1] = rd->a1;
        b3[c] = bC;    b3[cp1] = rd->b1;
        g3[c] = gC;    g3[cp1] = rd->g1;
        h3[c] = hC;    h3[cp1] = rd->h1;
        shS3[c] = shSC; shS3[cp1] = shSC1;
        shB3[c] = shBC; shB3[cp1] = shBC1;
        shD3[c] = shDC; shD3[cp1] = shDC1;

        /* --- check two opened parties --- */
        parties[0] = c; parties[1] = cp1;
        for (pi = 0; pi < 2 && result; pi++) {
            const uint8_t *seedJ;
            uint8_t com_check[KEYBYTES];
            int32_t wsh = 0;
            j = parties[pi];

            for (i = 0; i < n && result; i++)
                if ((int32_t)(((int64_t)b3[j][i]-shS3[j][i]+q)%q) != outs->ter[j][i]) result=0;
            for (i = 0; i < nb && result; i++)
                if ((int32_t)(((int64_t)g3[j][i]-shB3[j][i]+q)%q) != outs->bit[j][i]) result=0;
            for (i = 0; i < nd && result; i++)
                if ((int32_t)(((int64_t)h3[j][i]-shD3[j][i]+q)%q) != outs->del_sh[j][i]) result=0;
            if (!result) break;

            for (i = 0; i < n; i++) {
                int64_t sum = (int64_t)a3[j][i] + shS3[j][i];
                eJ[i] = (int32_t)((sum % q * inv2) % q);
                wsh = (int32_t)(((int64_t)wsh + eJ[i]) % q);
            }
            if (wsh != outs->wsh[j]) { result = 0; break; }

            for (r = 0; r < rows && result; r++) {
                int32_t acc = 0, dec = 0;
                for (i = 0; i < n; i++)
                    if ((H[r].b[n/8-1-i/8] >> (i%8)) & 1u)
                        acc = (int32_t)(((int64_t)acc + eJ[i]) % q);
                for (t = 0; t < rb; t++)
                    dec = (int32_t)((dec + (int64_t)(1<<t)*shB3[j][r*rb+t]) % q);
                if ((int32_t)(((int64_t)acc - dec + q) % q) != outs->s_out[j][r]) result = 0;
                if (result && (int32_t)(shB3[j][r*rb] % q) != outs->y_out[j][r]) result = 0;
            }
            if (!result) break;

            rnl_poly_mul_dim(ms_j, m_poly, shS3[j], n);
            for (i = 0; i < n && result; i++) {
                int32_t dec = 0;
                for (t = 0; t < HCRED_EPS_BITS; t++)
                    dec = (int32_t)((dec + (int64_t)(1<<t)*shD3[j][i*HCRED_EPS_BITS+t]) % q);
                if ((int32_t)(((int64_t)ms_j[i] - dec + q) % q) != outs->rnd[j][i]) result = 0;
            }
            if (!result) break;

            seedJ = (j == c) ? rd->seed_c : rd->seed_c1;
            _hcred_commit(com_check, n, j, ri, stmt, seedJ,
                          rd->has_aux ? rd->aux_s : NULL,
                          rd->has_aux ? rd->aux_b : NULL,
                          rd->has_aux ? rd->aux_d : NULL,
                          a3[j], b3[j], g3[j], h3[j], outs);
            if (memcmp(com_check, rd->coms[j], KEYBYTES) != 0) result = 0;
        }
    }

verify_out:
    free(coms_ser); free(outs_ser); free(chals);
    free(shSC); free(shBC); free(shDC);
    free(shSC1); free(shBC1); free(shDC1);
    free(R1C); free(R2C); free(R3C); free(R4C);
    free(R1C1); free(R2C1); free(R3C1); free(R4C1);
    free(aC); free(bC); free(gC); free(hC); free(eJ); free(ms_j);
    return result;
}

/* Free heap-allocated proof data. */
static void hcred_proof_free(HcredProof *proof)
{
    free(proof->rd);
    proof->rd = NULL;
    proof->rounds = 0;
    proof->W = 0;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HCRED-KKW: preprocessing-model MPCitH transcript (TODO #128 Batch 3 /
 * ported from Python/Go under TODO #261)
 *
 * Same circuit and statement as hcred_prove/hcred_verify, encoded with the
 * KKW (Katz-Kolesnikov-Wang 2018) N-party preprocessing paradigm instead of
 * ZKBoo-(2,3).  See "src/python/herradura_suite.py"'s hcred_prove_kkw /
 * src/go/herradura/herradura.go's HcredProveKkw for the protocol write-up; this is
 * a direct port of the Go implementation (itself a port of Python), fixed
 * at n = HCRED_N = 256 like the rest of this file's HCRED code.
 *
 * Not wired to any CLI in any language -- Python's own KKW path has none
 * either, so parity here is this suite-level function pair, not a new
 * --algo/--transcript flag (SecurityProofs-7.md Sec.11.10.8-11.10.10;
 * SECURITY.md's HCRED row).
 * ───────────────────────────────────────────────────────────────────────── */

#define HCRED_KKW_I  (HCRED_N + HCRED_NB + HCRED_ND)        /* input wires */
#define HCRED_KKW_G  (2 * HCRED_N + HCRED_NB + HCRED_ND)    /* Z wires == #gates */
#define HCRED_KKW_K  (HCRED_KKW_I + 1 + 2 * HCRED_ROWS + HCRED_N) /* output wires */

#define HCRED_KKW_DEMO_N   4   /* demo parties;      production: 64 */
#define HCRED_KKW_DEMO_M   8   /* demo emulations;   production: 343 */
#define HCRED_KKW_DEMO_TAU 4   /* demo online execs; production: 27 */

#define HCRED_KKW_MAX_LEVELS 12  /* supports N_par up to 4096; production needs 6 */

/* One multiplication gate: (x_kind,x_idx,y_kind,y_idx,z_idx).  x_kind/y_kind
 * is 'i' for an input wire ([0,n)=s, [n,n+nb)=beta, [n+nb,n+nb+nd)=delta) or
 * 'z' for a Z wire ([0,n)=a, [n,2n)=b, [2n,2n+nb)=g, [2n+nb,2n+nb+nd)=h). */
typedef struct {
    char    x_kind;
    int32_t x_idx;
    char    y_kind;
    int32_t y_idx;
    int32_t z_idx;
} HcredKkwGate;

static void hcred_kkw_gates(HcredKkwGate gates[HCRED_KKW_G])
{
    int i, k = 0;
    for (i = 0; i < HCRED_N; i++) {
        gates[k].x_kind = 'i'; gates[k].x_idx = i;
        gates[k].y_kind = 'i'; gates[k].y_idx = i;
        gates[k].z_idx  = i; k++;                              /* a = s^2 */
    }
    for (i = 0; i < HCRED_N; i++) {
        gates[k].x_kind = 'z'; gates[k].x_idx = i;
        gates[k].y_kind = 'i'; gates[k].y_idx = i;
        gates[k].z_idx  = HCRED_N + i; k++;                    /* b = a*s */
    }
    for (i = 0; i < HCRED_NB; i++) {
        gates[k].x_kind = 'i'; gates[k].x_idx = HCRED_N + i;
        gates[k].y_kind = 'i'; gates[k].y_idx = HCRED_N + i;
        gates[k].z_idx  = 2 * HCRED_N + i; k++;                /* g = beta^2 */
    }
    for (i = 0; i < HCRED_ND; i++) {
        gates[k].x_kind = 'i'; gates[k].x_idx = HCRED_N + HCRED_NB + i;
        gates[k].y_kind = 'i'; gates[k].y_idx = HCRED_N + HCRED_NB + i;
        gates[k].z_idx  = 2 * HCRED_N + HCRED_NB + i; k++;     /* h = delta^2 */
    }
}

static int hcred_kkw_levels(int N) { int l = 0, t = N; while (t > 1) { l++; t >>= 1; } return l; }
static int hcred_kkw_node_idx(int l, int i) { return (1 << l) - 1 + i; }

/* Expand a binary seed tree into a flat (2N-1)*KEYBYTES node buffer.  Leaf i
 * lives at nodes + node_idx(levels,i)*KEYBYTES. */
static void hcred_kkw_tree(uint8_t *nodes, const uint8_t root[KEYBYTES], int N)
{
    int levels = hcred_kkw_levels(N), l, i;
    memcpy(nodes + (size_t)hcred_kkw_node_idx(0, 0) * KEYBYTES, root, KEYBYTES);
    for (l = 0; l < levels; l++) {
        for (i = 0; i < (1 << l); i++) {
            uint8_t par[KEYBYTES];
            uint8_t buf[11 + KEYBYTES];
            memcpy(par, nodes + (size_t)hcred_kkw_node_idx(l, i) * KEYBYTES, KEYBYTES);
            memcpy(buf, "HCRED-tree0", 11); memcpy(buf + 11, par, KEYBYTES);
            hfscx_256(buf, sizeof buf, NULL,
                      nodes + (size_t)hcred_kkw_node_idx(l + 1, 2 * i) * KEYBYTES);
            memcpy(buf, "HCRED-tree1", 11); memcpy(buf + 11, par, KEYBYTES);
            hfscx_256(buf, sizeof buf, NULL,
                      nodes + (size_t)hcred_kkw_node_idx(l + 1, 2 * i + 1) * KEYBYTES);
        }
    }
}

typedef struct {
    int     l, i;
    uint8_t node[KEYBYTES];
} HcredKkwPathEntry;

/* Sibling path revealing every leaf except `hide` (levels entries).  `out`
 * must have room for HCRED_KKW_MAX_LEVELS entries; returns the count used. */
static int hcred_kkw_tree_open(HcredKkwPathEntry *out, const uint8_t *nodes, int N, int hide)
{
    int levels = hcred_kkw_levels(N);
    int idx = hide, l, cnt = 0;
    for (l = levels; l >= 1; l--) {
        int sib = idx ^ 1;
        out[cnt].l = l; out[cnt].i = sib;
        memcpy(out[cnt].node, nodes + (size_t)hcred_kkw_node_idx(l, sib) * KEYBYTES, KEYBYTES);
        cnt++;
        idx >>= 1;
    }
    return cnt;
}

static void hcred_kkw_expand(uint8_t *leaves_out, uint8_t *known, int l, int idx,
                              const uint8_t node[KEYBYTES], int levels)
{
    uint8_t buf[11 + KEYBYTES], child[KEYBYTES];
    if (l == levels) {
        memcpy(leaves_out + (size_t)idx * KEYBYTES, node, KEYBYTES);
        known[idx] = 1;
        return;
    }
    memcpy(buf, "HCRED-tree0", 11); memcpy(buf + 11, node, KEYBYTES);
    hfscx_256(buf, sizeof buf, NULL, child);
    hcred_kkw_expand(leaves_out, known, l + 1, 2 * idx, child, levels);
    memcpy(buf, "HCRED-tree1", 11); memcpy(buf + 11, node, KEYBYTES);
    hfscx_256(buf, sizeof buf, NULL, child);
    hcred_kkw_expand(leaves_out, known, l + 1, 2 * idx + 1, child, levels);
}

/* Rebuild every leaf covered by a sibling path (all except the hidden one).
 * leaves_out/known must have room for N entries; known must be caller-zeroed. */
static void hcred_kkw_tree_recover(uint8_t *leaves_out, uint8_t *known,
                                    const HcredKkwPathEntry *path, int path_len, int N)
{
    int levels = hcred_kkw_levels(N), p;
    for (p = 0; p < path_len; p++)
        hcred_kkw_expand(leaves_out, known, path[p].l, path[p].i, path[p].node, levels);
}

/* Derive one party's preprocessing shares from its seed.
 * Draw order: lambda_in (I), lambda_z (G), lambda_xy (G). */
static void hcred_kkw_party(int32_t *lam_in, int32_t *lam_z, int32_t *lam_xy,
                             const uint8_t seed[KEYBYTES])
{
    HcredTape tp;
    hcred_tape_init(&tp, seed);
    hcred_tape_draws(&tp, lam_in, HCRED_KKW_I);
    hcred_tape_draws(&tp, lam_z, HCRED_KKW_G);
    hcred_tape_draws(&tp, lam_xy, HCRED_KKW_G);
}

/* One preprocessing emulation from its root seed.  lam_xy for party N-1 is
 * corrected in place by aux so that sum_i [lambda_xy]_i == lambda_x*lambda_y
 * per gate.  nodes/lam_in/lam_z/lam_xy/aux are all caller-allocated:
 * nodes[(2N-1)*KEYBYTES], lam_in[N*I], lam_z[N*G], lam_xy[N*G], aux[G]. */
static void hcred_kkw_pre(uint8_t *nodes, int32_t *lam_in, int32_t *lam_z,
                           int32_t *lam_xy, int32_t *aux,
                           const uint8_t root[KEYBYTES], int N, const HcredKkwGate *gates)
{
    int j, w, g;
    const int64_t q = RNL_Q;
    int32_t *tin = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_I);
    int32_t *tz  = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_G);

    hcred_kkw_tree(nodes, root, N);
    {
        int levels = hcred_kkw_levels(N);
        for (j = 0; j < N; j++) {
            hcred_kkw_party(lam_in + (size_t)j * HCRED_KKW_I,
                            lam_z  + (size_t)j * HCRED_KKW_G,
                            lam_xy + (size_t)j * HCRED_KKW_G,
                            nodes + (size_t)hcred_kkw_node_idx(levels, j) * KEYBYTES);
        }
    }
    for (w = 0; w < HCRED_KKW_I; w++) {
        int64_t s = 0;
        for (j = 0; j < N; j++) s += lam_in[(size_t)j * HCRED_KKW_I + w];
        tin[w] = (int32_t)(((s % q) + q) % q);
    }
    for (w = 0; w < HCRED_KKW_G; w++) {
        int64_t s = 0;
        for (j = 0; j < N; j++) s += lam_z[(size_t)j * HCRED_KKW_G + w];
        tz[w] = (int32_t)(((s % q) + q) % q);
    }
    for (g = 0; g < HCRED_KKW_G; g++) {
        const HcredKkwGate *gt = &gates[g];
        int64_t lx = (gt->x_kind == 'i') ? tin[gt->x_idx] : tz[gt->x_idx];
        int64_t ly = (gt->y_kind == 'i') ? tin[gt->y_idx] : tz[gt->y_idx];
        int64_t s = 0, cor;
        for (j = 0; j < N; j++) s += lam_xy[(size_t)j * HCRED_KKW_G + g];
        cor = (((lx * ly - s) % q) + q) % q;
        aux[g] = (int32_t)cor;
        {
            int32_t *last = &lam_xy[(size_t)(N - 1) * HCRED_KKW_G + g];
            *last = (int32_t)(((((int64_t)*last + cor) % q) + q) % q);
        }
    }
    free(tin); free(tz);
}

/* Commit to party j's preprocessing state in emulation e. */
static void hcred_kkw_state_com(uint8_t out[KEYBYTES], int e, int j,
                                 const uint8_t seed[KEYBYTES], const int32_t *aux)
{
    size_t sz = 11 + 2 + 1 + KEYBYTES + (aux ? (size_t)3 * HCRED_KKW_G : 0);
    uint8_t *buf = (uint8_t *)malloc(sz);
    size_t off = 0;
    memcpy(buf, "HCRED-kkwst", 11); off += 11;
    buf[off++] = (uint8_t)(e >> 8); buf[off++] = (uint8_t)e;
    buf[off++] = (uint8_t)j;
    memcpy(buf + off, seed, KEYBYTES); off += KEYBYTES;
    if (aux) { hcred_ser(buf + off, aux, HCRED_KKW_G); off += (size_t)3 * HCRED_KKW_G; }
    hfscx_256(buf, off, NULL, out);
    free(buf);
}

/* Apply the (linear) output map of the unified circuit to a wire valuation
 * -- used both for masked values zhat and per-party mask shares, since the
 * map is linear and so commutes with additive sharing.  out[HCRED_KKW_K]. */
static void hcred_kkw_outmap(int32_t *out, const int32_t *vec_in, const int32_t *vec_z,
                              const int32_t *m_poly, const BitArray H[SDF_N_ROWS])
{
    const int64_t q = RNL_Q, inv2 = (RNL_Q + 1) / 2;
    const int32_t *s_ = vec_in;
    const int32_t *B_ = vec_in + HCRED_N;
    const int32_t *D_ = vec_in + HCRED_N + HCRED_NB;
    const int32_t *a_ = vec_z;
    const int32_t *b_ = vec_z + HCRED_N;
    const int32_t *g_ = vec_z + 2 * HCRED_N;
    const int32_t *h_ = vec_z + 2 * HCRED_N + HCRED_NB;
    int32_t s_norm[HCRED_N], ms[HCRED_N];
    int i, r, t, k = 0;

    for (i = 0; i < HCRED_N; i++)
        out[k++] = (int32_t)((((int64_t)b_[i] - s_[i]) % q + q) % q);
    for (i = 0; i < HCRED_NB; i++)
        out[k++] = (int32_t)((((int64_t)g_[i] - B_[i]) % q + q) % q);
    for (i = 0; i < HCRED_ND; i++)
        out[k++] = (int32_t)((((int64_t)h_[i] - D_[i]) % q + q) % q);
    {
        int64_t wsum = 0;
        for (i = 0; i < HCRED_N; i++) wsum += ((int64_t)a_[i] + s_[i]) * inv2;
        out[k++] = (int32_t)(((wsum % q) + q) % q);
    }
    for (r = 0; r < HCRED_ROWS; r++) {
        int64_t acc = 0, dec = 0;
        for (i = 0; i < HCRED_N; i++)
            if ((H[r].b[KEYBYTES - 1 - i / 8] >> (i % 8)) & 1)
                acc += ((int64_t)a_[i] + s_[i]) * inv2;
        for (t = 0; t < HCRED_ROW_BITS; t++)
            dec += ((int64_t)1 << t) * B_[r * HCRED_ROW_BITS + t];
        out[k++] = (int32_t)((((acc - dec) % q) + q) % q);
    }
    for (r = 0; r < HCRED_ROWS; r++)
        out[k++] = (int32_t)((((int64_t)B_[r * HCRED_ROW_BITS] % q) + q) % q);
    for (i = 0; i < HCRED_N; i++)
        s_norm[i] = (int32_t)((((int64_t)s_[i] % q) + q) % q);
    rnl_poly_mul_dim(ms, m_poly, s_norm, HCRED_N);
    for (i = 0; i < HCRED_N; i++) {
        int64_t dec = 0;
        for (t = 0; t < HCRED_EPS_BITS; t++)
            dec += ((int64_t)1 << t) * D_[i * HCRED_EPS_BITS + t];
        out[k++] = (int32_t)((((int64_t)ms[i] - dec) % q + q) % q);
    }
}

/* Public output values v_o, in hcred_kkw_outmap's order.  v[HCRED_KKW_K]. */
static void hcred_kkw_targets(int32_t *v, int W, const uint8_t syndr[SDF_SYNBYTES],
                               const int32_t *c_poly)
{
    const int64_t q = RNL_Q;
    int32_t lift[HCRED_N];
    int i, r, k = 0;
    rnl_lift_dim(lift, c_poly, RNL_P, RNL_Q, HCRED_N);
    for (i = 0; i < HCRED_KKW_I; i++) v[k++] = 0;
    v[k++] = (int32_t)((((int64_t)W % q) + q) % q);
    for (r = 0; r < HCRED_ROWS; r++) v[k++] = 0;
    for (r = 0; r < HCRED_ROWS; r++) v[k++] = (syndr[r / 8] >> (r % 8)) & 1;
    for (i = 0; i < HCRED_N; i++)
        v[k++] = (int32_t)((((int64_t)lift[i] - HCRED_EPS_OFF) % q + q) % q);
}

static int hcred_kkw_int_cmp(const void *a, const void *b)
{
    int32_t x = *(const int32_t *)a, y = *(const int32_t *)b;
    return (x > y) - (x < y);
}

/* `count` FS integers in [0,modulus) via rejection sampling from an HFSCX
 * stream.  1-byte windows for modulus <= 256, 2-byte windows above. */
static void hcred_kkw_fs_ints(int32_t *out, const char *tag, size_t tag_len,
                               const uint8_t *material, size_t material_len,
                               int count, int modulus, int distinct)
{
    int width = (modulus > 256) ? 2 : 1;
    int space = 1 << (8 * width);
    int lim = (space / modulus) * modulus;
    int have = 0;
    uint32_t ctr = 0;
    uint8_t *msg = (uint8_t *)malloc(9 + tag_len + material_len + 4);

    while (have < count) {
        uint8_t blk[KEYBYTES];
        int w;
        size_t off = 0;
        memcpy(msg, "HCRED-kkw", 9); off += 9;
        memcpy(msg + off, tag, tag_len); off += tag_len;
        memcpy(msg + off, material, material_len); off += material_len;
        msg[off++] = (uint8_t)(ctr >> 24); msg[off++] = (uint8_t)(ctr >> 16);
        msg[off++] = (uint8_t)(ctr >> 8);  msg[off++] = (uint8_t)ctr;
        hfscx_256(msg, off, NULL, blk);
        ctr++;
        for (w = 0; w + width <= KEYBYTES; w += width) {
            int v = 0, b;
            for (b = 0; b < width; b++) v = (v << 8) | blk[w + b];
            if (v < lim && have < count) {
                v %= modulus;
                if (distinct) {
                    int dup = 0, z;
                    for (z = 0; z < have; z++) if (out[z] == v) { dup = 1; break; }
                    if (dup) continue;
                }
                out[have++] = v;
            }
        }
    }
    free(msg);
}

/* One opened (online) emulation's revealed data. */
typedef struct {
    HcredKkwPathEntry path[HCRED_KKW_MAX_LEVELS];
    int      path_len;
    uint8_t  com_h[KEYBYTES];
    int      pbar;
    int32_t *aux;   /* [HCRED_KKW_G], NULL iff pbar == N_par-1 */
    int32_t *zin;   /* [HCRED_KKW_I] */
    int32_t *t;     /* [HCRED_KKW_G] */
    int32_t  u;
} HcredKkwOnline;

typedef struct {
    int      W;
    int      n_par, m, tau;
    int     *pre_e;               /* [m-tau] unopened emulation indices */
    uint8_t *pre_root;            /* [m-tau][KEYBYTES] flat */
    int     *online_e;            /* [tau] opened emulation indices */
    HcredKkwOnline *online;       /* [tau], parallel to online_e */
} HcredKkwProof;

static void hcred_kkw_proof_free(HcredKkwProof *proof)
{
    int k;
    if (proof->online) {
        for (k = 0; k < proof->tau; k++) {
            free(proof->online[k].aux);
            free(proof->online[k].zin);
            free(proof->online[k].t);
        }
    }
    free(proof->pre_e);
    free(proof->pre_root);
    free(proof->online_e);
    free(proof->online);
    memset(proof, 0, sizeof *proof);
}

/* Per-selected-emulation online-phase scratch, kept until the proof is
 * assembled. */
typedef struct {
    int32_t *zin;   /* [I] */
    int32_t *tvec;  /* [N*G] flat */
    int32_t *zz;    /* [G] */
    int32_t *us;    /* [N] */
} HcredKkwOnlineWork;

/* Produce a KKW-encoded credential-presentation proof (same statement/
 * circuit as hcred_prove).  Production soundness needs (n_par,m,tau) =
 * (64,343,27) for 2^-128.  Returns 0 on success, matching hcred_prove's
 * -1 (syndrome mismatch) / -2 (LWR range) on witness failure, -3 if n_par
 * is not a power of two or its tree exceeds HCRED_KKW_MAX_LEVELS. */
static int hcred_prove_kkw(HcredKkwProof *proof,
                            const int32_t s_poly[HCRED_N], const int32_t m_poly[HCRED_N],
                            const int32_t c_poly[HCRED_N], const BitArray *seed_H,
                            const uint8_t syndr[SDF_SYNBYTES],
                            int n_par, int m, int tau,
                            const uint8_t *msg, size_t msg_len, FILE *urnd)
{
    int W, e, j, k, gidx, levels, wr;
    int32_t *beta = NULL, *delta = NULL, *w_in = NULL;
    uint8_t stmt[KEYBYTES], h_pre[KEYBYTES], h_msk[KEYBYTES], h_on[KEYBYTES];
    BitArray H[SDF_N_ROWS]; ba_init_array(H, SDF_N_ROWS);
    HcredKkwGate *gates = NULL;
    uint8_t **roots = NULL;
    uint8_t **nodes_all = NULL;
    int32_t **lam_in_all = NULL, **lam_z_all = NULL, **lam_xy_all = NULL, **aux_all = NULL;
    uint8_t **coms_all = NULL;
    uint8_t *h_es = NULL;
    int32_t *subset = NULL, *pbars = NULL;
    int32_t *rho = NULL;
    HcredKkwOnlineWork *work = NULL;
    int ret = -1;

    memset(proof, 0, sizeof *proof);
    if (n_par <= 0 || (n_par & (n_par - 1)) != 0) return -3;
    levels = hcred_kkw_levels(n_par);
    if (levels >= HCRED_KKW_MAX_LEVELS) return -3;
    if (tau < 1 || tau > m) return -3;

    beta  = (int32_t *)malloc(sizeof(int32_t) * HCRED_NB);
    delta = (int32_t *)malloc(sizeof(int32_t) * HCRED_ND);
    stern_build_H(H, seed_H);
    wr = _hcred_witness(&W, beta, delta, s_poly, m_poly, c_poly, H, syndr);
    if (wr != 0) { free(beta); free(delta); return wr; }

    w_in = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_I);
    for (j = 0; j < HCRED_N; j++)
        w_in[j] = (int32_t)((((int64_t)s_poly[j] % RNL_Q) + RNL_Q) % RNL_Q);
    memcpy(w_in + HCRED_N, beta, sizeof(int32_t) * HCRED_NB);
    memcpy(w_in + HCRED_N + HCRED_NB, delta, sizeof(int32_t) * HCRED_ND);
    free(beta); beta = NULL; free(delta); delta = NULL;

    hcred_stmt_hash(stmt, m_poly, c_poly, seed_H, syndr, msg, msg_len);

    gates = (HcredKkwGate *)malloc(sizeof(HcredKkwGate) * HCRED_KKW_G);
    hcred_kkw_gates(gates);

    /* Preprocessing: M emulations, commit. */
    roots      = (uint8_t **)calloc((size_t)m, sizeof(uint8_t *));
    nodes_all  = (uint8_t **)calloc((size_t)m, sizeof(uint8_t *));
    lam_in_all = (int32_t **)calloc((size_t)m, sizeof(int32_t *));
    lam_z_all  = (int32_t **)calloc((size_t)m, sizeof(int32_t *));
    lam_xy_all = (int32_t **)calloc((size_t)m, sizeof(int32_t *));
    aux_all    = (int32_t **)calloc((size_t)m, sizeof(int32_t *));
    coms_all   = (uint8_t **)calloc((size_t)m, sizeof(uint8_t *));
    h_es       = (uint8_t *)malloc((size_t)m * KEYBYTES);

    for (e = 0; e < m; e++) {
        uint8_t *buf;
        size_t off;
        roots[e] = (uint8_t *)malloc(KEYBYTES);
        if (fread(roots[e], 1, KEYBYTES, urnd) != (size_t)KEYBYTES) {
            fputs("hcred_prove_kkw: urandom error\n", stderr); exit(1);
        }
        nodes_all[e]  = (uint8_t *)malloc((size_t)(2 * n_par - 1) * KEYBYTES);
        lam_in_all[e] = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par * HCRED_KKW_I);
        lam_z_all[e]  = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par * HCRED_KKW_G);
        lam_xy_all[e] = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par * HCRED_KKW_G);
        aux_all[e]    = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_G);
        coms_all[e]   = (uint8_t *)malloc((size_t)n_par * KEYBYTES);

        hcred_kkw_pre(nodes_all[e], lam_in_all[e], lam_z_all[e], lam_xy_all[e], aux_all[e],
                      roots[e], n_par, gates);

        for (j = 0; j < n_par; j++) {
            const int32_t *a = (j == n_par - 1) ? aux_all[e] : NULL;
            hcred_kkw_state_com(coms_all[e] + (size_t)j * KEYBYTES, e, j,
                                nodes_all[e] + (size_t)hcred_kkw_node_idx(levels, j) * KEYBYTES, a);
        }
        buf = (uint8_t *)malloc(11 + 2 + (size_t)n_par * KEYBYTES);
        off = 0;
        memcpy(buf, "HCRED-kkwem", 11); off += 11;
        buf[off++] = (uint8_t)(e >> 8); buf[off++] = (uint8_t)e;
        memcpy(buf + off, coms_all[e], (size_t)n_par * KEYBYTES); off += (size_t)n_par * KEYBYTES;
        hfscx_256(buf, off, NULL, h_es + (size_t)e * KEYBYTES);
        free(buf);
    }
    {
        uint8_t *buf = (uint8_t *)malloc(12 + KEYBYTES + (size_t)m * KEYBYTES);
        size_t off = 0;
        memcpy(buf, "HCRED-kkwpre", 12); off += 12;
        memcpy(buf + off, stmt, KEYBYTES); off += KEYBYTES;
        memcpy(buf + off, h_es, (size_t)m * KEYBYTES); off += (size_t)m * KEYBYTES;
        hfscx_256(buf, off, NULL, h_pre);
        free(buf);
    }

    /* Challenge 1: cut-and-choose subset. */
    subset = (int32_t *)malloc(sizeof(int32_t) * (size_t)tau);
    hcred_kkw_fs_ints(subset, "c1", 2, h_pre, KEYBYTES, tau, m, 1);
    qsort(subset, (size_t)tau, sizeof(int32_t), hcred_kkw_int_cmp);

    /* Online phase for the tau selected emulations. */
    work = (HcredKkwOnlineWork *)calloc((size_t)tau, sizeof(HcredKkwOnlineWork));
    for (k = 0; k < tau; k++) {
        int ee = subset[k];
        int32_t *tin = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_I);
        int w;
        work[k].zin  = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_I);
        work[k].tvec = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par * HCRED_KKW_G);
        work[k].zz   = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_G);

        for (w = 0; w < HCRED_KKW_I; w++) {
            int64_t s = 0;
            for (j = 0; j < n_par; j++) s += lam_in_all[ee][(size_t)j * HCRED_KKW_I + w];
            tin[w] = (int32_t)(((s % RNL_Q) + RNL_Q) % RNL_Q);
        }
        for (w = 0; w < HCRED_KKW_I; w++)
            work[k].zin[w] = (int32_t)((((int64_t)w_in[w] + tin[w]) % RNL_Q + RNL_Q) % RNL_Q);
        free(tin);

        for (gidx = 0; gidx < HCRED_KKW_G; gidx++) {
            const HcredKkwGate *gt = &gates[gidx];
            int64_t zx = (gt->x_kind == 'i') ? work[k].zin[gt->x_idx] : work[k].zz[gt->x_idx];
            int64_t zy = (gt->y_kind == 'i') ? work[k].zin[gt->y_idx] : work[k].zz[gt->y_idx];
            int64_t acc = 0;
            for (j = 0; j < n_par; j++) {
                int64_t lx = (gt->x_kind == 'i')
                    ? lam_in_all[ee][(size_t)j * HCRED_KKW_I + gt->x_idx]
                    : lam_z_all[ee][(size_t)j * HCRED_KKW_G + gt->x_idx];
                int64_t ly = (gt->y_kind == 'i')
                    ? lam_in_all[ee][(size_t)j * HCRED_KKW_I + gt->y_idx]
                    : lam_z_all[ee][(size_t)j * HCRED_KKW_G + gt->y_idx];
                int64_t t = -zx * ly - zy * lx + lam_xy_all[ee][(size_t)j * HCRED_KKW_G + gidx]
                          + lam_z_all[ee][(size_t)j * HCRED_KKW_G + gt->z_idx];
                if (j == 0) t += zx * zy;
                t = ((t % RNL_Q) + RNL_Q) % RNL_Q;
                work[k].tvec[(size_t)j * HCRED_KKW_G + gidx] = (int32_t)t;
                acc += t;
            }
            work[k].zz[gt->z_idx] = (int32_t)(((acc % RNL_Q) + RNL_Q) % RNL_Q);
        }
    }

    /* Batched output check. */
    {
        size_t per = (size_t)3 * HCRED_KKW_I + (size_t)n_par * 3 * HCRED_KKW_G;
        size_t total = per * (size_t)tau;
        uint8_t *msk_buf = (uint8_t *)malloc(total);
        uint8_t *buf2;
        size_t off = 0;
        for (k = 0; k < tau; k++) {
            hcred_ser(msk_buf + off, work[k].zin, HCRED_KKW_I); off += (size_t)3 * HCRED_KKW_I;
            for (j = 0; j < n_par; j++) {
                hcred_ser(msk_buf + off, work[k].tvec + (size_t)j * HCRED_KKW_G, HCRED_KKW_G);
                off += (size_t)3 * HCRED_KKW_G;
            }
        }
        buf2 = (uint8_t *)malloc(12 + total);
        memcpy(buf2, "HCRED-kkwmsk", 12);
        memcpy(buf2 + 12, msk_buf, total);
        hfscx_256(buf2, 12 + total, NULL, h_msk);
        free(buf2); free(msk_buf);
    }
    rho = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_K);
    {
        uint8_t rho_seed_buf[12 + 3 * KEYBYTES];
        uint8_t rho_seed[KEYBYTES];
        HcredTape rho_tp;
        memcpy(rho_seed_buf, "HCRED-kkwrho", 12);
        memcpy(rho_seed_buf + 12, stmt, KEYBYTES);
        memcpy(rho_seed_buf + 12 + KEYBYTES, h_pre, KEYBYTES);
        memcpy(rho_seed_buf + 12 + 2 * KEYBYTES, h_msk, KEYBYTES);
        hfscx_256(rho_seed_buf, sizeof rho_seed_buf, NULL, rho_seed);
        hcred_tape_init(&rho_tp, rho_seed);
        hcred_tape_draws(&rho_tp, rho, HCRED_KKW_K);
    }
    {
        uint8_t *com_ons = (uint8_t *)malloc((size_t)tau * (size_t)n_par * KEYBYTES);
        uint8_t *buf2;
        size_t off = 0;
        for (k = 0; k < tau; k++) {
            int ee = subset[k];
            work[k].us = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par);
            for (j = 0; j < n_par; j++) {
                int32_t lo[HCRED_KKW_K];
                int64_t s = 0;
                int kk;
                uint8_t *buf;
                size_t o = 0;
                hcred_kkw_outmap(lo, lam_in_all[ee] + (size_t)j * HCRED_KKW_I,
                                 lam_z_all[ee] + (size_t)j * HCRED_KKW_G, m_poly, H);
                for (kk = 0; kk < HCRED_KKW_K; kk++) s += (int64_t)rho[kk] * lo[kk];
                work[k].us[j] = (int32_t)(((s % RNL_Q) + RNL_Q) % RNL_Q);

                buf = (uint8_t *)malloc(11 + 2 + 1 + (size_t)3 * HCRED_KKW_G + 3);
                memcpy(buf, "HCRED-kkwon", 11); o += 11;
                buf[o++] = (uint8_t)(ee >> 8); buf[o++] = (uint8_t)ee;
                buf[o++] = (uint8_t)j;
                hcred_ser(buf + o, work[k].tvec + (size_t)j * HCRED_KKW_G, HCRED_KKW_G);
                o += (size_t)3 * HCRED_KKW_G;
                hcred_ser(buf + o, &work[k].us[j], 1); o += 3;
                hfscx_256(buf, o, NULL, com_ons + off); off += KEYBYTES;
                free(buf);
            }
        }
        buf2 = (uint8_t *)malloc(12 + (size_t)tau * (size_t)n_par * KEYBYTES);
        memcpy(buf2, "HCRED-kkwhon", 12);
        memcpy(buf2 + 12, com_ons, (size_t)tau * (size_t)n_par * KEYBYTES);
        hfscx_256(buf2, 12 + (size_t)tau * (size_t)n_par * KEYBYTES, NULL, h_on);
        free(buf2); free(com_ons);
    }

    /* Challenge 2: hidden party per online emulation. */
    pbars = (int32_t *)malloc(sizeof(int32_t) * (size_t)tau);
    {
        uint8_t c2mat[3 * KEYBYTES];
        memcpy(c2mat, h_pre, KEYBYTES);
        memcpy(c2mat + KEYBYTES, h_msk, KEYBYTES);
        memcpy(c2mat + 2 * KEYBYTES, h_on, KEYBYTES);
        hcred_kkw_fs_ints(pbars, "c2", 2, c2mat, sizeof c2mat, tau, n_par, 0);
    }

    /* Assemble proof. */
    proof->W = W; proof->n_par = n_par; proof->m = m; proof->tau = tau;
    {
        uint8_t *is_open = (uint8_t *)calloc((size_t)m, 1);
        int n_pre = m - tau, idx = 0;
        for (k = 0; k < tau; k++) is_open[subset[k]] = 1;
        proof->pre_e    = (int *)malloc(sizeof(int) * (size_t)n_pre);
        proof->pre_root = (uint8_t *)malloc((size_t)n_pre * KEYBYTES);
        for (e = 0; e < m; e++) {
            if (!is_open[e]) {
                proof->pre_e[idx] = e;
                memcpy(proof->pre_root + (size_t)idx * KEYBYTES, roots[e], KEYBYTES);
                idx++;
            }
        }
        free(is_open);
    }
    proof->online_e = (int *)malloc(sizeof(int) * (size_t)tau);
    proof->online   = (HcredKkwOnline *)calloc((size_t)tau, sizeof(HcredKkwOnline));
    for (k = 0; k < tau; k++) {
        int ee = subset[k], pb = (int)pbars[k];
        HcredKkwOnline *o = &proof->online[k];
        proof->online_e[k] = ee;
        o->path_len = hcred_kkw_tree_open(o->path, nodes_all[ee], n_par, pb);
        memcpy(o->com_h, coms_all[ee] + (size_t)pb * KEYBYTES, KEYBYTES);
        o->pbar = pb;
        if (pb != n_par - 1) {
            o->aux = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_G);
            memcpy(o->aux, aux_all[ee], sizeof(int32_t) * HCRED_KKW_G);
        } else {
            o->aux = NULL;
        }
        o->zin = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_I);
        memcpy(o->zin, work[k].zin, sizeof(int32_t) * HCRED_KKW_I);
        o->t = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_G);
        memcpy(o->t, work[k].tvec + (size_t)pb * HCRED_KKW_G, sizeof(int32_t) * HCRED_KKW_G);
        o->u = work[k].us[pb];
    }
    ret = 0;

    for (e = 0; e < m; e++) {
        free(roots[e]); free(nodes_all[e]);
        free(lam_in_all[e]); free(lam_z_all[e]); free(lam_xy_all[e]);
        free(aux_all[e]); free(coms_all[e]);
    }
    free(roots); free(nodes_all);
    free(lam_in_all); free(lam_z_all); free(lam_xy_all); free(aux_all); free(coms_all);
    free(h_es); free(w_in); free(gates); free(subset); free(pbars); free(rho);
    if (work) {
        for (k = 0; k < tau; k++) { free(work[k].zin); free(work[k].tvec); free(work[k].zz); free(work[k].us); }
        free(work);
    }
    return ret;
}

/* Verify a KKW-encoded credential-presentation proof.  Returns 1 if valid,
 * 0 otherwise. */
static int hcred_verify_kkw(const int32_t m_poly[HCRED_N], const int32_t c_poly[HCRED_N],
                             const BitArray *seed_H, const uint8_t syndr[SDF_SYNBYTES],
                             const HcredKkwProof *proof,
                             const uint8_t *msg, size_t msg_len)
{
    int n_par = proof->n_par, m = proof->m, tau = proof->tau;
    int result = 1;
    int levels, k, j, e, gidx;
    uint8_t stmt[KEYBYTES], h_pre[KEYBYTES], h_msk[KEYBYTES], h_on[KEYBYTES];
    BitArray H[SDF_N_ROWS]; ba_init_array(H, SDF_N_ROWS);
    HcredKkwGate *gates = NULL;
    uint8_t *h_es = NULL;
    uint8_t *h_es_set = NULL;
    uint8_t **on_leaves = NULL;   /* [tau] -> [n_par*KEYBYTES] flat */
    uint8_t **on_known  = NULL;   /* [tau] -> [n_par] */
    int32_t *subset = NULL, *online_sorted = NULL;
    int32_t **em_lam_in = NULL, **em_lam_z = NULL, **em_lam_xy = NULL; /* [tau] per opened party set, dense over j=0..n_par-1 (unused rows for pbar) */
    int32_t **em_tvec = NULL;     /* [tau] -> [n_par*G] flat */
    int32_t **em_zz = NULL;       /* [tau] -> [G] */
    int32_t *rho = NULL;
    int32_t *pbars = NULL;

    if (n_par <= 0 || (n_par & (n_par - 1)) != 0 || tau < 1 || tau > m) { return 0; }
    levels = hcred_kkw_levels(n_par);
    if (levels >= HCRED_KKW_MAX_LEVELS) { return 0; }
    if (proof->W < 1 || proof->W > HCRED_W_MAX) { return 0; }
    if (m - tau < 0) { return 0; }
    /* proof->pre_e/pre_root implicitly hold m-tau entries; proof->online* hold tau */

    gates = (HcredKkwGate *)malloc(sizeof(HcredKkwGate) * HCRED_KKW_G);
    hcred_kkw_gates(gates);
    stern_build_H(H, seed_H);
    hcred_stmt_hash(stmt, m_poly, c_poly, seed_H, syndr, msg, msg_len);

    h_es     = (uint8_t *)malloc((size_t)m * KEYBYTES);
    h_es_set = (uint8_t *)calloc((size_t)m, 1);

    /* Recompute every unopened emulation's hash from its root. */
    for (k = 0; k < m - tau; k++) {
        int ee = proof->pre_e[k];
        uint8_t *nodes, *coms, *buf;
        int32_t *lam_in, *lam_z, *lam_xy, *aux;
        size_t off;
        if (ee < 0 || ee >= m || h_es_set[ee]) { result = 0; goto done; }
        nodes  = (uint8_t *)malloc((size_t)(2 * n_par - 1) * KEYBYTES);
        lam_in = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par * HCRED_KKW_I);
        lam_z  = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par * HCRED_KKW_G);
        lam_xy = (int32_t *)malloc(sizeof(int32_t) * (size_t)n_par * HCRED_KKW_G);
        aux    = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_G);
        hcred_kkw_pre(nodes, lam_in, lam_z, lam_xy, aux,
                      proof->pre_root + (size_t)k * KEYBYTES, n_par, gates);
        coms = (uint8_t *)malloc((size_t)n_par * KEYBYTES);
        for (j = 0; j < n_par; j++) {
            const int32_t *a = (j == n_par - 1) ? aux : NULL;
            hcred_kkw_state_com(coms + (size_t)j * KEYBYTES, ee, j,
                                nodes + (size_t)hcred_kkw_node_idx(levels, j) * KEYBYTES, a);
        }
        buf = (uint8_t *)malloc(11 + 2 + (size_t)n_par * KEYBYTES);
        off = 0;
        memcpy(buf, "HCRED-kkwem", 11); off += 11;
        buf[off++] = (uint8_t)(ee >> 8); buf[off++] = (uint8_t)ee;
        memcpy(buf + off, coms, (size_t)n_par * KEYBYTES); off += (size_t)n_par * KEYBYTES;
        hfscx_256(buf, off, NULL, h_es + (size_t)ee * KEYBYTES);
        h_es_set[ee] = 1;
        free(buf); free(coms); free(nodes); free(lam_in); free(lam_z); free(lam_xy); free(aux);
    }

    on_leaves = (uint8_t **)calloc((size_t)tau, sizeof(uint8_t *));
    on_known  = (uint8_t **)calloc((size_t)tau, sizeof(uint8_t *));
    for (k = 0; k < tau; k++) {
        int ee = proof->online_e[k];
        const HcredKkwOnline *od = &proof->online[k];
        uint8_t *coms, *buf;
        size_t off;
        int pb = od->pbar, cnt, jj;

        if (ee < 0 || ee >= m || h_es_set[ee]) { result = 0; goto done; }
        if (pb < 0 || pb >= n_par) { result = 0; goto done; }
        if (pb != n_par - 1 && od->aux == NULL) { result = 0; goto done; }

        on_leaves[k] = (uint8_t *)calloc((size_t)n_par, KEYBYTES);
        on_known[k]  = (uint8_t *)calloc((size_t)n_par, 1);
        hcred_kkw_tree_recover(on_leaves[k], on_known[k], od->path, od->path_len, n_par);
        cnt = 0;
        for (jj = 0; jj < n_par; jj++) {
            if (jj == pb) { if (on_known[k][jj]) { result = 0; goto done; } }
            else { if (!on_known[k][jj]) { result = 0; goto done; } cnt++; }
        }
        if (cnt != n_par - 1) { result = 0; goto done; }

        coms = (uint8_t *)malloc((size_t)n_par * KEYBYTES);
        for (j = 0; j < n_par; j++) {
            if (j == pb) {
                memcpy(coms + (size_t)j * KEYBYTES, od->com_h, KEYBYTES);
            } else {
                const int32_t *a = (j == n_par - 1) ? od->aux : NULL;
                hcred_kkw_state_com(coms + (size_t)j * KEYBYTES, ee, j,
                                    on_leaves[k] + (size_t)j * KEYBYTES, a);
            }
        }
        buf = (uint8_t *)malloc(11 + 2 + (size_t)n_par * KEYBYTES);
        off = 0;
        memcpy(buf, "HCRED-kkwem", 11); off += 11;
        buf[off++] = (uint8_t)(ee >> 8); buf[off++] = (uint8_t)ee;
        memcpy(buf + off, coms, (size_t)n_par * KEYBYTES); off += (size_t)n_par * KEYBYTES;
        hfscx_256(buf, off, NULL, h_es + (size_t)ee * KEYBYTES);
        h_es_set[ee] = 1;
        free(buf); free(coms);
    }
    for (e = 0; e < m; e++) if (!h_es_set[e]) { result = 0; goto done; }

    {
        uint8_t *buf = (uint8_t *)malloc(12 + KEYBYTES + (size_t)m * KEYBYTES);
        size_t off = 0;
        memcpy(buf, "HCRED-kkwpre", 12); off += 12;
        memcpy(buf + off, stmt, KEYBYTES); off += KEYBYTES;
        memcpy(buf + off, h_es, (size_t)m * KEYBYTES); off += (size_t)m * KEYBYTES;
        hfscx_256(buf, off, NULL, h_pre);
        free(buf);
    }

    /* Challenge-1 consistency. */
    subset = (int32_t *)malloc(sizeof(int32_t) * (size_t)tau);
    hcred_kkw_fs_ints(subset, "c1", 2, h_pre, KEYBYTES, tau, m, 1);
    qsort(subset, (size_t)tau, sizeof(int32_t), hcred_kkw_int_cmp);
    online_sorted = (int32_t *)malloc(sizeof(int32_t) * (size_t)tau);
    for (k = 0; k < tau; k++) online_sorted[k] = proof->online_e[k];
    qsort(online_sorted, (size_t)tau, sizeof(int32_t), hcred_kkw_int_cmp);
    for (k = 0; k < tau; k++)
        if (subset[k] != online_sorted[k]) { result = 0; goto done; }

    /* Re-emulate opened parties online. */
    em_lam_in  = (int32_t **)calloc((size_t)tau, sizeof(int32_t *));
    em_lam_z   = (int32_t **)calloc((size_t)tau, sizeof(int32_t *));
    em_lam_xy  = (int32_t **)calloc((size_t)tau, sizeof(int32_t *));
    em_tvec    = (int32_t **)calloc((size_t)tau, sizeof(int32_t *));
    em_zz      = (int32_t **)calloc((size_t)tau, sizeof(int32_t *));
    for (k = 0; k < tau; k++) {
        const HcredKkwOnline *od = &proof->online[k];
        int pb = od->pbar;
        if (od->zin == NULL) { result = 0; goto done; }

        em_lam_in[k] = (int32_t *)calloc((size_t)n_par * HCRED_KKW_I, sizeof(int32_t));
        em_lam_z[k]  = (int32_t *)calloc((size_t)n_par * HCRED_KKW_G, sizeof(int32_t));
        em_lam_xy[k] = (int32_t *)calloc((size_t)n_par * HCRED_KKW_G, sizeof(int32_t));
        em_tvec[k]   = (int32_t *)calloc((size_t)n_par * HCRED_KKW_G, sizeof(int32_t));
        em_zz[k]     = (int32_t *)calloc(HCRED_KKW_G, sizeof(int32_t));

        for (j = 0; j < n_par; j++) {
            if (j == pb) continue;
            hcred_kkw_party(em_lam_in[k] + (size_t)j * HCRED_KKW_I,
                            em_lam_z[k]  + (size_t)j * HCRED_KKW_G,
                            em_lam_xy[k] + (size_t)j * HCRED_KKW_G,
                            on_leaves[k] + (size_t)j * KEYBYTES);
            if (j == n_par - 1) {
                if (od->aux == NULL) { result = 0; goto done; }
                for (gidx = 0; gidx < HCRED_KKW_G; gidx++) {
                    int64_t v = (int64_t)em_lam_xy[k][(size_t)j * HCRED_KKW_G + gidx] + od->aux[gidx];
                    em_lam_xy[k][(size_t)j * HCRED_KKW_G + gidx] =
                        (int32_t)(((v % RNL_Q) + RNL_Q) % RNL_Q);
                }
            }
        }
        for (gidx = 0; gidx < HCRED_KKW_G; gidx++) {
            const HcredKkwGate *gt = &gates[gidx];
            int64_t zx = (gt->x_kind == 'i') ? od->zin[gt->x_idx] : em_zz[k][gt->x_idx];
            int64_t zy = (gt->y_kind == 'i') ? od->zin[gt->y_idx] : em_zz[k][gt->y_idx];
            int64_t acc = od->t[gidx];
            for (j = 0; j < n_par; j++) {
                int64_t lx, ly, t;
                if (j == pb) continue;
                lx = (gt->x_kind == 'i') ? em_lam_in[k][(size_t)j * HCRED_KKW_I + gt->x_idx]
                                         : em_lam_z[k][(size_t)j * HCRED_KKW_G + gt->x_idx];
                ly = (gt->y_kind == 'i') ? em_lam_in[k][(size_t)j * HCRED_KKW_I + gt->y_idx]
                                         : em_lam_z[k][(size_t)j * HCRED_KKW_G + gt->y_idx];
                t = -zx * ly - zy * lx + em_lam_xy[k][(size_t)j * HCRED_KKW_G + gidx]
                  + em_lam_z[k][(size_t)j * HCRED_KKW_G + gt->z_idx];
                if (j == 0) t += zx * zy;
                t = ((t % RNL_Q) + RNL_Q) % RNL_Q;
                em_tvec[k][(size_t)j * HCRED_KKW_G + gidx] = (int32_t)t;
                acc += t;
            }
            em_zz[k][gt->z_idx] = (int32_t)(((acc % RNL_Q) + RNL_Q) % RNL_Q);
        }
    }

    /* Batched output check + challenge-2 consistency. */
    {
        size_t per = (size_t)3 * HCRED_KKW_I + (size_t)n_par * 3 * HCRED_KKW_G;
        size_t total = per * (size_t)tau;
        uint8_t *msk_buf = (uint8_t *)malloc(total);
        uint8_t *buf2;
        size_t off = 0;
        for (k = 0; k < tau; k++) {
            const HcredKkwOnline *od = &proof->online[k];
            hcred_ser(msk_buf + off, od->zin, HCRED_KKW_I); off += (size_t)3 * HCRED_KKW_I;
            for (j = 0; j < n_par; j++) {
                const int32_t *tv = (j == od->pbar) ? od->t : (em_tvec[k] + (size_t)j * HCRED_KKW_G);
                hcred_ser(msk_buf + off, tv, HCRED_KKW_G); off += (size_t)3 * HCRED_KKW_G;
            }
        }
        buf2 = (uint8_t *)malloc(12 + total);
        memcpy(buf2, "HCRED-kkwmsk", 12);
        memcpy(buf2 + 12, msk_buf, total);
        hfscx_256(buf2, 12 + total, NULL, h_msk);
        free(buf2); free(msk_buf);
    }
    rho = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_K);
    {
        uint8_t rho_seed_buf[12 + 3 * KEYBYTES];
        uint8_t rho_seed[KEYBYTES];
        HcredTape rho_tp;
        memcpy(rho_seed_buf, "HCRED-kkwrho", 12);
        memcpy(rho_seed_buf + 12, stmt, KEYBYTES);
        memcpy(rho_seed_buf + 12 + KEYBYTES, h_pre, KEYBYTES);
        memcpy(rho_seed_buf + 12 + 2 * KEYBYTES, h_msk, KEYBYTES);
        hfscx_256(rho_seed_buf, sizeof rho_seed_buf, NULL, rho_seed);
        hcred_tape_init(&rho_tp, rho_seed);
        hcred_tape_draws(&rho_tp, rho, HCRED_KKW_K);
    }
    {
        int32_t *targets = (int32_t *)malloc(sizeof(int32_t) * HCRED_KKW_K);
        uint8_t *com_ons = (uint8_t *)malloc((size_t)tau * (size_t)n_par * KEYBYTES);
        size_t off = 0;
        hcred_kkw_targets(targets, proof->W, syndr, c_poly);
        for (k = 0; k < tau; k++) {
            const HcredKkwOnline *od = &proof->online[k];
            int pb = od->pbar;
            int64_t usum = (((int64_t)od->u % RNL_Q) + RNL_Q) % RNL_Q;
            int32_t zo[HCRED_KKW_K], lo[HCRED_KKW_K];
            int64_t lhs = 0;
            int kk;

            for (j = 0; j < n_par; j++) {
                if (j == pb) continue;
                hcred_kkw_outmap(lo, em_lam_in[k] + (size_t)j * HCRED_KKW_I,
                                 em_lam_z[k] + (size_t)j * HCRED_KKW_G, m_poly, H);
                { int64_t s = 0; for (kk = 0; kk < HCRED_KKW_K; kk++) s += (int64_t)rho[kk]*lo[kk];
                  usum = ((usum + s) % RNL_Q + RNL_Q) % RNL_Q; }
            }
            hcred_kkw_outmap(zo, od->zin, em_zz[k], m_poly, H);
            for (kk = 0; kk < HCRED_KKW_K; kk++) {
                int64_t diff = (((int64_t)zo[kk] - targets[kk]) % RNL_Q + RNL_Q) % RNL_Q;
                lhs += (int64_t)rho[kk] * diff;
            }
            lhs = ((lhs % RNL_Q) + RNL_Q) % RNL_Q;
            if (lhs != usum) { result = 0; free(targets); free(com_ons); goto done; }

            for (j = 0; j < n_par; j++) {
                const int32_t *tv;
                int32_t uj;
                uint8_t *buf; size_t o = 0;
                if (j == pb) {
                    tv = od->t; uj = od->u;
                } else {
                    int64_t s = 0;
                    tv = em_tvec[k] + (size_t)j * HCRED_KKW_G;
                    hcred_kkw_outmap(lo, em_lam_in[k] + (size_t)j * HCRED_KKW_I,
                                     em_lam_z[k] + (size_t)j * HCRED_KKW_G, m_poly, H);
                    for (kk = 0; kk < HCRED_KKW_K; kk++) s += (int64_t)rho[kk]*lo[kk];
                    uj = (int32_t)(((s % RNL_Q) + RNL_Q) % RNL_Q);
                }
                buf = (uint8_t *)malloc(11 + 2 + 1 + (size_t)3 * HCRED_KKW_G + 3);
                memcpy(buf, "HCRED-kkwon", 11); o += 11;
                { int ee = proof->online_e[k];
                  buf[o++] = (uint8_t)(ee >> 8); buf[o++] = (uint8_t)ee; }
                buf[o++] = (uint8_t)j;
                hcred_ser(buf + o, tv, HCRED_KKW_G); o += (size_t)3 * HCRED_KKW_G;
                hcred_ser(buf + o, &uj, 1); o += 3;
                hfscx_256(buf, o, NULL, com_ons + off); off += KEYBYTES;
                free(buf);
            }
        }
        free(targets);
        {
            uint8_t *buf2b = (uint8_t *)malloc(12 + (size_t)tau * (size_t)n_par * KEYBYTES);
            memcpy(buf2b, "HCRED-kkwhon", 12);
            memcpy(buf2b + 12, com_ons, (size_t)tau * (size_t)n_par * KEYBYTES);
            hfscx_256(buf2b, 12 + (size_t)tau * (size_t)n_par * KEYBYTES, NULL, h_on);
            free(buf2b);
        }
        free(com_ons);
    }

    pbars = (int32_t *)malloc(sizeof(int32_t) * (size_t)tau);
    {
        uint8_t c2mat[3 * KEYBYTES];
        memcpy(c2mat, h_pre, KEYBYTES);
        memcpy(c2mat + KEYBYTES, h_msk, KEYBYTES);
        memcpy(c2mat + 2 * KEYBYTES, h_on, KEYBYTES);
        hcred_kkw_fs_ints(pbars, "c2", 2, c2mat, sizeof c2mat, tau, n_par, 0);
    }
    for (k = 0; k < tau; k++)
        if (proof->online[k].pbar != (int)pbars[k]) { result = 0; goto done; }

done:
    free(gates); free(h_es); free(h_es_set);
    if (on_leaves) { for (k = 0; k < tau; k++) free(on_leaves[k]); free(on_leaves); }
    if (on_known)  { for (k = 0; k < tau; k++) free(on_known[k]);  free(on_known); }
    free(subset); free(online_sorted); free(rho); free(pbars);
    if (em_lam_in) { for (k = 0; k < tau; k++) free(em_lam_in[k]); free(em_lam_in); }
    if (em_lam_z)  { for (k = 0; k < tau; k++) free(em_lam_z[k]);  free(em_lam_z); }
    if (em_lam_xy) { for (k = 0; k < tau; k++) free(em_lam_xy[k]); free(em_lam_xy); }
    if (em_tvec)   { for (k = 0; k < tau; k++) free(em_tvec[k]);   free(em_tvec); }
    if (em_zz)     { for (k = 0; k < tau; k++) free(em_zz[k]);     free(em_zz); }
    return result;
}

/* Issuer-signature message: stmt_hash with "HCRED-issue" as context, truncated
   to its HIGH issuer_n bits (BITARRAY.md §4.4), so an issuer key of any Stern
   width signs it (TODO #383 stage 3; Python/Go HcredBindMsg). */
static void _hcred_bind_msg(BitArray *out,
                             const int32_t m_poly[HCRED_N],
                             const int32_t c_poly[HCRED_N],
                             const BitArray *seed_H,
                             const uint8_t syndr[SDF_SYNBYTES],
                             int issuer_n)
{
    uint8_t digest[KEYBYTES];
    hcred_stmt_hash(digest, m_poly, c_poly, seed_H, syndr,
                    (const uint8_t *)"HCRED-issue", 11);
    ba_zero_w(out, issuer_n);
    memcpy(out->b, digest, (size_t)ba_nbytes(out));
}

/* Issue credential: HPKS-Stern-F signature over (m, C, seed_H, y). */
static void hcred_issue(SternSig *sig,
                         const int32_t m_poly[HCRED_N],
                         const int32_t c_poly[HCRED_N],
                         const BitArray *seed_H,
                         const uint8_t syndr[SDF_SYNBYTES],
                         const BitArray *issuer_e,
                         const BitArray *issuer_seed,
                         FILE *urnd)
{
    BitArray msg = BA_INIT;
    _hcred_bind_msg(&msg, m_poly, c_poly, seed_H, syndr, issuer_seed->nbits);
    hpks_stern_f_sign(sig, &msg, issuer_e, issuer_seed, urnd);
}

/* Verify issuer's credential signature. Returns 1 if valid, 0 otherwise. */
static int hcred_cred_verify(const int32_t m_poly[HCRED_N],
                              const int32_t c_poly[HCRED_N],
                              const BitArray *seed_H,
                              const uint8_t syndr[SDF_SYNBYTES],
                              const SternSig *sig,
                              const BitArray *issuer_seed,
                              const uint8_t issuer_syndr[SDF_SYNBYTES])
{
    BitArray msg = BA_INIT;
    _hcred_bind_msg(&msg, m_poly, c_poly, seed_H, syndr, issuer_seed->nbits);
    return hpks_stern_f_verify(sig, &msg, issuer_seed, issuer_syndr);
}

/* hcred_issue / hcred_cred_verify for a long-form issuer key (TODO #382): the
 * issuer signs the whole 256-bit statement digest. */
static void hcred_issue_l(SternLSig *sig, const int32_t m_poly[HCRED_N],
                          const int32_t c_poly[HCRED_N], const BitArray *seed_H,
                          const uint8_t syndr[SDF_SYNBYTES], const uint8_t *issuer_e,
                          const uint8_t *issuer_seed, FILE *urnd)
{
    BitArray msg = BA_INIT;
    _hcred_bind_msg(&msg, m_poly, c_poly, seed_H, syndr, 256);
    hpks_stern_l_sign(sig, msg.b, issuer_e, issuer_seed, urnd);
}

static int hcred_cred_verify_l(const int32_t m_poly[HCRED_N], const int32_t c_poly[HCRED_N],
                               const BitArray *seed_H, const uint8_t syndr[SDF_SYNBYTES],
                               const SternLSig *sig, const uint8_t *issuer_seed,
                               const uint8_t *issuer_syn)
{
    BitArray msg = BA_INIT;
    _hcred_bind_msg(&msg, m_poly, c_poly, seed_H, syndr, 256);
    return hpks_stern_l_verify(sig, msg.b, issuer_seed, issuer_syn);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HCRED proof serialization / deserialization
 *
 * Wire format (matches Python codec.py encode_hcred_proof / decode_hcred_proof):
 *   4B n(BE) | 4B W(BE) | 4B rounds(BE)
 *   per round:
 *     3×KEYBYTES   coms
 *     hcred_round_outs_ser(n) outs   (every count below is at the proof's own n)
 *     KEYBYTES     seed_c
 *     KEYBYTES     seed_c1
 *     n×3          a1
 *     n×3          b1
 *     nb×3         g1        (nb = (n/2)·hcred_row_bits(n))
 *     nd×3         h1        (nd = 5n)
 *     1B           has_aux
 *     [if has_aux: n×3 aux_s | nb×3 aux_b | nd×3 aux_d]
 * ───────────────────────────────────────────────────────────────────────────── */

/* Serialize an HcredProof to a heap-allocated byte buffer.
 * Returns the buffer (caller must free()) and sets *out_len on success.
 * Returns NULL on allocation failure. */
static uint8_t *hcred_proof_serialize(const HcredProof *proof, size_t *out_len)
{
    int ri, j;
    const int n = proof->n, nb = hcred_nb(n), nd = hcred_nd(n);
    const size_t outs_per = hcred_round_outs_ser(n);
    size_t per_fixed = (size_t)3*KEYBYTES + outs_per + 2*KEYBYTES
                     + (size_t)3*(n + n + nb + nd) + 1;
    size_t per_aux   = (size_t)3*(n + nb + nd);
    size_t total = 12;
    for (ri = 0; ri < proof->rounds; ri++)
        total += per_fixed + (proof->rd[ri].has_aux ? per_aux : 0);

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return NULL;

    size_t off = 0;
    buf[off++] = (uint8_t)(n >> 24); buf[off++] = (uint8_t)(n >> 16);
    buf[off++] = (uint8_t)(n >> 8);  buf[off++] = (uint8_t)(n);
    buf[off++] = (uint8_t)(proof->W >> 24); buf[off++] = (uint8_t)(proof->W >> 16);
    buf[off++] = (uint8_t)(proof->W >> 8);  buf[off++] = (uint8_t)(proof->W);
    buf[off++] = (uint8_t)(proof->rounds >> 24); buf[off++] = (uint8_t)(proof->rounds >> 16);
    buf[off++] = (uint8_t)(proof->rounds >> 8);  buf[off++] = (uint8_t)(proof->rounds);

    for (ri = 0; ri < proof->rounds; ri++) {
        const HcredRound *rd = &proof->rd[ri];
        /* commitments */
        for (j = 0; j < 3; j++) { memcpy(buf + off, rd->coms[j], KEYBYTES); off += KEYBYTES; }
        /* output shares */
        _hcred_outs_ser(buf + off, &rd->outs, n); off += outs_per;
        /* seeds */
        memcpy(buf + off, rd->seed_c,  KEYBYTES); off += KEYBYTES;
        memcpy(buf + off, rd->seed_c1, KEYBYTES); off += KEYBYTES;
        /* linear masks */
        hcred_ser(buf + off, rd->a1, n);  off += (size_t)3*n;
        hcred_ser(buf + off, rd->b1, n);  off += (size_t)3*n;
        hcred_ser(buf + off, rd->g1, nb); off += (size_t)3*nb;
        hcred_ser(buf + off, rd->h1, nd); off += (size_t)3*nd;
        /* optional aux shares */
        buf[off++] = rd->has_aux ? 1 : 0;
        if (rd->has_aux) {
            hcred_ser(buf + off, rd->aux_s, n);  off += (size_t)3*n;
            hcred_ser(buf + off, rd->aux_b, nb); off += (size_t)3*nb;
            hcred_ser(buf + off, rd->aux_d, nd); off += (size_t)3*nd;
        }
    }
    *out_len = off;
    return buf;
}

/* Deserialize an HcredProof from bytes.
 * Returns 0 on success; -1 on truncation or n mismatch.
 * On success, proof->rd is heap-allocated; free with hcred_proof_free(). */
/* Nothing may follow the proof's last field (TODO #372).  With used == NULL a
 * body longer than the proof is an error; otherwise *used receives the bytes
 * the proof occupies, so the caller can name the excess. */
static int hcred_proof_deserialize(HcredProof *proof, const uint8_t *data,
                                   size_t data_len, size_t *used)
{
    int ri, j, ii;
    if (data_len < 12) return -1;
    int n      = (int)(((uint32_t)data[0]<<24)|((uint32_t)data[1]<<16)|
                       ((uint32_t)data[2]<<8)|data[3]);
    int W      = (int)(((uint32_t)data[4]<<24)|((uint32_t)data[5]<<16)|
                       ((uint32_t)data[6]<<8)|data[7]);
    int rounds = (int)(((uint32_t)data[8]<<24)|((uint32_t)data[9]<<16)|
                       ((uint32_t)data[10]<<8)|data[11]);
    if (!hcred_n_ok(n) || rounds < 1) return -1;   /* any listed width (TODO #383) */
    const int nb = hcred_nb(n), nd = hcred_nd(n), rows = n / 2;

    proof->n      = n;
    proof->W      = W;
    proof->rounds = rounds;
    proof->rd     = (HcredRound *)calloc((size_t)rounds, sizeof(HcredRound));
    if (!proof->rd) return -1;

    size_t off = 12;

#define _HPSER_NEED(x) do { \
    if (off + (size_t)(x) > data_len) { hcred_proof_free(proof); return -1; } \
} while(0)
#define _HPSER_D3(vec, cnt) do { \
    _HPSER_NEED(3*(size_t)(cnt)); \
    for (ii = 0; ii < (cnt); ii++) { \
        (vec)[ii] = (int32_t)(((uint32_t)data[off]<<16) | \
                              ((uint32_t)data[off+1]<<8) | \
                               (uint32_t)data[off+2]); \
        off += 3; \
    } \
} while(0)

    for (ri = 0; ri < rounds; ri++) {
        HcredRound *rd = &proof->rd[ri];
        /* commitments */
        for (j = 0; j < 3; j++) {
            _HPSER_NEED(KEYBYTES);
            memcpy(rd->coms[j], data + off, KEYBYTES); off += KEYBYTES;
        }
        /* output shares */
        for (j = 0; j < 3; j++) {
            _HPSER_D3(rd->outs.ter[j],    n);
            _HPSER_D3(rd->outs.bit[j],    nb);
            _HPSER_D3(rd->outs.del_sh[j], nd);
            _HPSER_D3(&rd->outs.wsh[j],   1);
            _HPSER_D3(rd->outs.s_out[j],  rows);
            _HPSER_D3(rd->outs.y_out[j],  rows);
            _HPSER_D3(rd->outs.rnd[j],    n);
        }
        /* seeds */
        _HPSER_NEED(2*KEYBYTES);
        memcpy(rd->seed_c,  data + off, KEYBYTES); off += KEYBYTES;
        memcpy(rd->seed_c1, data + off, KEYBYTES); off += KEYBYTES;
        /* linear masks */
        _HPSER_D3(rd->a1, n);
        _HPSER_D3(rd->b1, n);
        _HPSER_D3(rd->g1, nb);
        _HPSER_D3(rd->h1, nd);
        /* optional aux shares */
        _HPSER_NEED(1);
        rd->has_aux = data[off++];
        if (rd->has_aux) {
            _HPSER_D3(rd->aux_s, n);
            _HPSER_D3(rd->aux_b, nb);
            _HPSER_D3(rd->aux_d, nd);
        }
    }

#undef _HPSER_NEED
#undef _HPSER_D3
    if (used) *used = off;
    else if (off != data_len) { hcred_proof_free(proof); return -1; }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * QC-MDPC Niederreiter KEM + BGF decoder (TODO #126, Batch 2)
 *
 * Parameters:     BIKE-128, r=12323, d=71 (w=142), t=134 (TODO #276).
 * PRF seeding:    NL-FSCX v1 counter-mode XOF (HFSCX-256-DM path).
 * Hardness:       Quasi-cyclic syndrome decoding (QCSD).
 *
 * These replace the toy set r=523, d=15, t=18 that shipped through v6.7.3 and
 * was worth ~2^21 classical operations -- BELOW the 2^56-2^60 of the Stern-F
 * SIGNATURE at a quarter the length, because ISD tracks the RELATIVE distance
 * t/N.  TODO #276 measured that, and found t and d are set by ISD essentially
 * independently of r while r is then set by the DFR alone: at r=12323 the ISD
 * frontier lands on exactly BIKE-128's (t, d) = (134, 71) from an independent
 * direction, so the set is adopted verbatim rather than invented.  r's only
 * remaining job is the DFR, the one quantity this repository cannot measure and
 * BIKE has published.
 *
 * ADOPTING THE PARAMETERS MEANS ADOPTING THE DECODER.  BIKE's threshold rule is
 * affine in the SYNDROME WEIGHT; the rule that shipped with the toy set was
 * affine in d and ignored the syndrome entirely.  Each fails outright at the
 * other's d -- BIKE's floor of 36 exceeds a d=15 row, and the old rule stalls at
 * 47-of-71 as the syndrome thins (114 failures across the transition against
 * 30, at four times the iterations).  The DFR claim belongs to BIKE's decoder,
 * not to BIKE's (r, d, t) under an arbitrary one.  See SecurityProofs-5.md
 * §11.8.9.
 * ═══════════════════════════════════════════════════════════════════════════ */

#define QCMDPC_R       12323
#define QCMDPC_D       71
#define QCMDPC_T       134
#define QCMDPC_RBYTES  ((QCMDPC_R + 7) / 8)       /* 1541 */
#define QCMDPC_RWORDS  ((QCMDPC_R + 63) / 64)     /* 193  */
#define QCMDPC_NB_ITER 5

/* BIKE Level 1's threshold rule (BIKE spec §2.4.2): affine in the weight of the
 * private syndrome, with a floor.  The TRUNCATION is part of the rule and is the
 * one cross-language hazard here -- C's (int) cast, Go's int(), Python's int()
 * and Java's (int) all truncate toward zero and the operand is positive, so all
 * four floor it identically; anything that rounds instead would shift the
 * threshold by one over most of the syndrome-weight range. */
#define QCMDPC_TH_SLOPE   0.0069722
#define QCMDPC_TH_OFFSET  13.530
#define QCMDPC_TH_MIN     36

/* Gray band width.  BIKE's is 3; the toy set's decoder used 2. */
#define QCMDPC_TAU     3

/* ── FO transform with implicit rejection + weak-key screen (TODO #235) ──
 * Remediation of the two blockers TODO #218 §7 listed that are constructions
 * rather than parameter choices.  Neither changes the deployed parameters, and
 * neither makes this KEM production-ready — see SecurityProofs-5.md §11.8.7.
 *
 * Domain-separation tags live in hfscx_256_ds's namespace, where 0x01 (generic
 * digest), 0x02 (sign pre-hash) and 0x03 (AEAD-MAC) are already allocated. */
#define QCMDPC_DS_ZSEED  0x12   /* z, derived from the private polynomials */
/* BIKE's FO transform (TODO #447), with the hashes TODO #450 fixed
   (SecurityProofs-5.md §11.8.12).  0x10 and 0x11, the pre-#447 session-key tags,
   are retired; SecurityProofsCode/qcmdpc_fo_hash.py fails any other use of
   0x13-0x15. */
#define QCMDPC_DS_H      0x13   /* H: m -> e, the sampler's keystream   */
#define QCMDPC_DS_L      0x14   /* L: e -> the 32-byte mask on m        */
#define QCMDPC_DS_K      0x15   /* K: (m or z, c0, c1) -> session key   */
#define QCMDPC_MBYTES    32     /* m, c1 and z are 32 bytes             */

/* Weak-key screen: reject a private polynomial whose cyclic distance spectrum
 * contains a distance of multiplicity above this bound.
 *
 * 5 was read off a MEASURED DFR cliff at r=523, d=15 (TODO #218 §4).  TODO #276
 * believed that measurement could not be repeated here -- locating a cliff needs
 * a measurable DFR, which is what the parameter change exists to remove -- and
 * so stated a surrogate IN ADVANCE rather than fitting one: keep the screen a
 * tail cut costing under one keygen retry in 200, which gives 6 at d=71.  It
 * recorded that as a RETRY-BUDGET choice and not a cliff.
 *
 * TODO #285 measured the cliff after all, and the bound survives with room to
 * spare.  What is unmeasurable at these parameters is a DFR DIFFERENCE among
 * ORDINARY keys; a weak key does not fail rarely, it fails near 100% of the
 * time, so the cliff needs no such resolution.  It has moved from 6->7 at the
 * retired parameters to 31->32 here (SecurityProofs-5.md §11.8.7,
 * "Re-pointed at the deployed parameters"), leaving this bound conservative by
 * about 5x rather than tuned to an edge -- and the tail it cuts, multiplicity 7
 * upward, decodes indistinguishably from an accepted key at this width.  The
 * screen is cheap insurance against a class this decoder tolerates, which is a
 * change from the retired set where multiplicity 6 was both the highest honest
 * keygen reached and worth about ten times the average DFR.
 *
 * (An exact quantile match to the old 0.03% was tried first and discarded: it
 * sits at the sampler's resolution floor and flips between 6 and 7 with the
 * trial count.) */
#define QCMDPC_MAX_MULT  6

/* r-bit polynomial: QCMDPC_RWORDS uint64_t, little-endian (bit i = word[i>>6] bit i&63) */
typedef struct { uint64_t w[QCMDPC_RWORDS]; } QcPoly;

typedef struct {
    QcPoly   h0, h1;
    uint16_t sup0[QCMDPC_D], sup1[QCMDPC_D];
} QcMdpcPriv;

typedef struct { QcPoly h_pub; } QcMdpcPub;

/* ── Polynomial bit operations ── */

static inline int qcp_get(const QcPoly *p, int j) {
    return (int)((p->w[j >> 6] >> (j & 63)) & 1);
}
static inline void qcp_set(QcPoly *p, int j) {
    p->w[j >> 6] |= (uint64_t)1 << (j & 63);
}
static inline void qcp_flip(QcPoly *p, int j) {
    p->w[j >> 6] ^= (uint64_t)1 << (j & 63);
}
static void qcp_zero(QcPoly *p) { memset(p->w, 0, sizeof(p->w)); }
static void qcp_copy(QcPoly *dst, const QcPoly *src) { *dst = *src; }
static void qcp_xor(QcPoly *a, const QcPoly *b) {
    int i;
    for (i = 0; i < QCMDPC_RWORDS; i++) a->w[i] ^= b->w[i];
}
static int qcp_popcount(const QcPoly *p) {
    int i, n = 0;
    for (i = 0; i < QCMDPC_RWORDS; i++) n += __builtin_popcountll(p->w[i]);
    return n;
}

/* Canonical little-endian serialization — the byte order every language target
 * and every FO hash below agrees on. */
static void qcp_to_bytes(uint8_t out[QCMDPC_RBYTES], const QcPoly *p) {
    int i, k;
    memset(out, 0, QCMDPC_RBYTES);
    for (i = 0; i < QCMDPC_RWORDS; i++)
        for (k = 0; k < 8 && i * 8 + k < QCMDPC_RBYTES; k++)
            out[i * 8 + k] = (uint8_t)(p->w[i] >> (k * 8));
}

/* Bit-width of the last partially-used word, and the mask that keeps every
 * operation inside r bits.  A QcPoly's bits at and above r are invariantly
 * zero; the word-level shifts below are the only place that can break that, so
 * each of them trims (TODO #330). */
#define QCMDPC_TOPBITS (QCMDPC_R & 63)                      /* 35 */
#define QCMDPC_TOPMASK (QCMDPC_TOPBITS ? (((uint64_t)1 << QCMDPC_TOPBITS) - 1u) \
                                       : ~(uint64_t)0)
static inline void qcp_trim(QcPoly *p) {
    p->w[QCMDPC_RWORDS - 1] &= QCMDPC_TOPMASK;
}

/* out = in << s and out = in >> s over the whole RWORDS register, zero-filled.
 * out and in must not alias.  The `bo ?` guards are not decoration: a shift by
 * 64 - 0 is undefined, and that is the branch a naive version takes whenever
 * the shift lands on a word boundary. */
static void _qcp_shl(uint64_t *out, const uint64_t *in, int s) {
    int wo = s >> 6, bo = s & 63, i;
    for (i = QCMDPC_RWORDS - 1; i >= 0; i--) {
        uint64_t lo = (i - wo >= 0)     ? in[i - wo]     : 0;
        uint64_t hi = (i - wo - 1 >= 0) ? in[i - wo - 1] : 0;
        out[i] = bo ? ((lo << bo) | (hi >> (64 - bo))) : lo;
    }
}

static void _qcp_shr(uint64_t *out, const uint64_t *in, int s) {
    int wo = s >> 6, bo = s & 63, i;
    for (i = 0; i < QCMDPC_RWORDS; i++) {
        uint64_t lo = (i + wo     < QCMDPC_RWORDS) ? in[i + wo]     : 0;
        uint64_t hi = (i + wo + 1 < QCMDPC_RWORDS) ? in[i + wo + 1] : 0;
        out[i] = bo ? ((lo >> bo) | (hi << (64 - bo))) : lo;
    }
}

/* dst = ROL(src, j) mod (x^r - 1): bit i of src goes to bit (i+j)%r of dst.
 * The two halves are disjoint by construction -- the left shift supplies bits
 * j..r-1 and the right shift bits 0..j-1 -- so the OR is also an XOR. */
static void qcp_rotl(QcPoly *dst, const QcPoly *src, int j) {
    QcPoly wrap;
    int i;
    /* PRECONDITION, AND NEWLY LOAD-BEARING.  src's bits at and above r must be
     * zero.  The bit-by-bit predecessor IGNORED them -- it looped i < QCMDPC_R
     * -- so a stray high bit was harmless there and wraps to the WRONG position
     * here.  Every producer in this file maintains the invariant (qcp_set
     * bounds j, qcp_inv's mod-(x^r - 1) fold CLEARS the bit it folds, and every
     * mask operation below trims), and this guard is one AND per rotation so a
     * future producer that does not is an abort rather than a silent wrong
     * answer -- ba_nbytes' choke-point check from TODO #324, one type over. */
    if (src->w[QCMDPC_RWORDS - 1] & ~QCMDPC_TOPMASK) {
        fprintf(stderr, "qcp_rotl: QcPoly carries bits at or above r = %d\n",
                QCMDPC_R);
        exit(1);
    }
    j %= QCMDPC_R;
    if (j == 0) { *dst = *src; return; }
    _qcp_shl(dst->w, src->w, j);
    qcp_trim(dst);
    _qcp_shr(wrap.w, src->w, QCMDPC_R - j);
    for (i = 0; i < QCMDPC_RWORDS; i++) dst->w[i] |= wrap.w[i];
}

/* dst ^= ROL(src, j) mod (x^r - 1).
 *
 * WAS BIT-BY-BIT, with a `%` per bit (TODO #330).  It is called QCMDPC_D times
 * per qcp_mul_sparse and QCMDPC_R times per qcp_mul, so the private-syndrome
 * derivation alone ran 874 933 modulo operations and keygen's one qcp_mul ran
 * r times that.  Nothing about the result changed. */
static void qcp_xor_rol(QcPoly *dst, const QcPoly *src, int j) {
    QcPoly t;
    int i;
    qcp_rotl(&t, src, j);
    for (i = 0; i < QCMDPC_RWORDS; i++) dst->w[i] ^= t.w[i];
}

/* dst = src · Σ_{k∈sup} x^k  mod (x^r - 1) */
static void qcp_mul_sparse(QcPoly *dst, const QcPoly *src,
                            const uint16_t *sup, int d) {
    int k;
    qcp_zero(dst);
    for (k = 0; k < d; k++) qcp_xor_rol(dst, src, sup[k]);
}

/* dst = a · b mod (x^r - 1) — generic.
 *
 * THE LOOP IS OVER THE LIGHTER OPERAND, AND SINCE TODO #334 THIS FUNCTION
 * CHOOSES RATHER THAN THE CALL SITE.  Cyclic convolution over GF(2) is
 * commutative, so the two orders agree bit for bit; they cost one qcp_xor_rol
 * per set bit of whichever one is walked, so they do not cost the same.  TODO
 * #332 found ENCAPSULATION calling it as qcp_mul(e1, h_pub) — the SPARSE
 * operand in the a slot — walking h_pub's ~r/2 set bits instead of e1's
 * ~t/2, 5.237 ms against qcp_mul_sparse's 0.050 ms on the same draw, in all
 * four ports.
 *
 * IT FIXED THE CALL SITE AND LEFT THE TRAP, and wrote a false reason on the
 * way past: this comment said its remaining caller was "keygen's h1 · h0^-1,
 * where both operands are dense and there is nothing to choose".  h1 IS THE
 * PRIVATE KEY HALF, of weight exactly QCMDPC_D = 71, and h0^-1 is dense —
 * so every surviving caller in all four ports (keygen, `pkey --pubout`,
 * `kex --our-kem`) was transposed too, by a further ~87x.  #295's false-reason
 * shape, in the comment of the function the previous item had just measured;
 * the remedy is to stop asking the caller, since the next caller gets it wrong
 * again.  One qcp_popcount of each operand is 193 word loads against the
 * 13 703 word XORs the choice saves.
 *
 * It is also the better leak: the iteration count becomes min(wt(a), wt(b)),
 * which at every call site here is the PUBLIC constant QCMDPC_D rather than
 * the ~r/2 weight of a secret-derived inverse. */
static void qcp_mul(QcPoly *dst, const QcPoly *a, const QcPoly *b) {
    const QcPoly *walk = b, *shift = a;
    int j;
    if (qcp_popcount(a) < qcp_popcount(b)) { walk = a; shift = b; }
    qcp_zero(dst);
    for (j = 0; j < QCMDPC_R; j++)
        if (qcp_get(walk, j)) qcp_xor_rol(dst, shift, j);
}

/* ── Extended Euclid in GF(2)[x]: h^{-1} mod (x^r - 1) ── */
/* WORD-LEVEL since TODO #334, and the one place TODO #330's rewrite did not
 * reach: it bit-sliced the DECODER and moved keygen 264.4 -> 197.6 ms through
 * qcp_mul, leaving this function -- keygen's only other cost -- walking
 * uint8_t[3084] arrays one octet at a time.  Benchmark [54] then published the
 * consequence: C's qcmdpc_keygen at 198 ms against interpreted PYTHON's 48 ms,
 * the slowest of the four ports at one operation, because _qcp_inv does this
 * same algorithm on native big integers.
 *
 * Three changes, and the second is the larger one.  (1) The registers are
 * uint64_t, so every XOR and shift moves 8x the data.  (2) The DEGREE is
 * tracked instead of rescanned: a reduction step cancels the leading term by
 * construction, so the new degree is strictly below the old one and the scan
 * starts there -- the predecessor called _qceuc_deg FOUR times per step, each
 * from the top of the register.  (3) The swap is a POINTER swap where it was
 * five memcpy of the full register.  Nothing about the output changes: the
 * inverse mod (x^r - 1) is unique, and it is pinned by KAT/pem/kem_pub.pem,
 * KAT/operation_replay.json's qcmdpc_keygen row and test_kat_pem.sh.
 *
 * The old comment here read "134 -- fits degree 2r".  It was 134 at the
 * retired (523, 15, 18) parameters and has been 3084 since TODO #276 moved r
 * to 12323 -- a stale figure beside a live expression, which is the shape
 * check_docs_consistency.py check B looks for in the documents and nothing
 * looks for in a comment. */

#define _QCEUC_BYTES (2 * QCMDPC_RBYTES + 2)        /* 3084 — fits degree 2r */
#define _QCEUC_WORDS ((_QCEUC_BYTES + 7) / 8)       /* 386                   */

/* Degree of p, scanning DOWN from the word holding bit `from`.  The caller
 * guarantees p's bits above `from` are zero, which is why this is cheap. */
static int _qceuc_deg(const uint64_t *p, int from) {
    int i;
    /* `from < 0` means the caller just cancelled a degree-0 leading term, so
     * p is zero.  It is spelled out rather than left to `-1 >> 6`, whose
     * result is implementation-defined. */
    if (from < 0) return -1;
    i = from >> 6;
    if (i >= _QCEUC_WORDS) i = _QCEUC_WORDS - 1;
    for (; i >= 0; i--)
        if (p[i]) return i * 64 + (63 - __builtin_clzll(p[i]));
    return -1;
}

/* a ^= b << sh, over the low `words` limbs.  `words` is bounded by the caller
 * from the degree it is about to cancel, so the work tracks the LIVE PREFIX
 * rather than the register: a and b never exceed 193 of the 386 limbs, and
 * u0/u1 grow to that bound rather than starting at it.  The dropped carry at
 * i + wsh + 1 == words is provably zero -- deg(b << sh) is exactly the degree
 * `words` was sized from. */
static void _qceuc_xorsh(uint64_t *a, const uint64_t *b, int sh, int words) {
    int wsh = sh >> 6, ksh = sh & 63, i;
    if (words > _QCEUC_WORDS) words = _QCEUC_WORDS;
    if (ksh == 0) {
        for (i = 0; i + wsh < words; i++) a[i + wsh] ^= b[i];
    } else {
        for (i = 0; i + wsh < words; i++) {
            a[i + wsh] ^= b[i] << ksh;
            if (i + wsh + 1 < words) a[i + wsh + 1] ^= b[i] >> (64 - ksh);
        }
    }
}

/* Returns 1 on success, 0 if h not invertible mod (x^r - 1). */
static int qcp_inv(QcPoly *inv_out, const QcPoly *h) {
    uint64_t A[_QCEUC_WORDS], B[_QCEUC_WORDS];
    uint64_t U0[_QCEUC_WORDS], U1[_QCEUC_WORDS];
    uint64_t *a = A, *b = B, *u0 = U0, *u1 = U1, *t;
    int i, da, db, sh, du0, du1, nd;

    memset(A, 0, sizeof A); memset(B, 0, sizeof B);
    memset(U0, 0, sizeof U0); memset(U1, 0, sizeof U1);
    /* a = x^r + 1 (the modulus) */
    A[QCMDPC_R >> 6] |= (uint64_t)1 << (QCMDPC_R & 63);
    A[0] ^= 1;
    /* b = h.  A QcPoly is already little-endian uint64_t limbs, so this is a
     * limb copy where the byte-level version repacked 1541 octets. */
    for (i = 0; i < QCMDPC_RWORDS; i++) B[i] = h->w[i];
    U1[0] = 1;
    du0 = -1;                     /* u0 = 0 */
    du1 = 0;                      /* u1 = 1 */

    da = _qceuc_deg(a, QCMDPC_R);
    db = _qceuc_deg(b, QCMDPC_R - 1);
    for (;;) {
        /* The swap comes BEFORE the termination test, not after it.  The
         * byte-level predecessor recomputed both degrees from the arrays at
         * the top of every iteration, so `b == 0` was observed on the pass
         * after the swap that put a zero there; tracking the degrees instead
         * means the swap must be the thing that exposes it, or the loop takes
         * one more reduction step against an empty divisor. */
        if (da < db) {
            t = a;  a  = b;  b  = t;
            t = u0; u0 = u1; u1 = t;
            i = da;  da  = db;  db  = i;
            i = du0; du0 = du1; du1 = i;
        }
        if (db < 0) break;          /* b == 0: a holds the gcd */
        sh = da - db;
        /* The Bezout side needs its OWN degree bound, and the obvious one does
         * not work: `uw` limbs plus `sh` bits rounds UP once per step, and
         * there are ~r steps, so a limb count grown that way runs away from
         * the register while the coefficient itself stays below degree r.  The
         * first draft of this did exactly that and silently clamped -- the
         * clamp dropped only zero limbs, so every vector still passed.  So
         * track the DEGREE: u1 << sh has degree du1 + sh, nothing cancels in
         * general, and the bound grows by sh rather than by sh and one. */
        nd = (du1 < 0) ? du0 : (du1 + sh > du0 ? du1 + sh : du0);
        if (nd >= _QCEUC_WORDS * 64) {
            /* Unreachable: deg u < r = QCMDPC_R and the register is 2r.  An
             * abort rather than a clamp, because a clamp here hands back a
             * WRONG inverse -- qcp_rotl's choke-point guard, one function
             * over. */
            fprintf(stderr, "qcp_inv: Bezout degree %d exceeds %d bits\n",
                    nd, _QCEUC_WORDS * 64);
            exit(1);
        }
        _qceuc_xorsh(a, b, sh, (da >> 6) + 1);
        if (nd >= 0) _qceuc_xorsh(u0, u1, sh, (nd >> 6) + 1);
        du0 = nd;
        da = _qceuc_deg(a, da - 1);   /* the leading term just cancelled */
    }
    if (da != 0 || !(a[0] & 1)) return 0;

    /* Reduce u0 mod (x^r - 1): bit k < r becomes bit k XOR bit (k + r), and
     * every bit at or above r is cleared.  u0's degree is below 2r, so one
     * pass suffices; the byte-level predecessor visited all 24 672 bit
     * positions individually for the same result.  Sources sit at limb
     * i + wsh and the target at limb i, and i increases, so each limb is read
     * as a source (at step i - wsh) strictly before it is written. */
    {
        int wsh = QCMDPC_R >> 6, ksh = QCMDPC_R & 63;
        for (i = 0; i + wsh < _QCEUC_WORDS; i++) {
            uint64_t v = u0[i + wsh] >> ksh;
            if (ksh && i + wsh + 1 < _QCEUC_WORDS)
                v |= u0[i + wsh + 1] << (64 - ksh);
            u0[i] ^= v;
        }
        if (ksh) {
            u0[wsh] &= ((uint64_t)1 << ksh) - 1u;
            for (i = wsh + 1; i < _QCEUC_WORDS; i++) u0[i] = 0;
        } else {
            for (i = wsh; i < _QCEUC_WORDS; i++) u0[i] = 0;
        }
    }
    qcp_zero(inv_out);
    for (i = 0; i < QCMDPC_RWORDS; i++) inv_out->w[i] = u0[i];
    return 1;
}

/* ── NL-FSCX PRF — counter-mode XOF for QC-MDPC seeding ── */
/* block_i = nl_fscx_revolve_v1(ROL(seed⊕i, n/8), seed⊕i, n/4)  (n=256) */

typedef struct {
    BitArray seed;
    uint32_t ctr;
    uint8_t  buf[KEYBYTES];
    int      pos;
    /* H mode (TODO #447): when set, block_i = HFSCX-256-DS(0x13, hm || i_be32)
     * instead of the NL-FSCX block, and everything above the refill -- the
     * word, uniform-index and sparse-support draws -- is unchanged, so H is the
     * shipped sampler over a different keystream. */
    int      hmode;
    uint8_t  hm[QCMDPC_MBYTES];
} QcMdpcPrf;

/* Widest uniform draw the sampler serves.  Raising it needs the index types of
 * every consumer widened with it — see qcprf_sparse_support. */
#define QCPRF_MAX_IDX_BYTES 4

static void qcprf_init(QcMdpcPrf *prf, const uint8_t seed[KEYBYTES]) {
    ba_set_width(&prf->seed, KEYBITS);
    memcpy(prf->seed.b, seed, KEYBYTES);
    prf->ctr = 0;
    prf->pos = KEYBYTES;
    prf->hmode = 0;
}

/* The H stream for a 32-byte m (TODO #447). */
static void qcprf_init_h(QcMdpcPrf *prf, const uint8_t m[QCMDPC_MBYTES]) {
    ba_set_width(&prf->seed, KEYBITS);
    memset(prf->seed.b, 0, KEYBYTES);
    memcpy(prf->hm, m, QCMDPC_MBYTES);
    prf->ctr = 0;
    prf->pos = KEYBYTES;
    prf->hmode = 1;
}

static void qcprf_refill(QcMdpcPrf *prf) {
    BitArray x = BA_INIT, rolx = BA_INIT, block = BA_INIT;
    if (prf->hmode) {
        uint8_t in[QCMDPC_MBYTES + 4];
        memcpy(in, prf->hm, QCMDPC_MBYTES);
        in[QCMDPC_MBYTES]     = (uint8_t)(prf->ctr >> 24);
        in[QCMDPC_MBYTES + 1] = (uint8_t)(prf->ctr >> 16);
        in[QCMDPC_MBYTES + 2] = (uint8_t)(prf->ctr >>  8);
        in[QCMDPC_MBYTES + 3] = (uint8_t) prf->ctr;
        prf->ctr++;
        hfscx_256_ds(QCMDPC_DS_H, in, sizeof in, NULL, prf->buf);
        prf->pos = 0;
        explicit_bzero(in, sizeof in);
        return;
    }
    /* x = seed XOR ctr, the counter in the LOW four bytes.
     * This was the top four bytes until TODO #277.  Python, Go and Java all
     * XOR the counter into the low bits of the seed integer, so C alone
     * produced a different second and later block from the same seed — the
     * first block, where ctr is 0, agreed, and no vector or interop test ever
     * compared a seed's expansion across languages, which is why a 3-1 split
     * survived.  (Wraparound past 2^32 blocks would still diverge, since the
     * other three carry into a fifth byte; one keygen draws two.) */
    x = prf->seed;
    x.b[KEYBYTES - 4] ^= (uint8_t)(prf->ctr >> 24);
    x.b[KEYBYTES - 3] ^= (uint8_t)(prf->ctr >> 16);
    x.b[KEYBYTES - 2] ^= (uint8_t)(prf->ctr >>  8);
    x.b[KEYBYTES - 1] ^= (uint8_t) prf->ctr;
    prf->ctr++;
    ba_rol_k(&rolx, &x, KEYBYTES);          /* ROL by n/8 = 32 bits */
    nl_fscx_revolve_v1_ba(&block, &rolx, &x, I_VALUE);  /* n/4 = 64 steps */
    memcpy(prf->buf, block.b, KEYBYTES);
    prf->pos = 0;
}

/* The next nbytes of keystream, big-endian.  A block that cannot serve a whole
 * word is discarded rather than straddled, so a draw never depends on two
 * blocks.  At the two-byte width every block divides evenly and nothing is
 * discarded at all. */
static uint32_t qcprf_word(QcMdpcPrf *prf, int nbytes) {
    uint32_t w = 0;
    int k;
    if (prf->pos + nbytes > KEYBYTES) qcprf_refill(prf);
    for (k = 0; k < nbytes; k++) w = (w << 8) | prf->buf[prf->pos++];
    return w;
}

/* Bytes one uniform draw below m needs: the smallest w with 256^w >= m.
 * Sizing the draw from the modulus rather than fixing it at two bytes is what
 * lifts the sampler's ceiling (TODO #277).  It costs nothing where it matters:
 * w is 2 for every modulus below 65537, so the old r = 523 / 2r = 1046, the
 * deployed r = 12323 / 2r = 24646 and BIKE-192's moduli all consume the
 * keystream exactly as the 16-bit-only sampler did, and every pinned QC-MDPC
 * artifact still holds. */
static int qcprf_idx_bytes(uint32_t m) {
    int w = 1;
    while (w < QCPRF_MAX_IDX_BYTES && ((m - 1u) >> (8 * w)) != 0) w++;
    return w;
}

/* A uniform index in [0, m), by rejection sampling.
 * lim is computed in 64 bits deliberately: at the old uint16_t width a modulus
 * dividing 65536 made lim wrap to 0, and `w >= 0` on an unsigned word is
 * vacuously true, so the loop never exits and the compiler is entitled to
 * assume it never does — a hang with no diagnostic, not an error (TODO #277). */
static uint32_t qcprf_uniform_idx(QcMdpcPrf *prf, uint32_t m) {
    int nb;
    uint64_t span, lim;
    uint32_t w;
    /* m is a uint32_t, so four bytes always represent it and there is no
     * too-wide case to guard here; Python, whose ints are unbounded, does
     * carry that guard.  Zero is the only unservable value. */
    if (m == 0) {
        fputs("qcprf_uniform_idx: modulus must be >= 1\n", stderr);
        exit(1);
    }
    nb   = qcprf_idx_bytes(m);
    span = (uint64_t)1 << (8 * nb);
    lim  = (span / (uint64_t)m) * (uint64_t)m;
    do { w = qcprf_word(prf, nb); } while ((uint64_t)w >= lim);
    return (uint32_t)(w % m);
}

/* Sample d distinct positions in [0, r) — partial rejection sampling. */
static void qcprf_sparse_support(QcMdpcPrf *prf, uint32_t r, int d, uint16_t *out) {
    int n = 0, k;
    /* out is uint16_t here and in QcMdpcPriv/qcmdpc_encap, so this cap is the
     * binding one — it sits BELOW qcprf_uniform_idx's 32-bit draw width.
     * Widening the draw alone would just move the ceiling one line down. */
    if (r > 0x10000u) {
        fprintf(stderr, "qcprf_sparse_support: r=%lu exceeds the uint16_t index "
                        "arrays (65536); widen QcMdpcPriv.sup0/sup1 and "
                        "qcmdpc_encap's sup_e with it\n", (unsigned long)r);
        exit(1);
    }
    while (n < d) {
        uint16_t idx = (uint16_t)qcprf_uniform_idx(prf, r);
        int dup = 0;
        for (k = 0; k < n; k++) if (out[k] == idx) { dup = 1; break; }
        if (!dup) out[n++] = idx;
    }
}

/* ── QC-MDPC keygen ── */

/* Largest multiplicity in the multiset of cyclic distances within a support.
 * Distances fold to [1, r/2], and d(d-1)/2 = 105 pairs fit a uint8_t count. */
static int qcmdpc_max_multiplicity(const uint16_t *sup, int d, int r) {
    uint8_t cnt[QCMDPC_R / 2 + 1];
    int i, j, best = 0;
    memset(cnt, 0, sizeof(cnt));
    for (i = 0; i < d; i++) {
        for (j = i + 1; j < d; j++) {
            int dd = (sup[j] > sup[i]) ? sup[j] - sup[i] : sup[i] - sup[j];
            if (dd > r - dd) dd = r - dd;
            if (++cnt[dd] > best) best = cnt[dd];
        }
    }
    return best;
}

/* Is this private key acceptable to the weak-key screen?  Exposed so an
 * imported key can be screened too — qcmdpc_keygen is not the only way a
 * private key enters the system. */
static int qcmdpc_key_is_strong(const QcMdpcPriv *priv) {
    return qcmdpc_max_multiplicity(priv->sup0, QCMDPC_D, QCMDPC_R) <= QCMDPC_MAX_MULT
        && qcmdpc_max_multiplicity(priv->sup1, QCMDPC_D, QCMDPC_R) <= QCMDPC_MAX_MULT;
}

static void qcmdpc_keygen(QcMdpcPriv *priv, QcMdpcPub *pub, QcMdpcPrf *prf) {
    int k;
    for (;;) {
        qcprf_sparse_support(prf, QCMDPC_R, QCMDPC_D, priv->sup0);
        qcprf_sparse_support(prf, QCMDPC_R, QCMDPC_D, priv->sup1);
        /* Weak-key screen (TODO #235 Part 1) — before the inversion, which is
           the expensive half of a draw. */
        if (!qcmdpc_key_is_strong(priv)) continue;
        qcp_zero(&priv->h0); qcp_zero(&priv->h1);
        for (k = 0; k < QCMDPC_D; k++) {
            qcp_set(&priv->h0, priv->sup0[k]);
            qcp_set(&priv->h1, priv->sup1[k]);
        }
        QcPoly h0_inv;
        if (!qcp_inv(&h0_inv, &priv->h0)) continue;
        qcp_mul(&pub->h_pub, &priv->h1, &h0_inv);
        return;
    }
}

/* ── FO hashes: BIKE's transform (TODO #447; hashes fixed by TODO #450) ── */
/* Every hash on this path is domain-separated: HFSCX-256 is Merkle-Damgard, so
   length extension applies, and FO re-encryption hashes attacker-influenced
   data.  Byte layouts are SecurityProofs-5.md §11.8.12's: e0, e1 and c0 are r-bit
   little-endian strings of QCMDPC_RBYTES, and m, z and c1 are 32 bytes.

     H(m)       = the shipped weight-t sampler over 2r positions, fed by
                  HFSCX-256-DS(0x13, m || i_be32), i = 0, 1, ...
     L(e0, e1)  = HFSCX-256-DS(0x14, e0 || e1)
     K(x, c)    = HFSCX-256-DS(0x15, x || c0 || c1), x = m on success, z on
                  rejection */

/* (e0, e1) = H(m); sup_e1 receives e1's support (n_e1 entries) for the sparse
   product.  Always weight QCMDPC_T. */
static void qcmdpc_fo_h(QcPoly *e0, QcPoly *e1, uint16_t sup_e1[QCMDPC_T], int *n_e1,
                        const uint8_t m[QCMDPC_MBYTES]) {
    QcMdpcPrf hp;
    uint16_t sup_e[QCMDPC_T];
    int k, n = 0;
    qcprf_init_h(&hp, m);
    qcprf_sparse_support(&hp, 2u * QCMDPC_R, QCMDPC_T, sup_e);
    qcp_zero(e0); qcp_zero(e1);
    for (k = 0; k < QCMDPC_T; k++) {
        if (sup_e[k] < QCMDPC_R) qcp_set(e0, sup_e[k]);
        else { qcp_set(e1, sup_e[k] - QCMDPC_R);
               sup_e1[n++] = (uint16_t)(sup_e[k] - QCMDPC_R); }
    }
    *n_e1 = n;
    explicit_bzero(&hp, sizeof hp);
    explicit_bzero(sup_e, sizeof sup_e);
}

/* L(e0, e1) = HFSCX-256-DS(0x14, e0 || e1). */
static void qcmdpc_fo_l(uint8_t out[QCMDPC_MBYTES], const QcPoly *e0, const QcPoly *e1) {
    uint8_t buf[2 * QCMDPC_RBYTES];
    qcp_to_bytes(buf,                  e0);
    qcp_to_bytes(buf + QCMDPC_RBYTES,  e1);
    hfscx_256_ds(QCMDPC_DS_L, buf, sizeof buf, NULL, out);
    explicit_bzero(buf, sizeof buf);
}

/* K(x, c0, c1) = HFSCX-256-DS(0x15, x || c0 || c1). */
static void qcmdpc_fo_k(BitArray *K_out, const uint8_t x[QCMDPC_MBYTES],
                        const QcPoly *c0, const uint8_t c1[QCMDPC_MBYTES]) {
    uint8_t buf[QCMDPC_MBYTES + QCMDPC_RBYTES + QCMDPC_MBYTES];
    memcpy(buf, x, QCMDPC_MBYTES);
    qcp_to_bytes(buf + QCMDPC_MBYTES, c0);
    memcpy(buf + QCMDPC_MBYTES + QCMDPC_RBYTES, c1, QCMDPC_MBYTES);
    ba_set_width(K_out, KEYBITS);
    hfscx_256_ds(QCMDPC_DS_K, buf, sizeof buf, NULL, K_out->b);
    explicit_bzero(buf, sizeof buf);
}

/* z = HFSCX-256-DS(0x12, h0 || h1) — the implicit-rejection secret.
   FO needs z to be secret and unpredictable, not independent of the key, so it
   is derived rather than stored: the private-key PEM is unchanged, and an
   imported key gets the same z as the one that generated it.  Derived from the
   polynomials rather than the support arrays because the polynomials are
   canonical — support order depends on sampling order and does not survive a
   PEM round-trip. */
static void qcmdpc_z_seed(const QcMdpcPriv *priv, uint8_t z[32]) {
    uint8_t buf[2 * QCMDPC_RBYTES];
    qcp_to_bytes(buf,                  &priv->h0);
    qcp_to_bytes(buf + QCMDPC_RBYTES,  &priv->h1);
    hfscx_256_ds(QCMDPC_DS_ZSEED, buf, sizeof buf, NULL, z);
}

/* ── QC-MDPC encapsulate — BIKE's transform (TODO #447) ── */
/* m = the PRF's first 32 bytes; (e0, e1) = H(m);
   c0 = e0 + e1·h_pub;  c1 = m XOR L(e0, e1);  K = K(m, c0, c1).
   The sender no longer chooses e: it chooses m, and e follows from it, which is
   what lets decapsulation check H(m') = e' (TODO #445's finding). */

static void qcmdpc_encap(QcPoly *c0_out, uint8_t c1_out[QCMDPC_MBYTES], BitArray *K_out,
                          const QcMdpcPub *pub, QcMdpcPrf *prf) {
    uint16_t sup_e1[QCMDPC_T];
    uint8_t m[QCMDPC_MBYTES], l[QCMDPC_MBYTES];
    QcPoly e0, e1, e1h;
    int k, n_e1 = 0;
    for (k = 0; k < QCMDPC_MBYTES; k += 4) {
        uint32_t w = qcprf_word(prf, 4);
        m[k] = (uint8_t)(w >> 24); m[k + 1] = (uint8_t)(w >> 16);
        m[k + 2] = (uint8_t)(w >> 8); m[k + 3] = (uint8_t)w;
    }
    qcmdpc_fo_h(&e0, &e1, sup_e1, &n_e1, m);
    /* h_pub · e1, and the operand order is load-bearing: qcp_mul loops over its
       SECOND argument, so qcp_mul(&e1, &pub->h_pub) walked h_pub's ~6162 set
       bits where e1 has ~t/2 = 67.  qcp_mul_sparse takes the support directly
       and is the function #276 and #330 built for exactly this shape
       (TODO #332).  Bit-identical — cyclic convolution commutes. */
    qcp_mul_sparse(&e1h, &pub->h_pub, sup_e1, n_e1);
    qcp_copy(c0_out, &e0);
    qcp_xor(c0_out, &e1h);
    qcmdpc_fo_l(l, &e0, &e1);
    for (k = 0; k < QCMDPC_MBYTES; k++) c1_out[k] = (uint8_t)(m[k] ^ l[k]);
    qcmdpc_fo_k(K_out, m, c0_out, c1_out);
    explicit_bzero(m, sizeof m);
    explicit_bzero(l, sizeof l);
    explicit_bzero(&e0, sizeof e0);
    explicit_bzero(&e1, sizeof e1);
}

/* ── Bit-sliced unsatisfied-parity counters (TODO #330) ── */
/* TODO #276 rewrote the BGF decoder's UPC pass bit-sliced in PYTHON and its own
 * checklist said "first".  There was never a second: C, Go and Java carried the
 * per-position O(r*d) loop in the deployed BIKE-128 KEM, which at these
 * parameters is QCMDPC_D * QCMDPC_R = 874 933 iterations per plane per decoder
 * iteration, each with two integer divisions.  This is that rewrite, ported
 * from the Python rather than redesigned -- #294's and #296's precedent that
 * the right move is to adopt the port that is correct.
 *
 * Plane i holds bit i of EVERY position's counter, so one carry-save add per
 * support element replaces r separate increments. */

/* Sized from QCMDPC_D, not fixed: TODO #276's Python used four planes, which
 * saturate at 15 -- exactly the RETIRED d -- and are silently wrong at 71.  A
 * counter that saturates produces a smaller UPC, i.e. fewer flips and a higher
 * DFR, with nothing to observe. */
#define QCMDPC_NPLANE 7
_Static_assert(QCMDPC_NPLANE >= 4 && QCMDPC_D < (1 << QCMDPC_NPLANE),
    "QCMDPC_NPLANE must represent a count up to QCMDPC_D (TODO #330)");

static void qcp_and(QcPoly *dst, const QcPoly *a, const QcPoly *b) {
    int i;
    for (i = 0; i < QCMDPC_RWORDS; i++) dst->w[i] = a->w[i] & b->w[i];
}

static void qcp_andnot(QcPoly *dst, const QcPoly *b) {   /* dst &= ~b */
    int i;
    for (i = 0; i < QCMDPC_RWORDS; i++) dst->w[i] &= ~b->w[i];
}

/* c[i] = bit i of upc[j] for every j, where upc[j] = Σ_{k∈sup} s[(j+k) % r].
 * bit j of ROL(s, r-k) is bit (j+k) % r of s, which is the whole trick: the r
 * reads of one support element become one rotation. */
static void qcp_upc_planes(QcPoly c[QCMDPC_NPLANE], const QcPoly *s,
                            const uint16_t *sup, int d) {
    QcPoly v, cy;
    int k, i, w;
    for (i = 0; i < QCMDPC_NPLANE; i++) qcp_zero(&c[i]);
    for (k = 0; k < d; k++) {
        qcp_rotl(&v, s, (QCMDPC_R - sup[k]) % QCMDPC_R);
        /* Every plane, every time (TODO #448).  This loop used to stop once
         * the carry died out, which happens sooner the sparser s is -- so a
         * decodable syndrome (light) ran fewer planes than an undecodable one
         * (dense), and that alone kept the success/failure timing channel
         * open after the decoder's early exit was removed: 2.85 ms against
         * 3.47 ms.  A zero carry XORs in nothing, so the counters are
         * unchanged.  Go, Python and Java keep their break: their big-integer
         * arithmetic is variable-time regardless (SECURITY.md). */
        for (i = 0; i < QCMDPC_NPLANE; i++) {
            for (w = 0; w < QCMDPC_RWORDS; w++) {
                uint64_t x = c[i].w[w], y = v.w[w];
                cy.w[w] = x & y;
                c[i].w[w] = x ^ y;
            }
            v = cy;
        }
    }
}

/* out[j] = 1 iff the counter at position j is >= th, compared MSB first.
 *
 * Total rather than merely correct over the reachable range: at BIKE-128 the
 * threshold rule tops out at 99, but a th outside [1, 2^NPLANE) would
 * otherwise be read modulo 2^NPLANE.  The same two guards are in all four
 * ports so the representation cannot diverge on an unreachable input. */
static void qcp_mask_ge(QcPoly *out, const QcPoly c[QCMDPC_NPLANE], int th) {
    QcPoly gt, eq;
    int i, w;
    if (th <= 0) {
        for (w = 0; w < QCMDPC_RWORDS; w++) out->w[w] = ~(uint64_t)0;
        qcp_trim(out);
        return;
    }
    if (th >= (1 << QCMDPC_NPLANE)) { qcp_zero(out); return; }
    qcp_zero(&gt);
    for (w = 0; w < QCMDPC_RWORDS; w++) eq.w[w] = ~(uint64_t)0;
    /* Branch-free in th's bits (TODO #448): th follows the syndrome weight, so
     * a branch per bit ran a different instruction mix for a dense syndrome
     * than for a light one.  m is all-ones where th's bit is 1: then gt is
     * untouched and eq keeps c; where it is 0, gt gains eq & c and eq keeps
     * ~c -- the two arms of the branch this replaced, bit for bit. */
    for (i = QCMDPC_NPLANE - 1; i >= 0; i--) {
        const uint64_t m = (uint64_t)0 - (uint64_t)((th >> i) & 1);
        for (w = 0; w < QCMDPC_RWORDS; w++) {
            gt.w[w] |= ~m & eq.w[w] & c[i].w[w];
            eq.w[w] &= ~(c[i].w[w] ^ m);
        }
    }
    for (w = 0; w < QCMDPC_RWORDS; w++) out->w[w] = gt.w[w] | eq.w[w];
    qcp_trim(out);
}

/* ── BGF decoder ── */
/* Recovers (e0, e1) from syn_pub using the private sparse supports.
   Returns 1 on success, 0 if syndrome weight nonzero after NB_ITER.
   e0_out/e1_out are written on BOTH paths (TODO #448), so a caller can do the
   same work either way; on failure they hold the decoder's last state, which
   means nothing and must not be used as an error vector. */

static int qcmdpc_bgf_decode(QcPoly *e0_out, QcPoly *e1_out,
                              const QcPoly *syn_pub,
                              const QcMdpcPriv *priv) {
    QcPoly s, e0, e1, tmp;
    QcPoly c0[QCMDPC_NPLANE], c1[QCMDPC_NPLANE];
    QcPoly black0, black1, gray0, gray1;
    int it, pass;
    int th_floor = (QCMDPC_D + 1) / 2 + 1;  /* = 37; BIKE's masked-pass floor */

    /* Private syndrome: s = syn_pub · h0 */
    qcp_mul_sparse(&s, syn_pub, priv->sup0, QCMDPC_D);
    qcp_zero(&e0); qcp_zero(&e1);

    /* FIXED ITERATION COUNT (TODO #448): no early exit when s reaches 0.  The
     * early exit made the iteration count, and so the time, separate a decode
     * success from a failure -- the GJS reaction signal (TODO #330).  Removing
     * it changes no output: once s = 0 every counter is 0, below the floor of
     * QCMDPC_TH_MIN = 36, so no later pass flips anything. */
    for (it = 0; it < QCMDPC_NB_ITER; it++) {

        /* BIKE L1: th = max(floor(slope·|s| + offset), QCMDPC_TH_MIN).  The
         * threshold falls as the syndrome thins, which is the whole difference
         * from the rule this replaced: that one was a constant in d and stalled
         * once the remaining syndrome could no longer meet it. */
        int th = (int)(QCMDPC_TH_SLOPE * (double)qcp_popcount(&s) + QCMDPC_TH_OFFSET);
        if (th < QCMDPC_TH_MIN) th = QCMDPC_TH_MIN;

        /* Black (≥th) and gray (≥th-τ, excluding black) as MASKS rather than
         * position lists.  Both are read off the syndrome BEFORE any flip in
         * either group is applied, exactly as the per-position version read its
         * upc array once and then walked it. */
        qcp_upc_planes(c0, &s, priv->sup0, QCMDPC_D);
        qcp_upc_planes(c1, &s, priv->sup1, QCMDPC_D);
        qcp_mask_ge(&black0, c0, th);
        qcp_mask_ge(&black1, c1, th);
        qcp_mask_ge(&gray0,  c0, th - QCMDPC_TAU);
        qcp_mask_ge(&gray1,  c1, th - QCMDPC_TAU);
        qcp_andnot(&gray0, &black0);
        qcp_andnot(&gray1, &black1);

        /* A whole group's flips in one multiply.  Not an approximation: each
         * flip at j contributes ROL(h_b, j) to the syndrome and XOR is
         * commutative, so the group's contribution is h_b times the OR of its
         * positions -- which is what qcp_mul_sparse of the mask computes. */
        qcp_xor(&e0, &black0);
        qcp_mul_sparse(&tmp, &black0, priv->sup0, QCMDPC_D);
        qcp_xor(&s, &tmp);
        qcp_xor(&e1, &black1);
        qcp_mul_sparse(&tmp, &black1, priv->sup1, QCMDPC_D);
        qcp_xor(&s, &tmp);

        if (it == 0) {
            /* BGF: re-check black then gray with th_floor */
            for (pass = 0; pass < 2; pass++) {
                const QcPoly *g0 = (pass == 0) ? &black0 : &gray0;
                const QcPoly *g1 = (pass == 0) ? &black1 : &gray1;
                QcPoly f0, f1, k0, k1;
                qcp_upc_planes(c0, &s, priv->sup0, QCMDPC_D);
                qcp_upc_planes(c1, &s, priv->sup1, QCMDPC_D);
                qcp_mask_ge(&f0, c0, th_floor);
                qcp_mask_ge(&f1, c1, th_floor);
                qcp_and(&k0, &f0, g0);
                qcp_and(&k1, &f1, g1);
                qcp_xor(&e0, &k0);
                qcp_mul_sparse(&tmp, &k0, priv->sup0, QCMDPC_D);
                qcp_xor(&s, &tmp);
                qcp_xor(&e1, &k1);
                qcp_mul_sparse(&tmp, &k1, priv->sup1, QCMDPC_D);
                qcp_xor(&s, &tmp);
            }
        }
    }

    /* No early return on either path (TODO #448): the syndrome is
     * OR-accumulated over every word.  The qcp_is_zero this replaced stopped
     * at the first nonzero word, and had no other caller, so it is gone. */
    {
        uint64_t acc = 0;
        int w;
        for (w = 0; w < QCMDPC_RWORDS; w++) acc |= s.w[w];
        *e0_out = e0; *e1_out = e1;
        return (int)(((acc | (0 - acc)) >> 63) ^ 1);
    }
}

/* ── QC-MDPC decapsulate — BIKE's FO transform with implicit rejection ── */
/* (TODO #235 Part 2; transform since TODO #447.)  Always produces a key.  The
   decoder recovers e' from c0, m' = c1 XOR L(e'), and the key is K(m', c) only if
   the decoder succeeded AND H(m') = e'; otherwise it is K(z, c), a pseudorandom
   function of the private key and the ciphertext.  The caller cannot tell the two
   apart, which is what removes the GJS reaction oracle TODO #218 §5 measured.  A
   DFR event surfaces as a shared secret the peer disagrees with, not as a
   failure signal — see tests/cli/lib_dfr.sh.

   Rigidity check.  Decoder success is the re-encryption identity on c0:
   qcmdpc_bgf_decode returns 1 only when e0·h0 + e1·h1 == c0·h0, and h0 is
   invertible by construction, so that holds iff e0 + e1·h_pub == c0.  H(m') = e'
   is the rest of FO's re-encryption: it holds iff c1 is m' masked by L(e') for the
   m' that generates e', so (c0, c1) is exactly what an honest sender holding m'
   sends.  Before TODO #447 only the weight of e' was checked, and a sender could
   pick any decodable e — including #445's, which never decodes for any key.
   H(m') always has weight t, so the weight check is subsumed.  Decapsulation
   still needs no h_pub.

   Timing (TODO #448): the decoder and this function do the same work on the
   success and the failure path, in C.  Implicit rejection closes the
   *protocol-level* oracle; #448 closed the timing one, as measured below.

   THE JUSTIFICATION THIS USED TO CARRY RESTED ON RETIRED PARAMETERS (TODO
   #330).  It said timing was "out of scope at these parameters", citing
   SecurityProofs-5.md §11.8.7 -- whose own wording is "AT THESE PARAMETERS that
   is not the binding constraint", written at v3.3.0 / TODO #235 when the
   instance was (r, d, t) = (523, 15, 18), worth ~2^21 classical.  Timing was
   moot there because the KEM was breakable outright.  TODO #276 adopted
   BIKE-128 four majors later and INVERTED that: at ~2^128 a channel separating
   decode success from decode failure is a candidate cheapest attack, and for
   QC-MDPC it is specifically the GJS reaction signal against the PRIVATE KEY --
   the attack §11.8.7's own table measures.  The out-of-scope sentence did not
   move with the parameters and is withdrawn rather than re-pointed.

   What is true today, measured rather than argued.  The decoder is bit-sliced
   (TODO #330), so it never indexes on secret data.  Since TODO #448 it also
   runs the same instruction sequence for every syndrome:
     - all QCMDPC_NB_ITER iterations, with no exit when s reaches 0 (a no-op:
       every counter is then 0, below QCMDPC_TH_MIN);
     - every carry plane in qcp_upc_planes, with no stop when the carry dies;
     - a branch-free qcp_mask_ge, whose threshold follows the syndrome weight;
     - an OR-accumulated success flag, and here both candidate inputs to K
       (m' and z) and a masked select.
   #330 deferred the fixed iteration count on the ground that it would change
   the DFR.  It does not: the extra iterations flip nothing, so no output
   changes.  SecurityProofsCode/dudect_timing_audit.c Batch 10 measures the
   decoder on two axes and this function on a third; SecurityProofs-7.md §11.11
   Batch 10 records the numbers.  Go, Python and Java are NOT covered: their
   big-integer arithmetic is variable-time regardless (SECURITY.md).

   Since TODO #447, H(m') is a rejection sampler, so its draw count depends on m'.  That
   is a function of hash output alone, distributed the same on the success and
   the failure path, and it is what BIKE's own sampler does.  #448's audit does
   not cover it. */

static void qcmdpc_decap_bgf(BitArray *K_out, const QcPoly *c0,
                              const uint8_t c1[QCMDPC_MBYTES], const QcMdpcPriv *priv) {
    QcPoly e0, e1, g0, g1;
    uint16_t sup_g1[QCMDPC_T];
    uint8_t m2[QCMDPC_MBYTES], l[QCMDPC_MBYTES], z[QCMDPC_MBYTES];
    uint64_t ok, diff = 0, m;
    int i, n_g1;
    /* One K call over a masked-selected x (TODO #448's rule): both candidate
     * inputs are computed on every path, and nothing branches on the verdict. */
    ok = (uint64_t)qcmdpc_bgf_decode(&e0, &e1, c0, priv);
    qcmdpc_fo_l(l, &e0, &e1);
    for (i = 0; i < QCMDPC_MBYTES; i++) m2[i] = (uint8_t)(c1[i] ^ l[i]);
    qcmdpc_fo_h(&g0, &g1, sup_g1, &n_g1, m2);
    for (i = 0; i < QCMDPC_RWORDS; i++)
        diff |= (g0.w[i] ^ e0.w[i]) | (g1.w[i] ^ e1.w[i]);
    ok &= ((diff | (0 - diff)) >> 63) ^ 1;
    m = 0 - ok;
    qcmdpc_z_seed(priv, z);
    for (i = 0; i < QCMDPC_MBYTES; i++)
        z[i] = (uint8_t)((m2[i] & (uint8_t)m) | (z[i] & (uint8_t)~m));
    qcmdpc_fo_k(K_out, z, c0, c1);
    explicit_bzero(z, sizeof z);
    explicit_bzero(m2, sizeof m2);
    explicit_bzero(l, sizeof l);
    explicit_bzero(&e0, sizeof e0); explicit_bzero(&e1, sizeof e1);
    explicit_bzero(&g0, sizeof g0); explicit_bzero(&g1, sizeof g1);
    explicit_bzero(sup_g1, sizeof sup_g1);
}


/* ── HPKE-RNL-KEM: a Saber-style LWR KEM on HKEX-RNL's ring (TODO #455) ──
 * SPEC.md §9.5 is normative; SecurityProofs-10.md §11.99 the analysis.  The
 * Python suite's rnl_kem_* is the reference these functions match byte for
 * byte (KAT/operation_replay.json pins them).  p = 1024 and T = 8, not the key
 * exchange's 4096: one-bit encryption against q/4 affords the coarser rounding,
 * bounded below 2^-307 per ciphertext (rnl_kem_lwr.py §3).
 *
 * Tags: 0x16 G, 0x17 H, 0x18 KDF, 0x19 the expander (TODO #450's rule: no
 * other site uses them; qcmdpc_fo_hash.py's census holds that).
 *
 * Constant time: decapsulation computes both candidate KDF inputs and selects
 * by mask, and its ciphertext comparison accumulates a difference rather than
 * returning early (TODO #448's rule).  The decode of each bit is branch-free. */

#define RNL_KEM_P         1024
#define RNL_KEM_T         8
#define RNL_KEM_PBITS     10
#define RNL_KEM_TBITS     3
#define RNL_KEM_MBITS     256
#define RNL_KEM_SEEDBYTES 32
#define RNL_KEM_PKBYTES   (RNL_KEM_SEEDBYTES + RNL_N * RNL_KEM_PBITS / 8)          /* 1312 */
#define RNL_KEM_UBYTES    (RNL_N * RNL_KEM_PBITS / 8)                               /* 1280 */
#define RNL_KEM_CTBYTES   (RNL_KEM_UBYTES + RNL_KEM_MBITS * RNL_KEM_TBITS / 8)     /* 1376 */
#define RNL_KEM_SKBYTES   64
#define RNL_KEM_SSBYTES   32

#define RNL_KEM_DS_G 0x16
#define RNL_KEM_DS_H 0x17
#define RNL_KEM_DS_K 0x18
#define RNL_KEM_DS_X 0x19

_Static_assert(RNL_KEM_PKBYTES == 1312 && RNL_KEM_CTBYTES == 1376,
               "HPKE-RNL-KEM sizes are part of the wire format");

/* X(dom, seed) block i = HFSCX-256-DS(0x19, dom || seed || i_be32). */
static void rnl_kem_xblock(uint8_t out[32], uint8_t dom, const uint8_t seed[32], uint32_t i)
{
    uint8_t in[1 + 32 + 4];
    in[0] = dom;
    memcpy(in + 1, seed, 32);
    in[33] = (uint8_t)(i >> 24); in[34] = (uint8_t)(i >> 16);
    in[35] = (uint8_t)(i >> 8);  in[36] = (uint8_t)i;
    hfscx_256_ds(RNL_KEM_DS_X, in, sizeof in, NULL, out);
    explicit_bzero(in, sizeof in);
}

/* a in R_q: 17-bit windows of 3 bytes, ten per block, kept when < q. */
static void rnl_kem_uniform(int32_t a[RNL_N], const uint8_t seed_a[32])
{
    uint8_t blk[32];
    uint32_t ctr = 0;
    int n = 0, j;
    while (n < RNL_N) {
        rnl_kem_xblock(blk, 0x00, seed_a, ctr++);
        for (j = 0; j < 30 && n < RNL_N; j += 3) {
            uint32_t v = (((uint32_t)blk[j] << 16) | ((uint32_t)blk[j + 1] << 8)
                          | blk[j + 2]) & 0x1FFFFu;
            if (v < RNL_Q) a[n++] = (int32_t)v;
        }
    }
}

/* CBD(1) from a seed: n/4 stream bytes, _rnl_cbd_poly's bit layout. */
static void rnl_kem_cbd1(int32_t s[RNL_N], const uint8_t seed[32])
{
    uint8_t raw[RNL_N / 4];
    uint32_t ctr;
    int i;
    for (ctr = 0; ctr < RNL_N / 4 / 32; ctr++)
        rnl_kem_xblock(raw + 32 * ctr, 0x01, seed, ctr);
    for (i = 0; i < RNL_N; i++) {
        int off = (i & 3) * 2;
        int a = (raw[i >> 2] >> off) & 1, b = (raw[i >> 2] >> (off + 1)) & 1;
        s[i] = (int32_t)((a - b + RNL_Q) % RNL_Q);
    }
    explicit_bzero(raw, sizeof raw);
}

/* Little-endian bit packing: coefficient i at bits [i*bits, (i+1)*bits). */
static void rnl_kem_pack(uint8_t *out, const int32_t *c, int count, int bits)
{
    int i, k;
    memset(out, 0, (size_t)(count * bits / 8));
    for (i = 0; i < count; i++)
        for (k = 0; k < bits; k++) {
            int pos = i * bits + k;
            out[pos >> 3] |= (uint8_t)(((c[i] >> k) & 1) << (pos & 7));
        }
}

static void rnl_kem_unpack(int32_t *c, const uint8_t *in, int count, int bits)
{
    int i, k;
    for (i = 0; i < count; i++) {
        int32_t v = 0;
        for (k = 0; k < bits; k++) {
            int pos = i * bits + k;
            v |= (int32_t)((in[pos >> 3] >> (pos & 7)) & 1) << k;
        }
        c[i] = v;
    }
}

static void rnl_kem_h(uint8_t out[32], const uint8_t *data, size_t len)
{
    hfscx_256_ds(RNL_KEM_DS_H, data, len, NULL, out);
}

/* K = HFSCX-256-DS(0x18, x || H(ct)) */
static void rnl_kem_kdf(uint8_t out[32], const uint8_t x[32], const uint8_t ct[RNL_KEM_CTBYTES])
{
    uint8_t in[64];
    memcpy(in, x, 32);
    rnl_kem_h(in + 32, ct, RNL_KEM_CTBYTES);
    hfscx_256_ds(RNL_KEM_DS_K, in, sizeof in, NULL, out);
    explicit_bzero(in, sizeof in);
}

/* (Kbar, r) = G(m, H(pk)): HFSCX-256-DS(0x16, 0x00|0x01 || m || H(pk)) */
static void rnl_kem_g(uint8_t kbar[32], uint8_t r[32], const uint8_t m[32], const uint8_t hpk[32])
{
    uint8_t in[65];
    memcpy(in + 1, m, 32);
    memcpy(in + 33, hpk, 32);
    in[0] = 0x00; hfscx_256_ds(RNL_KEM_DS_G, in, sizeof in, NULL, kbar);
    in[0] = 0x01; hfscx_256_ds(RNL_KEM_DS_G, in, sizeof in, NULL, r);
    explicit_bzero(in, sizeof in);
}

/* pk and s from the 32-byte key seed d. */
static void rnl_kem_derive(uint8_t pk[RNL_KEM_PKBYTES], int32_t s[RNL_N], const uint8_t d[32])
{
    int32_t a[RNL_N], as[RNL_N], b[RNL_N];
    uint8_t in[33], sigma[32];
    memcpy(in + 1, d, 32);
    in[0] = 0x02; hfscx_256_ds(RNL_KEM_DS_X, in, sizeof in, NULL, pk);   /* seed_a */
    in[0] = 0x03; hfscx_256_ds(RNL_KEM_DS_X, in, sizeof in, NULL, sigma);
    rnl_kem_cbd1(s, sigma);
    rnl_kem_uniform(a, pk);
    rnl_poly_mul_dim(as, a, s, RNL_N);
    rnl_round_dim(b, as, RNL_Q, RNL_KEM_P, RNL_N);
    rnl_kem_pack(pk + RNL_KEM_SEEDBYTES, b, RNL_N, RNL_KEM_PBITS);
    explicit_bzero(in, sizeof in); explicit_bzero(sigma, sizeof sigma);
    explicit_bzero(as, sizeof(as));
}

/* The deterministic PKE encryption of m under coins r. */
static void rnl_kem_encrypt(uint8_t ct[RNL_KEM_CTBYTES], const uint8_t pk[RNL_KEM_PKBYTES],
                            const uint8_t m[32], const uint8_t r[32])
{
    int32_t a[RNL_N], b[RNL_N], s2[RNL_N], t[RNL_N], u[RNL_N];
    int32_t v[RNL_KEM_MBITS];
    int i;
    rnl_kem_unpack(b, pk + RNL_KEM_SEEDBYTES, RNL_N, RNL_KEM_PBITS);
    rnl_kem_cbd1(s2, r);
    rnl_kem_uniform(a, pk);
    rnl_poly_mul_dim(t, a, s2, RNL_N);
    rnl_round_dim(u, t, RNL_Q, RNL_KEM_P, RNL_N);
    rnl_lift_dim(b, b, RNL_KEM_P, RNL_Q, RNL_N);
    rnl_poly_mul_dim(t, b, s2, RNL_N);
    for (i = 0; i < RNL_KEM_MBITS; i++) {
        int64_t bit = (m[i >> 3] >> (i & 7)) & 1;
        int64_t x = (t[i] + bit * ((RNL_Q + 1) / 2)) % RNL_Q;
        v[i] = (int32_t)((x * RNL_KEM_T + RNL_Q / 2) / RNL_Q % RNL_KEM_T);
    }
    rnl_kem_pack(ct, u, RNL_N, RNL_KEM_PBITS);
    rnl_kem_pack(ct + RNL_KEM_UBYTES, v, RNL_KEM_MBITS, RNL_KEM_TBITS);
    explicit_bzero(s2, sizeof(s2)); explicit_bzero(t, sizeof(t)); explicit_bzero(v, sizeof v);
}

/* Key generation from explicit seeds d, z (32 bytes each). */
static void rnl_kem_keygen_det(uint8_t pk[RNL_KEM_PKBYTES], uint8_t sk[RNL_KEM_SKBYTES],
                               const uint8_t d[32], const uint8_t z[32])
{
    int32_t s[RNL_N];
    rnl_kem_derive(pk, s, d);
    memcpy(sk, d, 32);
    memcpy(sk + 32, z, 32);
    explicit_bzero(s, sizeof(s));
}

static void rnl_kem_keygen(uint8_t pk[RNL_KEM_PKBYTES], uint8_t sk[RNL_KEM_SKBYTES], FILE *urnd)
{
    uint8_t dz[64];
    if (fread(dz, 1, sizeof dz, urnd) != sizeof dz) { fputs("urandom error\n", stderr); exit(1); }
    rnl_kem_keygen_det(pk, sk, dz, dz + 32);
    explicit_bzero(dz, sizeof dz);
}

/* Encapsulation under an explicit message m (KATs); rnl_kem_encap draws it. */
static void rnl_kem_encap_det(uint8_t ct[RNL_KEM_CTBYTES], uint8_t K[RNL_KEM_SSBYTES],
                              const uint8_t pk[RNL_KEM_PKBYTES], const uint8_t m[32])
{
    uint8_t hpk[32], kbar[32], r[32];
    rnl_kem_h(hpk, pk, RNL_KEM_PKBYTES);
    rnl_kem_g(kbar, r, m, hpk);
    rnl_kem_encrypt(ct, pk, m, r);
    rnl_kem_kdf(K, kbar, ct);
    explicit_bzero(kbar, sizeof kbar); explicit_bzero(r, sizeof r);
}

static void rnl_kem_encap(uint8_t ct[RNL_KEM_CTBYTES], uint8_t K[RNL_KEM_SSBYTES],
                          const uint8_t pk[RNL_KEM_PKBYTES], FILE *urnd)
{
    uint8_t m[32];
    if (fread(m, 1, sizeof m, urnd) != sizeof m) { fputs("urandom error\n", stderr); exit(1); }
    rnl_kem_encap_det(ct, K, pk, m);
    explicit_bzero(m, sizeof m);
}

/* Decapsulation with implicit rejection: always produces a key. */
static void rnl_kem_decap(uint8_t K[RNL_KEM_SSBYTES], const uint8_t sk[RNL_KEM_SKBYTES],
                          const uint8_t ct[RNL_KEM_CTBYTES])
{
    uint8_t pk[RNL_KEM_PKBYTES], ct2[RNL_KEM_CTBYTES];
    int32_t s[RNL_N], u[RNL_N], w[RNL_N];
    int32_t v[RNL_KEM_MBITS];
    uint8_t m[32], hpk[32], kbar[32], r[32], x[32];
    uint32_t diff = 0, mask;
    int i;
    rnl_kem_derive(pk, s, sk);
    rnl_kem_unpack(u, ct, RNL_N, RNL_KEM_PBITS);
    rnl_kem_unpack(v, ct + RNL_KEM_UBYTES, RNL_KEM_MBITS, RNL_KEM_TBITS);
    rnl_lift_dim(u, u, RNL_KEM_P, RNL_Q, RNL_N);
    rnl_poly_mul_dim(w, u, s, RNL_N);
    rnl_lift_dim(v, v, RNL_KEM_T, RNL_Q, RNL_KEM_MBITS);
    memset(m, 0, sizeof m);
    for (i = 0; i < RNL_KEM_MBITS; i++) {
        int32_t xi = (v[i] - w[i] + RNL_Q) % RNL_Q;
        /* bit 1 iff q/4 <= x <= q - q/4, i.e. |centred x| >= q/4 */
        uint32_t bit = (((uint32_t)(xi - RNL_Q / 4) | (uint32_t)(RNL_Q - RNL_Q / 4 - xi)) >> 31) ^ 1u;
        m[i >> 3] |= (uint8_t)(bit << (i & 7));
    }
    rnl_kem_h(hpk, pk, RNL_KEM_PKBYTES);
    rnl_kem_g(kbar, r, m, hpk);
    rnl_kem_encrypt(ct2, pk, m, r);
    for (i = 0; i < RNL_KEM_CTBYTES; i++) diff |= (uint32_t)(ct[i] ^ ct2[i]);
    mask = (uint32_t)0 - (((diff | (0u - diff)) >> 31) ^ 1u);   /* all ones iff equal */
    for (i = 0; i < 32; i++)
        x[i] = (uint8_t)((kbar[i] & (uint8_t)mask) | (sk[32 + i] & (uint8_t)~mask));
    rnl_kem_kdf(K, x, ct);
    explicit_bzero(s, sizeof(s)); explicit_bzero(w, sizeof(w)); explicit_bzero(v, sizeof v);
    explicit_bzero(m, sizeof m); explicit_bzero(kbar, sizeof kbar); explicit_bzero(r, sizeof r);
    explicit_bzero(x, sizeof x); explicit_bzero(ct2, sizeof(ct2));
}

#endif /* HERRADURA_H */
