/* TODO #499: PROTOTYPE of a first-order masked Stern shuffle for the 32-bit
 * ports -- Herradura32's stern_gen_perm_32 and stern_apply_perm_32.  NOT SHIPPED:
 * no port includes this file.  SecurityProofsCode/masked_shuffle32.py holds it to
 * the shipped functions' outputs and measures it on AVR (--avr);
 * SecurityProofs-7.md §11.13.3 has the design and the figures.
 *
 * Every intermediate is independent of pi_seed, to first order:
 *   - the NL-FSCX v1 PRNG state and key are Boolean shares, refreshed every draw;
 *     the addition inside NL-FSCX v1 runs through Goubin's Boolean-to-arithmetic
 *     and arithmetic-to-Boolean conversions (CHES 2001);
 *   - j = st mod R becomes shares (ja + jb) mod R by masking st with r, uniform on
 *     [2^32, 2^63), so that st = A + r - 2^64 holds exactly; each share is within
 *     2^-31 of independent of st.  A mask with a forced bit leaks (§11.13.3);
 *   - the swap rotates the pool by ja, swaps at jb and R-1-ja, and rotates back,
 *     so no address depends on j itself; pool entries are XOR-masked by vm;
 *   - stern_apply_perm builds out at the masked positions, then moves bit p to
 *     p ^ vm with five delta swaps.
 * Second-order attacks (two leaks combined) are out of scope.
 *
 * MASK RANDOMNESS: mrand32() is a placeholder xorshift128.  A deployment needs a
 * TRNG, or a CSPRNG seeded from one; a predictable mask is no mask.
 * The tables live in RAM (132 bytes on AVR); a shipped version would move them
 * to flash. */
#include <stdint.h>
typedef uint32_t u32; typedef uint64_t u64;

#ifndef MRAND_INLINE
#define MRAND_INLINE static inline
#endif
typedef struct { u32 a, b, c, d; } mrng_t;
MRAND_INLINE u32 mrand32(mrng_t *s) {            /* xorshift128 */
    u32 t = s->d, x = s->a; s->d = s->c; s->c = s->b; s->b = x;
    t ^= t << 11; t ^= t >> 8; s->a = t ^ x ^ (x >> 19); return s->a;
}
static inline u64 mrand64(mrng_t *s) { u64 h = mrand32(s); return (h << 32) | mrand32(s); }

static inline u32 m_rol32(u32 x, int s) { return (x << s) | (x >> (32 - s)); }
static inline u32 m_fscx(u32 a, u32 b) {
    return a ^ b ^ m_rol32(a, 1) ^ m_rol32(b, 1) ^ m_rol32(a, 31) ^ m_rol32(b, 31);
}
/* Goubin B2A: x = xp ^ r  ->  A with x = A + r */
static inline u32 b2a32(u32 xp, u32 r, u32 g) {
    u32 T = xp ^ g; T -= g; T ^= xp; g ^= r; u32 A = xp ^ g; A -= g; return A ^ T;
}
static inline u64 b2a64(u64 xp, u64 r, u64 g) {
    u64 T = xp ^ g; T -= g; T ^= xp; g ^= r; u64 A = xp ^ g; A -= g; return A ^ T;
}
/* Goubin A2B: x = A + r  ->  x ^ r */
static u32 a2b32(u32 A, u32 r, u32 g) {
    u32 G = g << 1, x = g ^ r, O = g & x, T; int k;
    x = G ^ A; g ^= x; g &= r; O ^= g; g = G & A; O ^= g;
    for (k = 1; k < 32; k++) { g = G & r; g ^= O; T = G & A; g ^= T; G = g << 1; }
    return x ^ G;
}
/* masked nl_fscx_v1(a, b) = fscx(a,b) ^ ROL8(a+b); shares (a0,a1), (b0,b1) */
static void masked_nl32(u32 *a0, u32 *a1, u32 b0, u32 b1, mrng_t *m) {
    u32 f0 = m_fscx(*a0, b0), f1 = m_fscx(*a1, b1);
    u32 Aa = b2a32(*a0, *a1, mrand32(m)), Ab = b2a32(b0, b1, mrand32(m));
    u32 S0 = Aa + Ab, S1 = *a1 + b1;
    u32 s = a2b32(S0, S1, mrand32(m));
    *a0 = f0 ^ m_rol32(s, 8); *a1 = f1 ^ m_rol32(S1, 8);
}
#define MSDF_N 32
/* A mod R for 2 <= R <= 32 by bytes, rem = (rem*(256 mod R) + byte) mod R, each
 * remainder by multiply-shift with ceil(2^16/R): exact for x < 2^11 (checked for
 * every x and R when the tables were generated), and branch-free. */
static const uint16_t m_inv[33] = {0, 0, 32768, 21846, 16384, 13108, 10923, 9363, 8192, 7282, 6554, 5958, 5462, 5042, 4682, 4370, 4096, 3856, 3641, 3450, 3277, 3121, 2979, 2850, 2731, 2622, 2521, 2428, 2341, 2260, 2185, 2115, 2048};
static const uint8_t m_256[33] = {0, 0, 0, 1, 0, 1, 4, 4, 0, 4, 6, 3, 4, 9, 4, 1, 0, 1, 4, 9, 16, 4, 14, 3, 16, 6, 22, 13, 4, 24, 16, 8, 0};
static const uint8_t m_two64[33] = {0, 0, 0, 1, 0, 1, 4, 2, 0, 7, 6, 5, 4, 3, 2, 1, 0, 1, 16, 17, 16, 16, 16, 6, 16, 16, 16, 25, 16, 24, 16, 16, 0};
static inline uint8_t m_mod_small(uint16_t x, uint8_t R) {
    return (uint8_t)(x - (uint16_t)(((uint32_t)x * m_inv[R]) >> 16) * R);
}
static uint8_t m_mod64(u64 A, uint8_t R) {
    uint8_t rem = 0; int b;
    for (b = 56; b >= 0; b -= 8) rem = m_mod_small((uint16_t)rem * m_256[R] + (uint8_t)(A >> b), R);
    return rem;
}
/* pm[i] ^ *vm is the shipped permutation. */
MRAND_INLINE void masked_gen_perm_32(uint8_t *pm, uint8_t *vm, u32 pi_seed, mrng_t *m) {
    u32 mk = mrand32(m), s0 = pi_seed ^ mk, s1 = mk;   /* pi_seed enters once; a
                                  deployment draws it as shares in the first place */
    u32 k0 = m_rol32(s0, 4), k1 = m_rol32(s1, 4);
    uint8_t tmp[MSDF_N];
    int i, k;
    *vm = (uint8_t)(mrand32(m) & (MSDF_N - 1));
    for (k = 0; k < MSDF_N; k++) pm[k] = (uint8_t)k ^ *vm;
    for (i = MSDF_N - 1; i > 0; i--) {
        uint8_t R = (uint8_t)(i + 1);
        u32 f = mrand32(m); s0 ^= f; s1 ^= f;
        f = mrand32(m); k0 ^= f; k1 ^= f;
        masked_nl32(&s0, &s1, k0, k1, m);
        /* j = st mod R as (ja + jb) mod R: r uniform on [2^32, 2^63) */
        u64 r; do r = mrand64(m) >> 1; while (r < ((u64)1 << 32));
        u64 t = ((u64)s0 ^ r) ^ (u64)s1;
        u64 A = b2a64(t, r, mrand64(m));          /* st = A + r - 2^64 */
        uint8_t two64 = m_two64[R];
        uint8_t ja = m_mod64(A, R);
        uint8_t jb = m_mod_small((uint16_t)(m_mod64(r, R) + R - two64), R);
#ifdef MASKED_SHUFFLE32_BUG
        jb = (uint8_t)(jb ^ 1) % R;               /* the gate's negative control */
#endif
        /* rotate left by ja, swap at jb and R-1-ja, rotate back */
        for (k = 0; k < R; k++) { uint8_t a = (uint8_t)(k + ja); a -= R & (uint8_t)-(a >= R); tmp[k] = pm[a]; }
        { uint8_t w = (uint8_t)(R - 1 - ja), x = tmp[jb]; tmp[jb] = tmp[w]; tmp[w] = x; }
        for (k = 0; k < R; k++) { uint8_t a = (uint8_t)(k + ja); a -= R & (uint8_t)-(a >= R); pm[a] = tmp[k]; }
    }
}
/* out[perm[i]] = v[i] with perm = pm ^ vm: build it at pm[i], then move bit p
 * to p ^ vm with five delta swaps. */
static u32 masked_apply_perm_32(const uint8_t *pm, uint8_t vm, u32 v) {
    static const u32 M[5] = {0x55555555UL, 0x33333333UL, 0x0F0F0F0FUL, 0x00FF00FFUL, 0x0000FFFFUL};
    u32 out = 0; int i, b;
    for (i = 0; i < MSDF_N; i++) out |= ((u32)-(int32_t)((v >> i) & 1u)) & ((u32)1 << pm[i]);
    for (b = 0; b < 5; b++) {
        u32 sel = (u32)-(int32_t)((vm >> b) & 1u), d = 1u << b;
        u32 t = ((out >> d) ^ out) & M[b] & sel; out ^= t ^ (t << d);
    }
    return out;
}
