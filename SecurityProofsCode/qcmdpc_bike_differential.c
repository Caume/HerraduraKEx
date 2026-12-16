/* qcmdpc_bike_differential.c -- TODO #449: the driver qcmdpc_bike_differential.py
 * builds twice, once around BIKE's reference decoder and once around the shipped
 * one, so both decode the SAME (h0, h1, c0) and their outputs can be compared bit
 * for bit.  Not a standalone program; the .py script owns its build and its inputs.
 *
 *   -DSIDE_BIKE   #include "decode.c" from awslabs/bike-kem (portable path; the
 *                 script never defines X86_64, so no AVX dispatch on any host).
 *                 Including the translation unit, not linking it, is what reaches
 *                 get_threshold, which is static there.
 *   (default)     #include "herradura.h" -- a COPY the script writes, identical to
 *                 the shipped header except QCMDPC_R (to reach the waterfall) or,
 *                 for a negative control, one named mutation.
 *
 * stdin:  n, then n lines of  sup0[d] sup1[d] h0 h1 pk c0  -- supports as decimal
 *         indices, polynomials as r-bit little-endian byte strings in hex.
 * stdout: one line per instance:  e0 e1 v  -- e' in the same encoding; v is the
 *         shipped decoder's return value, and -1 on the BIKE side, whose decode()
 *         returns nothing (the script recomputes every verdict from e' itself).
 * `thr`:  instead, the threshold for every syndrome weight 0..r, one per line.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef SIDE_BIKE
#  include "decode.c"
#  define NBYTES R_BYTES
#  define NBITS  R_BITS
#  define DW     D
#else
#  include "herradura.h"
#  define NBYTES ((QCMDPC_R + 7) / 8)
#  define NBITS  QCMDPC_R
#  define DW     QCMDPC_D
#endif

static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

static int rdhex(uint8_t *out, size_t n) {
    char buf[3];
    size_t i;
    for (i = 0; i < n; i++) {
        if (scanf(" %2s", buf) != 1) return 0;
        out[i] = (uint8_t)(hexval(buf[0]) << 4 | hexval(buf[1]));
    }
    return 1;
}

static void wrhex(const uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) printf("%02x", b[i]);
}

int main(int argc, char **argv) {
    static uint8_t h0[NBYTES], h1[NBYTES], pk[NBYTES], c0[NBYTES], o0[NBYTES], o1[NBYTES];
    uint32_t s0[DW], s1[DW];
    int n, k, j;

    if (argc > 1 && !strcmp(argv[1], "thr")) {
        uint32_t w;
#ifdef SIDE_BIKE
        /* BIKE's own function, on a syndrome of each weight. */
        static syndrome_t s;
        for (w = 0; w <= NBITS; w++) {
            memset(&s, 0, sizeof s);
            for (j = 0; j < (int)w; j++) ((uint8_t *)s.qw)[j >> 3] |= (uint8_t)(1u << (j & 7));
            printf("%u\n", (unsigned)get_threshold(&s));
        }
#else
        /* The shipped decoder's expression, with the shipped header's macros
         * (qcmdpc_bgf_decode computes it inline, so it has no function to call). */
        for (w = 0; w <= NBITS; w++) {
            int th = (int)(QCMDPC_TH_SLOPE * (double)w + QCMDPC_TH_OFFSET);
            if (th < QCMDPC_TH_MIN) th = QCMDPC_TH_MIN;
            printf("%d\n", th);
        }
#endif
        return 0;
    }

    if (scanf("%d", &n) != 1) return 2;
    for (k = 0; k < n; k++) {
        for (j = 0; j < DW; j++) if (scanf("%u", &s0[j]) != 1) return 2;
        for (j = 0; j < DW; j++) if (scanf("%u", &s1[j]) != 1) return 2;
        if (!rdhex(h0, NBYTES) || !rdhex(h1, NBYTES) || !rdhex(pk, NBYTES) || !rdhex(c0, NBYTES))
            return 2;
#ifdef SIDE_BIKE
        {
            static sk_t sk;
            static ct_t ct;
            static e_t e;
            memset(&sk, 0, sizeof sk);
            memset(&ct, 0, sizeof ct);
            for (j = 0; j < DW; j++) { sk.wlist[0].val[j] = s0[j]; sk.wlist[1].val[j] = s1[j]; }
            memcpy(sk.bin[0].raw, h0, NBYTES);
            memcpy(sk.bin[1].raw, h1, NBYTES);
            memcpy(sk.pk.raw, pk, NBYTES);
            memcpy(ct.c0.raw, c0, NBYTES);
            decode(&e, &ct, &sk);
            memcpy(o0, e.val[0].raw, NBYTES);
            memcpy(o1, e.val[1].raw, NBYTES);
            wrhex(o0, NBYTES); printf(" "); wrhex(o1, NBYTES); printf(" -1\n");
        }
#else
        {
            static QcMdpcPriv pv;
            static QcPoly syn, e0, e1;
            int ok;
            memset(&pv, 0, sizeof pv);
            memset(&syn, 0, sizeof syn);
            for (j = 0; j < DW; j++) { pv.sup0[j] = (uint16_t)s0[j]; pv.sup1[j] = (uint16_t)s1[j]; }
            memcpy(pv.h0.w, h0, NBYTES);   /* QcPoly is little-endian words: on a  */
            memcpy(pv.h1.w, h1, NBYTES);   /* little-endian host its bytes are the */
            memcpy(syn.w, c0, NBYTES);     /* same r-bit string BIKE's r_t holds   */
            ok = qcmdpc_bgf_decode(&e0, &e1, &syn, &pv);
            memcpy(o0, e0.w, NBYTES);
            memcpy(o1, e1.w, NBYTES);
            wrhex(o0, NBYTES); printf(" "); wrhex(o1, NBYTES); printf(" %d\n", ok);
        }
#endif
    }
    return 0;
}
