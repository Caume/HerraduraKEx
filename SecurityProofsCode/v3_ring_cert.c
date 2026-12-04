/* v3_ring_cert.c -- TODO #257 item (3), eighteenth pass (nl_fscx_v3_n20.py); block
 * pruning added in the nineteenth (nl_fscx_v3_wider.py).
 *
 * The certified question "is v3's linear slope mu below LAMBDA?" for the WHOLE round at
 * widths v3_round_mmc.c is too slow for.  The round is
 *     T(x) = chi( M(x ^ B) + delta(B)  mod 2^n ),  M = I ^ ROL ^ ROR,
 *     delta(B) = ROL(B * ((B + 1) >> 1), n/4),
 * as in v3_round_mmc.c (read its header); the rows of chi are passed LSB row first.
 *
 * What differs is how a LAT entry is computed.  v3_round_mmc.c runs one Walsh-Hadamard
 * transform per output mask, n 2^n operations a column.  Here the entry is FACTORED:
 *
 *   * M is symmetric (ROL^T = ROR), so for invertible M (n not divisible by 3)
 *     |corr_T(u, v)| = |corr_F(a, v)| with u = M a and F(y) = chi(y + delta);
 *     the XOR with B only flips signs.
 *   * corr_F(a, v) = sum_b corr_add(a, b) corr_chi(b, v).  The addition of a constant
 *     is a two-state carry chain, so corr_add(a, b) = e0^T A_0 ... A_{n-1} 1 with one
 *     2x2 matrix per bit (A_i depends on a_i, b_i, delta_i); chi is row-wise, so
 *     corr_chi(b, v) is the product of the rows' signed LATs.
 *   * summing b row by row:  corr_F(a, v) = e0^T R_1 ... R_k 1, with one 2x2 matrix
 *     R_r[a_r][v_r] = sum_{b_r} (prod_{i in r} A_i) LAT_r(b_r, v_r) per row.
 *
 * Blocks of entries that share an output mask v and a right-half mask aR are skipped
 * whole when a bound shows none of them can matter to the pass (see walk()); at n = 20
 * this cuts a key from about 40 minutes to about 12 seconds (TODO #257, nineteenth pass).
 *
 * Every number is a dyadic rational small enough that double arithmetic is exact, so
 * the entries are EXACT (the "check" mode compares every one of the 4^n entries with
 * the Walsh transform at small n).  A column then costs one 2-vector product per
 * entry, after the two halves of the row product are tabulated once per v.
 *
 * The certificate is v3_window_cert.c's: G' = the edges of weight <= CAP; Bellman-Ford
 * on G' with weights w - LAMBDA; a cycle among the predecessor pointers is a cycle of
 * the round below LAMBDA (NEG, with its mean recomputed from its edges and its nodes);
 * otherwise the potential is checked against EVERY edge of the round in a streamed
 * pass, violators join G' and the solve repeats; a pass with none proves every cycle
 * has mean >= LAMBDA - TOL (OK).  A float pre-filter screens each edge with a 1e-6
 * margin and NaN falling through; only its survivors take the exact test.
 *
 * usage: v3_ring_cert check n B_hex threads L1 L2 ...   (every entry vs Walsh; n <= 16)
 *        v3_ring_cert cert  n B_hex threads L1 L2 ...   env LAMBDA (1 - 1e-6), CAP (2.0),
 *                                                       NOPRUNE (0; 1 scans every block),
 *                                                       PRUNE_X (1; > 1 is unsound, a control),
 *                                                       DELTA (hex; replaces delta(B): B enters
 *                                                       only as an input XOR, which no |LAT|
 *                                                       entry sees, so any delta can be studied)
 * prints (check): "check n=.. B=..: max |diff| = .. over N^2 entries (.. non-zero)"
 *        (cert):  OK  LAMBDA passes edges_kept min_edge_weight
 *                 NEG mean   passes edges_kept min_edge_weight len L node1 .. nodeL
 * Standalone: no herradura.h, like v3_round_mmc.c.
 */
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TOL 1e-9
#define MAXT 16
#define MAXR 64

static int n, nthreads, NR, RL[MAXR], RP[MAXR], split;   /* rows [0,split) left */
static uint32_t N, MASK, D, Bk;
static double *R[MAXR];          /* R[r][(a*2^L + v)*4 + (c*2 + c')] */
static uint32_t *ML, *MR;        /* u = ML[aL] ^ MR[aR] */
static int nL, nR;               /* bits in left / right halves */
static double LAMBDA, CAP;

static void die(const char *s) { fprintf(stderr, "v3_ring_cert: %s\n", s); exit(2); }
static uint32_t rol(uint32_t x, int k) { k %= n; return k ? ((x << k) | (x >> (n - k))) & MASK : x; }
static uint32_t ror(uint32_t x, int k) { return rol(x, n - k % n); }
static uint32_t Mmap(uint32_t a) { return a ^ rol(a, 1) ^ ror(a, 1); }

static unsigned chi_row(unsigned b, int L)
{
    unsigned o = 0;
    for (int i = 0; i < L; i++) {
        unsigned b0 = (b >> i) & 1, b1 = (b >> ((i + 1) % L)) & 1, b2 = (b >> ((i + 2) % L)) & 1;
        o |= (b0 ^ ((1 - b1) & b2)) << i;
    }
    return o;
}

/* A_i(a, b, d)[c][c'] */
static void Amat(int a, int b, int d, double *m)
{
    for (int k = 0; k < 4; k++) m[k] = 0;
    for (int c = 0; c < 2; c++)
        for (int y = 0; y < 2; y++) {
            int z = y ^ d ^ c, c2 = (y & d) | (y & c) | (d & c);
            int s = ((a & y) ^ (b & z)) ? -1 : 1;
            m[c * 2 + c2] += 0.5 * s;
        }
}

static void mul2(const double *x, const double *y, double *o)
{
    double t[4];
    t[0] = x[0] * y[0] + x[1] * y[2]; t[1] = x[0] * y[1] + x[1] * y[3];
    t[2] = x[2] * y[0] + x[3] * y[2]; t[3] = x[2] * y[1] + x[3] * y[3];
    memcpy(o, t, sizeof t);
}

static void build_rows(void)
{
    for (int r = 0; r < NR; r++) {
        int L = RL[r], p = RP[r], S = 1 << L;
        double *lat = calloc((size_t)S * S, sizeof *lat);      /* lat[b*S+v] */
        for (int z = 0; z < S; z++) {
            unsigned cz = chi_row(z, L);
            for (int b = 0; b < S; b++)
                for (int v = 0; v < S; v++)
                    lat[b * S + v] += ((__builtin_popcount(b & z) + __builtin_popcount(v & cz)) & 1) ? -1.0 / S : 1.0 / S;
        }
        double *P = malloc((size_t)S * S * 4 * sizeof *P);      /* P[a*S+b] */
        for (int a = 0; a < S; a++)
            for (int b = 0; b < S; b++) {
                double m[4] = {1, 0, 0, 1}, t[4];
                for (int i = 0; i < L; i++) {
                    Amat((a >> i) & 1, (b >> i) & 1, (D >> (p + i)) & 1, t);
                    mul2(m, t, m);
                }
                memcpy(P + ((size_t)a * S + b) * 4, m, sizeof m);
            }
        R[r] = calloc((size_t)S * S * 4, sizeof *R[r]);
        for (int a = 0; a < S; a++)
            for (int b = 0; b < S; b++) {
                const double *pm = P + ((size_t)a * S + b) * 4;
                for (int v = 0; v < S; v++) {
                    double l = lat[b * S + v];
                    if (l == 0) continue;
                    double *o = R[r] + ((size_t)a * S + v) * 4;
                    for (int k = 0; k < 4; k++) o[k] += pm[k] * l;
                }
            }
        free(lat); free(P);
    }
}

/* left row vectors: e0^T prod_{r<split} R_r ; right column vectors: prod_{r>=split} R_r 1 */
static void halves(uint32_t v, double *Lv, double *Rv)
{
    /* left: iterate over aL in [0, 2^nL) */
    uint32_t NLs = 1u << nL, NRs = 1u << nR;
    for (uint32_t aL = 0; aL < NLs; aL++) {
        double x0 = 1, x1 = 0;
        int off = 0;
        for (int r = 0; r < split; r++) {
            int L = RL[r]; uint32_t S = 1u << L;
            uint32_t ar = (aL >> off) & (S - 1), vr = (v >> RP[r]) & (S - 1);
            const double *m = R[r] + ((size_t)ar * S + vr) * 4;
            double y0 = x0 * m[0] + x1 * m[2], y1 = x0 * m[1] + x1 * m[3];
            x0 = y0; x1 = y1; off += L;
        }
        Lv[2 * aL] = x0; Lv[2 * aL + 1] = x1;
    }
    for (uint32_t aR = 0; aR < NRs; aR++) {
        double x0 = 1, x1 = 1;
        int off = nR;
        for (int r = NR - 1; r >= split; r--) {
            int L = RL[r]; uint32_t S = 1u << L;
            off -= L;
            uint32_t ar = (aR >> off) & (S - 1), vr = (v >> RP[r]) & (S - 1);
            const double *m = R[r] + ((size_t)ar * S + vr) * 4;
            double y0 = m[0] * x0 + m[1] * x1, y1 = m[2] * x0 + m[3] * x1;
            x0 = y0; x1 = y1;
        }
        Rv[2 * aR] = x0; Rv[2 * aR + 1] = x1;
    }
}

/* ---------------- certificate ---------------- */
typedef struct { uint32_t u, v; double w; } edge_t;
typedef struct { int id; edge_t *e; size_t ne, cap; double minw, maxc; uint64_t blocks, skipped; } work_t;
static work_t WK[MAXT];
static int pass_mode, noprune;  /* NOPRUNE=1: scan every block (the agreement check) */
static double prune_x = 1;      /* PRUNE_X > 1: an UNSOUND threshold, the gate's control */
static double *pot;
static float *EU;                /* 2^{pot[u]} */
static double minEU;             /* min over u of EU[u] */

static void push(work_t *w, uint32_t u, uint32_t v, double x)
{
    if (w->ne == w->cap) {
        w->cap = w->cap ? 2 * w->cap : 1 << 16;
        w->e = realloc(w->e, w->cap * sizeof *w->e);
        if (!w->e) die("out of memory (edges)");
    }
    w->e[w->ne].u = u; w->e[w->ne].v = v; w->e[w->ne].w = x; w->ne++;
}

static void *walk(void *arg)
{
    work_t *w = arg;
    uint32_t NLs = 1u << nL, NRs = 1u << nR;
    double *Lv = malloc(2 * NLs * sizeof *Lv), *Rv = malloc(2 * NRs * sizeof *Rv);
    double thr0 = exp2(-CAP) * (1 - 1e-12);
    for (uint32_t v = 1 + w->id; v < N; v += nthreads) {
        halves(v, Lv, Rv);
        double ev = pass_mode ? exp2(-pot[v] - LAMBDA + TOL) * (1 - 1e-6) : 0;
        /* Block bound (eighteenth-pass speed-up, TODO #257 nineteenth pass): every entry
         * of the block aR is |L(aL) . r| <= mL (|r0| + |r1|), mL the largest |L| over aL.
         * A block whose bound cannot reach the pass's threshold has no edge to collect
         * (pass 0: c >= 2^-CAP) and no violator (pass 1: c > EU[u] ev >= minEU ev), so
         * it is skipped whole.  Exact: the bound is a bound, and the pre-filter below is
         * itself conservative.  If ev overflows, no c <= 1 can violate; a NaN bound
         * compares false and the block is scanned. */
        double mL = 0;
        for (uint32_t aL = 0; aL < NLs; aL++) {
            double t0 = fabs(Lv[2 * aL]), t1 = fabs(Lv[2 * aL + 1]);
            if (t0 > mL) mL = t0;
            if (t1 > mL) mL = t1;
        }
        double skip_below = (pass_mode ? minEU * ev : thr0) * prune_x;
        for (uint32_t aR = 0; aR < NRs; aR++) {
            double r0 = Rv[2 * aR], r1 = Rv[2 * aR + 1];
            if (r0 == 0 && r1 == 0) continue;
            double bnd = (fabs(r0) + fabs(r1)) * mL;
            w->blocks++;
            if (!noprune && (pass_mode ? bnd <= skip_below : bnd < skip_below)) { w->skipped++; continue; }
            uint32_t mr = MR[aR];
            for (uint32_t aL = (aR ? 0 : 1); aL < NLs; aL++) {
                double c = fabs(Lv[2 * aL] * r0 + Lv[2 * aL + 1] * r1);
                if (c == 0) continue;
                if (c > w->maxc) w->maxc = c;
                uint32_t u = ML[aL] ^ mr;
                if (pass_mode == 0) {
                    if (c >= thr0) push(w, u, v, -log2(c));
                } else if (!(c <= EU[u] * ev)) {      /* NaN/inf fall through to the exact test */
                    double x = -log2(c);
                    if (pot[v] > pot[u] + x - LAMBDA + TOL) push(w, u, v, x);
                }
            }
        }
    }
    free(Lv); free(Rv);
    return NULL;
}

static edge_t *G;
static size_t nG, cG;
static double maxc_all;
static uint64_t last_blocks, last_skipped;   /* the last pass's blocks, and how many skipped */

static size_t full_pass(void)
{
    pthread_t th[MAXT];
    for (int k = 0; k < nthreads; k++) {
        WK[k].id = k; WK[k].ne = 0; WK[k].maxc = 0; WK[k].blocks = WK[k].skipped = 0;
        pthread_create(&th[k], NULL, walk, &WK[k]);
    }
    for (int k = 0; k < nthreads; k++) pthread_join(th[k], NULL);
    size_t added = 0;
    uint64_t blocks = 0, skipped = 0;
    for (int k = 0; k < nthreads; k++) {
        blocks += WK[k].blocks; skipped += WK[k].skipped;
        if (WK[k].maxc > maxc_all) maxc_all = WK[k].maxc;
        if (nG + WK[k].ne > cG) {
            cG = 2 * (nG + WK[k].ne);
            G = realloc(G, cG * sizeof *G);
            if (!G) die("out of memory (G')");
        }
        memcpy(G + nG, WK[k].e, WK[k].ne * sizeof *G);
        nG += WK[k].ne; added += WK[k].ne;
    }
    last_blocks = blocks; last_skipped = skipped;
    return added;
}

static int bellman_ford(double *cycmean, int *cyclen, uint32_t *cyc)
{
    int *pred = malloc(N * sizeof *pred), *mark = calloc(N, sizeof *mark);
    double *pw = malloc(N * sizeof *pw);
    for (uint32_t v = 0; v < N; v++) pred[v] = -1;
    for (uint32_t it = 0; it < N; it++) {
        int changed = 0;
        for (size_t e = 0; e < nG; e++) {
            double t = pot[G[e].u] + G[e].w - LAMBDA;
            if (t < pot[G[e].v] - 1e-12) { pot[G[e].v] = t; pred[G[e].v] = G[e].u; pw[G[e].v] = G[e].w; changed = 1; }
        }
        if (!changed) { free(pred); free(mark); free(pw); return 0; }
        for (uint32_t v = 1; v < N; v++) {
            int x = v;
            while (x > 0 && !mark[x]) { mark[x] = v; x = pred[x]; }
            if (x > 0 && mark[x] == (int)v) {
                double s = 0; int len = 0, y = x;
                do { s += pw[y]; if (len < 64) cyc[len] = y; len++; y = pred[y]; } while (y != x);
                *cycmean = s / len; *cyclen = len;
                free(pred); free(mark); free(pw);
                return 1;
            }
        }
        memset(mark, 0, N * sizeof *mark);
    }
    die("Bellman-Ford did not settle");
    return 0;
}

/* ---------------- check mode ---------------- */
static int check(void)
{
    uint32_t *T = malloc(N * sizeof *T);
    for (uint32_t x = 0; x < N; x++) {
        uint32_t y = (x ^ Bk), m = Mmap(y), s = (m + D) & MASK, o = 0;
        for (int r = 0; r < NR; r++) o |= chi_row((s >> RP[r]) & ((1u << RL[r]) - 1), RL[r]) << RP[r];
        T[x] = o;
    }
    double *col = malloc(N * sizeof *col), *Lv = malloc(2 * (1u << nL) * sizeof *Lv), *Rv = malloc(2 * (1u << nR) * sizeof *Rv);
    double worst = 0;
    long nz = 0;
    for (uint32_t v = 0; v < N; v++) {
        for (uint32_t x = 0; x < N; x++) col[x] = (__builtin_popcount(v & T[x]) & 1) ? -1 : 1;
        for (uint32_t h = 1; h < N; h <<= 1)
            for (uint32_t i = 0; i < N; i += 2 * h)
                for (uint32_t j = i; j < i + h; j++) { double a = col[j], b = col[j + h]; col[j] = a + b; col[j + h] = a - b; }
        halves(v, Lv, Rv);
        for (uint32_t aR = 0; aR < (1u << nR); aR++)
            for (uint32_t aL = 0; aL < (1u << nL); aL++) {
                double c = fabs(Lv[2 * aL] * Rv[2 * aR] + Lv[2 * aL + 1] * Rv[2 * aR + 1]);
                uint32_t u = ML[aL] ^ MR[aR];
                double t = fabs(col[u]) / N, e = fabs(c - t);
                if (t) nz++;
                if (e > worst) worst = e;
            }
    }
    printf("check n=%d B=%x: max |diff| = %.3g over %u^2 entries (%ld non-zero)\n", n, Bk, worst, N, nz);
    return worst < 1e-12 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc < 6) die("usage: cert|check n B threads L1 ..");
    int chk = !strcmp(argv[1], "check");
    n = atoi(argv[2]); Bk = (uint32_t)strtoul(argv[3], 0, 16); nthreads = atoi(argv[4]);
    if (nthreads < 1 || nthreads > MAXT) die("threads");
    NR = argc - 5;
    int s = 0;
    for (int r = 0; r < NR; r++) { RL[r] = atoi(argv[5 + r]); RP[r] = s; s += RL[r]; }
    if (s != n || n > 30) die("rows must sum to n <= 30");
    if (chk && n > 16) die("check mode is for n <= 16");
    if (!chk && n % 3 == 0) die("M is singular at n = 0 mod 3: the factoring needs u = M a to be a bijection");
    N = 1u << n; MASK = N - 1;
    D = getenv("DELTA") ? (uint32_t)strtoul(getenv("DELTA"), 0, 16)      /* a chosen delta (TODO #257, 22nd pass) */
                         : rol((uint32_t)(((uint64_t)Bk * (((Bk + 1) & MASK) >> 1)) & MASK), n / 4);
    /* split rows so the halves are near n/2 bits */
    nL = 0; split = 0;
    while (split < NR - 1 && nL + RL[split] <= n / 2) nL += RL[split++];
    if (split == 0) { nL = RL[0]; split = 1; }
    nR = n - nL;
    build_rows();
    ML = malloc((1u << nL) * sizeof *ML); MR = malloc((1u << nR) * sizeof *MR);
    for (uint32_t a = 0; a < (1u << nL); a++) ML[a] = Mmap(a);
    for (uint32_t a = 0; a < (1u << nR); a++) MR[a] = Mmap(a << nL);
    if (chk) return check();

    const char *e;
    LAMBDA = (e = getenv("LAMBDA")) ? atof(e) : 1 - 1e-6;
    CAP = (e = getenv("CAP")) ? atof(e) : 2.0;
    noprune = (e = getenv("NOPRUNE")) && atoi(e);
    prune_x = (e = getenv("PRUNE_X")) ? atof(e) : 1;
    pot = calloc(N, sizeof *pot);
    EU = malloc(N * sizeof *EU);
    pass_mode = 0;
    full_pass();
    fprintf(stderr, "  collect: |G'| = %zu; blocks skipped %llu of %llu\n", nG,
            (unsigned long long)last_skipped, (unsigned long long)last_blocks);
    uint32_t cyc[64];
    for (int passes = 1;; passes++) {
        double cm; int cl;
        if (bellman_ford(&cm, &cl, cyc)) {
            printf("NEG %.10f %d %zu %.10f len %d", cm, passes, nG, -log2(maxc_all), cl);
            for (int i = 0; i < cl && i < 64; i++) printf(" %x", cyc[i]);
            printf("\n");
            return 0;
        }
        minEU = 1;
        for (uint32_t u = 0; u < N; u++) {
            EU[u] = (float)exp2(pot[u]);
            if (EU[u] < minEU) minEU = EU[u];
        }
        pass_mode = 1;
        size_t add = full_pass();
        fprintf(stderr, "  pass %d: %zu violators, |G'| = %zu; blocks skipped %llu of %llu\n", passes, add,
                nG, (unsigned long long)last_skipped, (unsigned long long)last_blocks);
        if (!add) { printf("OK %.10f %d %zu %.10f\n", LAMBDA, passes, nG, -log2(maxc_all)); return 0; }
    }
}
