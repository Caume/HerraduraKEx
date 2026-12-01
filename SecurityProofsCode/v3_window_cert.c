/* v3_window_cert.c -- TODO #257 item (3), seventeenth pass (nl_fscx_v3_wide_windows.py).
 *
 * v3_row_window.c's window graphs, at the widths its dense matrix cannot hold.  The
 * model is the same (read that file's header for it): masks in a window of chi rows
 * see the rest of the word only through the carry into the window, whose law q is a
 * few numbers, and every LAT entry is affine in q.  mode 0 uses the given q; mode 1
 * (BOX) takes each edge's largest |corr| over every q in [0,1]^K.
 *
 * What differs is how the graph is held, and the question asked of it.  At a 14-bit
 * window the graph has 2^28 entries, 60% of them non-zero, so this program never
 * stores it.  It answers "does some cycle have mean below LAMBDA?" by a certificate,
 * as v3_round_mmc.c does for the whole round:
 *
 *   * G' = the edges of weight <= CAP, held in memory;
 *   * Bellman-Ford on G' with weights w - LAMBDA.  A cycle among the predecessor
 *     pointers is a cycle of G' (so of G) with mean below LAMBDA: print NEG, with
 *     that cycle's mean recomputed from its edges.  Otherwise the distances are a
 *     potential d with d(v) <= d(u) + w - LAMBDA on every edge of G';
 *   * one streamed pass over EVERY edge of G checks that inequality (to TOL).  The
 *     edges that break it join G' and the solve repeats.  When a pass finds none,
 *     every cycle of G has mean >= LAMBDA - TOL: print OK.
 *
 * So the program ends with a cycle (NEG, an upper bound attained) or a potential (OK,
 * a lower bound over every cycle) -- never with a guess.  Weights are doubles; TOL
 * absorbs their rounding, as in v3_round_mmc.c.
 *
 * usage: v3_window_cert win  dW_hex        mode threads L1 [L2 ...]       < q (4)
 *        v3_window_cert wrap dB_hex dT_hex mode threads LT Lb1 [Lb2 ...]  < q (32)
 * env:   LAMBDA (default 1 - 1e-6), CAP (default 1.5)
 * prints: OK|NEG  mean  passes  edges_kept  min_edge_weight  max|corr|
 *         (mean: NEG's cycle mean; for OK, LAMBDA)
 */
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TOL 1e-9
#define MAXT 16

static int RL[16], NR, W, K, mode, wrap, nthreads, N, Z;
static unsigned *zx, *o0, *o1;
static int *zk;
static double q[32], LAMBDA, CAP;

typedef struct { uint32_t u, v; double w; } edge_t;
typedef struct {
    int id;
    edge_t *e;
    size_t ne, cap;
    double minw, maxc;
} work_t;
static work_t WK[MAXT];
static int pass_mode;            /* 0: collect w <= CAP; 1: collect violators of pot */
static double *pot;

static void die(const char *s) { fprintf(stderr, "v3_window_cert: %s\n", s); exit(2); }

static unsigned chi_row(unsigned b, int L)
{
    unsigned o = 0;
    for (int i = 0; i < L; i++) {
        unsigned b0 = (b >> i) & 1, b1 = (b >> ((i + 1) % L)) & 1, b2 = (b >> ((i + 2) % L)) & 1;
        o |= (b0 ^ ((1 - b1) & b2)) << i;
    }
    return o;
}

static unsigned chi_rows(unsigned x, const int *rl, int nr)
{
    unsigned out = 0;
    int off = 0;
    for (int r = 0; r < nr; r++) {
        out |= chi_row((x >> off) & ((1u << rl[r]) - 1), rl[r]) << off;
        off += rl[r];
    }
    return out;
}

static void fwht(double *a, int n)
{
    for (int h = 1; h < n; h <<= 1)
        for (int i = 0; i < n; i += 2 * h)
            for (int j = i; j < i + h; j++) {
                double x = a[j], y = a[j + h];
                a[j] = x + y;
                a[j + h] = x - y;
            }
}

static void push(work_t *w, uint32_t u, uint32_t v, double x)
{
    if (w->ne == w->cap) {
        w->cap = w->cap ? 2 * w->cap : 1 << 16;
        w->e = realloc(w->e, w->cap * sizeof *w->e);
        if (!w->e) die("out of memory (edges)");
    }
    w->e[w->ne].u = u; w->e[w->ne].v = v; w->e[w->ne].w = x;
    w->ne++;
}

static void fwht_i(int32_t *a, int n)
{
    for (int h = 1; h < n; h <<= 1)
        for (int i = 0; i < n; i += 2 * h)
            for (int j = i; j < i + h; j++) {
                int32_t x = a[j], y = a[j + h];
                a[j] = x + y;
                a[j + h] = x - y;
            }
}

static void edge(work_t *w, uint32_t u, uint32_t v, double c)
{
    double x = -log2(c);
    if (c > w->maxc) w->maxc = c;
    if (x < w->minw) w->minw = x;
    if (pass_mode == 0) { if (x <= CAP) push(w, u, v, x); }
    else if (pot[v] > pot[u] + x - LAMBDA + TOL) push(w, u, v, x);
}

/* Every edge u -> v of G, organised by the output mask v (one column per v).  BOX mode
 * works in integers: each Walsh sum is a count over the Z local inputs, so the |corr|
 * of every edge is an exact rational with denominator Z before its one log2. */
static void *walk(void *arg)
{
    work_t *w = arg;
    int NA = mode ? K + 1 : 1;
    double *ar = mode ? NULL : malloc((size_t)N * sizeof *ar), wz = 1.0 / Z;
    int32_t *ia = mode ? malloc((size_t)NA * N * sizeof *ia) : NULL;
    if (!ar && !ia) die("out of memory (column)");
    for (int v = 1 + w->id; v < N; v += nthreads) {
        if (mode) {
            memset(ia, 0, (size_t)NA * N * sizeof *ia);
            for (int z = 0; z < Z; z++) {
                int s0 = __builtin_parity(v & o0[z]) ? -1 : 1, s1 = __builtin_parity(v & o1[z]) ? -1 : 1;
                ia[zx[z]] += s0;                                   /* q = 0 */
                ia[(size_t)(1 + zk[z]) * N + zx[z]] += s1 - s0;    /* slope in q[zk] */
            }
            for (int i = 0; i < NA; i++) fwht_i(ia + (size_t)i * N, N);
            for (int u = 1; u < N; u++) {
                int64_t hi = ia[u], lo = ia[u];
                for (int i = 1; i < NA; i++) {
                    int32_t a = ia[(size_t)i * N + u];
                    if (a > 0) hi += a; else lo += a;
                }
                int64_t c = hi > -lo ? hi : -lo;
                if (c) edge(w, u, v, (double)c * wz);
            }
        } else {
            memset(ar, 0, (size_t)N * sizeof *ar);
            for (int z = 0; z < Z; z++) {
                double s0 = __builtin_parity(v & o0[z]) ? -1 : 1, s1 = __builtin_parity(v & o1[z]) ? -1 : 1;
                double p = q[zk[z]];
                ar[zx[z]] += (s0 * (1 - p) + s1 * p) * wz;
            }
            fwht(ar, N);
            for (int u = 1; u < N; u++) {
                double c = fabs(ar[u]);
                if (c > 1e-12) edge(w, u, v, c);
            }
        }
    }
    free(ar);
    free(ia);
    return NULL;
}

static edge_t *G;
static size_t nG, cG;
static double minw_all = INFINITY, maxc_all = 0;

static size_t full_pass(void)
{
    pthread_t th[MAXT];
    for (int k = 0; k < nthreads; k++) {
        WK[k].id = k; WK[k].ne = 0; WK[k].minw = INFINITY; WK[k].maxc = 0;
        pthread_create(&th[k], NULL, walk, &WK[k]);
    }
    for (int k = 0; k < nthreads; k++) pthread_join(th[k], NULL);
    size_t added = 0;
    for (int k = 0; k < nthreads; k++) {
        if (WK[k].minw < minw_all) minw_all = WK[k].minw;
        if (WK[k].maxc > maxc_all) maxc_all = WK[k].maxc;
        if (nG + WK[k].ne > cG) {
            cG = 2 * (nG + WK[k].ne);
            G = realloc(G, cG * sizeof *G);
            if (!G) die("out of memory (G')");
        }
        memcpy(G + nG, WK[k].e, WK[k].ne * sizeof *G);
        nG += WK[k].ne;
        added += WK[k].ne;
    }
    return added;
}

/* Bellman-Ford on G' from the current pot.  Returns 1 and the cycle's mean if the
 * predecessor pointers close a cycle (every update is a strict decrease, so such a
 * cycle has negative reduced weight), else 0 with pot feasible on G'. */
static int bellman_ford(double *cycmean)
{
    int *pred = malloc(N * sizeof *pred), *mark = calloc(N, sizeof *mark);
    double *pw = malloc(N * sizeof *pw);
    for (int v = 0; v < N; v++) pred[v] = -1;
    for (int it = 0; it < N; it++) {
        int changed = 0;
        for (size_t e = 0; e < nG; e++) {
            double t = pot[G[e].u] + G[e].w - LAMBDA;
            if (t < pot[G[e].v] - 1e-12) { pot[G[e].v] = t; pred[G[e].v] = G[e].u; pw[G[e].v] = G[e].w; changed = 1; }
        }
        if (!changed) { free(pred); free(mark); free(pw); return 0; }
        for (int v = 1; v < N; v++) {
            int x = v;
            while (x > 0 && !mark[x]) { mark[x] = v; x = pred[x]; }
            if (x > 0 && mark[x] == v) {        /* closed on this walk: x is on a cycle */
                double s = 0; int len = 0, y = x;
                do { s += pw[y]; len++; y = pred[y]; } while (y != x);
                *cycmean = s / len;
                free(pred); free(mark); free(pw);
                return 1;
            }
        }
        memset(mark, 0, N * sizeof *mark);
    }
    die("Bellman-Ford did not settle in N passes");
    return 0;
}

static void usage(void)
{
    fprintf(stderr, "usage: v3_window_cert win dW mode threads L1 [L2..] | wrap dB dT mode threads LT Lb1 [..]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    if (argc < 6) usage();
    wrap = !strcmp(argv[1], "wrap");
    if (!wrap && strcmp(argv[1], "win")) usage();
    if (argc < (wrap ? 8 : 6)) usage();
    unsigned dB = (unsigned)strtoul(argv[2], 0, 16), dT = 0;
    int LT = 0, Q = 0, a = 3;
    if (wrap) dT = (unsigned)strtoul(argv[a++], 0, 16);
    mode = atoi(argv[a++]);
    nthreads = atoi(argv[a++]);
    if (nthreads < 1 || nthreads > MAXT) usage();
    if (wrap) LT = atoi(argv[a++]);
    for (; a < argc; a++) { RL[NR] = atoi(argv[a]); W += RL[NR]; Q += RL[NR]; NR++; }
    if (wrap) { W += LT; K = 32; } else K = 4;
    if (W > 16 || NR > 15) usage();
    LAMBDA = getenv("LAMBDA") ? atof(getenv("LAMBDA")) : 1 - 1e-6;
    CAP = getenv("CAP") ? atof(getenv("CAP")) : 1.5;
    for (int i = 0; i < K; i++)
        if (scanf("%lf", &q[i]) != 1) { fprintf(stderr, "need %d law values on stdin\n", K); return 2; }

    N = 1 << W;
    int nZ = W + 2;
    Z = 1 << nZ;
    zx = malloc(Z * sizeof *zx); o0 = malloc(Z * sizeof *o0); o1 = malloc(Z * sizeof *o1);
    zk = malloc(Z * sizeof *zk);
    for (int z = 0; z < Z; z++) {
        if (!wrap) {
            /* z bit k = x'_{p-1+k}, k = 0..W+1 */
            unsigned y = 0, m = N - 1;
            for (int j = 0; j < W; j++) y |= (((z >> j) ^ (z >> (j + 1)) ^ (z >> (j + 2))) & 1) << j;
            zx[z] = (z >> 1) & m;
            zk[z] = (z & 1) | (((z >> 1) & 1) << 1);
            o0[z] = chi_rows((y + dB) & m, RL, NR);
            o1[z] = chi_rows((y + dB + 1) & m, RL, NR);
        } else {
            /* z bits 0..LT = x'_{P-1 .. n-1}; bits LT+1 .. LT+1+Q = x'_{0 .. Q} */
            unsigned t[18] = {0}, b[18] = {0}, mB = (1u << Q) - 1, mT = (1u << LT) - 1;
            for (int k = 0; k <= LT; k++) t[k] = (z >> k) & 1;
            for (int k = 0; k <= Q; k++) b[k] = (z >> (LT + 1 + k)) & 1;
            unsigned yb = 0, yt = 0, xb = 0, xt = 0;
            for (int j = 0; j < Q; j++) yb |= ((j ? b[j - 1] : t[LT]) ^ b[j] ^ b[j + 1]) << j;
            unsigned sumb = yb + dB, sb = sumb & mB, cQ = (sumb >> Q) & 1;
            for (int j = 0; j < LT; j++) yt |= (t[j] ^ t[j + 1] ^ (j + 2 <= LT ? t[j + 2] : b[0])) << j;
            for (int k = 0; k < Q; k++) xb |= b[k] << k;
            for (int k = 1; k <= LT; k++) xt |= t[k] << (k - 1);
            unsigned cb = chi_rows(sb, RL, NR);
            o0[z] = cb | (chi_row((yt + dT) & mT, LT) << Q);
            o1[z] = cb | (chi_row((yt + dT + 1) & mT, LT) << Q);
            zx[z] = xb | (xt << Q);
            zk[z] = cQ | (b[Q - 1] << 1) | (b[Q] << 2) | (t[0] << 3) | (t[1] << 4);
        }
    }

    pot = calloc(N, sizeof *pot);
    pass_mode = 0;
    full_pass();
    int passes = 1;
    double cm;
    for (;;) {
        if (bellman_ford(&cm)) {
            printf("NEG %.12f %d %zu %.12f %.15f\n", cm, passes, nG, minw_all, maxc_all);
            return 0;
        }
        pass_mode = 1;
        size_t added = full_pass();
        passes++;
        if (!added) break;
    }
    printf("OK %.12f %d %zu %.12f %.15f\n", LAMBDA, passes, nG, minw_all, maxc_all);
    return 0;
}
