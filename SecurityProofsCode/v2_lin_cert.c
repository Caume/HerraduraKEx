/* v2_lin_cert.c -- TODO #433 (split from #257): the window certificate of #257's seventh pass,
 * on NL-FSCX v2's LINEAR axis.  Driven by v2_lin_cert.py.  Standalone (no herradura.h).
 *
 * Round x -> M x + delta, M = I ^ ROL ^ ROR (symmetric).  Linear mask graph: node gamma (the
 * mask before the addition), edge gamma -> gamma' with weight -log2|C_delta(gamma, M gamma')|,
 * C_delta(g, b) = e0^T T_0 ... T_{n-1} (1,1)^T with 2x2 SIGNED carry matrices T(delta_i, g_i^b_i, b_i).
 * For ANY potential phi, mu >= min over edges of  w + phi(gamma) - phi(gamma')  (phi telescopes
 * around a cycle).  phi(x) = sum_s F[x bits s..s+k-1][delta bits s..s+k-1], cyclic windows.
 *
 * THE DP IS EXACT.  max over (gamma, gamma') of |C| 2^(phi(gamma') - phi(gamma)) is a pass over
 * bit positions; state = the last k-1 bits of gamma and gamma' plus two non-zero flags.  The
 * seventh pass's differential DP merged states by componentwise max of NON-NEGATIVE slots,
 * which is nearly exact for probabilities; for correlations it drops every sign cancellation
 * and certifies about 0.  Here each state carries the CONVEX HULL of the signed carry vectors
 * that reach it (with their negations).  Every step is linear in the vector, and the objective
 * is the largest |linear functional|, attained at a hull vertex, so merging by hull loses
 * nothing: the bound IS the minimum.  The first k-1 bits of both masks and gamma'_{n-1} are
 * enumerated (the windows and M wrap).  Vertices keep back-pointers, so the minimising edge
 * of each enumerated start is traced (the driver's constraint generation).
 *
 *   stdin : n k ntrace / delta hex / 2^k * 2^k doubles F[a][d]
 *   stdout: "bound <v>" then up to ntrace lines "gamma_hex gammap_hex"
 * env NOSLOT=1 : the seventh pass's relaxation (absolute values; sound, loses the cancellations)
 * env BADHULL=1: keep one vertex per hull, an INNER approximation -- the CONTROL, unsound
 * env HSTAT=1  : print the largest hull on stderr
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXN 512
static int n, k, ntr, NOSLOT, BADHULL;
static int dl[MAXN];
static double *F;

static void Tm(int d, int a, int v, double m[2][2]) {
    double s = v ? -1 : 1;
    if (!d) { m[0][0] = a ? 0 : 1; m[0][1] = 0; m[1][0] = s / 2; m[1][1] = (a ? -s : s) / 2; }
    else    { m[0][0] = s / 2; m[0][1] = (a ? -s : s) / 2; m[1][0] = 0; m[1][1] = a ? 0 : 1; }
}
static int dwin(int s) { int v = 0; for (int j = 0; j < k; j++) v |= dl[(s + j) % n] << j; return v; }


typedef struct { double x, y; int ps, pq; } V;
typedef struct { int ps, pq; } VB;
typedef struct { V *v; int m, cap; } Hl;
static void hpush(Hl *h, V v) { if (h->m == h->cap) { h->cap = h->cap ? 2 * h->cap : 8; h->v = realloc(h->v, sizeof(V) * h->cap); } h->v[h->m++] = v; }
static int vcmp(const void *A, const void *B) { const V *a = A, *b = B;
    if (a->x != b->x) return a->x < b->x ? -1 : 1; return a->y < b->y ? -1 : a->y > b->y; }
static double vcr(V o, V a, V b) { return (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x); }
/* replace the list by its convex hull (exact: a max of |linear functional| is attained at a vertex) */
static void hreduce(Hl *h) {
    int m = h->m; if (m < 3) return;
    qsort(h->v, m, sizeof(V), vcmp);
    V *o = malloc(sizeof(V) * (2 * m + 1)); int k = 0;
    for (int i = 0; i < m; i++) { while (k >= 2 && vcr(o[k-2], o[k-1], h->v[i]) <= 0) k--; o[k++] = h->v[i]; }
    for (int i = m - 2, t = k + 1; i >= 0; i--) { while (k >= t && vcr(o[k-2], o[k-1], h->v[i]) <= 0) k--; o[k++] = h->v[i]; }
    k--; if (k < 1) k = 1;
    free(h->v); h->v = o; h->m = k; h->cap = 2 * m + 1;
}

int main(void) {
    if (scanf("%d %d %d", &n, &k, &ntr) != 3) return 1;
    char hs[MAXN]; if (scanf("%s", hs) != 1) return 1;
    { int L = strlen(hs); for (int i = 0; i < n; i++) { int q = L - 1 - i / 4, v = 0;
        if (q >= 0) { char c = hs[q]; v = c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
        dl[i] = (v >> (i % 4)) & 1; } }
    int P = 1 << k;
    F = malloc(sizeof(double) * P * P);
    for (int i = 0; i < P * P; i++) if (scanf("%lf", &F[i]) != 1) return 1;
    NOSLOT = getenv("NOSLOT") && atoi(getenv("NOSLOT"));
    BADHULL = getenv("BADHULL") && atoi(getenv("BADHULL"));
    int K1 = k - 1, MB = (1 << K1) - 1;
    int NSt = (1 << (2 * K1)) * 4;              /* (gbits, gpbits, nzg, nzgp); newest bit at the bottom */
    #define ST(g, gp, a, b) ((((g) << K1 | (gp)) << 2) | ((a) << 1) | (b))
    int NI = 1 << (2 * K1 + 1);
    double *best = malloc(sizeof(double) * NI);
    char **trs = calloc(NI, sizeof(char *));
    long maxh = 0;
    #pragma omp parallel for schedule(dynamic) reduction(max:maxh)
    for (int I = 0; I < NI; I++) {
        int g0 = I & MB, gp0 = (I >> K1) & MB, gl = (I >> (2 * K1)) & 1;   /* gl = gamma'_{n-1} */
        /* hulls: per state a vertex list; vertices carry back-pointers into the previous layer */
        Hl *cur = calloc(NSt, sizeof(Hl)), *nxt = calloc(NSt, sizeof(Hl));
        VB **hist = calloc(n, sizeof(VB *)); int **hoff = calloc(n, sizeof(int *));
        double c0 = 1, c1 = 0, lg = 0;
        for (int i = 1; i < K1; i++) {
            int bm1 = i - 1;
            int gpa = bm1 == 0 ? gl : (gp0 >> (bm1 - 1)) & 1, gpb = (gp0 >> bm1) & 1, gpc = (gp0 >> i) & 1;
            int beta = gpa ^ gpb ^ gpc, gam = (g0 >> bm1) & 1;
            double T[2][2]; Tm(dl[bm1], gam ^ beta, beta, T);
            double x0 = c0 * T[0][0] + c1 * T[1][0], x1 = c0 * T[0][1] + c1 * T[1][1]; c0 = x0; c1 = x1;
        }
        int rg0 = 0, rp0 = 0;
        for (int j = 0; j < K1; j++) { rg0 |= ((g0 >> j) & 1) << (K1 - 1 - j); rp0 |= ((gp0 >> j) & 1) << (K1 - 1 - j); }
        int st0 = ST(rg0, rp0, g0 != 0, gp0 != 0);
        hpush(&cur[st0], (V){c0, c1, -1, -1});
        hpush(&cur[st0], (V){-c0, -c1, -1, -1});
        int last = K1 - 1;
        for (int i = K1; i < n; i++) {
            for (int st = 0; st < NSt; st++) nxt[st].m = 0;
            for (int st = 0; st < NSt; st++) {
                if (!cur[st].m) continue;
                int gb = st >> (2 + K1), gpb = (st >> 2) & MB, nzg = (st >> 1) & 1, nzp = st & 1;
                for (int ng = 0; ng < 2; ng++) for (int np = 0; np < 2; np++) {
                    int gam = gb & 1, beta = ((gpb >> 1) & 1) ^ (gpb & 1) ^ np;
                    if (i - 1 == 0) beta = gl ^ (gpb & 1) ^ np;
                    double T[2][2]; Tm(dl[i - 1], gam ^ beta, beta, T);
                    int wg = ((gb << 1) | ng), wp = ((gpb << 1) | np), rg = 0, rp = 0;
                    for (int j = 0; j < k; j++) { rg |= ((wg >> (k - 1 - j)) & 1) << j; rp |= ((wp >> (k - 1 - j)) & 1) << j; }
                    int dw = dwin(i - K1);
                    double f = exp2(F[rp * P + dw] - F[rg * P + dw]);
                    int ns = ST(((gb << 1) | ng) & MB, ((gpb << 1) | np) & MB, nzg | ng, nzp | np);
                    for (int q = 0; q < cur[st].m; q++) {
                        V v = cur[st].v[q];
                        double y0 = (v.x * T[0][0] + v.y * T[1][0]) * f, y1 = (v.x * T[0][1] + v.y * T[1][1]) * f;
                        if (NOSLOT) { y0 = (fabs(v.x) * fabs(T[0][0]) + fabs(v.y) * fabs(T[1][0])) * f;
                                      y1 = (fabs(v.x) * fabs(T[0][1]) + fabs(v.y) * fabs(T[1][1])) * f; }
                        hpush(&nxt[ns], (V){y0, y1, st, q});
                    }
                }
            }
            double mx = 0;
            for (int st = 0; st < NSt; st++) if (nxt[st].m) {
                hreduce(&nxt[st]);
                if (BADHULL) nxt[st].m = 1;          /* CONTROL: one vertex, an inner approximation */
                if (nxt[st].m > maxh) maxh = nxt[st].m;
                for (int q = 0; q < nxt[st].m; q++) { double a = fmax(fabs(nxt[st].v[q].x), fabs(nxt[st].v[q].y)); if (a > mx) mx = a; } }
            if (mx <= 0) { for (int st = 0; st < NSt; st++) nxt[st].m = 0; Hl *t = cur; cur = nxt; nxt = t; last = i; break; }
            /* history for tracing: copy back-pointers of this layer */
            int tot = 0; hoff[i] = malloc(sizeof(int) * (NSt + 1));
            for (int st = 0; st < NSt; st++) { hoff[i][st] = tot; tot += nxt[st].m; } hoff[i][NSt] = tot;
            hist[i] = malloc(sizeof(VB) * (tot + 1));
            for (int st = 0; st < NSt; st++) for (int q = 0; q < nxt[st].m; q++) {
                V *v = &nxt[st].v[q]; v->x /= mx; v->y /= mx;
                hist[i][hoff[i][st] + q] = (VB){v->ps, v->pq}; }
            lg += log2(mx);
            Hl *t = cur; cur = nxt; nxt = t; last = i;
        }
        double bestv = 0; int bs = -1, bq = -1;
        if (last == n - 1) for (int st = 0; st < NSt; st++) {
            if (!cur[st].m) continue;
            int gb = st >> (2 + K1), gpb = (st >> 2) & MB, nzg = (st >> 1) & 1, nzp = st & 1;
            if (!nzg || !nzp || (gpb & 1) != gl) continue;
            int gam = gb & 1, beta = ((gpb >> 1) & 1) ^ (gpb & 1) ^ (gp0 & 1);
            double T[2][2]; Tm(dl[n - 1], gam ^ beta, beta, T);
            double ex = 0;
            for (int s = n - K1; s < n; s++) {
                int rg = 0, rp = 0;
                for (int j = 0; j < k; j++) { int pos = s + j, bg, bp;
                    if (pos < n) { int off = n - 1 - pos; bg = (gb >> off) & 1; bp = (gpb >> off) & 1; }
                    else { int q = pos - n; bg = (g0 >> q) & 1; bp = (gp0 >> q) & 1; }
                    rg |= bg << j; rp |= bp << j; }
                int dw = dwin(s);
                ex += F[rp * P + dw] - F[rg * P + dw];
            }
            double fe = exp2(ex);
            for (int q = 0; q < cur[st].m; q++) { V v = cur[st].v[q];
                double y0 = v.x * T[0][0] + v.y * T[1][0], y1 = v.x * T[0][1] + v.y * T[1][1];
                double val = fabs(y0 + y1) * fe;
                if (NOSLOT) val = (fabs(y0) + fabs(y1)) * fe;
                if (val > bestv) { bestv = val; bs = st; bq = q; } }
        }
        best[I] = bestv > 0 ? log2(bestv) + lg : -INFINITY;
        if (ntr > 0 && bs >= 0) {               /* trace this init's best edge */
            int G[MAXN], GP[MAXN], st = bs, q = bq;
            for (int i = n - 1; i >= K1; i--) {
                G[i] = (st >> (2 + K1)) & 1; GP[i] = (st >> 2) & 1;
                VB b = hist[i][hoff[i][st] + q]; st = b.ps; q = b.pq;
            }
            for (int i = 0; i < K1; i++) { G[i] = (g0 >> i) & 1; GP[i] = (gp0 >> i) & 1; }
            int nib = (n + 3) / 4; char *o = malloc(2 * nib + 3), *p = o;
            for (int pass = 0; pass < 2; pass++) { int *A = pass ? GP : G;
                for (int qq = nib - 1; qq >= 0; qq--) { int v = 0; for (int j = 0; j < 4; j++) if (4 * qq + j < n) v |= A[4 * qq + j] << j;
                    *p++ = "0123456789abcdef"[v]; }
                *p++ = pass ? 0 : ' '; }
            trs[I] = o;
        }
        for (int i = 0; i < n; i++) { free(hist[i]); free(hoff[i]); }
        free(hist); free(hoff);
        for (int st = 0; st < NSt; st++) { free(cur[st].v); free(nxt[st].v); }
        free(cur); free(nxt);
    }
    double m = -INFINITY; for (int I = 0; I < NI; I++) if (best[I] > m) m = best[I];
    printf("bound %.10f\n", -m);
    if (getenv("HSTAT")) fprintf(stderr, "largest hull %ld\n", maxh);
    for (int t = 0; t < ntr; t++) {
        int bi = -1; double bv = -INFINITY;
        for (int I = 0; I < NI; I++) if (best[I] > bv && trs[I]) { bv = best[I]; bi = I; }
        if (bi < 0) break;
        best[bi] = -INFINITY; printf("%s\n", trs[bi]);
    }
    return 0;
}
