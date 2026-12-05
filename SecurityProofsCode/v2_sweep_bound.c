/* v2_sweep_bound.c -- TODO #434 (split from #257): a cycle-level lower bound on NL-FSCX v2's
 * LINEAR mu, from the sweep of the mask's highest bit.  Driven by v2_sweep_bound.py.
 *
 * Standalone (no herradura.h): the object is the v2 ROUND as a graph, x -> M x + delta with
 * M = I ^ ROL ^ ROR (symmetric); the XOR of B and #245's round constants only flip signs.
 * A linear trail is a sequence of masks gamma_r before the addition; the edge gamma -> gamma'
 * costs -log2|C_delta(gamma, M gamma')|, C_delta the correlation of x -> x + delta.
 *
 * THE SWEEP LEMMA.  C_delta(g, b) != 0 needs msb(g) == msb(b) =: h (at the higher of the two
 * the carry vector's entries cancel).  msb(M g') = msb(g') + 1 when msb(g') <= n-3 and
 * g'_0 = 0, and n-1 when msb(g') <= n-3 and g'_0 = 1.  So every edge is one of
 *   DESCENT  (h, .) -> (h-1, .)      msb(g') = h-1 <= n-3, g'_0 = 0
 *   W1       (n-1, .) -> (k, .)      msb(g') = k <= n-3,   g'_0 = 1
 *   W2       (h, .) -> (t, .)        msb(g') = t in {n-2, n-1}
 * and every cycle meets the top two layers S.
 *
 * THE BOUND.  Node = (h, the w-1 mask bits below h).  An edge costs at least
 * g_h(Wg, Wb) = -log2 max |C| over every completion of the bits below the window, computed
 * EXACTLY: C is a linear functional of the carry vector after the free prefix, so its largest
 * value is attained at a vertex of the 2-D convex hull of the vectors the prefix can reach,
 * and that hull is built bit by bit from the 2x2 transfer matrices.  Bits of M g' that the
 * target window does not fix are minimised over.  The least cycle mean of this graph
 * (bisection; at each lambda the paths between S nodes, then Floyd-Warshall on S) is <= mu.
 *
 *   ./v2_sweep_bound floor n delta_hex w     -> "floor <lower bound on mu>"
 *   ./v2_sweep_bound sound n delta_hex w     -> every non-zero edge of the real graph (n <= 16)
 *        is in the window graph and costs at least its bound
 * env BAD=1     : the free prefix as the single vector (1,0), no hull -- the CONTROL; unsound
 * env TOPONLY=1 : only cycles that stay in S (diagnostic)
 * env NOTOP=1   : only cycles that leave S (diagnostic; not a bound on its own)
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif

#define MAXN 256
#define INF 1e30
static int n, w, NW, BAD;          /* NW = 2^(w-1) window values */
static int dl[MAXN];
typedef struct { double x, y; } P2;
static P2 *hull[MAXN + 1]; static int hn[MAXN + 1];

static void Tm(int d, int a, int v, double m[2][2]) {
    double s = v ? -1 : 1;
    if (!d) { m[0][0] = a ? 0 : 1; m[0][1] = 0; m[1][0] = s / 2; m[1][1] = (a ? -s : s) / 2; }
    else    { m[0][0] = s / 2; m[0][1] = (a ? -s : s) / 2; m[1][0] = 0; m[1][1] = a ? 0 : 1; }
}
static int cmpP(const void *A, const void *B) {
    const P2 *a = A, *b = B;
    if (a->x != b->x) return a->x < b->x ? -1 : 1;
    return a->y < b->y ? -1 : a->y > b->y;
}
static double cross(P2 o, P2 a, P2 b) { return (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x); }
static int chull(P2 *p, int m, P2 *out) {
    qsort(p, m, sizeof(P2), cmpP);
    int k = 0;
    for (int i = 0; i < m; i++) { while (k >= 2 && cross(out[k-2], out[k-1], p[i]) <= 1e-15) k--; out[k++] = p[i]; }
    for (int i = m - 2, t = k + 1; i >= 0; i--) { while (k >= t && cross(out[k-2], out[k-1], p[i]) <= 1e-15) k--; out[k++] = p[i]; }
    return m == 1 ? 1 : k - 1;
}
static void build_hulls(void) {
    hull[0] = malloc(sizeof(P2)); hull[0][0] = (P2){1, 0}; hn[0] = 1;
    for (int i = 0; i < n; i++) {
        int m = 0; P2 *pts = malloc(sizeof(P2) * 4 * hn[i] + 8), *o = malloc(sizeof(P2) * (4 * hn[i] + 8));
        for (int a = 0; a < 2; a++) for (int v = 0; v < 2; v++) {
            double T[2][2]; Tm(dl[i], a, v, T);
            for (int j = 0; j < hn[i]; j++) { P2 p = hull[i][j];
                pts[m++] = (P2){p.x * T[0][0] + p.y * T[1][0], p.x * T[0][1] + p.y * T[1][1]}; }
        }
        hn[i + 1] = chull(pts, m, o); hull[i + 1] = o; free(pts);
    }
}

/* g_h(Wg, Wb): window bit j (0..w-2) is position h-1-j.  Returns cost (bits); INF if zero. */
static double gcost(int h, int Wg, int Wb) {
    int lo = h - w + 1; if (lo < 0) lo = 0;
    /* K = (prod over window positions lo..h of T) * (1,1)^T, applied right to left */
    double K0 = 1, K1 = 1;
    for (int i = h; i >= lo; i--) {
        int gb, bb;
        if (i == h) { gb = 1; bb = 1; } else { int j = h - 1 - i; gb = (Wg >> j) & 1; bb = (Wb >> j) & 1; }
        double T[2][2]; Tm(dl[i], gb ^ bb, bb, T);
        double a = T[0][0] * K0 + T[0][1] * K1, b = T[1][0] * K0 + T[1][1] * K1; K0 = a; K1 = b;
    }
    double best = 0;
    if (BAD) best = fabs(K0);
    else for (int j = 0; j < hn[lo]; j++) { double v = fabs(hull[lo][j].x * K0 + hull[lo][j].y * K1); if (v > best) best = v; }
    return best < 1e-300 ? INF : -log2(best);
}
/* window value is valid at layer h if it sets no bit below position 0 */
static int wvalid(int h, int W) { for (int j = 0; j < w - 1; j++) if (h - 1 - j < 0 && ((W >> j) & 1)) return 0; return 1; }

/* known bits of g' for target (t, W', b0): returns 0/1/2(unknown) */
static int gbit(int t, int Wp, int b0, int i) {
    i = ((i % n) + n) % n;
    if (i > t) return 0;
    if (i == t) return 1;
    if (i >= t - w + 1) return (Wp >> (t - 1 - i)) & 1;
    if (i == 0 && b0 != 2) return b0;
    return 2;
}
static int bbit(int t, int Wp, int b0, int i) {   /* bit i of M g' */
    int a = gbit(t, Wp, b0, i - 1), b = gbit(t, Wp, b0, i), c = gbit(t, Wp, b0, i + 1);
    if (a == 2 || b == 2 || c == 2) return 2;
    return a ^ b ^ c;
}
/* edge cost from (h, Wg) to target described by (t, Wp, b0): min over unknown beta window bits.
 * Returns INF if the target's known beta bits contradict msb(beta) == h. */
static double ecost(int h, int Wg, int t, int Wp, int b0, double *G /* row gh[Wg][.] */) {
    for (int i = h + 1; i < n; i++) if (bbit(t, Wp, b0, i) == 1) return INF;
    int top = bbit(t, Wp, b0, h); if (top == 0) return INF;
    int km = 0, kv = 0;
    for (int j = 0; j < w - 1; j++) { int i = h - 1 - j; if (i < 0) continue;
        int b = bbit(t, Wp, b0, i); if (b != 2) { km |= 1 << j; kv |= b << j; } }
    double best = INF;
    for (int Wb = 0; Wb < NW; Wb++) if ((Wb & km) == kv && wvalid(h, Wb) && G[Wb] < best) best = G[Wb];
    return best;
}

static double *GH;                 /* GH[(h*NW + Wg)*NW + Wb] */
#define GI(h, a, b) GH[((size_t)(h) * NW + (a)) * NW + (b)]

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage\n"); return 2; }
    n = atoi(argv[2]); w = atoi(argv[4]); NW = 1 << (w - 1); BAD = getenv("BAD") && atoi(getenv("BAD"));
    { const char *s = argv[3]; int L = strlen(s);
      for (int i = 0; i < n; i++) { int q = L - 1 - i / 4; int v = 0;
        if (q >= 0) { char c = s[q]; v = c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
        dl[i] = (v >> (i % 4)) & 1; } }
    build_hulls();
    GH = malloc(sizeof(double) * n * NW * NW);
    #pragma omp parallel for schedule(dynamic)
    for (int h = 0; h < n; h++) for (int a = 0; a < NW; a++) for (int b = 0; b < NW; b++)
        GI(h, a, b) = (wvalid(h, a) && wvalid(h, b)) ? gcost(h, a, b) : INF;

    if (!strcmp(argv[1], "sound")) {
        uint32_t N = 1u << n, MSK = N - 1; long nz = 0, below = 0, miss = 0; double slack = INF;
        double *lat = malloc(sizeof(double) * N);
        /* direct: for every g' compute b = M g', column via Walsh, then every g */
        for (uint32_t gp = 1; gp < N; gp++) {
            uint32_t b = (gp ^ ((gp << 1) | (gp >> (n - 1))) ^ ((gp >> 1) | (gp << (n - 1)))) & MSK;
            if (!b) continue;
            for (uint32_t x = 0; x < N; x++) { uint32_t y = (x + (uint32_t)strtoul(argv[3], 0, 16)) & MSK;
                lat[x] = __builtin_parity(b & y) ? -1.0 : 1.0; }
            for (uint32_t len = 1; len < N; len <<= 1)
                for (uint32_t i = 0; i < N; i += len << 1) for (uint32_t j = i; j < i + len; j++) {
                    double u = lat[j], v = lat[j + len]; lat[j] = u + v; lat[j + len] = u - v; }
            int k = 31 - __builtin_clz(gp);
            int t, b0; if (k >= n - 2) { t = k; b0 = 2; } else { t = k; b0 = gp & 1; }
            int Wp = 0; for (int j = 0; j < w - 1; j++) { int i = t - 1 - j; if (i >= 0 && ((gp >> i) & 1)) Wp |= 1 << j; }
            for (uint32_t g = 1; g < N; g++) {
                if (fabs(lat[g]) < 0.5) continue;
                nz++;
                double cst = -log2(fabs(lat[g]) / N);
                int h = 31 - __builtin_clz(g);
                int Wg = 0; for (int j = 0; j < w - 1; j++) { int i = h - 1 - j; if (i >= 0 && ((g >> i) & 1)) Wg |= 1 << j; }
                /* classify and check the edge exists in the window graph */
                int ok = (k >= n - 2) || (b0 == 0 && h == k + 1) || (b0 == 1 && h == n - 1);
                if (!ok) { miss++; continue; }
                double bd = ecost(h, Wg, t, Wp, (k >= n - 2) ? 2 : b0, &GI(h, Wg, 0));
                if (bd >= INF / 2) { miss++; continue; }
                if (cst < bd - 1e-9) below++;
                if (cst - bd < slack) slack = cst - bd;
            }
        }
        printf("sound n=%d delta=%s w=%d: %ld nonzero edges, %ld outside the graph, %ld below their bound, least slack %.6f\n",
               n, argv[3], w, nz, miss, below, slack);
        return 0;
    }

    /* ---- floor: min mean cycle by bisection; every cycle meets S = layers n-2, n-1 ---- */
    int NS = 2 * NW;                    /* S index: (t - (n-2)) * NW + W */
    size_t L = (size_t)n * NW;
    double *D = malloc(sizeof(double) * L * NW);     /* descent (h,Wg)->(h-1,Wp), h in 1..n-2 */
    double *E1 = malloc(sizeof(double) * NW * L);    /* W1 (n-1,Wg)->(k,Wp), k <= n-3, b0 = 1 */
    double *E2 = malloc(sizeof(double) * L * NS);    /* W2 (h,Wg)->(t,Wp), t in {n-2,n-1} */
    #pragma omp parallel for schedule(dynamic)
    for (size_t u = 0; u < L; u++) {
        int h = u / NW, Wg = u % NW;
        for (int Wp = 0; Wp < NW; Wp++) {
            D[u * NW + Wp] = (h >= 2 && h <= n - 2 && wvalid(h, Wg) && wvalid(h - 1, Wp))
                ? ecost(h, Wg, h - 1, Wp, 0, &GI(h, Wg, 0)) : INF;
            for (int s = 0; s < 2; s++) { int t = n - 2 + s;
                E2[u * NS + s * NW + Wp] = (wvalid(h, Wg) && wvalid(t, Wp)) ? ecost(h, Wg, t, Wp, 2, &GI(h, Wg, 0)) : INF; }
        }
    }
    #pragma omp parallel for schedule(dynamic)
    for (int Wg = 0; Wg < NW; Wg++) for (size_t v = 0; v < L; v++) {
        int k = v / NW, Wp = v % NW;
        E1[Wg * L + v] = (k <= n - 3 && wvalid(n - 1, Wg) && wvalid(k, Wp)) ? ecost(n - 1, Wg, k, Wp, 1, &GI(n - 1, Wg, 0)) : INF;
    }
    double lo = 0, hi = 2 * n; int it = 0;
    double *A = malloc(sizeof(double) * NS * NS);
    while (hi - lo > 1e-7 && it++ < 60) {
        double lam = (lo + hi) / 2;
        #pragma omp parallel for schedule(dynamic)
        for (int s = 0; s < NS; s++) {
            int t = n - 2 + s / NW, Ws = s % NW;
            double *dist = malloc(sizeof(double) * L);
            for (size_t v = 0; v < L; v++) dist[v] = INF;
            if (t == n - 1) for (size_t v = 0; v < (size_t)(n - 2) * NW; v++) { double c = E1[Ws * L + v]; if (c < INF / 2) dist[v] = c - lam; }
            if (t == n - 2) for (int Wp = 0; Wp < NW; Wp++) { double c = D[((size_t)(n - 2) * NW + Ws) * NW + Wp]; if (c < INF / 2) dist[(size_t)(n - 3) * NW + Wp] = fmin(dist[(size_t)(n - 3) * NW + Wp], c - lam); }
            for (int h = n - 3; h >= 2; h--) for (int Wg = 0; Wg < NW; Wg++) { double dv = dist[(size_t)h * NW + Wg]; if (dv >= INF / 2) continue;
                for (int Wp = 0; Wp < NW; Wp++) { double c = D[((size_t)h * NW + Wg) * NW + Wp]; if (c >= INF / 2) continue;
                    double z = dv + c - lam; size_t q = (size_t)(h - 1) * NW + Wp; if (z < dist[q]) dist[q] = z; } }
            if (getenv("TOPONLY")) for (size_t v = 0; v < L; v++) dist[v] = INF;
            for (int s2 = 0; s2 < NS; s2++) {
                double best = E2[((size_t)t * NW + Ws) * NS + s2]; best = best < INF / 2 ? best - lam : INF;
                if (getenv("NOTOP")) best = INF;
                for (size_t v = 0; v < (size_t)(n - 2) * NW; v++) { double dv = dist[v]; if (dv >= INF / 2) continue;
                    double c = E2[v * NS + s2]; if (c >= INF / 2) continue; if (dv + c - lam < best) best = dv + c - lam; }
                A[s * NS + s2] = best;
            }
            free(dist);
        }
        /* negative cycle in A? Floyd-Warshall */
        int neg = 0;
        for (int k = 0; k < NS && !neg; k++) for (int i = 0; i < NS; i++) { double aik = A[i * NS + k]; if (aik >= INF / 2) continue;
            for (int j = 0; j < NS; j++) { double c = aik + A[k * NS + j]; if (c < A[i * NS + j]) A[i * NS + j] = c; }
            if (A[i * NS + i] < -1e-12) { neg = 1; break; } }
        if (neg) hi = lam; else lo = lam;
    }
    printf("floor %.6f\n", lo);
    return 0;
}
