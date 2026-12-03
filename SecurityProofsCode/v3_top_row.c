/* v3_top_row.c -- TODO #257 item (3), twentieth pass (nl_fscx_v3_top_row.py).
 *
 * A lower bound on v3's linear slope mu that holds at every width and every key, built
 * from the round's row structure instead of from a sample.  The round is
 *     T(x) = chi( M(x ^ B) + delta(B)  mod 2^n ),  M = I ^ ROL ^ ROR,
 * chi row-wise (rows of 5 and 7 bits, LSB row first; at n = 256: 47 x 5 then 3 x 7).
 *
 * THE CHAIN.  In the input-mask coordinates (on x, not on M x), every LAT entry is a
 * product of one 8 x 8 matrix per row,
 *     corr(u, v) = sum_{w1, w0} sum_{c'} (T_0 T_1 ... T_top)[(0, w1, w0)][(c', w1, w0)],
 * T_r[(c, p, f)][(c', p', f')] = 2^-L sum over the row's bits with x_s = f, x_e = p' and
 * carry out c' of (-1)^(u_r.x_r ^ v_r.chi(z_r)), z_r = y_r + delta_r + c, where the state
 * is (carry in, x_{s-1}, x_s) and (w1, w0) = (x_{n-1}, x_0) closes the ring.  Every T entry
 * is an exact dyadic rational.  Unlike v3_ring_cert.c's factoring this needs no inverse
 * of M, so it holds at every n ("chain" checks it entry by entry).
 *
 * THE STRUCTURE LEMMA.  Let h(u) be the highest row where u is non-zero.  Rows below see
 * a row only through its lowest bit (x_s feeds y_{s-1}), carries only go up, and x_{n-1}
 * wraps into y_0.  So a move u -> v with corr != 0 either stays (h(v) = h(u)), goes up only
 * to the TOP row, goes down exactly one row from a row mask equal to the row's lowest bit,
 * or leaves the top row from its highest bit (or both end bits) for any lower row through
 * the wrap and the carry chain ("sound" counts any other shape).
 *
 * THE BOUNDS.  Charge each move to its topmost active row r*; every row below has
 * |T|_inf <= 1, every row above is inactive and passes a vector of 1s:
 *   stay   : al(u, v) = -log2 max_s |sum_col T[s][col]|          (carry out summed)
 *   up     : the top row's at(0, m), and at(0, m) is INFINITE for any other row
 *   down   : dn(v)   = min_u -log2 max_s |sum_col (-1)^f' T[s][col]|  (the row above
 *            passes (-1)^{x_s})
 *   wrap   : max( row 0's share, land(v) ), row 0's share from the sign (-1)^{w1}
 *   top row: at(u, v) = -log2 (1/4) sum_w max_s |t^(w)[s]|, t^(w) the top row with the
 *            ring closed at w; COUPLE=1 also couples it with row 0's matrix through w
 *            (couple_top), which the middle rows cannot undo (|M|_inf <= 1).
 * "sound" holds every non-zero LAT entry of a small width to its bound.
 *
 * THE FLOOR.  h(t) only stays, falls one row (or wraps) and rises only to the top, so a
 * cycle either stays in one row or is a chain of loops through the top row.  For lambda,
 * every stay cycle and every loop is checked non-negative with weights (cost - lambda);
 * the largest such lambda (bisection) is a lower bound on mu.  "floor" uses one key's
 * deltas; "worst" lets an adversary choose every row's delta, for every key at once.
 *
 * usage: v3_top_row chain|badchain DELTA_hex L1 L2 ...   (n <= 16; env STRIDE)
 *        v3_top_row sound|unsound  DELTA_hex L1 L2 ...   (n <= 22; env COUPLE)
 *        v3_top_row floor          DELTA_hex L1 L2 ...   (rows of 5 and 7; env COUPLE)
 *        v3_top_row worst                    L1 L2 ...
 * badchain flips one delta bit of the top row; unsound lets every row's bound assume a
 * carry-in of 0 (true only of row 0).  Both are the gate's controls.
 * Standalone: no herradura.h.
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- row tables ---- */
static unsigned chi_row(unsigned b, int L)
{
    unsigned o = 0;
    for (int i = 0; i < L; i++) {
        unsigned b0 = (b >> i) & 1, b1 = (b >> ((i + 1) % L)) & 1, b2 = (b >> ((i + 2) % L)) & 1;
        o |= (b0 ^ ((1 - b1) & b2)) << i;
    }
    return o;
}

static void fwht2(double *A, int N)     /* N x N, row-major, both axes */
{
    for (int r = 0; r < N; r++)
        for (int h = 1; h < N; h <<= 1)
            for (int i = 0; i < N; i += 2 * h)
                for (int j = i; j < i + h; j++) {
                    double x = A[r * N + j], y = A[r * N + j + h];
                    A[r * N + j] = x + y; A[r * N + j + h] = x - y;
                }
    for (int c = 0; c < N; c++)
        for (int h = 1; h < N; h <<= 1)
            for (int i = 0; i < N; i += 2 * h)
                for (int j = i; j < i + h; j++) {
                    double x = A[j * N + c], y = A[(j + h) * N + c];
                    A[j * N + c] = x + y; A[(j + h) * N + c] = x - y;
                }
}

/* T[((u*N + v)*8 + s)*8 + col]; s = c*4 + p*2 + f (carry in, x_{s-1}, x_s);
 * col = c'*4 + p'*2 + f' (carry out, x_e, x_{e+1}).  Exact dyadic. */
static double *row_T(int L, unsigned d)
{
    int N = 1 << L;
    double *C = calloc((size_t)64 * N * N, sizeof *C);
    for (int c = 0; c < 2; c++)
        for (unsigned X = 0; X < (1u << (L + 2)); X++) {
            unsigned p = X & 1, xo = (X >> 1) & (N - 1), fp = (X >> (L + 1)) & 1, y = 0;
            unsigned xe[20];
            xe[0] = p;
            for (int j = 0; j < L; j++) xe[j + 1] = (xo >> j) & 1;
            xe[L + 1] = fp;
            for (int j = 0; j < L; j++) y |= (xe[j] ^ xe[j + 1] ^ xe[j + 2]) << j;
            unsigned z = y + d + c, cp = z >> L, o = chi_row(z & (N - 1), L);
            unsigned f = xo & 1, pp = (xo >> (L - 1)) & 1;
            int s = c * 4 + p * 2 + f, col = cp * 4 + pp * 2 + fp;
            C[((size_t)(s * 8 + col) * N + xo) * N + o] += 1;
        }
    double *T = malloc((size_t)64 * N * N * sizeof *T);
    for (int sc = 0; sc < 64; sc++) {
        double *A = C + (size_t)sc * N * N;
        fwht2(A, N);
        for (int u = 0; u < N; u++)
            for (int v = 0; v < N; v++)
                T[((size_t)(u * N + v)) * 64 + sc] = A[u * N + v] / N;
    }
    free(C);
    return T;
}

/* ---- per-row move costs (bits; INFINITY = the move cannot happen) ---- */
typedef struct {
    int L, N;
    double *al;     /* [u*N+v] stay, row r* = this row, carry-out summed: -log2 max_s |sum_col T| */
    double *at;     /* [u*N+v] the same for the TOP row: -log2 (1/4) sum_w max_s |t^(w)[s]| */
    double *dn;     /* [v] landing here from the row above's lowest bit: min_u -log2 max_s |sum_col (-1)^f' T| */
    double *wd;     /* [v] row 0's share of a wrap from the top row's highest bit (v = row 0's mask) */
    double *land;   /* [v] landing here as topmost v-row under a vector of 1s or (-1)^f': min_u min(al, dn) */
    double wdany;   /* min over v of wd: row 0's share when the wrap lands above row 0 */
} costs_t;

static double lg(double x) { return x > 0 ? -log2(x) : INFINITY; }

static costs_t costs(int L, unsigned d, int unsound)
{
    costs_t K; K.L = L; K.N = 1 << L;
    int N = K.N;
    double *T = row_T(L, d);
    K.al = malloc(N * N * sizeof(double)); K.at = malloc(N * N * sizeof(double));
    K.dn = malloc(N * sizeof(double)); K.wd = malloc(N * sizeof(double)); K.land = malloc(N * sizeof(double));
    for (int v = 0; v < N; v++) { K.dn[v] = INFINITY; K.wd[v] = INFINITY; K.land[v] = INFINITY; }
    for (int u = 0; u < N; u++)
        for (int v = 0; v < N; v++) {
            const double *t = T + (size_t)(u * N + v) * 64;
            double a = 0, dd = 0, tw = 0, w = 0;
            for (int s = 0; s < 8; s++) {
                if (unsound && (s >> 2)) continue;          /* CONTROL: carry-in 0 only */
                double x = 0, y = 0;
                for (int col = 0; col < 8; col++) { x += t[s * 8 + col]; y += (col & 1 ? -1 : 1) * t[s * 8 + col]; }
                if (fabs(x) > a) a = fabs(x);
                if (fabs(y) > dd) dd = fabs(y);
            }
            for (int w1 = 0; w1 < 2; w1++)
                for (int w0 = 0; w0 < 2; w0++) {
                    double m = 0;
                    for (int s = 0; s < 8; s++) {
                        double x = 0;
                        for (int col = 0; col < 8; col++)
                            if (((col >> 1) & 1) == w1 && (col & 1) == w0) x += t[s * 8 + col];
                        if (fabs(4 * x) > m) m = fabs(4 * x);
                    }
                    tw += m / 4;
                }
            for (int w0 = 0; w0 < 2; w0++)
                for (int col = 0; col < 8; col++)
                    w += fabs(t[(0 * 4 + 0 * 2 + w0) * 8 + col] - t[(0 * 4 + 1 * 2 + w0) * 8 + col]) / 4;
            K.al[u * N + v] = lg(a); K.at[u * N + v] = lg(tw);
            if (lg(dd) < K.dn[v]) K.dn[v] = lg(dd);
            if (lg(w) < K.wd[v]) K.wd[v] = lg(w);
            double l = fmin(lg(a), lg(dd));
            if (l < K.land[v]) K.land[v] = l;
        }
    K.wdany = INFINITY;
    for (int v = 0; v < N; v++) if (K.wd[v] < K.wdany) K.wdany = K.wd[v];
    free(T);
    return K;
}

/* The top row's stay/jump costs coupled with row 0 through the wrap bits (x_{n-1}, x_0):
 * corr = (1/4) sum_w a_w^T M b_w, a_w = row (0, w1, w0) of row 0's T[u0][v0], M = the rows
 * between (|M|_inf <= 1, w-free), b_w = t^(w).  max over M: (1/4) sum_i max_j |sum_w a_w[i] b_w[j]|;
 * max over row 0's masks (u0, v0).  Never above the uncoupled bound. */
static void couple_top(costs_t *Kt, int Lt, unsigned dt, int L0, unsigned d0)
{
    int Nt = 1 << Lt, N0 = 1 << L0;
    double *Tt = row_T(Lt, dt), *T0 = row_T(L0, d0);
    for (int uv = 0; uv < Nt * Nt; uv++) {
        const double *t = Tt + (size_t)uv * 64;
        double b[4][8];
        for (int w = 0; w < 4; w++)
            for (int s = 0; s < 8; s++) {
                double x = 0;
                for (int col = 0; col < 8; col++)
                    if (((col >> 1) & 1) == (w >> 1) && (col & 1) == (w & 1)) x += t[s * 8 + col];
                b[w][s] = 4 * x;
            }
        double best = 0;
        for (int a0 = 0; a0 < N0 * N0; a0++) {
            const double *r = T0 + (size_t)a0 * 64;
            double v = 0;
            for (int i = 0; i < 8; i++) {
                double m = 0;
                for (int j = 0; j < 8; j++) {
                    double k = 0;
                    for (int w = 0; w < 4; w++) k += r[(w) * 8 + i] * b[w][j];   /* state (0,w1,w0) = w */
                    if (fabs(k) > m) m = fabs(k);
                }
                v += m;
            }
            if (v / 4 > best) best = v / 4;
        }
        double c = lg(best);
        if (c > Kt->at[uv]) Kt->at[uv] = c;      /* both bounds hold: keep the larger cost */
    }
    free(Tt); free(T0);
}

/* ---- the word ---- */
static int n, NR, RL[64], RS[64];
static uint32_t MASK;
static uint32_t rol(uint32_t x, int k) { k %= n; return k ? ((x << k) | (x >> (n - k))) & MASK : x; }
static unsigned rowof(uint32_t m, int r) { return (m >> RS[r]) & ((1u << RL[r]) - 1); }
static int toprow(uint32_t m) { for (int r = NR - 1; r >= 0; r--) if (rowof(m, r)) return r; return -1; }
static unsigned drow(const uint8_t *dl, int r)       /* delta's bits in row r, from a bit array */
{
    unsigned x = 0;
    for (int i = 0; i < RL[r]; i++) x |= (unsigned)dl[RS[r] + i] << i;
    return x;
}

/* The bound on one move u -> v, from the move's shape; -1 if the shape is not one the
 * structure lemma allows (the move must then have correlation 0). */
static double bound(costs_t *K, uint32_t u, uint32_t v)
{
    int hu = toprow(u), hv = toprow(v), top = NR - 1;
    if (hu < 0 || hv < 0) return -1;
    if (hv == hu) return hu == top ? K[hu].at[rowof(u, hu) * K[hu].N + rowof(v, hu)]
                                   : K[hu].al[rowof(u, hu) * K[hu].N + rowof(v, hu)];
    if (hv > hu) return hv == top ? K[top].at[rowof(v, top)] : -1;    /* at[0*N + m] */
    unsigned m = rowof(u, hu), e0 = 1, et = 1u << (RL[hu] - 1);
    if (hu == top && (m == et || m == (e0 | et))) {           /* the wrap: x_{n-1} -> y_0 */
        double w = hv == 0 ? K[0].wd[rowof(v, 0)] : K[0].wdany;
        double b = fmax(w, K[hv].land[rowof(v, hv)]);
        if (m == (e0 | et) && hv == hu - 1) b = fmax(b, K[hv].dn[rowof(v, hv)]);   /* also a descent */
        return b;
    }
    if (hv == hu - 1 && m == e0) return K[hv].dn[rowof(v, hv)];
    return -1;
}

static void walsh_i(int32_t *a, uint32_t N)
{
    for (uint32_t h = 1; h < N; h <<= 1)
        for (uint32_t i = 0; i < N; i += 2 * h)
            for (uint32_t j = i; j < i + h; j++) { int32_t p = a[j], q = a[j + h]; a[j] = p + q; a[j + h] = p - q; }
}

/* every nonzero LAT entry of the round at a small width against its bound */
static int sound(const uint8_t *dl, int unsound)
{
    uint32_t N = 1u << n, D = 0;
    for (int i = 0; i < n; i++) D |= (uint32_t)dl[i] << i;
    costs_t K[64];
    for (int r = 0; r < NR; r++) K[r] = costs(RL[r], drow(dl, r), unsound);
    if (getenv("COUPLE") && atoi(getenv("COUPLE")))
        couple_top(&K[NR - 1], RL[NR - 1], drow(dl, NR - 1), RL[0], drow(dl, 0));
    uint32_t *T = malloc(N * 4); int32_t *a = malloc(N * 4);
    for (uint32_t x = 0; x < N; x++) {
        uint32_t y = x ^ rol(x, 1) ^ rol(x, n - 1), z = (y + D) & MASK, o = 0;
        for (int r = 0; r < NR; r++) o |= chi_row((z >> RS[r]) & ((1u << RL[r]) - 1), RL[r]) << RS[r];
        T[x] = o;
    }
    long nz = 0, shape = 0, below = 0; double slack = INFINITY;
    for (uint32_t v = 1; v < N; v++) {
        for (uint32_t x = 0; x < N; x++) a[x] = __builtin_parity(v & T[x]) ? -1 : 1;
        walsh_i(a, N);
        for (uint32_t u = 1; u < N; u++) {
            if (!a[u]) continue;
            nz++;
            double w = -log2(fabs((double)a[u]) / N), b = bound(K, u, v);
            if (b < 0) { shape++; continue; }
            if (w < b - 1e-9) below++;
            if (w - b < slack) slack = w - b;
        }
    }
    printf("sound n=%d delta=%x: %ld nonzero entries, %ld of a shape the lemma forbids, %ld below "
           "their bound, least slack %.6f\n", n, D, nz, shape, below, slack);
    return 0;
}

/* every LAT entry at a small width against the chain of row matrices:
 * corr(u, v) = sum_{w1, w0} sum_{c'} (T_0 ... T_top)[(0, w1, w0)][(c', w1, w0)] */
static int chain(const uint8_t *dl, int stride, int wrongrow)
{
    uint32_t N = 1u << n, D = 0;
    for (int i = 0; i < n; i++) D |= (uint32_t)dl[i] << i;
    double *Tr[64];
    for (int r = 0; r < NR; r++) Tr[r] = row_T(RL[r], drow(dl, r) ^ (r == wrongrow ? 1 : 0));
    uint32_t *T = malloc(N * 4); int32_t *a = malloc(N * 4);
    for (uint32_t x = 0; x < N; x++) {
        uint32_t y = x ^ rol(x, 1) ^ rol(x, n - 1), z = (y + D) & MASK, o = 0;
        for (int r = 0; r < NR; r++) o |= chi_row((z >> RS[r]) & ((1u << RL[r]) - 1), RL[r]) << RS[r];
        T[x] = o;
    }
    double worst = 0; long cnt = 0, nz = 0;
    for (uint32_t v = 0; v < N; v += 1) {
        for (uint32_t x = 0; x < N; x++) a[x] = __builtin_parity(v & T[x]) ? -1 : 1;
        walsh_i(a, N);
        for (uint32_t u = (v % stride); u < N; u += stride) {
            double P[64], Q[64];
            for (int r = 0; r < NR; r++) {
                int Nr = 1 << RL[r];
                const double *t = Tr[r] + (size_t)(rowof(u, r) * Nr + rowof(v, r)) * 64;
                if (!r) memcpy(P, t, sizeof P);
                else {
                    for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) {
                        double x = 0; for (int k = 0; k < 8; k++) x += P[i * 8 + k] * t[k * 8 + j]; Q[i * 8 + j] = x;
                    }
                    memcpy(P, Q, sizeof P);
                }
            }
            double c = 0;
            for (int w1 = 0; w1 < 2; w1++) for (int w0 = 0; w0 < 2; w0++) for (int cp = 0; cp < 2; cp++)
                c += P[(w1 * 2 + w0) * 8 + cp * 4 + w1 * 2 + w0];
            double d = fabs(c - (double)a[u] / N);
            if (d > worst) worst = d;
            cnt++; if (a[u]) nz++;
        }
    }
    printf("chain n=%d delta=%x: max |diff| = %.3g over %ld entries (%ld non-zero)\n", n, D, worst, cnt, nz);
    return 0;
}

/* ---- floors ---- */
/* D = shortest walks among nonzero masks of one row, weights (stay cost - lambda) */
static double *apsp(const costs_t *K, double lam, int istop, int *neg)
{
    int N = K->N, M = N - 1;
    const double *W = istop ? K->at : K->al;
    double *D = malloc((size_t)M * M * sizeof *D);
    for (int i = 0; i < M; i++)
        for (int j = 0; j < M; j++) D[i * M + j] = W[(i + 1) * N + (j + 1)] - lam;
    for (int i = 0; i < M; i++) if (D[i * M + i] > 0) D[i * M + i] = 0;
    for (int k = 0; k < M; k++)
        for (int i = 0; i < M; i++) {
            double dik = D[i * M + k];
            if (dik == INFINITY) continue;
            for (int j = 0; j < M; j++) { double t = dik + D[k * M + j]; if (t < D[i * M + j]) D[i * M + j] = t; }
        }
    *neg = 0;
    for (int i = 0; i < M; i++) if (D[i * M + i] < -1e-12) *neg = 1;
    return D;
}

/* the top row: jump in (at[0][m1]), walk to an exit mask -- the lowest bit (or both end
 * bits) to descend, the highest bit (or both) to wrap */
static void top_segments(const costs_t *K, const double *D, double lam, double *seg, double *wrap)
{
    int N = K->N, M = N - 1, e0 = 0, et = (1 << (K->L - 1)) - 1, eb = (1 | (1 << (K->L - 1))) - 1;
    *seg = *wrap = INFINITY;
    for (int i = 0; i < M; i++) {
        double jm = K->at[i + 1] - lam;
        *seg = fmin(*seg, jm + fmin(D[i * M + e0], D[i * M + eb]));
        *wrap = fmin(*wrap, jm + fmin(D[i * M + et], D[i * M + eb]));
    }
    (void)N;
}

/* a row below the top, entered from the row above (prev: the walk's value so far,
 * landing cost dn) or by the wrap (topwrap, landing cost max(row 0's share, land)).
 * Returns the value on leaving by the lowest bit (*A) and on jumping from anywhere (*last). */
static void row_step(const costs_t *K, const double *D, double lam, double prev, double topwrap,
                     const double *wd0, double wdany0, int is0, double *A, double *last)
{
    int M = K->N - 1;
    *A = *last = INFINITY;
    for (int i = 0; i < M; i++) {
        double land = fmax(is0 ? wd0[i + 1] : wdany0, K->land[i + 1]);
        double X = fmin(prev + K->dn[i + 1], topwrap + land) - lam;
        if (X == INFINITY) continue;
        double rowmin = INFINITY;
        for (int j = 0; j < M; j++) rowmin = fmin(rowmin, D[i * M + j]);
        *A = fmin(*A, X + D[i * M]);
        *last = fmin(*last, X + rowmin);
    }
}

/* Kr[r][0..nk[r]): the deltas row r may take (one per key; all of them for the adversary).
 * Every cycle either stays in one row (no negative stay cycle) or is a chain of loops
 * through the top row: jump in, walk to an exit, descend row by row or wrap, walk, jump.
 * Each loop carries its own entry jump, so lambda is feasible when no loop is negative. */
static double floor_of(costs_t **Kr, int *nk)
{
    double lo = 0, hi = 3;
    int top = NR - 1;
    for (int it = 0; it < 32; it++) {
        double lam = (lo + hi) / 2, seg = INFINITY, wrap = INFINITY, wdany0 = INFINITY, best = INFINITY;
        int bad = 0;
        double **Ds[64];
        for (int r = 0; r < NR; r++) {
            Ds[r] = malloc(nk[r] * sizeof(double *));
            for (int k = 0; k < nk[r]; k++) { int neg; Ds[r][k] = apsp(&Kr[r][k], lam, r == top, &neg); bad |= neg; }
        }
        for (int k = 0; k < nk[top]; k++) {
            double a, b;
            top_segments(&Kr[top][k], Ds[top][k], lam, &a, &b);
            seg = fmin(seg, a); wrap = fmin(wrap, b);
        }
        for (int k = 0; k < nk[0]; k++) wdany0 = fmin(wdany0, Kr[0][k].wdany);
        double prev = seg;
        for (int h = top - 1; h >= 0 && !bad; h--) {
            double A = INFINITY, last = INFINITY;
            for (int k = 0; k < nk[h]; k++) {
                double a, l;
                row_step(&Kr[h][k], Ds[h][k], lam, prev, wrap, Kr[h][k].wd, wdany0, h == 0, &a, &l);
                A = fmin(A, a); last = fmin(last, l);
            }
            best = fmin(best, last);
            prev = A;
        }
        for (int r = 0; r < NR; r++) { for (int k = 0; k < nk[r]; k++) free(Ds[r][k]); free(Ds[r]); }
        if (!bad && best >= 0) lo = lam; else hi = lam;
    }
    return lo;
}

static int hexbits(const char *h, uint8_t *dl, int nb)
{
    int len = strlen(h);
    memset(dl, 0, nb);
    for (int i = 0; i < len; i++) {
        char c = h[len - 1 - i];
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (v < 0) return -1;
        for (int b = 0; b < 4; b++) if (4 * i + b < nb) dl[4 * i + b] = (v >> b) & 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: v3_top_row sound|unsound|floor DELTA_hex L1 L2 ...\n"
                        "       v3_top_row worst L1 L2 ...\n");
        return 2;
    }
    int worst = !strcmp(argv[1], "worst"), a0 = worst ? 2 : 3;
    NR = argc - a0; n = 0;
    for (int r = 0; r < NR; r++) { RL[r] = atoi(argv[a0 + r]); RS[r] = n; n += RL[r]; }
    if (NR > 64 || n > 1024) return 2;
    MASK = n >= 32 ? 0xffffffffu : (1u << n) - 1;
    uint8_t dl[1024];
    if (!worst && hexbits(argv[2], dl, n)) return 2;
    if (!strcmp(argv[1], "chain") || !strcmp(argv[1], "badchain")) {
        if (n > 16) { fprintf(stderr, "chain: n <= 16\n"); return 2; }
        return chain(dl, getenv("STRIDE") ? atoi(getenv("STRIDE")) : 1, !strcmp(argv[1], "badchain") ? NR - 1 : -1);
    }
    if (!strcmp(argv[1], "sound") || !strcmp(argv[1], "unsound")) {
        if (n > 22) { fprintf(stderr, "sound: n <= 22\n"); return 2; }
        return sound(dl, !strcmp(argv[1], "unsound"));
    }
    /* cache tables per (L, delta) */
    static costs_t *cache5[32], *cache7[128];
    costs_t *Kr[64]; int nk[64];
    for (int r = 0; r < NR; r++) {
        int L = RL[r];
        if (L != 5 && L != 7) { fprintf(stderr, "rows of 5 or 7\n"); return 2; }
        costs_t **cache = L == 5 ? cache5 : cache7;
        int lo = 0, hi = 1 << L;
        if (!worst) { lo = drow(dl, r); hi = lo + 1; }
        Kr[r] = malloc((hi - lo) * sizeof(costs_t)); nk[r] = hi - lo;
        for (int d = lo; d < hi; d++) {
            if (!cache[d]) { cache[d] = malloc(sizeof(costs_t)); *cache[d] = costs(L, d, 0); }
            Kr[r][d - lo] = *cache[d];
        }
    }
    if (!worst && getenv("COUPLE") && atoi(getenv("COUPLE"))) {
        costs_t *k = malloc(sizeof *k); *k = Kr[NR - 1][0];
        k->at = malloc(k->N * k->N * sizeof(double)); memcpy(k->at, Kr[NR - 1][0].at, k->N * k->N * sizeof(double));
        couple_top(k, RL[NR - 1], drow(dl, NR - 1), RL[0], drow(dl, 0));
        Kr[NR - 1] = k;
    }
    printf("%s %.10f\n", worst ? "WORST" : "FLOOR", floor_of(Kr, nk));
    return 0;
}
