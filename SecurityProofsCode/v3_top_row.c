/* v3_top_row.c -- TODO #257 item (3), twentieth to twenty-fourth passes (nl_fscx_v3_top_row.py).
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
 * TWENTY-FIRST PASS (env JUMP=1, BELOW=1; one key at a time).
 *   JUMP : a rise from row h is charged for the rows it crosses.  The top row's vector x_w
 *          reaches row h through rows with u = 0; split into its mean, its carry-even
 *          zero-mean part and its carry-odd part, it is bounded by three norms, carried
 *          down by each row's 3 x 3 block-norm matrix (maximised over v at every row).
 *          A v = 0 row sends the carry-even zero-mean part to 0 and keeps the mean; a
 *          v != 0 row sends the mean to 0.  The rise's cost then depends on (h, u_h, m),
 *          so floor2 checks a graph on the top row's entry masks for negative cycles.
 *   BELOW: the top row's stays are also coupled with the row just below it, maximised
 *          over that row's every (u', v'): sum_w max_s |(T'[u'][v'] x_w)[s]|.
 *   Each is applied as max(old cost, new cost), so the floor never falls.
 *
 * usage: v3_top_row chain|badchain DELTA_hex L1 L2 ...   (n <= 16; env STRIDE)
 *        v3_top_row sound|unsound  DELTA_hex L1 L2 ...   (n <= 22; env COUPLE JUMP BELOW)
 *        v3_top_row floor          DELTA_hex L1 L2 ...   (rows of 3, 5 and 7; env COUPLE JUMP BELOW)
 *        v3_top_row worst                    L1 L2 ...   (env WTOP, W0 = a delta or "each")
 *        v3_top_row descent                              (env BELOW; PAIR=1 with an argument:
 *                                                         a delta, or -1 for the adversary)
 *        v3_top_row pairsweep                L1 L2 ...   (every (top, row 0) pair, pair rows)
 * PAIR=1 (floor, worst, sound) uses the twenty-third pass's pair rows (see below); JUMP is
 * not used with it.  RISE=1 with PAIR=1 adds the twenty-fourth pass (floor, worst, sound,
 * pairsweep): the rise from the row below the top is coupled with that row's mask, and
 * (BELOWT=t; pairsweep: lazily, at most LAZYCAP top deltas per lambda) the top's stays
 * cheaper than t with that row.  Build with -fopenmp for threads (it also builds without).
 * badchain flips one delta bit of the top row; unsound lets every row's bound assume a
 * carry-in of 0 (true only of row 0); BADJUMP=1 keeps only the mean's path through the
 * crossed rows; BADBELOW=1 takes the row below the top as inactive; BADPAIR=1 takes the row
 * below a pair row as inactive; BADRISE=1 counts only one of the four ring states in the
 * rise's coupling.  All six are the gate's controls.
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



/* The top row's stay costs coupled with the row BELOW it (any masks there): rows under it
 * have |T|_inf <= 1, so |corr| <= sum_w max_s |(T'[u'][v'] x_w)[s]|, maximised over the row
 * below's (u', v').  Never above the plain bound (|T'|_inf <= 1). */
static int BADBELOW;
static void couple_below(costs_t *Kt, int Lt, unsigned dt, int Lb, unsigned db)
{
    int Nt = 1 << Lt, Nb = 1 << Lb, P = 0;
    double *Tt = row_T(Lt, dt), *Tb = row_T(Lb, db);
    int *ix = malloc((size_t)Nt * Nt * sizeof *ix);
    for (int uv = Nt; uv < Nt * Nt; uv++) if (Kt->at[uv] != INFINITY) ix[P++] = uv;   /* stays (u != 0) */
    /* X[j][p*4 + w] = x_w[j] for the p-th top-row pair */
    double *X = malloc((size_t)8 * P * 4 * sizeof *X), *best = calloc(P, sizeof *best);
    double *Y = malloc((size_t)P * 4 * sizeof *Y), *Z = malloc((size_t)P * 4 * sizeof *Z);
    for (int q = 0; q < P; q++)
        for (int w = 0; w < 4; w++)
            for (int j = 0; j < 8; j++)
                X[(size_t)j * P * 4 + q * 4 + w] = Tt[(size_t)ix[q] * 64 + j * 8 + w] + Tt[(size_t)ix[q] * 64 + j * 8 + 4 + w];
    for (int b = 0; b < Nb * Nb; b++) {
        const double *A = Tb + (size_t)b * 64;
        int nz = 0;
        for (int k = 0; k < 64; k++) if (A[k] != 0) { nz = 1; break; }
        if (!nz) continue;                          /* contributes 0 */
        if (BADBELOW && b) continue;                /* CONTROL: the row below taken as inactive */
        for (int k = 0; k < P * 4; k++) Z[k] = 0;
        for (int i = 0; i < 8; i++) {
            for (int k = 0; k < P * 4; k++) Y[k] = 0;
            for (int j = 0; j < 8; j++) {
                double a = A[i * 8 + j];
                if (a == 0) continue;
                const double *x = X + (size_t)j * P * 4;
                for (int k = 0; k < P * 4; k++) Y[k] += a * x[k];
            }
            for (int k = 0; k < P * 4; k++) { double y = fabs(Y[k]); if (y > Z[k]) Z[k] = y; }
        }
        for (int q = 0; q < P; q++) {
            double t = Z[q * 4] + Z[q * 4 + 1] + Z[q * 4 + 2] + Z[q * 4 + 3];
            if (t > best[q]) best[q] = t;
        }
    }
    for (int q = 0; q < P; q++) {
        double c = lg(best[q]);
        if (c > Kt->at[ix[q]]) Kt->at[ix[q]] = c;
    }
    free(ix); free(X); free(Y); free(Z); free(best); free(Tt); free(Tb);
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

/* ---- the jump, refined (twenty-first pass) ----
 * A rise u -> v from h(u) = h to the top row: rows h+1..top-1 have u = 0.  With the top
 * row's vector x_w (u_top = 0, v_top = m, ring closed at w) the correlation is
 *     corr = sum_w e_{(0,w)}^T T_0 ... T_h A_{h+1} ... A_{top-1} x_w,   A_k = T_k[0][v_k],
 * so |corr| <= sum_w |T_h A_{h+1} ... A_{top-1} x_w|_inf (rows below h: |T|_inf <= 1).
 * Split an 8-state vector g(c,p,f) into its uniform mean, its carry-even zero-mean part
 * and its carry-odd part; |g|_inf <= the sum of their sup norms.  Each row's (u, v)
 * gives a 3 x 3 matrix of block-to-block induced norms (exact: the max of a convex
 * function over each block's unit ball, read at the ball's vertices).  Propagating the
 * three norms down through the middle rows, maximised over v_k at every row, bounds the
 * vector reaching row h.  (A v = 0 row sends the carry-even zero-mean block to 0 and
 * keeps constants; a v != 0 row sends constants to 0; so the signal either decays or
 * reaches row h as a constant, which pays row h's own stay cost.) */
static double VX[3][16][8];
static int NV[3];
static void vx_init(void)
{
    if (NV[0]) return;
    for (int s = 0; s < 8; s++) VX[0][0][s] = 1;
    NV[0] = 1;
    for (int b = 0; b < 16; b++) {
        double h[4];
        for (int i = 0; i < 4; i++) h[i] = (b >> i) & 1 ? 1 : -1;
        if (__builtin_popcount(b) == 2) {
            for (int i = 0; i < 4; i++) VX[1][NV[1]][i] = VX[1][NV[1]][4 + i] = h[i];
            NV[1]++;
        }
        for (int i = 0; i < 4; i++) { VX[2][NV[2]][i] = -h[i]; VX[2][NV[2]][4 + i] = h[i]; }
        NV[2]++;
    }
}
static void dec3(const double *g, double *o)
{
    double m = 0;
    for (int s = 0; s < 8; s++) m += g[s];
    m /= 8;
    o[0] = fabs(m); o[1] = o[2] = 0;
    for (int i = 0; i < 4; i++) {
        double e = fabs((g[i] + g[4 + i]) / 2 - m), d = fabs((g[4 + i] - g[i]) / 2);
        if (e > o[1]) o[1] = e;
        if (d > o[2]) o[2] = d;
    }
}
static void mv(const double *A, const double *x, double *y)
{
    for (int s = 0; s < 8; s++) { double t = 0; for (int c = 0; c < 8; c++) t += A[s * 8 + c] * x[c]; y[s] = t; }
}
typedef struct { int L, N; double *nmid; double *ninf; } jtab_t;   /* nmid[v*9+i*3+j], ninf[(u*N+v)*3+j] */
static jtab_t jtab(int L, unsigned d)
{
    vx_init();
    jtab_t J; J.L = L; J.N = 1 << L;
    int N = J.N;
    double *T = row_T(L, d);
    J.nmid = malloc(N * 9 * sizeof(double)); J.ninf = malloc((size_t)N * N * 3 * sizeof(double));
    for (int u = 0; u < N; u++)
        for (int v = 0; v < N; v++) {
            const double *A = T + (size_t)(u * N + v) * 64;
            for (int j = 0; j < 3; j++) {
                double best[3] = {0, 0, 0}, inf = 0;
                for (int k = 0; k < NV[j]; k++) {
                    double y[8], o[3];
                    mv(A, VX[j][k], y);
                    dec3(y, o);
                    for (int i = 0; i < 3; i++) if (o[i] > best[i]) best[i] = o[i];
                    for (int s = 0; s < 8; s++) if (fabs(y[s]) > inf) inf = fabs(y[s]);
                }
                J.ninf[((size_t)u * N + v) * 3 + j] = inf;
                if (!u) for (int i = 0; i < 3; i++) J.nmid[v * 9 + i * 3 + j] = best[i];
            }
        }
    free(T);
    return J;
}
/* JC[h][u*NT + m]: the refined cost (bits) of a rise from row h, row mask u, to top mask m */
static double *JC[64];
static void jump_costs(jtab_t **Jr, int Lt, unsigned dt)
{
    int top = NR - 1, NT = 1 << Lt;
    double *Tt = row_T(Lt, dt);
    double *S[64];
    for (int h = 0; h < top; h++) { S[h] = calloc((size_t)Jr[h]->N * NT, sizeof(double)); }
    for (int m = 1; m < NT; m++)
        for (int w = 0; w < 4; w++) {
            const double *t = Tt + (size_t)m * 64;            /* u_top = 0, v_top = m */
            double x[8], n3[3];
            for (int s = 0; s < 8; s++) {
                x[s] = 0;
                for (int cp = 0; cp < 2; cp++) x[s] += t[s * 8 + cp * 4 + w];
            }
            dec3(x, n3);
            for (int h = top - 1; h >= 0; h--) {
                jtab_t *J = Jr[h];
                int N = J->N;
                for (int u = 1; u < N; u++) {
                    double b = 0;
                    for (int v = 0; v < N; v++) {
                        const double *q = J->ninf + ((size_t)u * N + v) * 3;
                        double z = n3[0] * q[0] + n3[1] * q[1] + n3[2] * q[2];
                        if (z > b) b = z;
                    }
                    S[h][u * NT + m] += b;
                }
                double nn[3] = {0, 0, 0};
                for (int v = 0; v < N; v++)
                    for (int i = 0; i < 3; i++) {
                        const double *q = J->nmid + v * 9 + i * 3;
                        double z = q[0] * n3[0] + q[1] * n3[1] + q[2] * n3[2];
                        if (z > nn[i]) nn[i] = z;
                    }
                memcpy(n3, nn, sizeof nn);
            }
        }
    for (int h = 0; h < top; h++) {
        int N = Jr[h]->N;
        JC[h] = malloc((size_t)N * NT * sizeof(double));
        for (int i = 0; i < N * NT; i++) JC[h][i] = S[h][i] > 1 ? 0 : lg(S[h][i]);
        free(S[h]);
    }
    free(Tt);
}


/* The bound on one move u -> v, from the move's shape; -1 if the shape is not one the
 * structure lemma allows (the move must then have correlation 0). */
static double bound(costs_t *K, uint32_t u, uint32_t v)
{
    int hu = toprow(u), hv = toprow(v), top = NR - 1;
    if (hu < 0 || hv < 0) return -1;
    if (hv == hu) return hu == top ? K[hu].at[rowof(u, hu) * K[hu].N + rowof(v, hu)]
                                   : K[hu].al[rowof(u, hu) * K[hu].N + rowof(v, hu)];
    if (hv > hu) {
        if (hv != top) return -1;
        double b = K[top].at[rowof(v, top)];    /* at[0*N + m] */
        if (JC[hu]) b = fmax(b, JC[hu][rowof(u, hu) * K[top].N + rowof(v, top)]);
        return b;
    }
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


/* the refined jump tables for one key; bad = CONTROL: drop the decay (every middle row
 * passes the three norms unchanged and row h is charged as norm 1), which must break */
/* the refined jump tables; row r's delta is any of [dlo[r], dhi[r]) (one delta for one key,
 * all of them for the adversary: the tables are then the elementwise max over the deltas,
 * which bounds every choice since the propagation is monotone).  bad = CONTROL: keep only
 * the mean's path (row h charged only through the constant block), which must break */
static jtab_t *jtab_range(int L, int lo, int hi)
{
    static jtab_t *one[8][128], *all[8];
    if (hi - lo == 1) {
        if (!one[L][lo]) { one[L][lo] = malloc(sizeof(jtab_t)); *one[L][lo] = jtab(L, lo); }
        return one[L][lo];
    }
    if (lo != 0 || hi != 1 << L) return NULL;
    if (!all[L]) {
        jtab_t *J = malloc(sizeof *J);
        *J = *jtab_range(L, 0, 1);
        int N = J->N;
        J->nmid = malloc(N * 9 * sizeof(double)); J->ninf = malloc((size_t)N * N * 3 * sizeof(double));
        memcpy(J->nmid, jtab_range(L, 0, 1)->nmid, N * 9 * sizeof(double));
        memcpy(J->ninf, jtab_range(L, 0, 1)->ninf, (size_t)N * N * 3 * sizeof(double));
        for (int d = 1; d < hi; d++) {
            jtab_t *E = jtab_range(L, d, d + 1);
            for (int i = 0; i < N * 9; i++) J->nmid[i] = fmax(J->nmid[i], E->nmid[i]);
            for (int i = 0; i < N * N * 3; i++) J->ninf[i] = fmax(J->ninf[i], E->ninf[i]);
            free(E->nmid); free(E->ninf); E->nmid = E->ninf = NULL;   /* the adversary's: max kept */
            one[L][d] = NULL; free(E);
        }
        all[L] = J;
    }
    return all[L];
}

static void build_jumps_set(const int *dlo, const int *dhi, int dtop, int bad)
{
    jtab_t *Jr[64];
    for (int r = 0; r < NR - 1; r++) Jr[r] = jtab_range(RL[r], dlo[r], dhi[r]);
    if (bad) {
        for (int r = 0; r < NR - 1; r++) {
            jtab_t *J = malloc(sizeof *J); *J = *Jr[r];
            J->ninf = malloc((size_t)J->N * J->N * 3 * sizeof(double));
            for (int i = 0; i < J->N * J->N; i++) { J->ninf[3 * i] = Jr[r]->ninf[3 * i]; J->ninf[3 * i + 1] = J->ninf[3 * i + 2] = 0; }
            Jr[r] = J;
        }
    }
    for (int h = 0; h < NR - 1; h++) if (JC[h]) { free(JC[h]); JC[h] = NULL; }
    jump_costs(Jr, RL[NR - 1], dtop);
}

static void build_jumps(const uint8_t *dl, int bad)
{
    int lo[64], hi[64];
    for (int r = 0; r < NR; r++) { lo[r] = drow(dl, r); hi[r] = lo[r] + 1; }
    build_jumps_set(lo, hi, drow(dl, NR - 1), bad);
}

static double *apsp(const costs_t *K, double lam, int istop, int *neg);

/* The refined jump.  A cycle through the top row is a chain of loops
 *   [enter the top at m, walk to an exit, descend / wrap, walk in row h to u, rise to m'],
 * and the rise's cost depends on (h, u, m').  W[m][m'] = the cheapest such loop with
 * weights (cost - lambda); lambda is feasible when no stay cycle and no cycle of W is
 * negative.  Row r's delta is any of Kr[r][0..nk[r]) (one for one key, all for the
 * adversary; the top row must be one delta).  A row's walk depends on the start m only
 * through two numbers (the value on descending into it, and on wrapping into it), so each
 * row reduces to P[u] (entered from above) and Q[u] (entered by the wrap), independent of m. */
static double floor2(costs_t **Kr, int *nk)
{
    int top = NR - 1, NT = 1 << RL[top], MT = NT - 1;
    if (nk[top] != 1) return -1;
    const costs_t *Kt = &Kr[top][0];
    double lo = 0, hi = 3;
    double *W = malloc((size_t)MT * MT * sizeof(double));
    double *P[64], *Q[64], *F[64];
    for (int r = 0; r < top; r++) {
        int N = Kr[r][0].N;
        P[r] = malloc(N * sizeof(double)); Q[r] = malloc(N * sizeof(double)); F[r] = malloc(N * sizeof(double));
    }
    double wdany0 = INFINITY;
    for (int k = 0; k < nk[0]; k++) wdany0 = fmin(wdany0, Kr[0][k].wdany);
    for (int it = 0; it < 32; it++) {
        double lam = (lo + hi) / 2;
        int bad = 0, alias[64] = {0};
        double **Ds[64];
        for (int r = 0; r < NR; r++) {
            if (r > 1 && r < top && nk[r] == nk[r - 1]) {
                int same = 1;
                for (int k = 0; k < nk[r] && same; k++) same = Kr[r][k].al == Kr[r - 1][k].al;
                if (same) { Ds[r] = Ds[r - 1]; alias[r] = 1; continue; }
            }
            Ds[r] = malloc(nk[r] * sizeof(double *));
            for (int k = 0; k < nk[r]; k++) { int neg; Ds[r][k] = apsp(&Kr[r][k], lam, r == top, &neg); bad |= neg; }
        }
        for (int h = 0; h < top && !bad; h++) {
            int M = Kr[h][0].N - 1;
            if (alias[h]) {                           /* same tables as the row below: same P, Q */
                memcpy(P[h], P[h - 1], (M + 1) * sizeof(double)); memcpy(Q[h], Q[h - 1], (M + 1) * sizeof(double));
                continue;
            }
            for (int u = 0; u < M; u++) P[h][u] = Q[h][u] = INFINITY;
            for (int k = 0; k < nk[h]; k++) {
                const costs_t *K = &Kr[h][k];
                const double *D = Ds[h][k];
                for (int i = 0; i < M; i++) {
                    double dn = K->dn[i + 1], ld = fmax(h == 0 ? K->wd[i + 1] : wdany0, K->land[i + 1]);
                    for (int u = 0; u < M; u++) {
                        double d = D[i * M + u];
                        if (dn + d < P[h][u]) P[h][u] = dn + d;
                        if (ld + d < Q[h][u]) Q[h][u] = ld + d;
                    }
                }
            }
        }
        int et = (1 << (RL[top] - 1)) - 1, eb = (1 | (1 << (RL[top] - 1))) - 1;
        const double *Dt = Ds[top][0];
        for (int m = 0; m < MT && !bad; m++) {
            double prev = fmin(Dt[m * MT + 0], Dt[m * MT + eb]), wrap = fmin(Dt[m * MT + et], Dt[m * MT + eb]);
            for (int mp = 0; mp < MT; mp++) W[m * MT + mp] = INFINITY;
            for (int h = top - 1; h >= 0; h--) {
                int M = Kr[h][0].N - 1;
                for (int u = 0; u < M; u++) F[h][u] = fmin(prev + P[h][u], wrap + Q[h][u]) - lam;
                prev = F[h][0];
                for (int u = 0; u < M; u++) {
                    if (F[h][u] == INFINITY) continue;
                    double *w = W + m * MT;
                    for (int mp = 0; mp < MT; mp++) {
                        double j = Kt->at[mp + 1];
                        if (JC[h]) j = fmax(j, JC[h][(u + 1) * NT + mp + 1]);
                        double c = F[h][u] + j - lam;
                        if (c < w[mp]) w[mp] = c;
                    }
                }
            }
        }
        if (!bad) {                      /* a negative cycle of W */
            for (int k = 0; k < MT && !bad; k++)
                for (int i = 0; i < MT; i++) {
                    double wik = W[i * MT + k];
                    if (wik == INFINITY) continue;
                    for (int j = 0; j < MT; j++) { double t = wik + W[k * MT + j]; if (t < W[i * MT + j]) W[i * MT + j] = t; }
                }
            for (int i = 0; i < MT; i++) if (W[i * MT + i] < -1e-12) bad = 1;
        }
        for (int r = 0; r < NR; r++) { if (alias[r]) continue; for (int k = 0; k < nk[r]; k++) free(Ds[r][k]); free(Ds[r]); }
        if (!bad) lo = lam; else hi = lam;
    }
    free(W);
    for (int r = 0; r < top; r++) { free(P[r]); free(Q[r]); free(F[r]); }
    return lo;
}

static void walsh_i(int32_t *a, uint32_t N)
{
    for (uint32_t h = 1; h < N; h <<= 1)
        for (uint32_t i = 0; i < N; i += 2 * h)
            for (uint32_t j = i; j < i + h; j++) { int32_t p = a[j], q = a[j + h]; a[j] = p + q; a[j + h] = p - q; }
}

/* PAIR (twenty-third pass): a stay in a non-top row r >= 1 is charged to rows r and r-1 with
 * their actual masks; a descent onto row r-1 to rows r-1 and r-2 ("sound" with PAIR=1).
 * BADPAIR=1 (CONTROL) takes the row below as inactive (masks 0, 0) whatever its masks are,
 * which must break. */
static double *PT[64]; static int BADPAIR;
static double pair_vec(int r, unsigned u, unsigned v, int sgn, double *y)
{
    int N = 1 << RL[r]; const double *t = PT[r] + (size_t)(u * N + v) * 64;
    double m = 0;
    for (int s = 0; s < 8; s++) { double a = 0; for (int c = 0; c < 8; c++) a += (sgn && (c & 1) ? -1 : 1) * t[s * 8 + c]; y[s] = a; if (fabs(a) > m) m = fabs(a); }
    return m;
}
static double pair_cost(int r, unsigned u, unsigned v, int sgn, uint32_t U, uint32_t V)
{   /* -log2 max_s |T_{r-1}[U_{r-1}][V_{r-1}] y_r|, y_r = (signed) row sums of T_r[u][v] */
    double y[8], m = pair_vec(r, u, v, sgn, y);
    if (r == 0) return lg(m);
    int N = 1 << RL[r - 1];
    const double *A = PT[r - 1] + (BADPAIR ? 0 : (size_t)(rowof(U, r - 1) * N + rowof(V, r - 1)) * 64);   /* CONTROL: row below inactive */
    double z = 0;
    for (int i = 0; i < 8; i++) { double x = 0; for (int j = 0; j < 8; j++) x += A[i * 8 + j] * y[j]; if (fabs(x) > z) z = fabs(x); }
    return lg(z);
}
static int RISEB, BADRISE;          /* BADRISE (CONTROL): only the ring state w = 0 counted, not all four */
static double rise_actual(uint32_t u, uint32_t v)
{   /* twenty-fourth pass: a rise from row top-1 into the top, coupled with row top-1's masks */
    int top = NR - 1, h = top - 1, Nt = 1 << RL[top], Nh = 1 << RL[h];
    const double *t = PT[top] + (size_t)rowof(v, top) * 64;           /* u_top = 0 */
    const double *A = PT[h] + (size_t)(rowof(u, h) * Nh + rowof(v, h)) * 64;
    double tot = 0;
    for (int w = 0; w < 4; w++) {
        double x[8], mm = 0;
        if (BADRISE && w) continue;
        for (int s = 0; s < 8; s++) x[s] = t[s * 8 + w] + t[s * 8 + 4 + w];
        for (int i = 0; i < 8; i++) { double z = 0; for (int j = 0; j < 8; j++) z += A[i * 8 + j] * x[j]; if (fabs(z) > mm) mm = fabs(z); }
        tot += mm;
    }
    (void)Nt;
    return lg(tot);
}
static double pair_bound(costs_t *K, uint32_t u, uint32_t v)
{
    double b = bound(K, u, v);
    if (b < 0 || !PT[0]) return b;
    int hu = toprow(u), hv = toprow(v), top = NR - 1;
    if (RISEB && hv == top && hu == top - 1) b = fmax(b, rise_actual(u, v));
    if (hv == hu && hu < top && hu >= 1) b = fmax(b, pair_cost(hu, rowof(u, hu), rowof(v, hu), 0, u, v));
    else if (hv == hu - 1 && hu < top + 1 && rowof(u, hu) == 1 && !(hu == top && rowof(u, hu) == (1u | (1u << (RL[hu] - 1)))))
        b = fmax(b, pair_cost(hv, rowof(u, hv), rowof(v, hv), 1, u, v));
    return b;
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
    if (getenv("BELOW") && atoi(getenv("BELOW"))) couple_below(&K[NR - 1], RL[NR - 1], drow(dl, NR - 1), RL[NR - 2], drow(dl, NR - 2));
    if (getenv("JUMP") && atoi(getenv("JUMP"))) build_jumps(dl, getenv("BADJUMP") && atoi(getenv("BADJUMP")));
    BADPAIR = getenv("BADPAIR") && atoi(getenv("BADPAIR"));
    RISEB = getenv("RISE") && atoi(getenv("RISE"));
    if (getenv("PAIR") && atoi(getenv("PAIR"))) for (int r = 0; r < NR; r++) PT[r] = row_T(RL[r], drow(dl, r));
    uint32_t *T = malloc(N * 4); int32_t *a = malloc(N * 4);
    for (uint32_t x = 0; x < N; x++) {
        uint32_t y = x ^ rol(x, 1) ^ rol(x, n - 1), z = (y + D) & MASK, o = 0;
        for (int r = 0; r < NR; r++) o |= chi_row((z >> RS[r]) & ((1u << RL[r]) - 1), RL[r]) << RS[r];
        T[x] = o;
    }
    long nz = 0, shape = 0, below = 0, nrise = 0, nlift = 0; double slack = INFINITY, rslack = INFINITY;
    for (uint32_t v = 1; v < N; v++) {
        for (uint32_t x = 0; x < N; x++) a[x] = __builtin_parity(v & T[x]) ? -1 : 1;
        walsh_i(a, N);
        for (uint32_t u = 1; u < N; u++) {
            if (!a[u]) continue;
            nz++;
            double w = -log2(fabs((double)a[u]) / N), b = pair_bound(K, u, v);
            if (RISEB && toprow(v) == NR - 1 && toprow(u) == NR - 2) {
                double b0 = bound(K, u, v), r = rise_actual(u, v);
                nrise++; if (r > b0 + 1e-9) nlift++;
                if (w - r < rslack) rslack = w - r;
            }
            if (b < 0) { shape++; continue; }
            if (w < b - 1e-9) below++;
            if (w - b < slack) slack = w - b;
        }
    }
    printf("sound n=%d delta=%x: %ld nonzero entries, %ld of a shape the lemma forbids, %ld below "
           "their bound, least slack %.6f\n", n, D, nz, shape, below, slack);
    if (RISEB) printf("  rises from the row below the top: %ld, %ld lifted by the coupling, least slack to it %.6f\n", nrise, nlift, rslack);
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
        int alias[64] = {0};
        double **Ds[64];
        for (int r = 0; r < NR; r++) {
            /* a row with the same delta set as the row below shares its walks (the
             * adversary's rows all do) */
            if (r > 1 && r < top && nk[r] == nk[r - 1]) {
                int same = 1;
                for (int k = 0; k < nk[r] && same; k++) same = Kr[r][k].al == Kr[r - 1][k].al;
                if (same) { Ds[r] = Ds[r - 1]; alias[r] = 1; continue; }
            }
            alias[r] = 0;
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
        for (int r = 0; r < NR; r++) { if (alias[r]) continue; for (int k = 0; k < nk[r]; k++) free(Ds[r][k]); free(Ds[r]); }
        if (!bad && best >= 0) lo = lam; else hi = lam;
    }
    return lo;
}


/* "descent": the least mean, over one row's deltas, of the chain a long loop rides at
 * n = 256 -- land on mask i (dn), walk to the lowest bit, descend into the next row.  With
 * BELOW=1 (5-bit rows only) each stay and landing is also coupled with the row below it,
 * the below row's delta adversarial: the bound sum max |T'[u'][v'] T[u][v] g|_inf. */
static double chain_mean(costs_t *K)
{
    int M = K->N - 1;
    double lo = 0, hi = 3;
    for (int it = 0; it < 32; it++) {
        double lam = (lo + hi) / 2; int neg;
        double *D = apsp(K, lam, 0, &neg);
        double m = INFINITY;
        for (int i = 0; i < M; i++) m = fmin(m, K->dn[i + 1] - lam + D[i * M + 0]);
        free(D);
        if (neg || m < 0) hi = lam; else lo = lam;
    }
    return lo;
}

static void couple_row_below(costs_t *K, int L, unsigned d)
{
    int N = 1 << L, Nd = 1 << L;
    double *T = row_T(L, d);
    double (*Y)[2][8] = malloc((size_t)N * N * sizeof *Y), (*Z)[2] = calloc((size_t)N * N, sizeof *Z);
    for (int uv = 0; uv < N * N; uv++) {
        const double *t = T + (size_t)uv * 64;
        for (int s = 0; s < 8; s++) {
            double a = 0, b = 0;
            for (int c = 0; c < 8; c++) { a += t[s * 8 + c]; b += (c & 1 ? -1 : 1) * t[s * 8 + c]; }
            Y[uv][0][s] = a; Y[uv][1][s] = b;
        }
    }
    for (int db = 0; db < Nd; db++) {
        double *Tb = row_T(L, db);
        for (int b = 0; b < N * N; b++) {
            const double *A = Tb + (size_t)b * 64;
            for (int uv = 0; uv < N * N; uv++)
                for (int g = 0; g < 2; g++) {
                    double m = 0;
                    for (int i = 0; i < 8; i++) {
                        double z = 0;
                        for (int j = 0; j < 8; j++) z += A[i * 8 + j] * Y[uv][g][j];
                        if (fabs(z) > m) m = fabs(z);
                    }
                    if (m > Z[uv][g]) Z[uv][g] = m;
                }
        }
        free(Tb);
    }
    for (int v = 0; v < N; v++) K->dn[v] = -1;
    for (int u = 0; u < N; u++)
        for (int v = 0; v < N; v++) {
            K->al[u * N + v] = fmax(K->al[u * N + v], lg(Z[u * N + v][0]));
            double dd = lg(Z[u * N + v][1]);
            if (K->dn[v] < 0 || dd < K->dn[v]) K->dn[v] = dd;
        }
    free(T); free(Y); free(Z);
}

static int descent(int below)
{
    int Ls[2] = {5, 7};
    for (int a = 0; a < (below ? 1 : 2); a++) {
        int L = Ls[a]; double best = INFINITY; int bd = -1;
        for (int d = 0; d < (1 << L); d++) {
            costs_t K = costs(L, d, 0);
            if (below) {
                costs_t K0 = costs(L, d, 0);
                couple_row_below(&K, L, d);
                for (int v = 0; v < K.N; v++) K.dn[v] = fmax(K.dn[v], K0.dn[v]);
            }
            double m = chain_mean(&K);
            if (m < best) { best = m; bd = d; }
        }
        printf("DESCENT L=%d%s %.10f delta %d\n", L, below ? " (row below coupled)" : "", best, bd);
    }
    return 0;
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

/* ---- TWENTY-THIRD PASS: pair rows (env PAIR=1; mode pairsweep) ----
 * A row r (1 <= r < top) with RL[r] + RL[r-1] <= 10 becomes a PAIR row: its nodes are (a, b),
 * a = its own mask (non-zero), b = row r-1's mask.  A stay costs -log2 max_s
 * |T_{r-1}[b][b'] y0_r[a][a']| (y0 = row sums), a descent from row r+1 (mask 1, which tracks
 * b = row r's u) onto (i, c) costs -log2 max_{u''} max_s |T_{r-1}[u''][c] y1_r[b][i]| (y1 = row
 * sums signed by x_{e+1}); rises and wraps keep their old costs, which do not depend on b.
 * The row below can no longer pick a fresh mask at every step, which is what let the old
 * bound's descent chain (§7) through.  Costs are minimised over each row's delta set (one
 * delta per key; all of them for the adversary).  "sound" holds every non-zero LAT entry to
 * the pair costs with the ACTUAL masks (PAIR=1), which bound the graph's. */
static int isP(int r) { return r >= 1 && r < NR - 1 && RL[r] + RL[r - 1] <= 10; }

/* Y[d][(u*N+v)*16 + g*8 + s]: g = 0 row sums, g = 1 signed by f' */
static double *Ytab(int L, int d)
{
    int N = 1 << L; double *T = row_T(L, d), *Y = malloc((size_t)N * N * 16 * sizeof *Y);
    for (int uv = 0; uv < N * N; uv++) for (int s = 0; s < 8; s++) {
        double a = 0, b = 0; const double *t = T + (size_t)uv * 64;
        for (int c = 0; c < 8; c++) { a += t[s * 8 + c]; b += (c & 1 ? -1 : 1) * t[s * 8 + c]; }
        Y[(size_t)uv * 16 + s] = a; Y[(size_t)uv * 16 + 8 + s] = b;
    }
    free(T); return Y;
}

typedef struct { int Na, Nb, V; double *S; double *E; double *Emin; } ptab_t;
/* S[x*V + y], x = (a-1)*Nb + b;  E[b*V + y] (descent from above tracking b);  Emin[y] = min_b */
static ptab_t ptab(int r, const int *dlo, const int *dhi)
{
    ptab_t P; int La = RL[r], Lb = RL[r - 1], Na = 1 << La, Nb = 1 << Lb;
    P.Na = Na; P.Nb = Nb; P.V = (Na - 1) * Nb;
    int V = P.V;
    P.S = malloc((size_t)V * V * sizeof(double)); P.E = malloc((size_t)Na * V * sizeof(double));
    P.Emin = malloc(V * sizeof(double));
    float *Z0 = calloc((size_t)Na * Na * Nb * Nb, sizeof(float));   /* max over deltas of |.|: [aa][bb] */
    float *Z1 = calloc((size_t)Na * Na * Nb, sizeof(float));        /* [b][i][c]: max over u'' */
    for (int da = dlo[r]; da < dhi[r]; da++) {
        double *Ya = Ytab(La, da);
        for (int db = dlo[r - 1]; db < dhi[r - 1]; db++) {
            double *Tb = row_T(Lb, db);
            #pragma omp parallel for schedule(dynamic)
            for (int aa = 0; aa < Na * Na; aa++)
                for (int bb = 0; bb < Nb * Nb; bb++) {
                    const double *A = Tb + (size_t)bb * 64;
                    int c = bb % Nb;
                    for (int g = 0; g < 2; g++) {
                        const double *y = Ya + (size_t)aa * 16 + g * 8;
                        double m = 0;
                        for (int i = 0; i < 8; i++) { double z = 0; for (int j = 0; j < 8; j++) z += A[i * 8 + j] * y[j]; if (fabs(z) > m) m = fabs(z); }
                        float *p = g ? Z1 + (size_t)aa * Nb + c : Z0 + (size_t)aa * Nb * Nb + bb;
                        if (m > *p) *p = m;
                    }
                }
            free(Tb);
        }
        free(Ya);
    }
    /* NOTE: max over deltas inside -log2 = min over deltas of the cost (adversary) */
    for (int a = 1; a < Na; a++) for (int b = 0; b < Nb; b++) for (int a2 = 1; a2 < Na; a2++) for (int b2 = 0; b2 < Nb; b2++)
        P.S[(size_t)((a - 1) * Nb + b) * V + (a2 - 1) * Nb + b2] = lg(Z0[(size_t)(a * Na + a2) * Nb * Nb + b * Nb + b2]);
    for (int y = 0; y < V; y++) P.Emin[y] = INFINITY;
    for (int b = 0; b < Na; b++) for (int i = 1; i < Na; i++) for (int c = 0; c < Nb; c++) {
        int y = (i - 1) * Nb + c;
        double e = lg(Z1[(size_t)(b * Na + i) * Nb + c]);
        P.E[(size_t)b * V + y] = e;
        if (e < P.Emin[y]) P.Emin[y] = e;
    }
    free(Z0); free(Z1);
    return P;
}

/* row 0 (or any non-pair row r) entered from a pair row above tracking b: min over deltas of
 * -log2 max_s |y1_r[b][i]|  ->  E0[b*N + i] */
static double *etab_plain(int r, const int *dlo, const int *dhi)
{
    int L = RL[r], N = 1 << L; double *E = malloc((size_t)N * N * sizeof *E);
    for (int k = 0; k < N * N; k++) E[k] = INFINITY;
    for (int d = dlo[r]; d < dhi[r]; d++) {
        double *Y = Ytab(L, d);
        for (int b = 0; b < N; b++) for (int i = 1; i < N; i++) {
            double m = 0; for (int s = 0; s < 8; s++) m = fmax(m, fabs(Y[(size_t)(b * N + i) * 16 + 8 + s]));
            if (lg(m) < E[b * N + i]) E[b * N + i] = lg(m);
        }
        free(Y);
    }
    return E;
}

static double *apspV(const double *S, int V, double lam, int *neg)
{
    double *D = malloc((size_t)V * V * sizeof *D);
    for (size_t k = 0; k < (size_t)V * V; k++) D[k] = S[k] - lam;
    for (int i = 0; i < V; i++) if (D[(size_t)i * V + i] > 0) D[(size_t)i * V + i] = 0;
    for (int k = 0; k < V; k++) {
        const double *Dk = D + (size_t)k * V;
        #pragma omp parallel for schedule(static)
        for (int i = 0; i < V; i++) {
            double dik = D[(size_t)i * V + k];
            if (dik == INFINITY) continue;
            double *Di = D + (size_t)i * V;
            for (int j = 0; j < V; j++) { double t = dik + Dk[j]; if (t < Di[j]) Di[j] = t; }
        }
    }
    *neg = 0;
    for (int i = 0; i < V; i++) if (D[(size_t)i * V + i] < -1e-12) *neg = 1;
    return D;
}

static ptab_t PTB[64]; static int PAL[64]; static double *E0[64];

static void pinit(const int *dlo, const int *dhi)
{
    for (int r = 0; r < NR; r++) {
        PAL[r] = 0; E0[r] = 0;
        if (!isP(r)) { if (r + 1 < NR - 1 && isP(r + 1)) E0[r] = etab_plain(r, dlo, dhi); continue; }
        if (r > 2 && isP(r - 1) && RL[r] == RL[r - 1] && RL[r - 1] == RL[r - 2] && dlo[r] == dlo[r - 1] && dhi[r] == dhi[r - 1]
            && dlo[r - 1] == dlo[r - 2] && dhi[r - 1] == dhi[r - 2] && dhi[r] - dlo[r] > 1) { PTB[r] = PTB[r - 1]; PAL[r] = 1; continue; }
        PTB[r] = ptab(r, dlo, dhi);
    }
}

/* RISE (twenty-fourth pass): when GTOP1 is set, lower() leaves the row just below the top
 * out of its minimum and writes that row's walk-end values per own mask into GTOP1[u]
 * (u = 1..N-1), so the rise from it can be charged by its mask (rise_tab). */
static double *GTOP1;

/* everything below the top row: the cheapest loop value given the top's descent value seg
 * and wrap value wrap.  Min-plus linear: lower(seg, wrap) = min(seg + alpha, wrap + beta). */
static double lower(double seg, double wrap, double lam, double wdany0, costs_t **Kr, int *nk,
                    double ***Ds, double **DP, int *bestrowp)
{
    int top = NR - 1, bestrow = -1; double best = INFINITY;
            double prev = seg, *pv = 0; int pvN = 0;     /* scalar, or vector over b (row above pair) */
    for (int h = top - 1; h >= 0; h--) {
        if (isP(h)) {
            ptab_t *P = &PTB[h]; int V = P->V, Nb = P->Nb, Na = P->Na;
            double *X = malloc(V * sizeof *X), *G = malloc(V * sizeof *G);
            for (int y = 0; y < V; y++) {
                int i = y / Nb + 1;
                double ent = INFINITY;
                if (pv) for (int b = 0; b < Na; b++) ent = fmin(ent, pv[b] + P->E[(size_t)b * V + y]);
                else ent = prev + P->Emin[y];
                double ld = INFINITY;
                for (int k = 0; k < nk[h]; k++) ld = fmin(ld, fmax(wdany0, Kr[h][k].land[i]));
                X[y] = fmin(ent, wrap + ld) - lam;
            }
            const double *D = DP[h];
            for (int x = 0; x < V; x++) G[x] = INFINITY;
            for (int y = 0; y < V; y++) {
                if (X[y] == INFINITY) continue;
                const double *Dy = D + (size_t)y * V;
                for (int x = 0; x < V; x++) { double t = X[y] + Dy[x]; if (t < G[x]) G[x] = t; }
            }
            double last = INFINITY;
            for (int x = 0; x < V; x++) last = fmin(last, G[x]);
            if (GTOP1 && h == top - 1) {
                for (int a = 0; a < Na; a++) GTOP1[a] = INFINITY;
                for (int x = 0; x < V; x++) GTOP1[x / Nb + 1] = fmin(GTOP1[x / Nb + 1], G[x]);
                last = INFINITY;
            }
            if (last < best) bestrow = h;
            best = fmin(best, last);
            free(pv); pv = malloc(Nb * sizeof *pv); pvN = Nb;
            for (int b = 0; b < Nb; b++) pv[b] = G[b];          /* node (1, b) */
            free(X); free(G);
        } else {
            double A = INFINITY, last = INFINITY;
            int N = 1 << RL[h], M = N - 1;
            if (GTOP1 && h == top - 1) for (int u = 0; u < N; u++) GTOP1[u] = INFINITY;
            for (int k = 0; k < nk[h]; k++) {
                const costs_t *K = &Kr[h][k]; const double *D = Ds[h][k];
                for (int i = 0; i < M; i++) {
                    double land = fmax(h == 0 ? K->wd[i + 1] : wdany0, K->land[i + 1]);
                    double ent;
                    if (pv) { ent = INFINITY; for (int b = 0; b < pvN; b++) ent = fmin(ent, pv[b] + E0[h][b * N + i + 1]); ent = fmax(ent, -INFINITY); }
                    else ent = prev + K->dn[i + 1];
                    double X = fmin(ent, wrap + land) - lam;
                    if (X == INFINITY) continue;
                    double rowmin = INFINITY;
                    for (int j = 0; j < M; j++) rowmin = fmin(rowmin, D[i * M + j]);
                    A = fmin(A, X + D[i * M]); last = fmin(last, X + rowmin);
                    if (GTOP1 && h == top - 1)
                        for (int j = 0; j < M; j++) GTOP1[j + 1] = fmin(GTOP1[j + 1], X + D[i * M + j]);
                }
            }
            if (GTOP1 && h == top - 1) last = INFINITY;
            if (last < best) bestrow = h;
            best = fmin(best, last);
            free(pv); pv = 0; prev = A;
        }
    }
    free(pv);
    *bestrowp = bestrow;
    return best;
}

/* ---- TWENTY-FOURTH PASS: the rise from the row below the top, and the top's stays, coupled
 * with that row (env RISE=1; floor, worst and pairsweep with PAIR=1) ----
 * A rise u -> v from h(u) = top-1 into the top row (u_top = 0, v_top = m) has
 *     corr = sum_w e_{(0,w)}^T T_0 ... T_{top-2} T_{top-1}[u'][v'] x^m_w,
 * x^m_w[s] = sum_c' t_top[0][m][s][(c', w)], and rows below have |T|_inf <= 1, so
 * |corr| <= sum_w max_s |(T_{top-1}[u'][v'] x^m_w)[s]|: a cost that depends on the row's own
 * mask u' (the end of its walk in the loop) and is maximised over v' (and over its deltas for
 * the adversary).  rise_tab gives R[u'*Nt + m].  The loop through the top row then ends
 * either by a rise from a lower row (old cost at[0][m']) or from row top-1 at mask u'
 * (max(at[0][m'], R[u'][m'])), so the cycle check becomes a graph W on the top's entry masks
 * (loops_neg).  below_set couples the top's stays with row top-1 exactly as couple_below,
 * its delta adversarial, on the stays cheaper than a threshold (the rest keep their cost). */
static double *RT;                   /* the rise table for floor/worst (one top delta) */
static double *rise_tab(int Lt, int dt, int Lh, int dlo, int dhi)
{
    int Nt = 1 << Lt, Nh = 1 << Lh;
    double *Tt = row_T(Lt, dt), *X = malloc((size_t)Nt * 32 * sizeof *X);
    for (int m = 0; m < Nt; m++)
        for (int w = 0; w < 4; w++)
            for (int s = 0; s < 8; s++)
                X[(size_t)m * 32 + w * 8 + s] = BADRISE && w ? 0 : Tt[(size_t)m * 64 + s * 8 + w] + Tt[(size_t)m * 64 + s * 8 + 4 + w];
    double *B = calloc((size_t)Nh * Nt, sizeof *B);
    for (int d = dlo; d < dhi; d++) {
        double *T = row_T(Lh, d);
        #pragma omp parallel for schedule(dynamic)
        for (int u = 1; u < Nh; u++)
            for (int v = 0; v < Nh; v++) {
                const double *A = T + (size_t)(u * Nh + v) * 64;
                for (int m = 1; m < Nt; m++) {
                    double t = 0;
                    for (int w = 0; w < 4; w++) {
                        const double *x = X + (size_t)m * 32 + w * 8; double mm = 0;
                        for (int i = 0; i < 8; i++) { double z = 0; for (int j = 0; j < 8; j++) z += A[i * 8 + j] * x[j]; if (fabs(z) > mm) mm = fabs(z); }
                        t += mm;
                    }
                    if (t > B[(size_t)u * Nt + m]) B[(size_t)u * Nt + m] = t;
                }
            }
        free(T);
    }
    for (size_t k = 0; k < (size_t)Nh * Nt; k++) B[k] = lg(B[k]);
    free(Tt); free(X);
    return B;
}

/* the top's stays (u != 0) cheaper than thr, coupled with row top-1 (any masks there, delta in
 * [dlo, dhi)): -log2 max sum_w max_s |(T'[u'][v'] x_w)[s]|; others get 0 (no lift) */
static double *below_set(int Lt, int dt, int Lb, int dlo, int dhi, double thr)
{
    int Nt = 1 << Lt, Nb = 1 << Lb, P = 0;
    costs_t K = costs(Lt, dt, 0);
    double *Tt = row_T(Lt, dt), *out = calloc((size_t)Nt * Nt, sizeof *out);
    int *ix = malloc((size_t)Nt * Nt * sizeof *ix);
    for (int uv = Nt; uv < Nt * Nt; uv++) if (K.at[uv] < thr) ix[P++] = uv;
    double *best = calloc(P, sizeof *best);
    for (int d = dlo; d < dhi; d++) {
        double *Tb = row_T(Lb, d);
        #pragma omp parallel for schedule(dynamic)
        for (int q = 0; q < P; q++) {
            double x[4][8];
            for (int w = 0; w < 4; w++) for (int j = 0; j < 8; j++)
                x[w][j] = Tt[(size_t)ix[q] * 64 + j * 8 + w] + Tt[(size_t)ix[q] * 64 + j * 8 + 4 + w];
            double bq = best[q];
            for (int b = 0; b < Nb * Nb; b++) {
                const double *A = Tb + (size_t)b * 64; double t = 0;
                for (int w = 0; w < 4; w++) {
                    double mm = 0;
                    for (int i = 0; i < 8; i++) { double z = 0; for (int j = 0; j < 8; j++) z += A[i * 8 + j] * x[w][j]; if (fabs(z) > mm) mm = fabs(z); }
                    t += mm;
                }
                if (t > bq) bq = t;
            }
            best[q] = bq;
        }
        free(Tb);
    }
    for (int q = 0; q < P; q++) out[ix[q]] = lg(best[q]);
    free(ix); free(best); free(Tt); free(K.al); free(K.at); free(K.dn); free(K.wd); free(K.land);
    return out;
}

/* one top delta: is there a negative cycle of loops?  Dt = the top's stay walks (weights
 * cost - lam), at = its costs (at[m] = the jump into m), (al, be) = the lower rows' value
 * per unit of (seg, wrap) leaving the row below the top out, (ga, gb)[u] = that row's
 * walk end at mask u; R = rise_tab (NULL: the rise is charged at[m] as before). */
static int loops_neg(const double *at, int Lt, const double *Dt, const double *R, double al, double be,
                     const double *ga, const double *gb, int Nh, double lam)
{
    int Nt = 1 << Lt, MT = Nt - 1, et = (1 << (Lt - 1)) - 1, eb = (1 | (1 << (Lt - 1))) - 1;
    double *W = malloc((size_t)MT * MT * sizeof *W), *C = malloc((size_t)Nh * sizeof *C);
    for (int m = 0; m < MT; m++) {
        double A = fmin(Dt[m * MT + 0], Dt[m * MT + eb]), B = fmin(Dt[m * MT + et], Dt[m * MT + eb]);
        double Lg = fmin(A + al, B + be);
        for (int u = 1; u < Nh; u++) C[u] = fmin(A + ga[u], B + gb[u]);
        for (int mp = 0; mp < MT; mp++) {
            double J = at[mp + 1], w = Lg + J;
            for (int u = 1; u < Nh; u++) {
                if (C[u] == INFINITY) continue;
                double r = R ? fmax(J, R[(size_t)u * Nt + mp + 1]) : J;
                if (C[u] + r < w) w = C[u] + r;
            }
            W[m * MT + mp] = w - lam;
        }
    }
    int neg = 0;
    for (int k = 0; k < MT && !neg; k++)
        for (int i = 0; i < MT; i++) {
            double a = W[i * MT + k];
            if (a == INFINITY) continue;
            for (int j = 0; j < MT; j++) { double t = a + W[k * MT + j]; if (t < W[i * MT + j]) W[i * MT + j] = t; }
        }
    for (int i = 0; i < MT; i++) if (W[i * MT + i] < -1e-12) neg = 1;
    free(W); free(C);
    return neg;
}

/* the floor with pair rows (PAIR=1; JUMP is not used with it) */
static double pfloor(costs_t **Kr, int *nk)
{
    double lo = 0, hi = 3; int top = NR - 1;
    for (int it = 0; it < 32; it++) {
        double lam = (lo + hi) / 2, seg = INFINITY, wrap = INFINITY, wdany0 = INFINITY, best = INFINITY;
        int bad = 0, badrow = -1, bestrow = -1;
        double **Ds[64] = {0}; double *DP[64] = {0};
        for (int r = 0; r < NR && !bad; r++) {
            DP[r] = 0; Ds[r] = 0;
            if (isP(r)) {
                if (PAL[r]) { DP[r] = DP[r - 1]; continue; }
                int neg; DP[r] = apspV(PTB[r].S, PTB[r].V, lam, &neg); bad |= neg; if (neg && badrow < 0) badrow = r; continue;
            }
            Ds[r] = malloc(nk[r] * sizeof(double *));
            for (int k = 0; k < nk[r]; k++) { int neg; Ds[r][k] = apsp(&Kr[r][k], lam, r == top, &neg); bad |= neg; if (neg && badrow < 0) badrow = r; }
        }
        if (!bad) {
            for (int k = 0; k < nk[top]; k++) { double a, b; top_segments(&Kr[top][k], Ds[top][k], lam, &a, &b); seg = fmin(seg, a); wrap = fmin(wrap, b); }
            for (int k = 0; k < nk[0]; k++) wdany0 = fmin(wdany0, Kr[0][k].wdany);
            if (getenv("RISE") && atoi(getenv("RISE")) && nk[top] == 1) {
                int Nh = 1 << RL[top - 1];
                double *ga = malloc(Nh * sizeof *ga), *gb = malloc(Nh * sizeof *gb);
                GTOP1 = ga; double al = lower(0, INFINITY, lam, wdany0, Kr, nk, Ds, DP, &bestrow);
                GTOP1 = gb; double be = lower(INFINITY, 0, lam, wdany0, Kr, nk, Ds, DP, &bestrow);
                GTOP1 = 0;
                best = loops_neg(Kr[top][0].at, RL[top], Ds[top][0], RT, al, be, ga, gb, Nh, lam) ? -1 : 0;
                free(ga); free(gb);
            } else best = lower(seg, wrap, lam, wdany0, Kr, nk, Ds, DP, &bestrow);
        }
        for (int r = 0; r < NR; r++) {
            if (isP(r)) { if (!PAL[r] && DP[r]) free(DP[r]); continue; }
            if (Ds[r]) { for (int k = 0; k < nk[r]; k++) free(Ds[r][k]); free(Ds[r]); }
        }
        if (getenv("DIAG") && atoi(getenv("DIAG"))) fprintf(stderr, "lam %.6f bad %d (row %d) best %.4f (row %d) seg %.4f wrap %.4f\n", lam, bad, badrow, best, bestrow, seg, wrap);
        if (!bad && best >= 0) lo = lam; else hi = lam;
    }
    return lo;
}

/* pairsweep: every (top, row 0) delta pair at once, the top row coupled with row 0; the other rows adversarial.  Per lambda the
 * part below the top depends on d0 only (alpha, beta); the top part on the pair (coupled). */
static int pairsweep(int argc, char **argv)
{
    NR = argc - 2; n = 0;
    for (int r = 0; r < NR; r++) { RL[r] = atoi(argv[2 + r]); RS[r] = n; n += RL[r]; }
    int top = NR - 1, Lt = RL[top], L0 = RL[0], Nt = 1 << Lt, N0 = 1 << L0, MT = Nt - 1;
    costs_t *cache[3][128] = {{0}};
    costs_t *Kr[64]; int nk[64], dlo[64], dhi[64];
    for (int r = 0; r < NR; r++) {
        int L = RL[r], ci = L == 3 ? 0 : L == 5 ? 1 : 2;
        Kr[r] = malloc((1 << L) * sizeof(costs_t)); nk[r] = 1 << L; dlo[r] = 0; dhi[r] = 1 << L;
        for (int d = 0; d < (1 << L); d++) { if (!cache[ci][d]) { cache[ci][d] = malloc(sizeof(costs_t)); *cache[ci][d] = costs(L, d, 0); } Kr[r][d] = *cache[ci][d]; }
    }
    costs_t *Kall0 = Kr[0], *KallT = Kr[top];
    /* pair tables: rows >= 2 shared; row 1 per d0; row 0's entry table per d0 */
    ptab_t *P1 = malloc(N0 * sizeof *P1); double **E00 = malloc(N0 * sizeof *E00);
    pinit(dlo, dhi);                                  /* full sets: rows >= 2 (and row 1 unused) */
    for (int d = 0; d < N0; d++) {
        dlo[0] = d; dhi[0] = d + 1;
        P1[d] = isP(1) ? ptab(1, dlo, dhi) : (ptab_t){0};
        E00[d] = isP(1) ? etab_plain(0, dlo, dhi) : 0;
    }
    dlo[0] = 0; dhi[0] = N0;
    fprintf(stderr, "pair tables done\n");
    /* coupled top tables, per pair */
    double **AT = malloc((size_t)Nt * N0 * sizeof *AT);
    #pragma omp parallel for schedule(dynamic)
    for (int p = 0; p < Nt * N0; p++) {
        costs_t k = KallT[p / N0];
        k.at = malloc((size_t)Nt * Nt * sizeof(double)); memcpy(k.at, KallT[p / N0].at, (size_t)Nt * Nt * sizeof(double));
        couple_top(&k, Lt, p / N0, L0, p % N0);
        AT[p] = k.at;
    }
    fprintf(stderr, "coupled tops done\n");
    int rise = getenv("RISE") && atoi(getenv("RISE")), cap = getenv("LAZYCAP") ? atoi(getenv("LAZYCAP")) : 8;
    double thr = getenv("BELOWT") ? atof(getenv("BELOWT")) : 1.6;
    double *RR[128] = {0}, *BT[128] = {0};
    double lo = 0, hi = getenv("SWEEPHI") ? atof(getenv("SWEEPHI")) : 3; int bp = -1;
    for (int it = 0; it < 32; it++) {
        double lam = (lo + hi) / 2; int bad = 0, bpair = -1;
        double **Ds[64] = {0}; double *DP[64] = {0};
        for (int r = 1; r < top && !bad; r++) {
            if (isP(r)) {
                if (r == 1) continue;
                if (PAL[r]) { DP[r] = DP[r - 1]; continue; }
                int neg; DP[r] = apspV(PTB[r].S, PTB[r].V, lam, &neg); bad |= neg; continue;
            }
            Ds[r] = malloc(nk[r] * sizeof(double *));
            for (int k = 0; k < nk[r]; k++) { int neg; Ds[r][k] = apsp(&Kr[r][k], lam, 0, &neg); bad |= neg; }
        }
        double *alpha = malloc(N0 * sizeof(double)), *beta = malloc(N0 * sizeof(double));
        int Nh = 1 << RL[top - 1];
        double *GA = malloc((size_t)N0 * Nh * sizeof *GA), *GB = malloc((size_t)N0 * Nh * sizeof *GB);
        for (int d = 0; d < N0 && !bad; d++) {
            int neg; double *D1 = 0;
            if (isP(1)) { PTB[1] = P1[d]; D1 = apspV(P1[d].S, P1[d].V, lam, &neg); bad |= neg; DP[1] = D1; E0[0] = E00[d]; }
            double *D0 = apsp(&Kall0[d], lam, 0, &neg); bad |= neg;
            double *Ds0[1] = {D0}; Ds[0] = Ds0;
            Kr[0] = Kall0 + d; nk[0] = 1;
            int br;
            if (rise) GTOP1 = GA + (size_t)d * Nh;
            alpha[d] = lower(0, INFINITY, lam, Kall0[d].wdany, Kr, nk, Ds, DP, &br);
            if (rise) GTOP1 = GB + (size_t)d * Nh;
            beta[d] = lower(INFINITY, 0, lam, Kall0[d].wdany, Kr, nk, Ds, DP, &br);
            GTOP1 = 0;
            Ds[0] = 0; free(D0); free(D1); DP[1] = 0;
        }
        Kr[0] = Kall0; nk[0] = N0;
        if (!bad && !rise) {
            int nbad = 0;
            #pragma omp parallel for schedule(dynamic) reduction(+:nbad)
            for (int p = 0; p < Nt * N0; p++) {
                costs_t k = KallT[p / N0]; k.at = AT[p];
                int neg; double *D = apsp(&k, lam, 1, &neg), a, b;
                if (neg) { nbad++; free(D); bpair = p; continue; }
                top_segments(&k, D, lam, &a, &b);
                free(D);
                if (fmin(a + alpha[p % N0], b + beta[p % N0]) < 0) { nbad++; bpair = p; }
            }
            bad = nbad > 0;
            fprintf(stderr, "lam %.10f: %d pairs infeasible\n", lam, nbad);
        } else if (!bad) {
            /* RISE: each pair's loops on the top's entry masks; the rise and the top's stays
             * coupled with row top-1 as needed (lazily, for at most cap top deltas per lambda) */
            char *inf = calloc(Nt * N0, 1);
            int nbad = 0, round = 0;
            for (;;) {
                nbad = 0;
                #pragma omp parallel for schedule(dynamic) reduction(+:nbad)
                for (int p = 0; p < Nt * N0; p++) {
                    if (round && !inf[p]) continue;
                    int dt = p / N0, d0 = p % N0;
                    costs_t k = KallT[dt]; double *at = malloc((size_t)Nt * Nt * sizeof *at);
                    for (int i = 0; i < Nt * Nt; i++) at[i] = BT[dt] ? fmax(AT[p][i], BT[dt][i]) : AT[p][i];
                    k.at = at;
                    int neg; double *D = apsp(&k, lam, 1, &neg);
                    if (!neg) neg = loops_neg(at, Lt, D, RR[dt], alpha[d0], beta[d0], GA + (size_t)d0 * Nh, GB + (size_t)d0 * Nh, Nh, lam);
                    free(D); free(at);
                    inf[p] = neg; if (neg) { nbad++; bpair = p; }
                }
                if (!nbad) break;
                int need[128] = {0}, nn = 0, stage = 2;
                for (int p = 0; p < Nt * N0; p++) if (inf[p]) { int dt = p / N0; if (!RR[dt]) stage = 1; }
                for (int p = 0; p < Nt * N0; p++) if (inf[p]) {
                    int dt = p / N0;
                    if (stage == 1 ? !RR[dt] : !BT[dt]) { if (!need[dt]) nn++; need[dt] = 1; }
                }
                if (!nn || nn > cap) break;
                for (int dt = 0; dt < Nt; dt++) if (need[dt]) {
                    if (stage == 1) RR[dt] = rise_tab(Lt, dt, RL[top - 1], 0, Nh);
                    else BT[dt] = below_set(Lt, dt, RL[top - 1], 0, Nh, thr);
                    fprintf(stderr, "  %s for top delta %d\n", stage == 1 ? "rise table" : "top stays coupled", dt);
                }
                round = 1;
            }
            free(inf);
            bad = nbad > 0;
            fprintf(stderr, "lam %.10f: %d pairs infeasible\n", lam, nbad);
        } else fprintf(stderr, "lam %.10f: a lower stay cycle is negative\n", lam);
        free(alpha); free(beta); free(GA); free(GB);
        for (int r = 1; r < top; r++) {
            if (isP(r)) { if (r > 1 && !PAL[r] && DP[r]) free(DP[r]); continue; }
            if (Ds[r]) { for (int k = 0; k < nk[r]; k++) free(Ds[r][k]); free(Ds[r]); }
        }
        if (!bad) lo = lam; else { hi = lam; if (bpair >= 0) bp = bpair; }
    }
    (void)MT;
    printf("PAIRSWEEP %.10f (an infeasible pair just above: dt %d d0 %d)\n", lo, bp / N0, bp % N0);
    return 0;
}


/* "descent" with PAIR=1: the descent chain of §7 on the pair graph, rows of L bits, every
 * row's delta d (d < 0: each edge's deltas adversarial, a relaxation that holds for every
 * key).  The least mean cycle of stays and descents (Karp). */
static double pairchain(int L, int d)
{
    NR = 3; n = 3 * L; for (int r = 0; r < 3; r++) { RL[r] = L; RS[r] = r * L; }
    int dlo[3], dhi[3];
    for (int r = 0; r < 3; r++) { dlo[r] = d < 0 ? 0 : d; dhi[r] = d < 0 ? 1 << L : d + 1; }
    ptab_t P = ptab(1, dlo, dhi);
    int V = P.V, Nb = P.Nb;
    double *W = malloc((size_t)V * V * sizeof *W);
    memcpy(W, P.S, (size_t)V * V * sizeof *W);
    for (int b = 0; b < Nb; b++)                     /* (1, b) descends onto (i, c) */
        for (int y = 0; y < V; y++) { size_t e = (size_t)b * V + y; if (P.E[(size_t)b * V + y] < W[e]) W[e] = P.E[(size_t)b * V + y]; }
    double *D = malloc((size_t)(V + 1) * V * sizeof *D);
    for (int v = 0; v < V; v++) D[v] = 0;
    for (int k = 1; k <= V; k++) {
        double *Pk = D + (size_t)(k - 1) * V, *Q = D + (size_t)k * V;
        #pragma omp parallel for
        for (int v = 0; v < V; v++) { double m = INFINITY; for (int u = 0; u < V; u++) { double x = Pk[u] + W[(size_t)u * V + v]; if (x < m) m = x; } Q[v] = m; }
    }
    double best = INFINITY;
    for (int v = 0; v < V; v++) {
        double Dn = D[(size_t)V * V + v]; if (!isfinite(Dn)) continue;
        double mx = -INFINITY;
        for (int k = 0; k < V; k++) { double Dk = D[(size_t)k * V + v]; if (isfinite(Dk)) { double r = (Dn - Dk) / (V - k); if (r > mx) mx = r; } }
        if (mx < best) best = mx;
    }
    free(W); free(D); free(P.S); free(P.E); free(P.Emin);
    return best;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "descent") && getenv("PAIR") && atoi(getenv("PAIR"))) {
        int d = atoi(argv[2]);
        printf("DESCENT L=5 (pair graph, %s) %.10f\n", d < 0 ? "every delta adversarial" : "one delta", pairchain(5, d));
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "pairsweep")) return pairsweep(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "descent")) return descent(getenv("BELOW") && atoi(getenv("BELOW")));
    if (argc < 4) {
        fprintf(stderr, "usage: v3_top_row sound|unsound|floor DELTA_hex L1 L2 ...\n"
                        "       v3_top_row worst L1 L2 ...\n");
        return 2;
    }
    BADBELOW = getenv("BADBELOW") && atoi(getenv("BADBELOW"));
    BADRISE = getenv("BADRISE") && atoi(getenv("BADRISE"));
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
    /* worst mode: WTOP / W0 pin the top row's / row 0's delta (the rest stay adversarial),
     * so the top row can be coupled with row 0 for one pair of deltas at a time */
    int wtop = worst && getenv("WTOP") ? (int)strtol(getenv("WTOP"), 0, 0) : -1;
    int w0 = worst && getenv("W0") && strcmp(getenv("W0"), "each") ? (int)strtol(getenv("W0"), 0, 0) : -1;
    if (wtop >= (1 << RL[NR - 1]) || w0 >= (1 << RL[0])) return 2;
    /* cache tables per (L, delta) */
    static costs_t *cache5[32], *cache7[128], *cache3[8];
    costs_t *Kr[64]; int nk[64], dlo[64], dhi[64];
    for (int r = 0; r < NR; r++) {
        int L = RL[r];
        if (L != 3 && L != 5 && L != 7) { fprintf(stderr, "rows of 3, 5 or 7\n"); return 2; }
        costs_t **cache = L == 5 ? cache5 : L == 7 ? cache7 : cache3;
        int lo = 0, hi = 1 << L;
        if (!worst) { lo = drow(dl, r); hi = lo + 1; }
        else if (r == NR - 1 && wtop >= 0) { lo = wtop; hi = lo + 1; }
        else if (r == 0 && w0 >= 0) { lo = w0; hi = lo + 1; }
        Kr[r] = malloc((hi - lo) * sizeof(costs_t)); nk[r] = hi - lo; dlo[r] = lo; dhi[r] = hi;
        for (int d = lo; d < hi; d++) {
            if (!cache[d]) { cache[d] = malloc(sizeof(costs_t)); *cache[d] = costs(L, d, 0); }
            Kr[r][d - lo] = *cache[d];
        }
    }
    int dtop = worst ? wtop : (int)drow(dl, NR - 1), d0 = worst ? w0 : (int)drow(dl, 0);
    if ((!worst || (wtop >= 0 && w0 >= 0)) && getenv("COUPLE") && atoi(getenv("COUPLE"))) {
        costs_t *k = malloc(sizeof *k); *k = Kr[NR - 1][0];
        k->at = malloc(k->N * k->N * sizeof(double)); memcpy(k->at, Kr[NR - 1][0].at, k->N * k->N * sizeof(double));
        couple_top(k, RL[NR - 1], dtop, RL[0], d0);
        if (getenv("BELOW") && atoi(getenv("BELOW"))) couple_below(k, RL[NR - 1], drow(dl, NR - 1), RL[NR - 2], drow(dl, NR - 2));
        Kr[NR - 1] = k;
    }
    if (getenv("PAIR") && atoi(getenv("PAIR"))) {
        pinit(dlo, dhi);
        if (getenv("RISE") && atoi(getenv("RISE")) && nk[NR - 1] == 1) {
            int top = NR - 1;
            RT = rise_tab(RL[top], dlo[top], RL[top - 1], dlo[top - 1], dhi[top - 1]);
            if (getenv("BELOWT")) {      /* the top's stays coupled with row top-1 (adversarial there) */
                double *Bt = below_set(RL[top], dlo[top], RL[top - 1], dlo[top - 1], dhi[top - 1], atof(getenv("BELOWT")));
                costs_t *k = malloc(sizeof *k); *k = Kr[top][0]; int Nt = k->N;
                k->at = malloc((size_t)Nt * Nt * sizeof(double));
                for (int i = 0; i < Nt * Nt; i++) k->at[i] = fmax(Kr[top][0].at[i], Bt[i]);
                Kr[top] = k; free(Bt);
            }
        }
        printf("%s %.10f\n", worst ? "WORST" : "FLOOR", pfloor(Kr, nk));
        return 0;
    }
    int jump = getenv("JUMP") && atoi(getenv("JUMP"));
    if (worst && wtop >= 0 && getenv("W0") && !strcmp(getenv("W0"), "each")) {
        /* one top delta, row 0's every delta in turn, the top row coupled with row 0 */
        costs_t *K0 = Kr[0]; int n0 = nk[0];
        double lo = INFINITY;
        for (int d = 0; d < n0; d++) {
            costs_t *k = malloc(sizeof *k); *k = Kr[NR - 1][0];
            k->at = malloc(k->N * k->N * sizeof(double)); memcpy(k->at, Kr[NR - 1][0].at, k->N * k->N * sizeof(double));
            couple_top(k, RL[NR - 1], wtop, RL[0], d);
            costs_t *keep = Kr[NR - 1];
            Kr[NR - 1] = k; Kr[0] = K0 + d; nk[0] = 1;
            double f;
            if (jump) {
                int l0 = dlo[0], h0 = dhi[0];
                dlo[0] = d; dhi[0] = d + 1;
                build_jumps_set(dlo, dhi, wtop, 0);
                f = floor2(Kr, nk);
                dlo[0] = l0; dhi[0] = h0;
            } else f = floor_of(Kr, nk);
            printf("PAIR %d %d %.10f\n", wtop, d, f);
            if (f < lo) lo = f;
            Kr[NR - 1] = keep; free(k->at); free(k);
        }
        Kr[0] = K0; nk[0] = n0;
        printf("WORST %.10f\n", lo);
        return 0;
    }
    if (jump && (!worst || wtop >= 0)) {
        if (!worst) build_jumps(dl, 0); else build_jumps_set(dlo, dhi, wtop, 0);
        printf("%s %.10f\n", worst ? "WORST" : "FLOOR", floor2(Kr, nk));
        return 0;
    }
    printf("%s %.10f\n", worst ? "WORST" : "FLOOR", floor_of(Kr, nk));
    return 0;
}
