/* v3_row_window.c -- TODO #257 item (3), sixteenth pass (nl_fscx_v3_row_windows.py).
 *
 * The minimum mean cycle of NL-FSCX v3's round-level linear graph, restricted to masks
 * inside a WINDOW of chi rows, computed from a local model that is exact at any width.
 * The round is  x -> chi( M(x ^ B) + delta  mod 2^n ),  M = I ^ ROL ^ ROR,  x' = x ^ B.
 *
 *   win   rows [p, p+W), p + W <= n - 2.  Local bits: x'_{p-1}, x'_p .. x'_{p+W-1},
 *         x'_{p+W}.  The only other input is the carry c_p into bit p, which reads
 *         x' bits n-1, 0 .. p and so shares only x'_{p-1}, x'_p with the window.  Its
 *         law is q[a | b<<1] = P(c_p = 1 | x'_{p-1} = a, x'_p = b): 4 numbers on stdin.
 *   wrap  the bottom rows [0, Q) and the top row [P, n), n = P + LT, Q + 1 <= P - 2.
 *         Local bits: x'_{P-1} .. x'_{n-1} and x'_0 .. x'_Q.  The carry out of the
 *         bottom rows, c_Q, is a function of those bits; the carry into P is drawn from
 *         q[c_Q | x'_{Q-1}<<1 | x'_Q<<2 | x'_{P-1}<<3 | x'_P<<4]: 32 numbers on stdin.
 *         Window mask index: bits 0..Q-1 = positions 0..Q-1, Q.. = positions P..n-1.
 *
 * Every LAT entry is affine in q.  mode 0 uses the given q.  mode 1 (BOX) takes, edge by
 * edge, the largest |corr| over EVERY q in [0,1]^K, in closed form (an affine function's
 * extremes over a box): a cycle mean of those weights is a floor for every carry law.
 *
 * usage: v3_row_window win  dW_hex        mode  L1 [L2 ...]          < q (4)
 *        v3_row_window wrap dB_hex dT_hex mode  LT Lb1 [Lb2 ...]     < q (32)
 * prints: mmc nodes edges max|corr|                       (Karp, exact over the window)
 * env LAMBDA=x : instead, Bellman-Ford: "NEG" if some cycle has mean < x, else "OK"
 * env DUMPV=v  : print "C u |corr|" for output mask v and stop
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned chi_row(unsigned b, int L)
{
    unsigned o = 0;
    for (int i = 0; i < L; i++) {
        unsigned b0 = (b >> i) & 1, b1 = (b >> ((i + 1) % L)) & 1, b2 = (b >> ((i + 2) % L)) & 1;
        o |= (b0 ^ ((1 - b1) & b2)) << i;
    }
    return o;
}

static unsigned chi_rows(unsigned x, const int *RL, int NR)
{
    unsigned out = 0;
    int off = 0;
    for (int r = 0; r < NR; r++) {
        out |= chi_row((x >> off) & ((1u << RL[r]) - 1), RL[r]) << off;
        off += RL[r];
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

static void usage(void)
{
    fprintf(stderr, "usage: v3_row_window win dW mode L1 [L2..] | wrap dB dT mode LT Lb1 [..]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    if (argc < 5) usage();
    int wrap = !strcmp(argv[1], "wrap");
    if (!wrap && strcmp(argv[1], "win")) usage();
    if (argc < (wrap ? 7 : 5)) usage();
    int RL[16], NR = 0, W = 0, LT = 0, Q = 0, mode, K;
    unsigned dB, dT = 0;
    dB = (unsigned)strtoul(argv[2], 0, 16);
    if (wrap) {
        dT = (unsigned)strtoul(argv[3], 0, 16);
        mode = atoi(argv[4]);
        LT = atoi(argv[5]);
        for (int i = 6; i < argc; i++) { RL[NR] = atoi(argv[i]); Q += RL[NR++]; }
        W = Q + LT;
        K = 32;
    } else {
        mode = atoi(argv[3]);
        for (int i = 4; i < argc; i++) { RL[NR] = atoi(argv[i]); W += RL[NR++]; }
        K = 4;
    }
    if (W > 14 || NR > 15) usage();
    double q[32];
    for (int i = 0; i < K; i++)
        if (scanf("%lf", &q[i]) != 1) { fprintf(stderr, "need %d law values on stdin\n", K); return 2; }

    int N = 1 << W, nZ = W + 2, Z = 1 << nZ;
    unsigned *zx = malloc(Z * sizeof *zx), *o0 = malloc(Z * sizeof *o0), *o1 = malloc(Z * sizeof *o1);
    int *zk = malloc(Z * sizeof *zk);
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
            unsigned t[16], b[16], mB = (1u << Q) - 1, mT = (1u << LT) - 1;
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

    double *wt = malloc((size_t)N * N * sizeof *wt);   /* wt[u*N + v] = -log2|corr| */
    int NA = mode ? K + 1 : 1, dump = getenv("DUMPV") ? atoi(getenv("DUMPV")) : -1;
    double **ar = malloc(NA * sizeof *ar), wz = 1.0 / Z, maxc = 0;
    for (int i = 0; i < NA; i++) ar[i] = malloc(N * sizeof(double));
    for (int v = 1; v < N; v++) {
        if (dump >= 0 && v != dump) continue;
        for (int i = 0; i < NA; i++) memset(ar[i], 0, N * sizeof(double));
        for (int z = 0; z < Z; z++) {
            double s0 = __builtin_parity(v & o0[z]) ? -1 : 1, s1 = __builtin_parity(v & o1[z]) ? -1 : 1;
            if (mode) {
                ar[0][zx[z]] += s0 * wz;                 /* q = 0 */
                ar[1 + zk[z]][zx[z]] += (s1 - s0) * wz;  /* slope in q[zk] */
            } else {
                double p = q[zk[z]];
                ar[0][zx[z]] += (s0 * (1 - p) + s1 * p) * wz;
            }
        }
        for (int i = 0; i < NA; i++) fwht(ar[i], N);
        for (int u = 1; u < N; u++) {
            double c = ar[0][u];
            if (mode) {
                double hi = c, lo = c;
                for (int i = 1; i < NA; i++) { if (ar[i][u] > 0) hi += ar[i][u]; else lo += ar[i][u]; }
                c = hi > -lo ? hi : -lo;
            } else c = fabs(c);
            if (dump >= 0) printf("C %d %.15f\n", u, c);
            if (c > maxc) maxc = c;
            wt[(size_t)u * N + v] = c > 1e-12 ? -log2(c) : INFINITY;
        }
    }
    if (dump >= 0) return 0;

    /* predecessor lists of the finite edges */
    long E = 0;
    int *pst = calloc(N + 1, sizeof *pst);
    for (int v = 1; v < N; v++)
        for (int u = 1; u < N; u++) if (isfinite(wt[(size_t)u * N + v])) E++;
    int *pu = malloc(E * sizeof *pu);
    double *pw = malloc(E * sizeof *pw);
    for (int v = 1; v < N; v++) {
        pst[v + 1] = pst[v];
        for (int u = 1; u < N; u++) {
            double x = wt[(size_t)u * N + v];
            if (isfinite(x)) { pu[pst[v + 1]] = u; pw[pst[v + 1]] = x; pst[v + 1]++; }
        }
    }
    free(wt);

    if (getenv("LAMBDA")) {   /* Bellman-Ford from a virtual source: a cycle below LAMBDA? */
        /* A cycle among the predecessor pointers proves a negative cycle, so each pass
         * ends with an O(N) search for one: NEG as soon as one closes, not after N passes. */
        double lam = atof(getenv("LAMBDA")), *d = calloc(N, sizeof *d);
        int *pred = malloc(N * sizeof *pred), *mark = calloc(N, sizeof *mark);
        for (int v = 0; v < N; v++) pred[v] = -1;
        int it, changed = 1, neg = 0;
        for (it = 0; it < N && changed && !neg; it++) {
            changed = 0;
            for (int v = 1; v < N; v++)
                for (int e = pst[v]; e < pst[v + 1]; e++) {
                    double t = d[pu[e]] + pw[e] - lam;
                    if (t < d[v] - 1e-12) { d[v] = t; pred[v] = pu[e]; changed = 1; }
                }
            for (int v = 1; v < N && !neg; v++) {        /* walk each chain once */
                int x = v;
                while (x > 0 && !mark[x]) { mark[x] = v; x = pred[x]; }
                if (x > 0 && mark[x] == v) neg = 1;      /* closed on this walk: a cycle */
            }
            memset(mark, 0, N * sizeof *mark);
        }
        printf("%s %d %ld %.15f\n", (neg || changed) ? "NEG" : "OK", it, E, maxc);
        return 0;
    }

    /* Karp, nodes 1..N-1, D[k][v] = least weight of a k-edge walk ending at v */
    int m = N - 1;
    double *D = malloc((size_t)(m + 1) * N * sizeof *D);
    for (int v = 0; v < N; v++) D[v] = v ? 0 : INFINITY;
    for (int k = 1; k <= m; k++) {
        double *Dk = D + (size_t)k * N, *Dp = Dk - N;
        Dk[0] = INFINITY;
        for (int v = 1; v < N; v++) {
            double b = INFINITY;
            for (int e = pst[v]; e < pst[v + 1]; e++) {
                double t = Dp[pu[e]] + pw[e];
                if (t < b) b = t;
            }
            Dk[v] = b;
        }
    }
    double best = INFINITY;
    for (int v = 1; v < N; v++) {
        double Dm = D[(size_t)m * N + v], worst = -INFINITY;
        if (!isfinite(Dm)) continue;
        for (int k = 0; k < m; k++) {
            double Dk = D[(size_t)k * N + v];
            if (isfinite(Dk)) { double t = (Dm - Dk) / (m - k); if (t > worst) worst = t; }
        }
        if (worst < best) best = worst;
    }
    printf("%.12f %d %ld %.15f\n", best, m, E, maxc);
    return 0;
}
