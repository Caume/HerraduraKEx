package herradurakex;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * TODO #200: pure-Java port of the Stern identification protocol
 * (Fiat-Shamir signature, HPKS-Stern-F), its demo Niederreiter KEM
 * (HPKE-Stern-F), and the real QC-MDPC Niederreiter KEM with the BGF
 * bit-flipping decoder (HPKE-Stern-KEM, TODO #183/#195).
 *
 * Byte-for-byte port of "src/python/herradura_suite.py"'s
 * stern_f_keygen / hpks_stern_f_sign / hpks_stern_f_verify /
 * hpke_stern_f_encap[_with_e] / hpke_stern_f_decap and its
 * qcmdpc_keygen / qcmdpc_encap / qcmdpc_bgf_decode / qcmdpc_decap_bgf.
 * Stern-F runs at any GF width n (32, 64, 128, 256) since TODO #384: every
 * function that depends on n has an n-taking form, and the n-less form is the
 * n = 256 wrapper the fixed-width callers (SelfTest, KatVerify, Demo) use.
 * The QC-MDPC KEM has one parameter set and no width.
 *
 * Demo parameters (SecurityProofs-5.md Sec.11.8.4): N=256, t=16,
 * rounds=32 by default (~27-bit Fiat-Shamir soundness with the 8-bit
 * grinding, illustration only); production deployments need rounds
 * &gt;= 206 for 128-bit soundness (TODO #500). QC-MDPC toy parameters: r=523, d=15, t=18 (measured DFR
 * &#8776;0.225%, TODO #195) — these are the values shipped by the C/Go/
 * Python suite, not BIKE production scale, and must not be "improved"
 * without breaking cross-language ciphertext compatibility.
 *
 * The OR-composition ring-signature variant (HPKS-Stern-Ring, TODO #78.I)
 * lives in {@link SternRing} (TODO #260), which reuses several of this
 * class's package-visible helpers rather than duplicating them.
 */
public final class Stern {
    private Stern() { }

    private static final int N = Herradura.N; // 256
    private static final BigInteger MASK = Herradura.MASK;

    public static final int SDFNR = N / 2;         // 128 parity rows
    public static final int SDFT = Math.max(2, N / 16); // 16
    public static final int SDFR = 32;              // demo Fiat-Shamir rounds
    /** ceil((128 - STERN_GRIND_BITS) / log2(3/2)): 128 bits with the grinding
     *  (TODO #500, v26.0.0; 219 before, with none). */
    public static final int STERN_GRIND_BITS = 8;
    public static final int STERN_F_PRODUCTION_ROUNDS = 206;

    // Grinding the Fiat-Shamir challenge (TODO #500; SPEC.md §11).  The
    // challenge seed S (the short form's n-bit chSt, the long form's 256-bit
    // state, the ring's D) is not used directly: the signer takes the smallest
    // 32-bit counter g whose work hash has its top STERN_GRIND_BITS bits zero,
    // and the challenges come from the seed hash of (S, g):
    //   work(S, g) = HFSCX-256-DS(0x35, 0x00 || S || g_be32)
    //   seed(S, g) = HFSCX-256-DS(0x35, 0x01 || S || g_be32)
    static final int STERN_GRIND_DS = 0x35;
    static final long STERN_GRIND_MAX = 1L << 32;

    private static byte[] grindHash(int which, byte[] s, long g) {
        byte[] buf = new byte[1 + s.length + 4];
        buf[0] = (byte) which;
        System.arraycopy(s, 0, buf, 1, s.length);
        buf[1 + s.length] = (byte) (g >>> 24); buf[2 + s.length] = (byte) (g >>> 16);
        buf[3 + s.length] = (byte) (g >>> 8);  buf[4 + s.length] = (byte) g;
        return Hfscx256.hashDs(STERN_GRIND_DS, buf);
    }

    /** True iff g is a 32-bit counter whose work hash over s has its top
     *  STERN_GRIND_BITS bits zero. */
    static boolean grindOk(byte[] s, long g) {
        if (g < 0 || g >= STERN_GRIND_MAX) return false;
        byte[] d = grindHash(0x00, s, g);
        int w = STERN_GRIND_BITS, i = 0;
        for (; w >= 8; i++, w -= 8) if (d[i] != 0) return false;
        return w == 0 || ((d[i] & 0xff) >>> (8 - w)) == 0;
    }

    /** The 256-bit challenge seed for (s, g). */
    static byte[] grindSeed(byte[] s, long g) { return grindHash(0x01, s, g); }

    /** The signer's search: the smallest counter g with grindOk(s, g). */
    static long grind(byte[] s) {
        long g = 0;
        while (!grindOk(s, g)) {
            if (++g >= STERN_GRIND_MAX) throw new IllegalStateException("Stern grinding: no counter below 2^32");
        }
        return g;
    }

    // BIKE-128, adopted verbatim (TODO #276).  These replace the toy set
    // r=523, d=15, t=18 that shipped through v6.7.3 and was worth ~2^21
    // classical operations.  Adopting the parameters means adopting the
    // DECODER: BIKE's threshold rule is affine in the SYNDROME WEIGHT where
    // the old one was affine in d, and each fails outright at the other's d.
    // SecurityProofs-5.md §11.8.9.
    public static final int QCMDPC_R = 12323;
    public static final int QCMDPC_D = 71;
    public static final int QCMDPC_T = 134;
    public static final int QCMDPC_NB_ITER = 5;

    // BIKE Level 1's threshold rule (BIKE spec §2.4.2), affine in the weight
    // of the private syndrome with a floor.  The TRUNCATION is part of the
    // rule: (int) here, (int) in C, int() in Go and int() in Python all
    // truncate toward zero on a positive operand, so all four floor it
    // identically.
    public static final double QCMDPC_TH_SLOPE = 0.0069722;
    public static final double QCMDPC_TH_OFFSET = 13.530;
    public static final int QCMDPC_TH_MIN = 36;

    // Gray band width.  BIKE's is 3; the toy set's decoder used 2.
    public static final int QCMDPC_TAU = 3;

    // -----------------------------------------------------------------
    // Shared helpers: weight-t sampling, domain-separated hash chain,
    // public-matrix PRF, syndrome, permutation PRNG
    // -----------------------------------------------------------------

    /** Uniform weight-t bit vector on n=256 positions via 4-byte rejection
     * sampling (eliminates modular bias), matching Python's
     * {@code _csprng_weight_t}. */
    static BigInteger csprngWeightT(int t, SecureRandom rng) { return csprngWeightT(N, t, rng); }

    /** The same on n positions (TODO #384). */
    static BigInteger csprngWeightT(int n, int t, SecureRandom rng) {
        LinkedHashSet<Integer> chosen = new LinkedHashSet<>();
        long threshold = (1L << 32) - ((1L << 32) % n);
        byte[] buf = new byte[4];
        while (chosen.size() < t) {
            rng.nextBytes(buf);
            long v = ((long) (buf[0] & 0xff) << 24) | ((buf[1] & 0xff) << 16)
                    | ((buf[2] & 0xff) << 8) | (buf[3] & 0xff);
            if (v < threshold) chosen.add((int) (v % n));
        }
        BigInteger result = BigInteger.ZERO;
        for (int p : chosen) result = result.setBit(p);
        return result;
    }

    /** Stern-F chain hash (TODO #348, v12.0.0):
     * HFSCX-256-DS(0x31, ds || item_0 || ... || item_{k-1}), domain-separated by
     * {@code ds} (0=challenge/default, 1=c0, 2=c1, 3=c2, 4=KEM-key).  Until v11.x
     * each item went through an NL-FSCX v1 chain as v1's B, where a zero item
     * made the round affine-nilpotent (SecurityProofs-10.md §11.75).  Matches
     * Python's {@code _stern_hash}. */
    static BigInteger sternHash(int ds, BigInteger... items) { return sternHashN(N, ds, items); }

    /** The chain hash at width n: each item as n bits, the digest's high n
     * bits out (Python's {@code _stern_hash(n, ...)}, TODO #384).  An item is
     * masked to n bits first, as Python's is. */
    static BigInteger sternHashN(int n, int ds, BigInteger... items) {
        // Stern's syndromes and error vectors are INTEGER objects by the
        // protocol's own definition — as they are in Go (*big.Int) and Python
        // (int) — so this layer keeps its BigInteger surface and crosses at the
        // named boundary for the bit-string work (TODO #314 pass 5).
        BigInteger mask = BigInteger.ONE.shiftLeft(n).subtract(BigInteger.ONE);
        byte[] buf = new byte[1 + items.length * (n / 8)];
        buf[0] = (byte) ds;
        for (int i = 0; i < items.length; i++)
            System.arraycopy(BitArray.fromBigInteger(items[i].and(mask), n).toBytes(), 0,
                             buf, 1 + i * (n / 8), n / 8);
        return new BigInteger(1, Hfscx256.hashDs(HerraduraNl.STERN_DS_HASH, buf)).shiftRight(256 - n);
    }

    /** Row `row` of the public parity-check matrix H, via NL-FSCX v1 PRF
     * finalized with HFSCX-256. Matches Python's {@code _stern_matrix_row}. */
    static BigInteger sternMatrixRow(BigInteger seedInt, int row) { return sternMatrixRow(seedInt, row, N); }

    /** The same at width n: the digest's high n bits (TODO #384). */
    static BigInteger sternMatrixRow(BigInteger seedInt, int row, int n) {
        BitArray seed = BitArray.fromBigInteger(seedInt, n);
        BitArray a0 = seed.xorUint(row).rotLeft(n / 8);
        BitArray raw = Hfscx256.nlFscxRevolveV1(a0, seed, n / 4);
        return new BigInteger(1, Hfscx256.hash(raw.toBytes())).shiftRight(256 - n);
    }

    static BigInteger[] sternBuildH(BigInteger seedInt, int nRows) { return sternBuildH(seedInt, nRows, N); }

    static BigInteger[] sternBuildH(BigInteger seedInt, int nRows, int n) {
        BigInteger[] rows = new BigInteger[nRows];
        for (int i = 0; i < nRows; i++) rows[i] = sternMatrixRow(seedInt, i, n);
        return rows;
    }

    /** Stern-F's parity rows and error weight at width n (TODO #384). */
    public static int rowsFor(int n) { return n / 2; }
    public static int tFor(int n) { return Math.max(2, n / 16); }
    static BigInteger maskFor(int n) { return BigInteger.ONE.shiftLeft(n).subtract(BigInteger.ONE); }

    /** Syndrome s = H . e^T mod 2, from a precomputed matrix. */
    static BigInteger sternSyndromeH(BigInteger[] hRows, BigInteger eInt) {
        BigInteger s = BigInteger.ZERO;
        for (int i = 0; i < hRows.length; i++) {
            if ((hRows[i].and(eInt).bitCount() & 1) != 0) s = s.setBit(i);
        }
        return s;
    }

    /** Convenience wrapper: builds H fresh each call. */
    public static BigInteger sternSyndrome(BigInteger seedInt, BigInteger eInt) {
        return sternSyndromeH(sternBuildH(seedInt, SDFNR), eInt);
    }

    public static BigInteger sternSyndrome(BigInteger seedInt, BigInteger eInt, int n) {
        return sternSyndromeH(sternBuildH(seedInt, rowsFor(n), n), eInt);
    }

    /** Fisher-Yates shuffle of [0..N-1] driven by an NL-FSCX v1 PRNG: one
     * 32-bit big-endian draw per swap position (Lemire multiply-shift),
     * matching Python's {@code _stern_gen_perm}. */
    static int[] sternGenPerm(BigInteger piSeed) { return sternGenPerm(piSeed, N); }

    static int[] sternGenPerm(BigInteger piSeed, int n) {
        BitArray key = BitArray.fromBigInteger(piSeed, n).rotLeft(n / 8);
        int[] perm = new int[n];
        for (int i = 0; i < n; i++) perm[i] = i;
        BitArray st = BitArray.fromBigInteger(piSeed, n);
        int nb = n / 8;
        byte[] buf = new byte[nb];
        int cursor = nb; // force state advance on first draw
        for (int i = n - 1; i > 0; i--) {
            int range = i + 1;
            if (cursor + 4 > nb) {
                st = Hfscx256.nlFscxV1(st, key);
                buf = st.toBytes();
                cursor = 0;
            }
            long v = ((long) (buf[cursor] & 0xff) << 24) | ((buf[cursor + 1] & 0xff) << 16)
                    | ((buf[cursor + 2] & 0xff) << 8) | (buf[cursor + 3] & 0xff);
            cursor += 4;
            int k = (int) ((v * range) >> 32);
            int tmp = perm[i];
            perm[i] = perm[k];
            perm[k] = tmp;
        }
        return perm;
    }

    /** result[perm[i]] = v[i]. */
    static BigInteger sternApplyPerm(int[] perm, BigInteger vInt) {
        BigInteger result = BigInteger.ZERO;
        for (int i = 0; i < perm.length; i++) {      // the permutation's own width
            if (vInt.testBit(i)) result = result.setBit(perm[i]);
        }
        return result;
    }

    // -----------------------------------------------------------------
    // stern_f_keygen
    // -----------------------------------------------------------------

    public static final class SternKeypair {
        public final BigInteger seed;     // public matrix seed
        public final BigInteger e;        // private weight-t error vector
        public final BigInteger syndrome; // public: H . e^T
        SternKeypair(BigInteger seed, BigInteger e, BigInteger syndrome) {
            this.seed = seed; this.e = e; this.syndrome = syndrome;
        }
    }

    public static SternKeypair sternFKeygen(SecureRandom rng) { return sternFKeygen(N, rng); }

    public static SternKeypair sternFKeygen(int n, SecureRandom rng) {
        BigInteger seed = new BigInteger(n, rng);
        BigInteger e = csprngWeightT(n, tFor(n), rng);
        BigInteger[] hRows = sternBuildH(seed, rowsFor(n), n);
        return new SternKeypair(seed, e, sternSyndromeH(hRows, e));
    }

    // -----------------------------------------------------------------
    // hpks_stern_f_sign / hpks_stern_f_verify — Stern's 3-move Sigma
    // protocol, Fiat-Shamir compiled, soundness (2/3)^rounds
    // -----------------------------------------------------------------

    public static final class SternSignature {
        public final BigInteger[] c0, c1, c2;
        public final int[] challenges;
        public final BigInteger[] resp0, resp1;
        public final long grind;   // the grinding counter (TODO #500)
        SternSignature(BigInteger[] c0, BigInteger[] c1, BigInteger[] c2,
                        int[] challenges, BigInteger[] resp0, BigInteger[] resp1, long grind) {
            this.c0 = c0; this.c1 = c1; this.c2 = c2;
            this.challenges = challenges; this.resp0 = resp0; this.resp1 = resp1;
            this.grind = grind;
        }
        public int rounds() { return challenges.length; }
    }

    public static SternSignature hpksSternFSign(BigInteger msg, BigInteger eInt, BigInteger seed, int rounds, SecureRandom rng) {
        return hpksSternFSign(msg, eInt, seed, rounds, N, rng);
    }

    /** Signs at width n (TODO #384). */
    public static SternSignature hpksSternFSign(BigInteger msg, BigInteger eInt, BigInteger seed, int rounds, int n, SecureRandom rng) {
        if (rounds < STERN_F_PRODUCTION_ROUNDS) {
            double bits = rounds * (Math.log(1.5) / Math.log(2)) + STERN_GRIND_BITS;   // TODO #500
            System.err.println(String.format(
                "warning: HPKS-Stern-F: rounds=%d gives ~%.1f-bit soundness; "
                + "production deployments require rounds >= %d for 128-bit soundness.",
                rounds, bits, STERN_F_PRODUCTION_ROUNDS));
        }
        BigInteger[] hRows = sternBuildH(seed, rowsFor(n), n);
        BigInteger mask = maskFor(n);

        BigInteger[] c0 = new BigInteger[rounds];
        BigInteger[] c1 = new BigInteger[rounds];
        BigInteger[] c2 = new BigInteger[rounds];
        BigInteger[] rArr = new BigInteger[rounds];
        BigInteger[] yArr = new BigInteger[rounds];
        BigInteger[] piArr = new BigInteger[rounds];
        BigInteger[] srArr = new BigInteger[rounds];
        BigInteger[] syArr = new BigInteger[rounds];

        for (int i = 0; i < rounds; i++) {
            // UNIFORM r since v8.0.0 (TODO #298).  It was csprngWeightT, so
            // both of the verifier's weight checks fell on the prover's own
            // blinding value and wt(e) was never bound -- see the b = 0 case
            // in hpksSternFVerify.
            BigInteger r = new BigInteger(n, rng);
            BigInteger y = eInt.xor(r).and(mask);
            BigInteger piSeed = new BigInteger(n, rng);
            int[] perm = sternGenPerm(piSeed, n);
            BigInteger hr = sternSyndromeH(hRows, r);
            BigInteger sr = sternApplyPerm(perm, r);
            BigInteger sy = sternApplyPerm(perm, y);
            c0[i] = sternHashN(n, 1, piSeed, hr);
            c1[i] = sternHashN(n, 2, sr);
            c2[i] = sternHashN(n, 3, sy);
            rArr[i] = r; yArr[i] = y; piArr[i] = piSeed; srArr[i] = sr; syArr[i] = sy;
        }

        long[] grind = { -1 };
        int[] challenges = deriveChallenges(msg, c0, c1, c2, rounds, n, grind);

        BigInteger[] resp0 = new BigInteger[rounds];
        BigInteger[] resp1 = new BigInteger[rounds];
        for (int i = 0; i < rounds; i++) {
            switch (challenges[i]) {
                case 0: resp0[i] = srArr[i]; resp1[i] = syArr[i]; break;
                case 1: resp0[i] = piArr[i]; resp1[i] = rArr[i]; break;
                default: resp0[i] = piArr[i]; resp1[i] = yArr[i]; break;
            }
        }
        return new SternSignature(c0, c1, c2, challenges, resp0, resp1, grind[0]);
    }

    public static SternSignature hpksSternFSign(BigInteger msg, BigInteger eInt, BigInteger seed, SecureRandom rng) {
        return hpksSternFSign(msg, eInt, seed, SDFR, rng);
    }

    /** Fiat-Shamir challenge hash chain: one seed hash over (msg, all
     * commits), then one NL-FSCX v1 step per round advances the state and
     * yields that round's trit — matches Python's chained
     * {@code ch_st = nl_fscx_v1(ch_st, BitArray(n, i))}. */
    /** grind[0] < 0: search and store the counter (the signer); otherwise
     *  check its work first and return null if it fails (the verifier). */
    private static int[] deriveChallenges(BigInteger msg, BigInteger[] c0, BigInteger[] c1, BigInteger[] c2, int rounds, int n,
                                          long[] grind) {
        BigInteger[] flat = new BigInteger[1 + 3 * rounds];
        flat[0] = msg;
        for (int i = 0; i < rounds; i++) {
            flat[1 + 3 * i] = c0[i];
            flat[2 + 3 * i] = c1[i];
            flat[3 + 3 * i] = c2[i];
        }
        BitArray chSt = BitArray.fromBigInteger(sternHashN(n, 0, flat), n);
        byte[] s = chSt.toBytes();                                  // TODO #500
        if (grind[0] < 0) grind[0] = grind(s);
        else if (!grindOk(s, grind[0])) return null;
        chSt = BitArray.fromBytes(java.util.Arrays.copyOf(grindSeed(s, grind[0]), n / 8), n);
        int[] challenges = new int[rounds];
        BigInteger word32 = BigInteger.valueOf(0xFFFFFFFFL);
        for (int i = 0; i < rounds; i++) {
            chSt = Hfscx256.nlFscxV1(chSt, BitArray.fromUint(i, n));
            challenges[i] = chSt.toBigInteger().and(word32).mod(BigInteger.valueOf(3)).intValueExact();
        }
        return challenges;
    }

    public static boolean hpksSternFVerify(BigInteger msg, SternSignature sig, BigInteger seed, BigInteger syndrome) {
        return hpksSternFVerify(msg, sig, seed, syndrome, N);
    }

    /** Verifies at width n (TODO #384). */
    public static boolean hpksSternFVerify(BigInteger msg, SternSignature sig, BigInteger seed, BigInteger syndrome, int n) {
        int rounds = sig.rounds();
        int t = tFor(n);
        int[] expected = deriveChallenges(msg, sig.c0, sig.c1, sig.c2, rounds, n, new long[] { sig.grind });
        if (expected == null) return false;                          // the work first (TODO #500)
        for (int i = 0; i < rounds; i++) {
            if (expected[i] != sig.challenges[i]) return false;
        }

        BigInteger[] hRows = sternBuildH(seed, rowsFor(n), n);
        for (int i = 0; i < rounds; i++) {
            int b = sig.challenges[i];
            if (b == 0) {
                BigInteger sr = sig.resp0[i], sy = sig.resp1[i];
                if (!sternHashN(n, 2, sr).equals(sig.c1[i])) return false;
                if (!sternHashN(n, 3, sy).equals(sig.c2[i])) return false;
                // wt(sigma(r) ^ sigma(y)) = wt(sigma(e)) = wt(e).  THIS is the
                // check that binds the witness to weight t; until v8.0.0 it
                // read sr.bitCount(), which binds only the blinding value, and
                // a Gaussian-elimination preimage of the PUBLIC syndrome then
                // signed anything (TODO #298).
                if (sr.xor(sy).bitCount() != t) return false;
            } else if (b == 1) {
                BigInteger piSeed = sig.resp0[i], r = sig.resp1[i];
                int[] perm = sternGenPerm(piSeed, n);
                BigInteger hr = sternSyndromeH(hRows, r);
                if (!sternHashN(n, 1, piSeed, hr).equals(sig.c0[i])) return false;
                BigInteger sr = sternApplyPerm(perm, r);
                if (!sternHashN(n, 2, sr).equals(sig.c1[i])) return false;
            } else {
                BigInteger piSeed = sig.resp0[i], y = sig.resp1[i];
                int[] perm = sternGenPerm(piSeed, n);
                BigInteger hy = sternSyndromeH(hRows, y);
                if (!sternHashN(n, 1, piSeed, hy.xor(syndrome)).equals(sig.c0[i])) return false;
                BigInteger sy = sternApplyPerm(perm, y);
                if (!sternHashN(n, 3, sy).equals(sig.c2[i])) return false;
            }
        }
        return true;
    }

    // -----------------------------------------------------------------
    // hpke_stern_f_encap / _decap — demo Niederreiter KEM sharing the
    // same (seed, e, syndrome) keypair shape as HPKS-Stern-F
    // -----------------------------------------------------------------

    public static final class SternEncapResult {
        public final BigInteger k;   // n-bit session key
        public final BigInteger ct;  // n_rows-bit syndrome H . e'^T
        public final BigInteger eP;  // the fresh weight-t error (transmitted in the demo ciphertext)
        SternEncapResult(BigInteger k, BigInteger ct, BigInteger eP) { this.k = k; this.ct = ct; this.eP = eP; }
    }

    public static SternEncapResult hpkeSternFEncapWithE(BigInteger seed, SecureRandom rng) {
        return hpkeSternFEncapWithE(seed, N, rng);
    }

    public static SternEncapResult hpkeSternFEncapWithE(BigInteger seed, int n, SecureRandom rng) {
        BigInteger eP = csprngWeightT(n, tFor(n), rng);
        BigInteger[] hRows = sternBuildH(seed, rowsFor(n), n);
        BigInteger ct = sternSyndromeH(hRows, eP);
        BigInteger k = sternHashN(n, 4, seed, eP);
        return new SternEncapResult(k, ct, eP);
    }

    /** Demo decap: the CLI's {@code hpke-stern} transmits e' in the clear
     * (the acknowledged demo weakness), so decap never needs to
     * brute-force enumerate weight-t candidates. */
    public static BigInteger hpkeSternFDecap(BigInteger eP, BigInteger seed) {
        return hpkeSternFDecap(eP, seed, N);
    }

    public static BigInteger hpkeSternFDecap(BigInteger eP, BigInteger seed, int n) {
        return sternHashN(n, 4, seed, eP);
    }

    // -----------------------------------------------------------------
    // QC-MDPC Niederreiter KEM + BGF decoder (real, production-shaped
    // trapdoor at toy parameters; TODO #183/#195)
    // -----------------------------------------------------------------

    /** dense . sum(x^j for j in sup) mod (x^r - 1). */
    static BigInteger qcpMulSparse(BigInteger dense, int[] sup, int r) {
        BigInteger full = BigInteger.ONE.shiftLeft(r).subtract(BigInteger.ONE);
        BigInteger acc = BigInteger.ZERO;
        for (int j : sup) {
            BigInteger rotated = dense.shiftLeft(j).or(dense.shiftRight(r - j)).and(full);
            acc = acc.xor(rotated);
        }
        return acc;
    }

    /** a . b mod (x^r - 1), bit-by-bit shift-add over set bits of the LIGHTER
     * operand.
     *
     * SINCE TODO #334 THIS FUNCTION CHOOSES WHICH OPERAND TO WALK, RATHER THAN
     * THE CALL SITE.  Cyclic convolution over GF(2) commutes, so the two orders
     * agree bit for bit and cost one shift-or-and-xor of an r-bit BigInteger
     * per set bit of whichever one is walked.  TODO #332 found qcmdpcEncap
     * calling it as qcpMul(e1, hPub, r) -- the SPARSE operand in the a slot --
     * walking hPub's ~r/2 set bits instead of e1's ~t/2, in all four ports.
     *
     * IT FIXED THE CALL SITE AND LEFT THE TRAP, and wrote a false reason past
     * it: this comment said the remaining callers compute h1 . h0^-1 "with two
     * dense operands, where there is nothing to choose".  h1 IS THE PRIVATE KEY
     * HALF, of weight exactly QCMDPC_D = 71, so keygen and qcmdpcPubFromPriv
     * were transposed too, by a further ~87x.  Asking the caller is what has
     * now been got wrong twice; two bitCount calls are nothing against the work
     * the choice saves.  It is also the better leak: the iteration count
     * becomes min(wt(a), wt(b)), the PUBLIC constant QCMDPC_D at every call
     * site here rather than the ~r/2 weight of a secret-derived inverse. */
    static BigInteger qcpMul(BigInteger a, BigInteger b, int r) {
        BigInteger full = BigInteger.ONE.shiftLeft(r).subtract(BigInteger.ONE);
        BigInteger walk = b, shift = a;
        if (a.bitCount() < b.bitCount()) { walk = a; shift = b; }
        BigInteger acc = BigInteger.ZERO;
        BigInteger bb = walk;
        while (bb.signum() != 0) {
            int j = bb.getLowestSetBit();
            bb = bb.clearBit(j);
            acc = acc.xor(shift.shiftLeft(j).or(shift.shiftRight(r - j)).and(full));
        }
        return acc;
    }

    /** h^-1 mod (x^r - 1) via extended Euclid in GF(2)[x]. Throws
     * ArithmeticException if h is not invertible. */
    static BigInteger qcpInv(BigInteger h, int r) {
        BigInteger mod = BigInteger.ONE.shiftLeft(r).or(BigInteger.ONE);
        BigInteger a = mod, b = h;
        BigInteger u0 = BigInteger.ZERO, u1 = BigInteger.ONE;
        while (b.signum() != 0) {
            int da = a.bitLength() - 1, db = b.bitLength() - 1;
            if (da < db) {
                BigInteger ta = a; a = b; b = ta;
                BigInteger tu = u0; u0 = u1; u1 = tu;
                int td = da; da = db; db = td;
            }
            int sh = da - db;
            a = a.xor(b.shiftLeft(sh));
            u0 = u0.xor(u1.shiftLeft(sh));
        }
        if (!a.equals(BigInteger.ONE)) {
            throw new ArithmeticException("h not invertible mod x^r - 1");
        }
        for (int i = r; i < u0.bitLength(); i++) {
            if (u0.testBit(i)) {
                u0 = u0.xor(BigInteger.ONE.shiftLeft(i)).xor(BigInteger.ONE.shiftLeft(i - r));
            }
        }
        return u0;
    }

    /** NL-FSCX-v1-based XOF over 256-bit counter-mode blocks, consumed
     * big-endian.  The draw width is sized from the modulus (TODO #277). */
    static final class QcMdpcPrf {
        /** Widest uniform draw the sampler serves.  Raising it needs the index
         * types of every consumer widened with it. */
        static final int MAX_IDX_BYTES = 4;

        private final BigInteger seed;
        /** H's input (TODO #447): when non-null, block_i =
         * HFSCX-256-DS(0x13, hm || i_be32) instead of the NL-FSCX block, and
         * the word, uniform-index and sparse-support draws are unchanged. */
        private final byte[] hm;
        private long ctr = 0;
        private byte[] buf = new byte[0];
        private int pos = 0;

        QcMdpcPrf(BigInteger seedInt) { this.seed = seedInt.and(MASK); this.hm = null; }

        /** The H stream for a 32-byte m (TODO #447). */
        QcMdpcPrf(byte[] m) { this.seed = BigInteger.ZERO; this.hm = m.clone(); }

        private static byte[] refill(BigInteger seedInt, long ctr) {
            BitArray x = BitArray.fromBigInteger(seedInt, N).xorUint(ctr);
            // The sign-byte/right-align dance this used to need is gone:
            // BitArray.toBytes() is a copy of the stored octets (BITARRAY.md §1.1).
            return Hfscx256.nlFscxRevolveV1(x.rotLeft(N / 8), x, N / 4).toBytes();
        }

        /** The next nbytes of keystream, big-endian.  A block that cannot serve
         * a whole word is discarded rather than straddled, so a draw never
         * depends on two blocks.  At the two-byte width every block divides
         * evenly and nothing is discarded at all. */
        long word(int nbytes) {
            if (pos + nbytes > buf.length) {
                if (hm != null) {
                    byte[] in = java.util.Arrays.copyOf(hm, hm.length + 4);
                    in[hm.length]     = (byte) (ctr >>> 24);
                    in[hm.length + 1] = (byte) (ctr >>> 16);
                    in[hm.length + 2] = (byte) (ctr >>> 8);
                    in[hm.length + 3] = (byte) ctr;
                    buf = Hfscx256.hashDs(QCMDPC_DS_H, in);
                } else {
                    buf = refill(seed, ctr);
                }
                ctr++;
                pos = 0;
            }
            long w = 0;
            for (int k = 0; k < nbytes; k++) w = (w << 8) | (buf[pos++] & 0xFFL);
            return w;
        }

        /** Bytes one uniform draw below m needs: the smallest w with
         * 256^w &gt;= m.  Sizing the draw from the modulus rather than fixing it
         * at two bytes is what lifts the sampler's ceiling (TODO #277).  It
         * costs nothing where it matters: w is 2 for every modulus below 65537,
         * so the old r = 523 / 2r = 1046, the deployed r = 12323 / 2r = 24646
         * and BIKE-192's moduli all consume the keystream exactly as the
         * 16-bit-only sampler did, and every pinned QC-MDPC artifact still
         * holds. */
        static int idxBytes(int m) {
            int w = 1;
            while (w < MAX_IDX_BYTES && ((m - 1L) >>> (8 * w)) != 0) w++;
            return w;
        }

        /** A uniform index in [0, m), by rejection sampling.  Throws on a
         * modulus it cannot serve instead of looping: above the draw width the
         * acceptance limit is zero and every draw is rejected, so the unguarded
         * form is an infinite loop with no diagnostic, not an error (#277). */
        int uniformIdx(int m) {
            if (m < 1)
                throw new IllegalArgumentException(
                    "qcprf uniformIdx: modulus must be >= 1, got " + m);
            int nb = idxBytes(m);
            long span = 1L << (8 * nb);
            if ((long) m > span)
                throw new IllegalArgumentException(
                    "qcprf uniformIdx: modulus " + m + " exceeds the sampler's "
                    + (8 * MAX_IDX_BYTES) + "-bit draw width");
            long lim = (span / m) * m;
            while (true) {
                long w = word(nb);
                if (w < lim) return (int) (w % m);
            }
        }

        int[] sparseSupport(int r, int d) {
            LinkedHashSet<Integer> s = new LinkedHashSet<>();
            while (s.size() < d) s.add(uniformIdx(r));
            int[] out = new int[d];
            int idx = 0;
            for (int v : s) out[idx++] = v;
            return out;
        }
    }

    private static BigInteger supToPoly(int[] sup) {
        BigInteger v = BigInteger.ZERO;
        for (int j : sup) v = v.setBit(j);
        return v;
    }

    public static final class QcMdpcKeypair {
        public final int[] sup0, sup1; // private support sets (weight d each)
        public final BigInteger h0, h1; // private sparse polynomials
        public final BigInteger hPub;   // public key: h1 . h0^-1 mod (x^r-1)
        QcMdpcKeypair(int[] sup0, int[] sup1, BigInteger h0, BigInteger h1, BigInteger hPub) {
            this.sup0 = sup0; this.sup1 = sup1; this.h0 = h0; this.h1 = h1; this.hPub = hPub;
        }
    }

    // FO transform with implicit rejection + weak-key screen (TODO #235).
    // Domain-separation tags in Hfscx256.hashDs's namespace (0x01/0x02/0x03
    // are already allocated).
    static final int QCMDPC_DS_ZSEED  = 0x12; // z, derived from the private polynomials
    // BIKE's FO transform (TODO #447), with the hashes TODO #450 fixed
    // (SecurityProofs-5.md §11.8.12).  0x10 and 0x11, the pre-#447
    // session-key tags, are retired; qcmdpc_fo_hash.py fails any other use
    // of 0x13-0x15.
    static final int QCMDPC_DS_H      = 0x13; // H: m -> e, the sampler's keystream
    static final int QCMDPC_DS_L      = 0x14; // L: e -> the 32-byte mask on m
    static final int QCMDPC_DS_K      = 0x15; // K: (m or z, c0, c1) -> session key
    /** Width of m, c1 and z. */
    public static final int QCMDPC_MBYTES = 32;

    /** Weak-key screen bound.  5 was read off a MEASURED DFR cliff at the old
     * r=523, d=15 (TODO #218 §4).  TODO #276 believed that measurement could
     * not be repeated at these parameters — locating a cliff needs a
     * measurable DFR and removing one is what the parameter change is for —
     * and stated a surrogate in advance instead: keep the screen a tail cut
     * costing under one keygen retry in 200, which gives 6 at d=71.  A
     * retry-budget choice, not a cliff.
     *
     * TODO #285 measured the cliff anyway and the bound holds with room to
     * spare.  What is unmeasurable here is a DFR DIFFERENCE among ORDINARY
     * keys; a weak key fails near 100% of the time, so no such resolution is
     * needed.  The cliff has moved from 6-&gt;7 to 31-&gt;32, leaving
     * this bound conservative by about 5x, and the tail it cuts decodes
     * indistinguishably from an accepted key at this width
     * (SecurityProofs-5.md §11.8.7, "Re-pointed at the deployed
     * parameters"). */
    static final int QCMDPC_MAX_MULT = 6;

    /** Largest multiplicity in the multiset of cyclic distances within sup. */
    static int qcmdpcMaxMultiplicity(int[] sup, int r) {
        int[] cnt = new int[r / 2 + 1];
        int best = 0;
        for (int i = 0; i < sup.length; i++) {
            for (int j = i + 1; j < sup.length; j++) {
                int dd = Math.abs(sup[j] - sup[i]);
                if (dd > r - dd) dd = r - dd;
                if (++cnt[dd] > best) best = cnt[dd];
            }
        }
        return best;
    }

    /** Weak-key screen (TODO #235 Part 1).  Public so an imported key can be
     * screened too — qcmdpcKeygen is not the only way a private key arrives. */
    public static boolean qcmdpcKeyIsStrong(int[] sup0, int[] sup1) {
        return qcmdpcMaxMultiplicity(sup0, QCMDPC_R) <= QCMDPC_MAX_MULT
            && qcmdpcMaxMultiplicity(sup1, QCMDPC_R) <= QCMDPC_MAX_MULT;
    }

    /** (e0, e1, e1's support) = H(m) (TODO #447): the shipped weight-t
     * sampler over 2r positions, fed by HFSCX-256-DS(0x13, m || i_be32). */
    static Object[] qcmdpcFoH(byte[] m) {
        int r = QCMDPC_R;
        int[] supE = new QcMdpcPrf(m).sparseSupport(2 * r, QCMDPC_T);
        BigInteger e0 = BigInteger.ZERO, e1 = BigInteger.ZERO;
        int[] supE1 = new int[supE.length];
        int nE1 = 0;
        for (int j : supE) {
            if (j < r) e0 = e0.setBit(j);
            else { e1 = e1.setBit(j - r); supE1[nE1++] = j - r; }
        }
        return new Object[] { e0, e1, java.util.Arrays.copyOf(supE1, nE1) };
    }

    /** L(e0, e1) = HFSCX-256-DS(0x14, e0 || e1), r-bit little-endian each. */
    static byte[] qcmdpcFoL(BigInteger e0, BigInteger e1) {
        int rb = (QCMDPC_R + 7) / 8;
        byte[] buf = new byte[2 * rb];
        System.arraycopy(toFixedBytesLE(e0, rb), 0, buf, 0,  rb);
        System.arraycopy(toFixedBytesLE(e1, rb), 0, buf, rb, rb);
        return Hfscx256.hashDs(QCMDPC_DS_L, buf);
    }

    /** K(x, c0, c1) = HFSCX-256-DS(0x15, x || c0 || c1), x = m or z.  Domain-
     * separated because HFSCX-256 is Merkle-Damgard and FO re-encryption
     * hashes attacker-influenced data; the whole ciphertext is bound in so a
     * key is only ever valid for the ciphertext it came from. */
    static BigInteger qcmdpcFoK(byte[] x, BigInteger c0, byte[] c1) {
        int rb = (QCMDPC_R + 7) / 8;
        byte[] buf = new byte[QCMDPC_MBYTES + rb + QCMDPC_MBYTES];
        System.arraycopy(x, 0, buf, 0, QCMDPC_MBYTES);
        System.arraycopy(toFixedBytesLE(c0, rb), 0, buf, QCMDPC_MBYTES, rb);
        System.arraycopy(c1, 0, buf, QCMDPC_MBYTES + rb, QCMDPC_MBYTES);
        return new BigInteger(1, Hfscx256.hashDs(QCMDPC_DS_K, buf));
    }

    private static byte[] xor32(byte[] a, byte[] b) {
        byte[] out = new byte[QCMDPC_MBYTES];
        for (int i = 0; i < QCMDPC_MBYTES; i++) out[i] = (byte) (a[i] ^ b[i]);
        return out;
    }

    /** z = HFSCX-256-DS(0x12, h0 || h1), the implicit-rejection secret.
     * Derived rather than stored, so the private-key PEM is unchanged and an
     * imported key gets the same z as the key that generated it.  Taken from
     * the polynomials, which are canonical — support order is a sampling
     * artefact and does not survive a PEM round-trip. */
    private static byte[] qcmdpcZSeed(int[] sup0, int[] sup1) {
        int rb = (QCMDPC_R + 7) / 8;
        byte[] buf = new byte[2 * rb];
        System.arraycopy(toFixedBytesLE(supToPoly(sup0), rb), 0, buf, 0,  rb);
        System.arraycopy(toFixedBytesLE(supToPoly(sup1), rb), 0, buf, rb, rb);
        return Hfscx256.hashDs(QCMDPC_DS_ZSEED, buf);
    }

    static QcMdpcKeypair qcmdpcKeygen(BigInteger seedInt) {
        QcMdpcPrf prf = new QcMdpcPrf(seedInt);
        int r = QCMDPC_R, d = QCMDPC_D;
        while (true) {
            int[] sup0 = prf.sparseSupport(r, d);
            int[] sup1 = prf.sparseSupport(r, d);
            // Weak-key screen — before the inversion, the expensive half of a draw.
            if (!qcmdpcKeyIsStrong(sup0, sup1)) continue;
            BigInteger h0 = supToPoly(sup0);
            BigInteger h1 = supToPoly(sup1);
            BigInteger h0Inv;
            try {
                h0Inv = qcpInv(h0, r);
            } catch (ArithmeticException e) {
                continue; // h0 not invertible — draw the next candidate from the same PRF stream
            }
            BigInteger hPub = qcpMul(h1, h0Inv, r);
            return new QcMdpcKeypair(sup0, sup1, h0, h1, hPub);
        }
    }

    public static QcMdpcKeypair qcmdpcKeygen(SecureRandom rng) {
        return qcmdpcKeygen(new BigInteger(N, rng).and(MASK));
    }

    /** Recomputes h_pub from a decoded private key (used by {@code pkey
     * --pubout}). */
    public static BigInteger qcmdpcPubFromPriv(BigInteger h0, BigInteger h1) {
        return qcpMul(h1, qcpInv(h0, QCMDPC_R), QCMDPC_R);
    }

    public static final class QcMdpcEncapResult {
        public final BigInteger syn;
        /** BIKE's 32-byte mask on m (TODO #447). */
        public final byte[] c1;
        public final BigInteger k;
        QcMdpcEncapResult(BigInteger syn, byte[] c1, BigInteger k) {
            this.syn = syn; this.c1 = c1; this.k = k;
        }
    }

    /** Encapsulate with BIKE's transform (TODO #447):
     * m = the PRF's first 32 bytes; (e0, e1) = H(m);
     * c0 = e0 + e1·h_pub;  c1 = m XOR L(e0, e1);  K = K(m, c0, c1).
     * The sender chooses m, not e, which is what lets decapsulation check
     * H(m') = e' (TODO #445's finding). */
    static QcMdpcEncapResult qcmdpcEncap(BigInteger hPub, BigInteger seedInt) {
        QcMdpcPrf prf = new QcMdpcPrf(seedInt);
        byte[] m = new byte[QCMDPC_MBYTES];
        for (int k = 0; k < QCMDPC_MBYTES; k += 4) {
            long w = prf.word(4);
            m[k] = (byte) (w >>> 24); m[k + 1] = (byte) (w >>> 16);
            m[k + 2] = (byte) (w >>> 8); m[k + 3] = (byte) w;
        }
        Object[] h = qcmdpcFoH(m);
        BigInteger e0 = (BigInteger) h[0], e1 = (BigInteger) h[1];
        // hPub . e1 through the SPARSE helper: qcpMul loops over its second
        // argument, so qcpMul(e1, hPub, r) walked the dense operand where the
        // support has ~t/2 = 67 entries.  Bit-identical, convolution commuting
        // (TODO #332).
        BigInteger syn = e0.xor(qcpMulSparse(hPub, (int[]) h[2], QCMDPC_R));
        byte[] c1 = xor32(m, qcmdpcFoL(e0, e1));
        return new QcMdpcEncapResult(syn, c1, qcmdpcFoK(m, syn, c1));
    }

    public static QcMdpcEncapResult qcmdpcEncap(BigInteger hPub, SecureRandom rng) {
        return qcmdpcEncap(hPub, new BigInteger(N, rng).and(MASK));
    }

    // -----------------------------------------------------------------
    // Bit-sliced unsatisfied-parity counters (TODO #330)
    //
    // TODO #276 rewrote the BGF decoder's UPC pass bit-sliced in PYTHON and its
    // own checklist said "first".  There was never a second: C, Go and Java
    // carried the per-position O(r*d) loop in the deployed BIKE-128 KEM -- here
    // a BigInteger.testBit((j+k)%r) inside QCMDPC_D * QCMDPC_R = 874 933
    // iterations per plane per decoder iteration, roughly 8.7 million testBit
    // calls per decapsulation.  This is that rewrite, ported from the Python
    // rather than redesigned (#294's and #296's precedent: adopt the port that
    // is correct).
    //
    // Plane i holds bit i of EVERY position's counter, so one carry-save add
    // per support element replaces r separate increments.
    // -----------------------------------------------------------------

    /** Plane count, sized from d rather than fixed: TODO #276's Python used four
     * planes, which saturate at 15 -- exactly the RETIRED d -- and are silently
     * wrong at 71.  A saturating counter produces a smaller UPC, i.e. fewer
     * flips and a higher DFR, with nothing to observe. */
    private static int qcmdpcPlanes(int d) {
        return Math.max(4, 32 - Integer.numberOfLeadingZeros(d));
    }

    /** upc[j] = sum over k in sup of s[(j+k) % r], for every j at once, as nb
     * bitplanes.  Bit j of ((s >>> k) | (s << (r-k))) is bit (j+k)%r of s,
     * which is the whole trick: the r reads of one support element become one
     * rotation. */
    private static BigInteger[] qcmdpcCounters(BigInteger s, int[] sup, int r,
                                               BigInteger full, int nb) {
        BigInteger[] c = new BigInteger[nb];
        for (int i = 0; i < nb; i++) c[i] = BigInteger.ZERO;
        for (int k : sup) {
            BigInteger v = (k == 0) ? s
                    : s.shiftRight(k).or(s.shiftLeft(r - k)).and(full);
            for (int i = 0; i < nb; i++) {
                BigInteger cy = c[i].and(v);
                c[i] = c[i].xor(v);
                v = cy;
                if (v.signum() == 0) break;
            }
        }
        return c;
    }

    /** Mask whose bit j is set iff the counter at position j is &gt;= th,
     * compared MSB first across the planes.
     *
     * <p>Total rather than merely correct over the reachable range: at BIKE-128
     * the threshold rule tops out at 99, but a th outside [1, 2^nb) would
     * otherwise be read modulo 2^nb.  The same two guards are in all four ports
     * so the representation cannot diverge on an unreachable input. */
    private static BigInteger qcmdpcMaskGe(BigInteger[] c, BigInteger full,
                                           int th, int nb) {
        if (th <= 0) return full;
        if (th >= (1 << nb)) return BigInteger.ZERO;
        BigInteger gt = BigInteger.ZERO, eq = full;
        for (int i = nb - 1; i >= 0; i--) {
            if (((th >> i) & 1) == 1) {
                eq = eq.and(c[i]);
            } else {
                gt = gt.or(eq.and(c[i]));
                eq = eq.andNot(c[i]);
            }
        }
        return gt.or(eq);
    }

    /** BGF (Black-Gray-Flip) decoder (Drucker-Gueron-Kostic 2019), with BIKE
     * Level 1's syndrome-adaptive threshold rule (TODO #276).  Returns
     * {e0, e1} or null on decoding failure. */
    static BigInteger[] qcmdpcBgfDecode(BigInteger synPub, int[] sup0, int[] sup1) {
        int r = QCMDPC_R, d = QCMDPC_D, nbIter = QCMDPC_NB_ITER;
        BigInteger full = BigInteger.ONE.shiftLeft(r).subtract(BigInteger.ONE);
        int nb = qcmdpcPlanes(d);
        BigInteger s = qcpMulSparse(synPub, sup0, r);
        BigInteger e0 = BigInteger.ZERO, e1 = BigInteger.ZERO;
        int thFloor = (d + 1) / 2 + 1;   // = 37; BIKE's masked-pass floor

        // FIXED ITERATION COUNT (TODO #448): no early exit when s reaches 0.  The
        // early exit made the iteration count, and so the time, separate a decode
        // success from a failure -- the GJS reaction signal (TODO #330).  Removing
        // it changes no output: once s = 0 every counter is 0, below the floor of
        // QCMDPC_TH_MIN = 36, so no later pass flips anything.
        for (int it = 0; it < nbIter; it++) {
            // BIKE L1: th = max(floor(slope*|s| + offset), QCMDPC_TH_MIN).  The
            // threshold falls as the syndrome thins, which is the whole
            // difference from the rule this replaced: that one was a constant
            // in d and stalled once the remaining syndrome could no longer
            // meet it.
            int th = Math.max((int) (QCMDPC_TH_SLOPE * s.bitCount() + QCMDPC_TH_OFFSET),
                              QCMDPC_TH_MIN);
            // Black (>=th) and gray (>=th-tau, excluding black) as MASKS rather
            // than position lists.  Both are read off the syndrome BEFORE any
            // flip in either group is applied, exactly as the per-position
            // version built its upc array once and then walked it.
            BigInteger[] c0 = qcmdpcCounters(s, sup0, r, full, nb);
            BigInteger[] c1 = qcmdpcCounters(s, sup1, r, full, nb);
            BigInteger black0 = qcmdpcMaskGe(c0, full, th, nb);
            BigInteger black1 = qcmdpcMaskGe(c1, full, th, nb);
            BigInteger gray0 = qcmdpcMaskGe(c0, full, th - QCMDPC_TAU, nb).andNot(black0);
            BigInteger gray1 = qcmdpcMaskGe(c1, full, th - QCMDPC_TAU, nb).andNot(black1);

            // A whole group's flips in one multiply.  Not an approximation:
            // each flip at j contributes ROL(h_b, j) to the syndrome and XOR is
            // commutative, so the group's contribution is h_b times the OR of
            // its positions -- which is what qcpMulSparse of the mask computes.
            e0 = e0.xor(black0);
            s = s.xor(qcpMulSparse(black0, sup0, r));
            e1 = e1.xor(black1);
            s = s.xor(qcpMulSparse(black1, sup1, r));

            if (it == 0) {
                // BGF: re-check black then gray with thFloor.
                BigInteger[][] groups = { { black0, black1 }, { gray0, gray1 } };
                for (BigInteger[] g : groups) {
                    BigInteger f0 = qcmdpcMaskGe(qcmdpcCounters(s, sup0, r, full, nb),
                                                 full, thFloor, nb);
                    BigInteger f1 = qcmdpcMaskGe(qcmdpcCounters(s, sup1, r, full, nb),
                                                 full, thFloor, nb);
                    BigInteger k0 = f0.and(g[0]), k1 = f1.and(g[1]);
                    e0 = e0.xor(k0);
                    s = s.xor(qcpMulSparse(k0, sup0, r));
                    e1 = e1.xor(k1);
                    s = s.xor(qcpMulSparse(k1, sup1, r));
                }
            }
        }
        return (s.signum() == 0) ? new BigInteger[] { e0, e1 } : null;
    }

    /** Decapsulate — BIKE's FO transform with implicit rejection (TODO #235
     * Part 2; transform since TODO #447).
     *
     * <p>Always returns a key, never null.  The decoder recovers e' from
     * c0 = syn, m' = c1 XOR L(e'), and the key is K(m', c0, c1) only if the
     * decoder succeeded AND H(m') = e'; otherwise it is K(z, c0, c1), a
     * pseudorandom function of the private key and the ciphertext.  The
     * caller cannot tell the two apart, which is what removes the GJS
     * reaction oracle of TODO #218 §5.
     *
     * <p>Rigidity check.  Decoder success is the re-encryption identity on
     * c0: qcmdpcBgfDecode succeeds only when e0·h0 + e1·h1 == c0·h0, and h0
     * is invertible by construction, so that holds iff e0 + e1·hPub == c0.
     * H(m') = e' is the rest of FO's re-encryption.  Before TODO #447 only
     * wt(e') = t was checked, and a sender could pick any decodable e.
     * H(m') has weight t, so the weight check is subsumed.
     *
     * <p>Callers that genuinely need the failure signal — the analysis scripts
     * and the DFR measurements — must call qcmdpcBgfDecode directly. */
    public static BigInteger qcmdpcDecapBgf(BigInteger syn, byte[] c1, int[] sup0, int[] sup1) {
        if (c1.length != QCMDPC_MBYTES)
            throw new IllegalArgumentException("qcmdpcDecapBgf: c1 is " + c1.length
                + " bytes, expected " + QCMDPC_MBYTES);
        BigInteger[] result = qcmdpcBgfDecode(syn, sup0, sup1);
        if (result != null) {
            byte[] m2 = xor32(c1, qcmdpcFoL(result[0], result[1]));
            Object[] g = qcmdpcFoH(m2);
            if (((BigInteger) g[0]).equals(result[0]) && ((BigInteger) g[1]).equals(result[1]))
                return qcmdpcFoK(m2, syn, c1);
        }
        return qcmdpcFoK(qcmdpcZSeed(sup0, sup1), syn, c1);
    }

    // -----------------------------------------------------------------
    // Byte-serialization helpers
    // -----------------------------------------------------------------

    private static byte[] toFixedBytes(BigInteger v, int nbytes) {
        byte[] raw = v.and(MASK).toByteArray();
        byte[] out = new byte[nbytes];
        int rawStart = Math.max(0, raw.length - nbytes);
        int copyLen = raw.length - rawStart;
        System.arraycopy(raw, rawStart, out, nbytes - copyLen, copyLen);
        return out;
    }

    /** Little-endian fixed-width byte serialization — used only by the
     * QC-MDPC KDF inputs and h0/h1/h_pub wire format, which deliberately
     * (and unlike the rest of the suite) serialize little-endian. */
    static byte[] toFixedBytesLE(BigInteger v, int nbytes) {
        byte[] be = new byte[nbytes];
        byte[] raw = v.toByteArray();
        int rawStart = Math.max(0, raw.length - nbytes);
        int copyLen = raw.length - rawStart;
        System.arraycopy(raw, rawStart, be, nbytes - copyLen, copyLen);
        byte[] le = new byte[nbytes];
        for (int i = 0; i < nbytes; i++) le[i] = be[nbytes - 1 - i];
        return le;
    }
}
