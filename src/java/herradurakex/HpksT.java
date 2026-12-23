package herradurakex;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.List;

/**
 * TODO #260: pure-Java port of TODO #98 — HPKS-T, n-of-n MuSig2-style
 * threshold/aggregate Schnorr over GF(2^n)*, with an HFSCX-256-DS challenge.
 * C/Go/Python have carried this since it was added ("Herradura
 * cryptographic suite.{c,go,py}"'s #98 section); Java had neither the
 * primitive nor a demo/test for it until this file.
 *
 * <pre>
 *   mu_j    = HFSCX-256(L || C_j_bytes) mod ord, or 1 if that is 0   (rogue-key binding)
 *   L       = sorted 32-byte big-endian pubkeys, concatenated
 *   C_agg   = prod C_j^{mu_j}
 *   Sign:    R1 = prod g^{k_j1};  R2 = prod g^{k_j2};      (two nonces, TODO #466)
 *            b = hpkstNonceCoeff(C_agg, R1, R2, msg);  R = R1 * R2^b;
 *            e = hpksNlChallenge(R, msg);
 *            s_j = (k_j1 + b*k_j2 - a_j*mu_j*e) mod ord;  s = sum s_j mod ord
 *   Verify:  g^s * C_agg^e == R          (identical to single-party HPKS-NL verify)
 * </pre>
 *
 * All arithmetic is the same GF(2^256)* group {@link Herradura} uses for the
 * classical quartet — {@code gfMul}/{@code gfPow}/{@code GF_GEN} are reused
 * directly rather than re-implemented.
 */
public final class HpksT {
    private HpksT() { }

    private static final int N = Herradura.N;               // 256
    private static final int I_STEPS = Herradura.I_STEPS;    // 64
    private static final BigInteger ORD = Herradura.GROUP_ORDER; // 2^256 - 1
    private static final BigInteger GEN = Herradura.GF_GEN_INT;

    /** HPKS-T's aggregate keys and scalars are integers by the protocol's own
     * definition, so this layer keeps BigInteger and crosses at the named
     * boundary for the GF and NL work (TODO #314 pass 5). */
    private static BitArray ba(BigInteger v) { return BitArray.fromBigInteger(v, Herradura.N); }

    /** mu_j = HFSCX-256(L || C_j_bytes) mod ord, remapped to 1 if that is 0
     * (an unbiasable-by-attacker-choice-of-key degenerate coefficient). */
    private static BigInteger muCoeff(byte[] lBytes, BigInteger cj) {
        byte[] cjBytes = Hfscx256.toFixedBytes(cj, N / 8);
        byte[] buf = new byte[lBytes.length + cjBytes.length];
        System.arraycopy(lBytes, 0, buf, 0, lBytes.length);
        System.arraycopy(cjBytes, 0, buf, lBytes.length, cjBytes.length);
        BigInteger mu = new BigInteger(1, Hfscx256.hash(buf, null)).mod(ORD);
        return mu.signum() == 0 ? BigInteger.ONE : mu;
    }

    /** L = sorted 32-byte big-endian pubkey encodings, concatenated — the
     * same lexicographic order as Python's {@code sorted()} on bytes and
     * Go's {@code bytes.Compare}, which for fixed-width big-endian
     * encodings is exactly numeric order. */
    private static byte[] buildL(List<BigInteger> pubkeys) {
        BigInteger[] sorted = pubkeys.toArray(new BigInteger[0]);
        java.util.Arrays.sort(sorted);
        byte[] out = new byte[sorted.length * (N / 8)];
        for (int i = 0; i < sorted.length; i++) {
            System.arraycopy(Hfscx256.toFixedBytes(sorted[i], N / 8), 0, out, i * (N / 8), N / 8);
        }
        return out;
    }

    /** Result of aggregating a group's public keys. */
    public static final class Aggregate {
        public final BigInteger cAgg;
        public final BigInteger[] coeffs; // mu_j, aligned with the input pubkeys order
        Aggregate(BigInteger cAgg, BigInteger[] coeffs) {
            this.cAgg = cAgg;
            this.coeffs = coeffs;
        }
    }

    /** Computes C_agg = prod C_j^{mu_j} and the per-signer mu coefficients,
     * aligned with {@code pubkeys}'s input order (not the sorted order used
     * internally to build L). */
    public static Aggregate aggregatePublicKeys(List<BigInteger> pubkeys) {
        byte[] lBytes = buildL(pubkeys);
        BigInteger[] coeffs = new BigInteger[pubkeys.size()];
        BigInteger agg = BigInteger.ONE;
        for (int j = 0; j < pubkeys.size(); j++) {
            BigInteger pk = pubkeys.get(j);
            coeffs[j] = muCoeff(lBytes, pk);
            agg = Herradura.gfMul(ba(agg), Herradura.gfPow(ba(pk), ba(coeffs[j]))).toBigInteger();
        }
        return new Aggregate(agg, coeffs);
    }

    /** A threshold signature: the aggregate public key, the aggregate nonce,
     * and the aggregate response scalar. */
    public static final class Signature {
        public final BigInteger cAgg;
        public final BigInteger r;
        public final BigInteger s;
        Signature(BigInteger cAgg, BigInteger r, BigInteger s) {
            this.cAgg = cAgg;
            this.r = r;
            this.s = s;
        }
    }

    /** n-of-n threshold sign. {@code secrets.get(j)} must be the private
     * scalar for {@code pubkeys.get(j)} — both lists in the same (arbitrary,
     * not necessarily sorted) order. The challenge {@code e} is implicit;
     * verify re-derives it from R and msg. */
    public static Signature sign(List<BigInteger> secrets, List<BigInteger> pubkeys, BigInteger msg, SecureRandom rng) {
        int n = secrets.size();
        Aggregate agg = aggregatePublicKeys(pubkeys);

        // TODO #466: two nonces per signer (MuSig2): k_j1 = nonces[2j], k_j2 = nonces[2j+1]
        BigInteger[] nonces = new BigInteger[2 * n];
        BigInteger r1 = BigInteger.ONE, r2 = BigInteger.ONE;
        for (int j = 0; j < n; j++) {
            nonces[2 * j] = new BigInteger(N, rng).and(Herradura.MASK);
            nonces[2 * j + 1] = new BigInteger(N, rng).and(Herradura.MASK);
            r1 = Herradura.gfMul(ba(r1), Herradura.gfPow(ba(GEN), ba(nonces[2 * j]))).toBigInteger();
            r2 = Herradura.gfMul(ba(r2), Herradura.gfPow(ba(GEN), ba(nonces[2 * j + 1]))).toBigInteger();
        }
        BigInteger b = HerraduraNl.hpkstNonceCoeff(ba(agg.cAgg), ba(r1), ba(r2), ba(msg)).toBigInteger();
        BigInteger rVal = Herradura.gfMul(ba(r1), Herradura.gfPow(ba(r2), ba(b))).toBigInteger();

        BigInteger e = HerraduraNl.hpksNlChallenge(ba(rVal), ba(msg)).toBigInteger();

        BigInteger sAcc = BigInteger.ZERO;
        for (int j = 0; j < n; j++) {
            BigInteger ame = secrets.get(j).multiply(agg.coeffs[j]).multiply(e).mod(ORD);
            BigInteger sj = nonces[2 * j].add(b.multiply(nonces[2 * j + 1])).subtract(ame).mod(ORD);
            sAcc = sAcc.add(sj).mod(ORD);
        }

        return new Signature(agg.cAgg, rVal, sAcc);
    }

    /** Verify: g^s * C_agg^e == R, e = hpksNlChallenge(R, msg) —
     * structurally identical to single-party HPKS-NL verify. */
    public static boolean verify(BigInteger cAgg, BigInteger r, BigInteger s, BigInteger msg) {
        BigInteger e = HerraduraNl.hpksNlChallenge(ba(r), ba(msg)).toBigInteger();
        BigInteger lhs = Herradura.gfMul(Herradura.gfPow(ba(GEN), ba(s)),
                                         Herradura.gfPow(ba(cAgg), ba(e))).toBigInteger();
        return lhs.equals(r);
    }
}
