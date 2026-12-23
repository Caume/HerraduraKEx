package herradurakex;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * TODO #455: HPKE-RNL-KEM, a Saber-style LWR KEM on HKEX-RNL's ring.
 *
 * Byte-for-byte port of "Herradura cryptographic suite.py"'s rnl_kem_keygen /
 * rnl_kem_encap / rnl_kem_decap; KAT/operation_replay.json pins all four ports
 * to it.  SPEC.md §9.5 is normative and SecurityProofs-10.md §11.99 the analysis.
 *
 * p = 1024 and T = 8, not the key exchange's 4096: one-bit encryption against
 * q/4 affords the coarser rounding, bounded below 2^-307 per ciphertext
 * (rnl_kem_lwr.py §3).  Tags 0x16 G, 0x17 H, 0x18 KDF, 0x19 the expander
 * (TODO #450's rule).  Decapsulation selects the KDF input by mask and compares
 * ciphertexts by an accumulated difference (TODO #448's rule).
 */
public final class RnlKem {
    private RnlKem() {}

    public static final int P = 1024;
    public static final int T = 8;
    static final int PBITS = 10;
    static final int TBITS = 3;
    public static final int MBITS = 256;
    public static final int SEED_BYTES = 32;
    public static final int U_BYTES = HerraduraNl.RNLN * PBITS / 8;          // 1280
    public static final int PK_BYTES = SEED_BYTES + U_BYTES;                // 1312
    public static final int CT_BYTES = U_BYTES + MBITS * TBITS / 8;         // 1376
    public static final int SK_BYTES = 64;

    static final int RNL_KEM_DS_G = 0x16;
    static final int RNL_KEM_DS_H = 0x17;
    static final int RNL_KEM_DS_K = 0x18;
    static final int RNL_KEM_DS_X = 0x19;

    private static byte[] cat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) len += p.length;
        byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, off, p.length); off += p.length; }
        return out;
    }

    /** X(dom, seed) block i = HFSCX-256-DS(0x19, dom || seed || i_be32). */
    static byte[] xblock(int dom, byte[] seed, int i) {
        byte[] ctr = {(byte) (i >>> 24), (byte) (i >>> 16), (byte) (i >>> 8), (byte) i};
        return Hfscx256.hashDs(RNL_KEM_DS_X, cat(new byte[]{(byte) dom}, seed, ctr));
    }

    /** a in R_q: 17-bit windows of 3 bytes, ten per block, kept when &lt; q. */
    static int[] uniform(byte[] seedA) {
        int[] a = new int[HerraduraNl.RNLN];
        int n = 0;
        for (int ctr = 0; n < HerraduraNl.RNLN; ctr++) {
            byte[] blk = xblock(0x00, seedA, ctr);
            for (int j = 0; j < 30 && n < HerraduraNl.RNLN; j += 3) {
                int v = (((blk[j] & 0xFF) << 16) | ((blk[j + 1] & 0xFF) << 8) | (blk[j + 2] & 0xFF)) & 0x1FFFF;
                if (v < HerraduraNl.RNLQ) a[n++] = v;
            }
        }
        return a;
    }

    /** CBD(1) from a seed: n/4 stream bytes in _rnl_cbd_poly's layout. */
    static int[] cbd1(byte[] seed) {
        byte[] raw = new byte[HerraduraNl.RNLN / 4];
        for (int ctr = 0; ctr < HerraduraNl.RNLN / 4 / 32; ctr++)
            System.arraycopy(xblock(0x01, seed, ctr), 0, raw, 32 * ctr, 32);
        int[] s = new int[HerraduraNl.RNLN];
        for (int i = 0; i < HerraduraNl.RNLN; i++) {
            int off = (i & 3) * 2;
            int a = (raw[i >> 2] >> off) & 1, b = (raw[i >> 2] >> (off + 1)) & 1;
            s[i] = (a - b + HerraduraNl.RNLQ) % HerraduraNl.RNLQ;
        }
        Arrays.fill(raw, (byte) 0);
        return s;
    }

    static byte[] pack(int[] c, int bits) {
        byte[] out = new byte[c.length * bits / 8];
        for (int i = 0; i < c.length; i++)
            for (int k = 0; k < bits; k++) {
                int pos = i * bits + k;
                out[pos >> 3] |= (byte) (((c[i] >> k) & 1) << (pos & 7));
            }
        return out;
    }

    static int[] unpack(byte[] in, int off, int count, int bits) {
        int[] c = new int[count];
        for (int i = 0; i < count; i++)
            for (int k = 0; k < bits; k++) {
                int pos = i * bits + k;
                c[i] |= ((in[off + (pos >> 3)] >> (pos & 7)) & 1) << k;
            }
        return c;
    }

    static byte[] h(byte[] data) { return Hfscx256.hashDs(RNL_KEM_DS_H, data); }

    static byte[] kdf(byte[] x, byte[] ct) { return Hfscx256.hashDs(RNL_KEM_DS_K, cat(x, h(ct))); }

    /** (Kbar, r) = G(m, H(pk)). */
    static byte[][] g(byte[] m, byte[] hpk) {
        return new byte[][]{
            Hfscx256.hashDs(RNL_KEM_DS_G, cat(new byte[]{0x00}, m, hpk)),
            Hfscx256.hashDs(RNL_KEM_DS_G, cat(new byte[]{0x01}, m, hpk))};
    }

    /** pk from the 32-byte key seed d; s is written to sOut. */
    static byte[] derive(byte[] d, int[] sOut) {
        byte[] seedA = Hfscx256.hashDs(RNL_KEM_DS_X, cat(new byte[]{0x02}, d));
        byte[] sigma = Hfscx256.hashDs(RNL_KEM_DS_X, cat(new byte[]{0x03}, d));
        int[] s = cbd1(sigma);
        int[] b = HerraduraNl.rnlRound(HerraduraNl.rnlPolyMul(uniform(seedA), s, HerraduraNl.RNLQ, HerraduraNl.RNLN), HerraduraNl.RNLQ, P);
        System.arraycopy(s, 0, sOut, 0, HerraduraNl.RNLN);
        Arrays.fill(s, 0);
        Arrays.fill(sigma, (byte) 0);
        return cat(seedA, pack(b, PBITS));
    }

    static byte[] encrypt(byte[] pk, byte[] m, byte[] r) {
        int[] b = unpack(pk, SEED_BYTES, HerraduraNl.RNLN, PBITS);
        int[] s2 = cbd1(r);
        int[] u = HerraduraNl.rnlRound(
            HerraduraNl.rnlPolyMul(uniform(Arrays.copyOf(pk, SEED_BYTES)), s2, HerraduraNl.RNLQ, HerraduraNl.RNLN), HerraduraNl.RNLQ, P);
        int[] w = HerraduraNl.rnlPolyMul(HerraduraNl.rnlLift(b, P, HerraduraNl.RNLQ), s2, HerraduraNl.RNLQ, HerraduraNl.RNLN);
        int[] v = new int[MBITS];
        for (int i = 0; i < MBITS; i++) {
            long bit = (m[i >> 3] >> (i & 7)) & 1;
            long x = (w[i] + bit * ((HerraduraNl.RNLQ + 1) / 2)) % HerraduraNl.RNLQ;
            v[i] = (int) ((x * T + HerraduraNl.RNLQ / 2) / HerraduraNl.RNLQ % T);
        }
        Arrays.fill(s2, 0);
        return cat(pack(u, PBITS), pack(v, TBITS));
    }

    /** Key generation from explicit 32-byte seeds d and z: returns {pk, sk}. */
    public static byte[][] keygenDet(byte[] d, byte[] z) {
        if (d.length != 32 || z.length != 32)
            throw new IllegalArgumentException("RnlKem.keygen: d and z are 32 bytes each");
        byte[] pk = derive(d, new int[HerraduraNl.RNLN]);
        return new byte[][]{pk, cat(d, z)};
    }

    public static byte[][] keygen(SecureRandom rng) {
        byte[] d = new byte[32], z = new byte[32];
        rng.nextBytes(d);
        rng.nextBytes(z);
        return keygenDet(d, z);
    }

    /** Encapsulation under an explicit 32-byte message m: returns {ct, K}. */
    public static byte[][] encapDet(byte[] pk, byte[] m) {
        if (pk.length != PK_BYTES)
            throw new IllegalArgumentException("RnlKem.encap: public key is " + pk.length
                                               + " bytes, expected " + PK_BYTES);
        if (m.length != 32) throw new IllegalArgumentException("RnlKem.encap: m is 32 bytes");
        byte[][] kr = g(m, h(pk));
        byte[] ct = encrypt(pk, m, kr[1]);
        return new byte[][]{ct, kdf(kr[0], ct)};
    }

    public static byte[][] encap(byte[] pk, SecureRandom rng) {
        byte[] m = new byte[32];
        rng.nextBytes(m);
        return encapDet(pk, m);
    }

    /** Decapsulation with implicit rejection: always returns a key. */
    public static byte[] decap(byte[] sk, byte[] ct) {
        if (sk.length != SK_BYTES)
            throw new IllegalArgumentException("RnlKem.decap: private key is " + sk.length
                                               + " bytes, expected " + SK_BYTES);
        if (ct.length != CT_BYTES)
            throw new IllegalArgumentException("RnlKem.decap: ciphertext is " + ct.length
                                               + " bytes, expected " + CT_BYTES);
        int[] s = new int[HerraduraNl.RNLN];
        byte[] pk = derive(Arrays.copyOf(sk, 32), s);
        int[] u = HerraduraNl.rnlLift(unpack(ct, 0, HerraduraNl.RNLN, PBITS), P, HerraduraNl.RNLQ);
        int[] v = HerraduraNl.rnlLift(unpack(ct, U_BYTES, MBITS, TBITS), T, HerraduraNl.RNLQ);
        int[] w = HerraduraNl.rnlPolyMul(u, s, HerraduraNl.RNLQ, HerraduraNl.RNLN);
        byte[] m = new byte[32];
        for (int i = 0; i < MBITS; i++) {
            int x = (v[i] - w[i] + HerraduraNl.RNLQ) % HerraduraNl.RNLQ;
            // bit 1 iff q/4 <= x <= q - q/4 (|centred x| >= q/4), branch-free
            int bit = (((x - HerraduraNl.RNLQ / 4) | (HerraduraNl.RNLQ - HerraduraNl.RNLQ / 4 - x)) >>> 31) ^ 1;
            m[i >> 3] |= (byte) (bit << (i & 7));
        }
        byte[][] kr = g(m, h(pk));
        byte[] ct2 = encrypt(pk, m, kr[1]);
        int diff = 0;
        for (int i = 0; i < CT_BYTES; i++) diff |= (ct[i] ^ ct2[i]) & 0xFF;
        int mask = ((diff | -diff) >>> 31) - 1;   // all ones iff the ciphertexts match
        byte[] x = new byte[32];
        for (int i = 0; i < 32; i++)
            x[i] = (byte) ((kr[0][i] & mask) | (sk[32 + i] & ~mask));
        Arrays.fill(s, 0);
        Arrays.fill(m, (byte) 0);
        return kdf(x, ct);
    }
}
