package herradurakex;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * TODO #198/#199: Java CLI mirroring src/python/herradura_cli.py /
 * herradura_cli.c / herradura_cli.go's subcommand interface. Covers the
 * classical quartet (algo values hkex-gf, hpks, hpke, plus hske for
 * symmetric enc/dec — {@link Herradura}) and the NL/PQC quartet (hkex-rnl,
 * hske-nla1, hske-nla2, hske-nla3, hpks-nl, hpke-nl, hpke-nl3 — {@link HerraduraNl}). dgst and
 * encfile/decfile additionally use the NL-FSCX-based HFSCX-256 hash and
 * HSKE-NL-A1 file container ({@link Hfscx256}) for wire-format parity with
 * the other CLIs.
 *
 * Also covers HPKS-Stern-F/HPKE-Stern-F (demo Stern-F code-based PQC,
 * {@code --algo hpks-stern}/{@code hpke-stern}) and HPKE-Stern-KEM (the
 * real QC-MDPC/BGF Niederreiter KEM, {@code --algo hpke-stern-kem} —
 * {@link Stern}, TODO #200), the OPRF (2HashDH over GF(2^256)*, {@code
 * oprf-blind}/{@code oprf-eval}/{@code oprf-unblind} — {@link Oprf}),
 * HPKS-WOTS-F/HPKS-XMSS-F (one-time and stateful multi-use hash-based
 * signatures, {@code --algo hpks-wots}/{@code hpks-xmss} — {@link Wots},
 * {@link Xmss}, TODO #201), HCRED (the hybrid Ring-LWR + Stern-F
 * credential, {@code --algo hcred} plus {@code cred-issue}/
 * {@code cred-prove}/{@code cred-verify} — {@link Hcred}, TODO #202), and
 * aPAKE (augmented PAKE over HKEX-RNL + OPRF + ZKBoo-NL,
 * {@code pake-register}/{@code pake-demo} — {@link Hpake}, TODO #203).
 *
 * Also covers {@code twk}'s two tweak forms (78.A/78.B, plus their {@code --v3}
 * variants, TODO #255/#260 — {@link FpeTwk}): {@code --context STR}, which was
 * the {@code fpe} subcommand until TODO #443 renamed it in v22.0.0, and
 * {@code --sector}/{@code --bidx}, both keyed by a session key PEM (the
 * same shape {@code enc}/{@code dec} use for {@code hske}); HPKS-T
 * (TODO #98/#106/#260 — {@link HpksT}), an n-of-n MuSig2-style
 * threshold/aggregate Schnorr signature over four phases —
 * {@code threshold-commit} (phase 1, per signer), {@code threshold-aggregate}
 * (phase 2, coordinator), {@code threshold-respond} (phase 3, per signer),
 * {@code threshold-combine} (phase 4, coordinator) — plus {@code verify
 * --algo hpks-t} for the resulting HPKST SIGNATURE PEM. Only 256-bit
 * hpks/hpks-nl keys are supported (Python's variable-{@code nbits} HPKS-T
 * is not ported; see {@link HpksT}); the research HSKE-NL-V2/V3-Duplex
 * AEAD (TODO #95 Option 2/#255/#260 — {@link Duplex}), via {@code enc}/
 * {@code dec --algo hske-duplex}/{@code hske-duplex3} plus {@code --ad}
 * for associated data, matching the arbitrary-length ciphertext framing
 * (format tag 3/4) {@code herradura_cli.py}'s {@code _encode_duplex_ct} uses;
 * and HPKS-Stern-Ring (TODO #78.I/#121/#260 — {@link SternRing}), an
 * OR-composed ring signature over {@code k} hpks-stern public keys, via
 * {@code sign}/{@code verify --algo hpks-ring} plus a comma-separated
 * {@code --ring} of member public-key PEM paths (matching Python's
 * {@code _load_ring_pubkeys}, not the space-separated convention
 * {@code threshold-*}'s {@code --commits}/{@code --partials} use).
 *
 * TODO #261 (v6.0.0) closed the last of the algo-tag gaps this comment used
 * to list: {@code hpks-zkp-nl} (genpkey/pkey), {@code nl-zkboo} and
 * {@code nl-zkbpp} (sign/verify — ZKBoo and ZKB++ over the NL-FSCX circuit,
 * {@link ZkpNl}), {@code rnl-sigma} (sign/verify — the Ring-LWR
 * Sigma-protocol, {@link HerraduraNl}) and {@code hybrid-rnl-stern}
 * ({@code kex}, two-round, taking {@code --their-kem}/{@code --our-kem}
 * alongside the HKEX-RNL pair).  This CLI now dispatches all 29 algo tags
 * the Python CLI defines.
 *
 * {@code kex --kdf} (none, hfscx-256, sp800227; TODO #269, #442) and
 * {@code enc/dec --aead} are implemented, as in the other three CLIs.
 *
 * Subcommands: genpkey, pkey, kex, enc, dec, sign, verify, dgst, encfile,
 * decfile, twk, threshold-commit, threshold-aggregate,
 * threshold-respond, threshold-combine. PEM/DER wire format is byte-for-byte
 * compatible with the
 * Python/C/Go CLIs (via {@link Codec}). HKEX-RNL's {@code kex} is
 * two-round: Bob responds first (no {@code --our}, and one is refused -- his RNL
 * private key is sampled for the handshake, TODO #456; {@code --their}
 * Alice's pub key) with an RNL RESPONSE PEM; Alice then completes
 * ({@code --our} her priv key, {@code --their} Bob's RNL RESPONSE PEM) into
 * a plain SESSION KEY PEM — matching the Python/C/Go CLIs' convention.
 */
public final class HerraduraCli {
    private HerraduraCli() { }

    private static final SecureRandom RNG = new SecureRandom();

    /** TODO #371: one refusal for a degenerate GF(2^n)* peer value, worded as in
     * the C, Go and Python CLIs, checked before the suite call so the message
     * names the value rather than a generic failure. */
    private static void gfPeerOK(BigInteger v, int nbits, String what) {
        if (!Herradura.gfPubIsValid(BitArray.fromBigInteger(v, nbits))) {
            throw new CliError(what + " is the GF(2^n)* identity/zero element (rejected: degenerate key)");
        }
    }

    public static void main(String[] args) {
        // TODO #471: a bare call starts the shell only when stdin AND stdout
        // are terminals; otherwise it prints the usage on stderr and exits 2,
        // as the other three CLIs do (it exited 1 before v24.1.0).  `-i` /
        // `--interactive` alone asks for the shell.
        if (args.length == 0) {
            if (Shell.isTty(0) && Shell.isTty(1)) System.exit(Shell.run());
            System.err.print(USAGE);
            System.exit(2);
        }
        if (args.length == 1 && (args[0].equals("-i") || args[0].equals("--interactive"))) {
            System.exit(Shell.run());
        }
        System.exit(runCli(args));
    }

    // One header form in the C, Go and Java CLIs, naming the program (TODO #472).
    static final String USAGE_HEAD = "Usage: herradura_java <command> [options]\n"
        + "       herradura_java shell   (or no arguments, on a terminal: the interactive shell)\n\n";
    static final String USAGE = USAGE_HEAD + CliFlagTable.HELP_SYNOPSIS;

    /** One CLI invocation, returning its exit status: the one-shot path, and
     *  what each shell action runs in this process (TODO #471).  It never ends
     *  the process: an exit inside is a CliExit, a refusal a CliError. */
    static int runCli(String[] args) {
        try {
            run(args);
            return 0;
        } catch (CliExit e) {
            return e.code;
        } catch (CliError e) {
            System.err.println(e.getMessage());
            return 1;
        } catch (Exception e) {
            System.err.println("error: " + e.getMessage());
            return 1;
        }
    }

    /** Thrown for expected user-facing errors (bad args, decode failures) —
     * printed without a Java stack trace, matching the other CLIs' terse
     * "subcommand: message" errors to stderr. */
    static final class CliError extends RuntimeException {
        CliError(String msg) { super(msg); }
    }

    /** TODO #471: the CLI's one exit, which ends the current invocation, never
     *  the process (a shell action must not end the shell).  An Error, so a
     *  command's own catch (Exception) cannot swallow it. */
    static final class CliExit extends Error {
        private static final long serialVersionUID = 1L;
        final int code;
        CliExit(int code) { super(null, null, false, false); this.code = code; }
    }

    private static void run(String[] args) throws IOException {
        // The subcommand list is CliFlagTable.HELP_SYNOPSIS, generated from this
        // file's own dispatch by spec/generate_spec.py, so it cannot drift from
        // the switch below (TODO #339).
        if (args.length == 0) {
            System.err.print(USAGE);
            throw new CliExit(2);
        }
        if (args[0].equals("--help") || args[0].equals("-h")) {
            System.out.print(USAGE_HEAD
                + CliFlagTable.HELP_SYNOPSIS
                + "\nPEM output goes to stdout when --out is '-', or is omitted where it is optional.\n");
            return;
        }
        String cmd = args[0];
        Map<String, String> opt = parseOpts(cmd, args, 1);
        checkUnknownFlags(cmd, opt);
        // TODO #422: HPKS-Ring is forgeable with no secret key (#415); sign
        // and verify refuse it before any file is read, until the redesign.
        checkKeyLabels(cmd, opt);   // TODO #366
        switch (cmd) {
            case "genpkey": cmdGenpkey(opt); break;
            case "pkey":    cmdPkey(opt);    break;
            case "kex":     cmdKex(opt);     break;
            case "enc":     cmdEnc(opt);     break;
            case "dec":     cmdDec(opt);     break;
            case "sign":    cmdSign(opt);    break;
            case "verify":  cmdVerify(opt);  break;
            case "dgst":    cmdDgst(opt);    break;
            case "rand":    cmdRand(opt);    break;
            case "encfile": cmdEncfile(opt); break;
            case "decfile": cmdDecfile(opt); break;
            case "fpe":     fpeRenamed();    break;
            case "twk":     cmdTwk(opt);     break;
            case "threshold-commit":    cmdThresholdCommit(opt);    break;
            case "threshold-aggregate": cmdThresholdAggregate(opt); break;
            case "threshold-respond":   cmdThresholdRespond(opt);   break;
            case "threshold-combine":   cmdThresholdCombine(opt);   break;
            case "oprf-blind":   cmdOprfBlind(opt);   break;
            case "oprf-eval":    cmdOprfEval(opt);    break;
            case "oprf-unblind": cmdOprfUnblind(opt); break;
            case "cred-issue":   cmdCredIssue(opt);   break;
            case "cred-prove":   cmdCredProve(opt);   break;
            case "cred-verify":  cmdCredVerify(opt);  break;
            case "pake-register": cmdPakeRegister(opt); break;
            case "pake-demo":     cmdPakeDemo(opt);     break;
            case "shell":         cmdShell(opt);        break;
            default: throw new CliError(cmd + ": unknown subcommand");
        }
    }

    // -----------------------------------------------------------------
    // Option parsing: --flag value  or  --flag (boolean)
    // -----------------------------------------------------------------

    /** Flags whose repeated occurrences accumulate instead of overwriting
     *  (TODO #270).  Both the plural and singular spelling of each threshold path
     *  list, since all four CLIs now accept both. */
    private static final java.util.Set<String> REPEATABLE = new java.util.HashSet<>(
        java.util.Arrays.asList("commits", "commit", "partials", "partial"));

    /** TODO #366: refuse a key whose PEM label this operation does not accept.
     *
     *  KeyLabelTable is generated from spec/generate_spec.py's KEY_LABEL_SITES,
     *  which holds the reasoning; C, Go and Python carry the same rows.  Only KEY
     *  labels are judged (ending in PRIVATE KEY or PUBLIC KEY; the passphrase
     *  envelope is refused by name, TODO #397): a response, session key or hex key goes on to the
     *  loader, whose own message is the more specific one.  The message is
     *  printed bare, without the "error: " prefix, so it reads the same in all
     *  four CLIs. */
    private static void checkKeyLabels(String cmd, Map<String, String> opt) {
        String algo = opt.getOrDefault("algo", "");
        for (String[] r : KeyLabelTable.SITES) {
            if (!r[0].equals(cmd) || !r[1].equals(algo)) continue;
            String v = opt.get(r[2].substring(2));
            if (v == null || v.isEmpty()) continue;
            // A key LIST: hpks-ring's --ring, and hpks-t's --pubkey (TODO #412).
            boolean isList = r[2].equals("--ring") || (r[2].equals("--pubkey") && algo.equals("hpks-t"));
            String[] paths = isList ? v.split(",", -1) : new String[] { v };
            for (String p : paths) {
                String label = pemFileLabel(p.trim());
                // TODO #397: an envelope is refused here, by name, in every key
                // slot; four slots' loaders read it as key material and exited 0.
                if (Codec.PEM_ENC_PRIV.equals(label)) {
                    String where = algo.isEmpty() ? cmd : cmd + " --algo " + algo;
                    String q = p.trim();
                    System.err.println(where + ": " + q + " is a passphrase-encrypted private key; "
                        + "decrypt it first with `pkey --decrypt --passphrase ... --in " + q
                        + " --out plain.pem`");
                    throw new CliExit(1);
                }
                if (label == null
                        || !(label.endsWith("PRIVATE KEY") || label.endsWith("PUBLIC KEY")))
                    continue;
                boolean ok = false;
                for (int k = 4; k < r.length; k++) if (r[k].equals(label)) ok = true;
                if (!ok) {
                    String where = algo.isEmpty() ? cmd : cmd + " --algo " + algo;
                    System.err.println(where + ": wrong key type: " + r[2] + " holds '"
                        + label + "'; accepted: " + r[3]);
                    throw new CliExit(1);
                }
            }
        }
    }

    /** The first PEM BEGIN label in path, or null (unreadable, or not PEM). */
    static String pemFileLabel(String path) {
        String text;
        try {
            text = new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(path)),
                              java.nio.charset.StandardCharsets.ISO_8859_1);
        } catch (Exception e) {
            return null;
        }
        int i = text.indexOf("-----BEGIN ");
        if (i < 0) return null;
        int j = text.indexOf("-----", i + 11);
        if (j <= i + 11) return null;
        String label = text.substring(i + 11, j);
        // TODO #479: a label is printable ASCII, the PEM parser's own rule.  A byte
        // outside 0x20-0x7E is a peer's terminal escape, not a label: no label, so
        // nothing echoes it and the loader refuses the file as malformed.
        for (int k = 0; k < label.length(); k++) {
            char c = label.charAt(k);
            if (c < 0x20 || c > 0x7E) return null;
        }
        return label;
    }

    /** TODO #274: refuse a flag this subcommand does not read.
     *
     *  parseOpts accepted ANY {@code --name} and the handlers then asked only for
     *  the ones they wanted, so an unrecognised flag was dropped in silence.  That
     *  is not merely untidy: this CLI has no {@code --aead} (TODO #273), so
     *  {@code enc --algo hske-nla1 --aead} exited 0 and wrote an UNAUTHENTICATED
     *  ciphertext -- format tag 1 where C, Go and Python write tag 2 with an
     *  authentication tag.  The caller asked for authenticated encryption and was
     *  told nothing.
     *
     *  {@link CliFlagTable} is GENERATED from the same extractor that builds
     *  spec/'s cli_flag_matrix, so it is definitionally the set this parser reads;
     *  adding an opt.get() call without regenerating fails
     *  {@code generate_spec.py --check}. */
    private static void checkUnknownFlags(String cmd, Map<String, String> opt) {
        Set<String> allowed = CliFlagTable.FLAGS.get(cmd);
        if (allowed == null) return;   // unknown SUBCOMMAND: the switch reports that
        for (String key : new java.util.TreeSet<>(opt.keySet())) {
            if (key.equals("help")) continue;
            if (!allowed.contains(key)) {
                throw new CliError(cmd + ": unrecognised flag --" + key);
            }
        }
    }

    /** TODO #381: the shape of the argument list, in one rule shared by all four CLIs.
     *
     *  <ul>
     *  <li>{@code --flag=value} is {@code --flag value}.  A boolean flag
     *      ({@link CliFlagTable#BOOLEAN}) takes no value, so {@code --pubout=x} is
     *      refused.</li>
     *  <li>A value-taking flag needs a value: at the end of argv, or followed by
     *      another flag of this subcommand, it is refused.  This parser used to
     *      store a trailing {@code --out} as the string "true", and genpkey wrote
     *      the private key to a file of that name.</li>
     *  <li>A token that is neither a flag nor a flag's value is refused.  This
     *      parser used to fold it into the previous flag's value, so
     *      {@code genpkey --algo hpks extra} asked for algo "hpks extra".</li>
     *  </ul>
     *  Only the threshold path lists ({@link #REPEATABLE}) take every following
     *  token that does not start with "--" (TODO #270).  A flag-shaped value that
     *  is not a flag of this subcommand (a file named "--weird.pem") is still a
     *  value, as in C. */
    private static Map<String, String> parseOpts(String cmd, String[] args, int from) {
        Set<String> known = CliFlagTable.FLAGS.getOrDefault(cmd, java.util.Collections.emptySet());
        Map<String, String> opt = new HashMap<>();
        int i = from;
        while (i < args.length) {
            String a = args[i];
            if (!a.startsWith("--") || a.length() == 2) {
                throw new CliError(cmd + ": unexpected argument '" + a + "'");
            }
            String key = a.substring(2);
            String inline = null;
            int eq = key.indexOf('=');
            if (eq >= 0 && known.contains(key.substring(0, eq))) {
                inline = key.substring(eq + 1);
                key = key.substring(0, eq);
            }
            int j = i + 1;
            String val;
            if (CliFlagTable.BOOLEAN.contains(key) || key.equals("help")) {
                if (inline != null) throw new CliError(cmd + ": --" + key + " takes no value");
                val = "true";
            } else if (REPEATABLE.contains(key)) {
                // Every following non-"--" token, space-joined -- argparse's
                // nargs='+' (e.g. --commits a.pem b.pem c.pem).
                java.util.List<String> vals = new java.util.ArrayList<>();
                if (inline != null) vals.add(inline);
                while (j < args.length && !args[j].startsWith("--")) {
                    vals.add(args[j]);
                    j++;
                }
                if (vals.isEmpty()) throw new CliError(cmd + ": --" + key + " needs a value");
                val = String.join(" ", vals);
            } else if (inline != null) {
                val = inline;
            } else {
                if (j >= args.length || (args[j].startsWith("--")
                        && known.contains(args[j].substring(2).split("=", 2)[0]))) {
                    // TODO #471: a secret flag without a value prompts for it.
                    if (Arrays.asList(ShellTable.SECRET_FLAGS).contains("--" + key)) {
                        opt.put(key, PROMPT);
                        i = j;
                        continue;
                    }
                    throw new CliError(cmd + ": --" + key + " needs a value");
                }
                val = args[j];
                j++;
            }
            // TODO #270: a REPEATED multi-value flag accumulates rather than
            // overwriting, so `--commit a --commit b` reaches the command as the
            // same space-joined list `--commits a b` does.  Scoped to the declared
            // repeatable names: making every flag accumulate would turn a typo like
            // `--out x --out y` into the filename "x y" instead of last-wins.
            String prev = opt.get(key);
            if (prev != null && REPEATABLE.contains(key)) {
                val = prev + " " + val;
            }
            opt.put(key, val);
            i = j;
        }
        return opt;
    }

    /** Unions the plural and singular spellings of a repeated path flag (TODO #270).
     *
     *  Mixing the two NAMES is refused rather than concatenated: the list order is
     *  consensus-critical -- threshold-respond must see the order
     *  threshold-aggregate did -- so there is no defensible interleaving, and
     *  silently choosing one would produce a wrong signature rather than an error. */
    private static String[] multiPaths(Map<String, String> opt, String cmd,
                                       String plural, String singular) {
        String p = opt.get(plural);
        String s = opt.get(singular);
        if (p != null && s != null) {
            throw new CliError(cmd + ": use --" + plural + " or --" + singular
                + ", not both (they name the same list, and mixing them leaves its "
                + "order undefined)");
        }
        String v = p != null ? p : s;
        if (v == null) {
            throw new CliError(cmd + ": --" + plural + " (or --" + singular + ") is required");
        }
        return v.trim().split("\\s+");
    }

    private static String req(Map<String, String> opt, String key, String cmd) {
        String v = opt.get(key);
        if (v == null) throw new CliError(cmd + ": --" + key + " required");
        return v;
    }

    // -----------------------------------------------------------------
    // PEM label <-> algo mapping (classical quartet only)
    // -----------------------------------------------------------------

    /**
     * RAW reconciliation width for an HKEX-RNL ring of dimension n (TODO #223).
     * Reconciliation takes 2 bits from each of keyBits/2 coefficients, so a ring
     * of n coefficients supplies at most 2n key bits.  Since TODO #223 the ring
     * dimension (RNLN = 1024) and the key width (256) are separate; a small demo
     * ring can only supply n raw bits.
     *
     * <p>This is the width of K_raw — the contributory KDF's input — not the
     * width of the session key it returns.  See {@link #rnlSessionBits(int)}.
     */
    private static int rnlKeyBits(int n) {
        return n >= 256 ? 256 : n;
    }

    /**
     * DERIVED session-key width for HKEX-RNL: always 256, whatever the ring
     * dimension (TODO #228).  {@code rnlContributoryKdf} returns a whole
     * HFSCX-256 digest, and the ring only bounds how much raw entropy feeds
     * into it.  Labelling the session key with {@code rnlKeyBits(n)} put a
     * 256-bit key under an {@code nbits=64} label below n=256, where each CLI
     * then reconciled the mismatch differently.  At n &gt;= 256 the two
     * functions coincide, so the deployed n=1024 wire format is unchanged.
     *
     * <p>{@code n} is accepted and ignored so call sites read symmetrically
     * with {@code rnlKeyBits}.  HKEX-GF is genuinely nbits-wide and must not
     * use this.
     */
    private static int rnlSessionBits(int n) {
        return 256;
    }

    // ── ZKP-NL / Sigma parameters, mirroring herradura.h (TODO #261) ─────
    /** herradura.h ZKP_NL_DEFAULT_N. */
    private static final int ZKP_NL_DEFAULT_N = 8;
    /** herradura.h ZKP_NL_MAX_N. */
    private static final int ZKP_NL_MAX_N = 64;
    /** herradura.h ZKP_NL_PROD_ROUNDS -- the CLI default in all four
     *  implementations, giving full 128-bit soundness rather than the
     *  demo round count the suite files use. */
    /* TODO #295: was a third literal 219.  Hcred.CLI_ROUNDS is the suite's
     * declaration of this parameter and spec/check_language_parity.py pairs it
     * with the other three languages' ZKP_NL_PROD_ROUNDS -- but the CLI, its
     * only caller, kept its own copy, so the suite constant was read by
     * nothing and the row's stated reason ("Java names it for the CLI, which
     * is its only caller") was false. */
    private static final int ZKP_CLI_ROUNDS = Hcred.CLI_ROUNDS;

    private static String privLabel(String algo) {
        switch (algo) {
            case "hkex-gf":  return Codec.PEM_HKEX_GF_PRIV;
            case "hpks":     return Codec.PEM_HPKS_PRIV;
            case "hpks-nl":  return Codec.PEM_HPKS_NL_PRIV;
            case "hpke":     return Codec.PEM_HPKE_PRIV;
            case "hpke-nl":  return Codec.PEM_HPKE_NL_PRIV;
            case "hpke-nl3": return Codec.PEM_HPKE_NL3_PRIV;
            case "hkex-rnl": return Codec.PEM_HKEX_RNL_PRIV;
            case "hpks-zkp-nl": return Codec.PEM_ZKP_NL_PRIV;
            // The list is this SWITCH's domain, not the CLI's coverage.  It used
            // to claim the latter and was wrong in both directions (TODO #261):
            // it named hske-nla1/nla2/nla3, which are symmetric and have no
            // keypair to label, and omitted every algo genpkey builds through
            // its own key structure rather than a plain label -- hpks-stern,
            // hpke-stern, hpke-stern-kem, hpks-wots, hpks-xmss, hcred, oprf.
            default: throw new CliError("genpkey: unsupported --algo " + algo
                + " (single-label keypairs here: hkex-gf, hpks, hpks-nl, hpke, "
                + "hpke-nl, hpke-nl3, hkex-rnl, hpks-zkp-nl; the stern/wots/"
                + "xmss/hcred/oprf algos are built elsewhere in genpkey)");
        }
    }

    private static String pubLabel(String algo) {
        switch (algo) {
            case "hkex-gf":  return Codec.PEM_HKEX_GF_PUB;
            case "hpks":     return Codec.PEM_HPKS_PUB;
            case "hpks-nl":  return Codec.PEM_HPKS_NL_PUB;
            case "hpke":     return Codec.PEM_HPKE_PUB;
            case "hpke-nl":  return Codec.PEM_HPKE_NL_PUB;
            case "hpke-nl3": return Codec.PEM_HPKE_NL3_PUB;
            case "hkex-rnl": return Codec.PEM_HKEX_RNL_PUB;
            case "hpks-zkp-nl": return Codec.PEM_ZKP_NL_PUB;
            default: throw new CliError("unsupported --algo " + algo);
        }
    }

    private static String algoForPrivLabel(String label) {
        if (label.equals(Codec.PEM_HKEX_GF_PRIV))  return "hkex-gf";
        if (label.equals(Codec.PEM_HPKS_PRIV))     return "hpks";
        if (label.equals(Codec.PEM_HPKS_NL_PRIV))  return "hpks-nl";
        if (label.equals(Codec.PEM_HPKE_PRIV))     return "hpke";
        if (label.equals(Codec.PEM_HPKE_NL_PRIV))  return "hpke-nl";
        if (label.equals(Codec.PEM_HPKE_NL3_PRIV)) return "hpke-nl3";
        throw new CliError("unrecognized private-key label: " + label);
    }


    // -----------------------------------------------------------------
    // genpkey
    // -----------------------------------------------------------------

    /** TODO #379: resolve genpkey's --bits / --level against
     *  KeyLabelTable.PARAM_SETS (generated).  Returns the row's bits (-1 for a
     *  row with no width), 0 when the algorithm has fixed parameters and neither
     *  flag was given, or -2 when --bits goes to the algorithm's own rule
     *  (hpks-zkp-nl).  Every refusal happens here, before any key is generated,
     *  with the message the other three CLIs print.  A row whose ports leave
     *  out "java" is refused naming PARAM_GAP_TODO (TODO #384 closed the
     *  narrow-width gap; the check stays for any row added later). */
    static int resolveKeyParams(String algo, String bitsS, String levelS) {
        java.util.List<String> fixed = Arrays.asList(KeyLabelTable.PARAM_FIXED);
        java.util.List<String> levels = Arrays.asList(KeyLabelTable.PARAM_LEVELS);
        if (fixed.contains(algo)) {
            if (bitsS != null || levelS != null)
                throw new CliError("genpkey: --algo " + algo + " has fixed parameters; "
                                   + "--bits and --level do not apply");
            return 0;
        }
        if (bitsS != null && levelS != null) throw new CliError("genpkey: give --bits or --level, not both");
        java.util.List<String[]> rows = new java.util.ArrayList<>();
        for (String[] r : KeyLabelTable.PARAM_SETS) if (r[0].equals(algo)) rows.add(r);
        if (rows.isEmpty()) return 0;
        String[] row = null, dflt = null;
        for (String[] r : rows) if (r[3].equals("1")) dflt = r;
        if (levelS != null) {
            if (!levels.contains(levelS))
                throw new CliError("genpkey: --level must be one of " + String.join(", ", levels)
                                   + ", got '" + levelS + "'");
            for (String[] r : rows) if (r[2].equals(levelS)) row = r;
            if (row == null) {
                java.util.List<String> avail = new java.util.ArrayList<>();
                for (String l : levels)
                    for (String[] r : rows) if (r[2].equals(l)) { avail.add(l); break; }
                String m = "genpkey: --level " + levelS + " is not available for --algo " + algo
                         + " (available: " + String.join(", ", avail) + ")";
                for (String[] nt : KeyLabelTable.PARAM_LEVEL_NOTES)
                    if (nt[0].equals(algo)) m += "; " + nt[1];
                throw new CliError(m);
            }
        } else if (bitsS != null) {
            if (Arrays.asList(KeyLabelTable.PARAM_OWN_BITS).contains(algo)) return -2;
            java.util.List<String> listed = new java.util.ArrayList<>();
            String firstLevel = null;
            for (String[] r : rows) {
                int b = Integer.parseInt(r[1]);
                if (firstLevel == null && !r[2].isEmpty()) firstLevel = r[2];
                if (b > 0 && r[7].isEmpty()) listed.add(r[1]);
                if (b > 0 && r[1].equals(bitsS)) row = r;
            }
            if (listed.isEmpty())
                throw new CliError("genpkey: --bits does not apply to --algo " + algo
                                   + " (use --level " + firstLevel + ")");
            if (row == null)
                throw new CliError("genpkey: --bits must be one of " + String.join(", ", listed)
                                   + " for --algo " + algo + ", got '" + bitsS + "'");
            if (!row[7].isEmpty())
                throw new CliError("genpkey: --bits " + row[1] + " for --algo " + algo
                                   + " is withdrawn: " + row[7]);
        } else {
            row = dflt;
        }
        if (!Arrays.asList(row[6].split(" ")).contains("java")) {
            java.util.List<String> here = new java.util.ArrayList<>();
            for (String[] r : rows)
                if (Integer.parseInt(r[1]) > 0 && Arrays.asList(r[6].split(" ")).contains("java"))
                    here.add(r[1]);
            throw new CliError("genpkey: --algo " + algo + " at " + row[1] + " bits is not yet "
                               + "supported by this CLI (supported here: " + String.join(", ", here)
                               + "; TODO #" + KeyLabelTable.PARAM_GAP_TODO + ")");
        }
        int bits = Integer.parseInt(row[1]);
        if (bits > 0 && bits < Integer.parseInt(dflt[1]))
            System.err.println("WARNING: --algo " + algo + " at " + bits + " bits is a demonstration "
                               + "width (estimated security: " + row[5] + ")");
        return bits;
    }

    private static void cmdGenpkey(Map<String, String> opt) throws IOException {
        String algo = req(opt, "algo", "genpkey");
        String out = opt.getOrDefault("out", "-");

        resolveSecret(opt, "genpkey", "passphrase", opt.get("passphrase-file"), false);
        // TODO #268.  The count travels in the PEM, so this default only
        // affects what THIS build writes.
        if (opt.containsKey("passphrase")) {
            // TODO #376: an empty passphrase protects nothing; refused.
            if (opt.get("passphrase").isEmpty()) {
                throw new CliError("genpkey: --passphrase must not be empty");
            }
            encPassphrase = opt.get("passphrase");
            encIterations = numArg(opt, "kdf-iterations", 1, PBKDF2_ITER_MAX,
                                   PBKDF2_ITER_DEFAULT, "genpkey");
        } else if (opt.containsKey("kdf-iterations")) {
            throw new CliError("genpkey: --kdf-iterations requires --passphrase");
        }
        // TODO #379: every width comes from the parameter-set table.
        final int pbits = resolveKeyParams(algo, opt.get("bits"), opt.get("level"));

        if (algo.equals("hpks-stern") || algo.equals("hpke-stern")) {
            sternDemoWarning(pbits);
            Stern.SternKeypair kp = SternL.isLong(pbits)            // TODO #382: the long form
                ? SternL.keygen(pbits, RNG) : Stern.sternFKeygen(pbits, RNG);   // TODO #384: n = the row's width
            String label = algo.equals("hpks-stern") ? Codec.PEM_HPKS_STERN_PRIV : Codec.PEM_HPKE_STERN_PRIV;
            writeString(out, Codec.encodeSternPrivKey(label, kp.e, kp.seed, pbits));
            return;
        }
        if (algo.equals("hpke-stern-kem")) {
            Stern.QcMdpcKeypair kp = Stern.qcmdpcKeygen(RNG);
            writeString(out, Codec.encodeKemPrivKey(kp.h0, kp.h1, kp.sup0, kp.sup1));
            return;
        }
        if (algo.equals("hpke-rnl-kem")) {   // TODO #455: the private key is (d, z)
            writeString(out, Codec.encodeRkemPrivKey(RnlKem.keygen(RNG)[1]));
            return;
        }
        if (algo.equals("oprf")) {
            // TODO #385: at the row's width
            int on = pbits > 0 ? pbits : Herradura.N;
            writeString(out, Codec.encodeOprfPrivKey(Oprf.keygen(on, RNG), on));
            return;
        }
        if (algo.equals("hpks-wots")) {
            otsRequireKeyFile("genpkey", out, "--out");   // TODO #420
            byte[] masterSeed = new byte[32];
            RNG.nextBytes(masterSeed);
            writeString(out, Codec.encodeWotsPrivKey(masterSeed, 0));
            writeIdxState(out, 0); // 0 = unused (one-time key)
            System.err.println("HPKS-WOTS: ONE-TIME key — it may sign exactly one message.");
            return;
        }
        if (algo.equals("hcred")) {
            int n = pbits;   // TODO #384: the row's width
            int[] mBase = HerraduraNl.rnlMPoly(n);
            int[] aRand = HerraduraNl.rnlRandPoly(n, HerraduraNl.RNLQ, RNG);
            int[] mBlind = HerraduraNl.rnlPolyAdd(mBase, aRand, HerraduraNl.RNLQ);
            Hcred.UserKeypair kp = Hcred.userKeygen(mBlind, n, RNG);
            BigInteger seedH = new BigInteger(n, RNG).and(Stern.maskFor(n));
            BigInteger syndr = Hcred.syndrome(seedH, kp.e, n);
            writeString(out, Codec.encodeHcredPrivKey(kp.s, kp.c, mBlind, seedH, syndr));
            return;
        }
        if (algo.equals("hpks-xmss")) {
            otsRequireKeyFile("genpkey", out, "--out");   // TODO #420
            int h = numArg(opt, "xmss-height", 1, Codec.XMSS_MAX_H, Xmss.DEFAULT_H, "genpkey");
            // Codec.XMSS_MAX_H's own comment calls itself "genpkey's
            // --xmss-height cap", and until TODO #278 genpkey was the one path
            // that did not apply it — the decode side did.  Unbounded, `1 << h`
            // wraps on Java's int: h = 32 shifts by 32 & 31 = 0, so genpkey
            // reported "h=32, 1 leaves", wrote a ONE-leaf tree labelled h = 32,
            // and exited 0.  Nothing could read it back, Java included.  C, Go
            // and Python all refuse the same input up front.
            System.err.println("Generating XMSS tree (h=" + h + ", " + (1 << h) + " leaves) — may take a moment...");
            byte[] masterSeed = new byte[32];
            RNG.nextBytes(masterSeed);
            Xmss.Keypair kp = Xmss.keygen(masterSeed, h);
            writeString(out, Codec.encodeXmssPrivKey(masterSeed, h, 0, kp.leafHashes));
            writeIdxState(out, 0);
            return;
        }

        if (algo.equals("hpks-zkp-nl")) {
            // TODO #261: ZKP-NL keypair (A private; B, y public).  n defaults to
            // the same 8 the other three CLIs use -- at R = 219 rounds a ZKBoo
            // proof is already ~35 KB there, so a wider n is a deliberate choice
            // rather than a default.
            // n comes from --bits, exactly as in the Python CLI: an omitted
            // --bits means ZKP_NL_DEFAULT_N, because at R = 219 a ZKBoo proof is
            // already ~35 KB at n = 8.  TODO #374: an explicit --bits 256 used to
            // read as omitted and wrote an n = 8 key; it now fails the range check.
            int n = ZKP_NL_DEFAULT_N;
            String nOpt = opt.get("bits");
            if (pbits == -2) {
                // TODO #379: decimal digits only; parseInt used to throw on "abc".
                boolean ok = !nOpt.isEmpty() && nOpt.length() <= 6
                             && nOpt.chars().allMatch(c -> c >= '0' && c <= '9');
                n = ok ? Integer.parseInt(nOpt) : -1;
                if (n <= 0 || n % 2 != 0 || n > ZKP_NL_MAX_N) {
                    throw new CliError("genpkey hpks-zkp-nl: --bits must be a positive even "
                        + "integer <= " + ZKP_NL_MAX_N + ", got " + nOpt);
                }
            }
            BigInteger[] kp = ZkpNl.keygen(n, RNG);
            writeString(out, Codec.encodeZkpNlPrivKey(kp[0], kp[1], kp[2], n));
            return;
        }

        if (algo.equals("hkex-rnl")) {
            // Ring dimension is independent of the derived key width (TODO #223);
            // the parameter-set table chooses it (TODO #379).
            int n = pbits;
            int[] mBase = HerraduraNl.rnlMPoly(n);
            int[] aRand = HerraduraNl.rnlRandPoly(n, HerraduraNl.RNLQ, RNG);
            int[] mBlind = HerraduraNl.rnlPolyAdd(mBase, aRand, HerraduraNl.RNLQ);
            HerraduraNl.RnlKeypair kp = HerraduraNl.rnlKeygen(mBlind, n, HerraduraNl.RNLQ, HerraduraNl.RNLP, RNG);
            byte[] nA = new byte[32];
            RNG.nextBytes(nA);
            writeString(out, Codec.encodeRnlPrivKey(kp.s, mBlind, n, nA));
            return;
        }

        String label = privLabel(algo); // validates algo as a side effect
        // TODO #384: the GF(2^n) family at the row's width.
        int nb = pbits > 0 ? pbits : Herradura.N;
        BitArray priv = BitArray.random(nb, RNG);
        BitArray pub = Herradura.hkexGfPubkey(priv); // same keypair shape for hkex-gf/hpks(-nl)/hpke(-nl)
        String pem = Codec.encodePrivKey(label, priv.toBigInteger(), pub.toBigInteger(), nb);
        writeString(out, pem);
    }

    /** TODO #488: Stern-F's stderr warning, built from the key's own N and
     *  KeyLabelTable.PARAM_SETS; the same words in all four CLIs. */
    private static void sternDemoWarning(int n) {
        String sec = "not estimated";
        int n128 = 0;
        for (String[] r : KeyLabelTable.PARAM_SETS) {
            if (!r[0].equals("hpks-stern")) continue;
            if (r[2].equals("128")) n128 = Integer.parseInt(r[1]);
            if (Integer.parseInt(r[1]) == n) sec = r[5];
        }
        if (n >= n128) {
            System.err.println("WARNING: Stern-F at N=" + n + " is the 128-bit parameter set, but the "
                + "implementation is demo-only (its secret-dependent steps are not all "
                + "constant-time). Do not use for production.");
        } else {
            System.err.println("WARNING: Stern-F at N=" + n + " is a demonstration parameter set "
                + "(estimated security: " + sec + "); the 128-bit set is N=" + n128
                + " (genpkey --level 128). Do not use for production.");
        }
    }

    // -----------------------------------------------------------------
    // pkey
    // -----------------------------------------------------------------

    /** TODO #487: seal an existing cleartext private key in the envelope
     * genpkey --passphrase writes: the file's own bytes, so pkey --decrypt
     * returns it unchanged.  The refusals read the same in all four CLIs. */
    private static void pkeyEncrypt(String in, String out, String passphrase, int iters)
            throws IOException {
        if ("-".equals(in)) throw new CliError("pkey --encrypt: --in must name a file");
        if (passphrase == null) throw new CliError("pkey --encrypt: --passphrase required");
        if (passphrase.isEmpty()) throw new CliError("pkey --encrypt: --passphrase must not be empty");
        String lbl = Codec.pemUnwrap(readString(in)).label;
        if (lbl.endsWith(" PUBLIC KEY")) {
            throw new CliError("pkey: '" + lbl + "' is a public key (pkey reads a private key)");
        }
        if (lbl.equals(Codec.PEM_ENC_PRIV)) {
            throw new CliError("pkey --encrypt: " + in + " is already a passphrase-encrypted private key");
        }
        if (!"-".equals(out)) {
            // By identity, so a second path or a hard link to the key is caught.
            Path pi = Paths.get(in), po = Paths.get(out);
            if (Files.exists(po) && Files.isSameFile(pi, po)) {
                throw new CliError("pkey --encrypt: --out names the same file as --in");
            }
        }
        // The key must decode, and yield its public key, as pkey --pubout would.
        Map<String, String> check = new java.util.HashMap<>();
        check.put("in", in);
        check.put("pubout", "true");
        pkeyCheckOnly = true;
        try {
            cmdPkey(check);
        } finally {
            pkeyCheckOnly = false;
        }
        byte[] raw = readBytes(in);
        String text = new String(raw, java.nio.charset.StandardCharsets.US_ASCII);
        Arrays.fill(raw, (byte) 0);
        writeString(out, encryptPemText(text, passphrase, iters));
    }

    private static void cmdPkey(Map<String, String> opt) throws IOException {
        String in = req(opt, "in", "pkey");
        String out = opt.getOrDefault("out", "-");

        resolveSecret(opt, "pkey", "passphrase", opt.get("passphrase-file"), "-".equals(in),
                      opt.containsKey("encrypt"));
        if (opt.containsKey("kdf-iterations") && !opt.containsKey("encrypt")) {
            throw new CliError("pkey: --kdf-iterations requires --encrypt");
        }
        if (opt.containsKey("encrypt")) {
            if (opt.containsKey("decrypt") || opt.containsKey("pubout") || opt.containsKey("text")) {
                throw new CliError("pkey --encrypt: give it alone, without --decrypt, --pubout or --text");
            }
            int iters = numArg(opt, "kdf-iterations", 1, PBKDF2_ITER_MAX,
                               PBKDF2_ITER_DEFAULT, "pkey");
            pkeyEncrypt(in, out, opt.get("passphrase"), iters);
            return;
        }
        // TODO #268: --decrypt reverses genpkey --passphrase, recovering the
        // PEM byte-for-byte so it can be fed to any other subcommand
        // unmodified.  Its own mode, not a modifier of --pubout/--text.
        if (opt.containsKey("decrypt")) {
            if (!opt.containsKey("passphrase")) {
                throw new CliError("pkey --decrypt: --passphrase required");
            }
            writeString(out, decryptPemFile(in, opt.get("passphrase")));
            return;
        }
        if (opt.containsKey("passphrase")) {
            throw new CliError("pkey: --passphrase is only meaningful with --decrypt or --encrypt");
        }

        String pemIn = readString(in);
        Codec.PemBlock block = Codec.pemUnwrap(pemIn);
        // TODO #386: a public key is refused by label, in the same words in
        // all four CLIs.
        if (block.label.endsWith(" PUBLIC KEY")) {
            throw new CliError("pkey: '" + block.label + "' is a public key (pkey reads a private key)");
        }
        // FAIL CLOSED (TODO #268).  An envelope IS a DER SEQUENCE, so without
        // this it parses cleanly and its salt/iterations/nonce are read as
        // though they were key material -- a wrong answer with exit 0.
        if (block.label.equals(Codec.PEM_ENC_PRIV)) {
            throw new CliError(in + " is a passphrase-encrypted private key; decrypt it "
                + "first with `pkey --decrypt --passphrase ... --in " + in + " --out plain.pem`");
        }

        // TODO #374: an OPRF server key has --text but no public half; it fell
        // through to "unrecognized private-key label".
        if (block.label.equals(Codec.PEM_OPRF_PRIV)) {
            if (pkeyCheckOnly) {
                Codec.decodeOprfPrivKey(pemIn);   // validates it; no public half
                return;
            }
            if (opt.containsKey("pubout")) {
                throw new CliError("pkey --pubout: oprf has no public key");
            }
            Codec.PubKey ok = Codec.decodeOprfPrivKey(pemIn);   // validates the key
            System.out.println("algorithm : oprf");
            System.out.println("bits      : " + ok.nbits);   // TODO #385: the key's own
            printParamLines("oprf", ok.nbits);
            return;
        }

        if (block.label.equals(Codec.PEM_HPKS_STERN_PRIV) || block.label.equals(Codec.PEM_HPKE_STERN_PRIV)) {
            Codec.SternPrivKey pk = Codec.decodeSternPrivKey(pemIn, block.label);
            BigInteger syndrome = SternL.isLong(pk.nbits) ? SternL.syndrome(pk.seed, pk.e, pk.nbits)
                                                          : Stern.sternSyndrome(pk.seed, pk.e, pk.nbits);
            String pubLabel = block.label.equals(Codec.PEM_HPKS_STERN_PRIV) ? Codec.PEM_HPKS_STERN_PUB : Codec.PEM_HPKE_STERN_PUB;
            if (opt.containsKey("pubout")) {
                writeString(out, Codec.encodeSternPubKey(pubLabel, syndrome, pk.seed, pk.nbits));
            } else if (opt.containsKey("text")) {
                // TODO #386: the other three's fields (n, e_int, seed)
                String sa = block.label.equals(Codec.PEM_HPKS_STERN_PRIV) ? "hpks-stern" : "hpke-stern";
                System.out.println("algorithm : " + sa);
                System.out.println("n         : " + pk.nbits);
                System.out.println("e_int     : " + hex(pk.e, pk.nbits / 4));
                System.out.println("seed      : " + hex(pk.seed, pk.nbits / 4));
                printParamLines(sa, pk.nbits);
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            return;
        }

        if (block.label.equals(Codec.PEM_HPKE_STERN_KEM_PRIV)) {
            Codec.KemPrivKey pk = Codec.decodeKemPrivKey(pemIn);
            BigInteger hPub = Stern.qcmdpcPubFromPriv(pk.h0, pk.h1);
            if (opt.containsKey("pubout")) {
                writeString(out, Codec.encodeKemPubKey(hPub));
            } else if (opt.containsKey("text")) {
                System.out.println("algorithm : hpke-stern-kem");
                System.out.println("r         : " + pk.r);
                System.out.println("d         : " + pk.d);
                printParamLines("hpke-stern-kem", -1);
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            return;
        }

        if (block.label.equals(Codec.PEM_HPKE_RNL_KEM_PRIV)) {   // TODO #455
            byte[] sk = Codec.decodeRkemPrivKey(pemIn);
            if (opt.containsKey("pubout")) {
                // The private key is the seed pair; the public key is re-derived.
                byte[] pk = RnlKem.keygenDet(Arrays.copyOfRange(sk, 0, 32), Arrays.copyOfRange(sk, 32, 64))[0];
                writeString(out, Codec.encodeRkemPubKey(pk));
            } else if (opt.containsKey("text")) {
                System.out.println("algorithm : hpke-rnl-kem");
                System.out.println("n         : " + HerraduraNl.RNLN);
                System.out.println("p         : " + RnlKem.P);
                System.out.println("T         : " + RnlKem.T);
                printParamLines("hpke-rnl-kem", -1);
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            Arrays.fill(sk, (byte) 0);
            return;
        }

        if (block.label.equals(Codec.PEM_HPKS_XMSS_PRIV)) {
            Codec.XmssPrivKey pk = Codec.decodeXmssPrivKey(pemIn);
            if (opt.containsKey("pubout")) {
                writeString(out, Codec.encodeXmssPubKey(pk.root, pk.h));
            } else if (opt.containsKey("text")) {
                System.out.println("algorithm : hpks-xmss");
                System.out.println("h         : " + pk.h + " (" + (1 << pk.h) + " leaves)");
                System.out.println("root      : " + hexBytes(pk.root));
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            return;
        }

        if (block.label.equals(Codec.PEM_HPKS_WOTS_PRIV)) {
            Codec.WotsPrivKey pk = Codec.decodeWotsPrivKey(pemIn);
            if (opt.containsKey("pubout")) {
                Wots.Keypair kp = Wots.keygen(pk.masterSeed, pk.leafIdx);
                writeString(out, Codec.encodeWotsPubKey(kp.pk));
            } else if (opt.containsKey("text")) {
                System.out.println("algorithm : hpks-wots");
                System.out.println("leaf_idx  : " + pk.leafIdx);
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            return;
        }

        if (block.label.equals(Codec.PEM_HCRED_PRIV)) {
            Codec.HcredPrivKey pk = Codec.decodeHcredPrivKey(pemIn);
            if (opt.containsKey("pubout")) {
                writeString(out, Codec.encodeHcredPubKey(pk.c, pk.m, pk.seedH, pk.syndr));
            } else if (opt.containsKey("text")) {
                System.out.println("algorithm : hcred");
                System.out.println("n         : " + pk.n);
                System.out.println("seed_H    : " + hex(pk.seedH, pk.n / 4));   // TODO #386
                System.out.println("syndr     : " + hex(pk.syndr, pk.n / 8));
                System.out.println("W (weight): " + Hcred.phi(pk.s).bitCount());
                printParamLines("hcred", pk.n);
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            return;
        }

        if (block.label.equals(Codec.PEM_ZKP_NL_PRIV)) {
            Codec.ZkpNlPrivKey pk = Codec.decodeZkpNlPrivKey(pemIn);
            if (opt.containsKey("pubout")) {
                writeString(out, Codec.encodeZkpNlPubKey(pk.b, pk.y, pk.n));
            } else if (opt.containsKey("text")) {
                System.out.println("algorithm : hpks-zkp-nl");
                int w = 2 * ((pk.n + 7) / 8);                        // TODO #386
                System.out.println("n         : " + pk.n);
                System.out.println("A (priv)  : " + hex(pk.a, w));
                System.out.println("B (pub)   : " + hex(pk.b, w));
                System.out.println("y (pub)   : " + hex(pk.y, w));
                printParamLines("hpks-zkp-nl", pk.n);
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            return;
        }

        if (block.label.equals(Codec.PEM_HKEX_RNL_PRIV)) {
            Codec.RnlPrivKey pk = Codec.decodeRnlPrivKey(pemIn);
            int[] c = HerraduraNl.hkexRnlDeriveC(pk.mBlind, pk.s, pk.n);
            if (opt.containsKey("pubout")) {
                writeString(out, Codec.encodeRnlPubKey(c, pk.mBlind, pk.n, pk.nA));
            } else if (opt.containsKey("text")) {
                System.out.println("algorithm : hkex-rnl");
                // TODO #387: the whole packed s and C, as the other three
                System.out.println("n         : " + pk.n);
                System.out.println("s_packed  : " + packedHex(pk.s, 4));
                System.out.println("C_packed  : " + packedHex(c, 2));
                if (Codec.derParseSeq(block).size() >= 4)          // a key that carries n_A
                    System.out.println("n_A       : " + hexBytes(pk.nA));
                printParamLines("hkex-rnl", pk.n);
            } else {
                throw new CliError("pkey: specify --pubout or --text");
            }
            return;
        }

        String algo = algoForPrivLabel(block.label);
        Codec.PrivKey pk = Codec.decodePrivKey(pemIn, block.label);

        if (opt.containsKey("pubout")) {
            String pem = Codec.encodePubKey(pubLabel(algo), pk.pub, pk.nbits);
            writeString(out, pem);
        } else if (opt.containsKey("text")) {
            int hexWidth = pk.nbits / 4;
            System.out.println("algorithm : " + algo);
            System.out.println("bits      : " + pk.nbits);
            System.out.println("private   : " + hex(pk.priv, hexWidth));
            System.out.println("public    : " + hex(pk.pub, hexWidth));
            printParamLines(algo, pk.nbits);
        } else {
            throw new CliError("pkey: specify --pubout or --text");
        }
    }

    // -----------------------------------------------------------------
    // kex (hkex-gf only)
    // -----------------------------------------------------------------

    private static void cmdKex(Map<String, String> opt) throws IOException {
        String algo = req(opt, "algo", "kex");
        if (algo.equals("hkex-rnl")) {
            cmdKexRnl(opt);
            return;
        }
        if (algo.equals("hybrid-rnl-stern")) {
            cmdKexHybrid(opt);
            return;
        }
        if (!algo.equals("hkex-gf")) {
            throw new CliError("kex: unsupported --algo " + algo
                + " (this Java CLI covers hkex-gf, hkex-rnl, hybrid-rnl-stern)");
        }
        boolean kdfOn = kdfRequested(opt);
        String ourPath = req(opt, "our", "kex");
        String theirPath = req(opt, "their", "kex");
        String out = req(opt, "out", "kex");

        String ourPem = readString(ourPath);
        Codec.PemBlock ourBlock = Codec.pemUnwrap(ourPem);
        Codec.PrivKey our = Codec.decodePrivKey(ourPem, ourBlock.label);

        String theirPem = readString(theirPath);
        Codec.PemBlock theirBlock = Codec.pemUnwrap(theirPem);
        Codec.PubKey their = Codec.decodePubKey(theirPem, theirBlock.label);

        if (our.nbits != their.nbits) {   // worded as in the other three CLIs (TODO #383)
            throw new CliError("kex: their public key n is " + their.nbits + ", our private key n is " + our.nbits);
        }
        BitArray sk = Herradura.hkexGfAgree(BitArray.fromBigInteger(our.priv, our.nbits),
                                            BitArray.fromBigInteger(their.pub, their.nbits));
        if (sk == null) {
            throw new CliError("kex: their public key is the GF(2^n)* identity/zero element (rejected: degenerate key)");
        }
        BigInteger skInt = applyKdf(sk.toBigInteger(), our.nbits, kdfOn);
        // TODO #389: with --kdf the session key is the whole 256-bit digest at
        // every width, labelled n = 256; without it, the raw n-bit g^ab.
        String pem = Codec.encodeSessionKey(skInt, kdfOn ? 256 : our.nbits);
        writeString(out, pem);
    }

    /** HKEX-RNL is two-round: Bob (our=Bob priv, their=Alice pub) responds
     * first with an RNL RESPONSE PEM; Alice (our=Alice priv, their=Bob's
     * RNL RESPONSE) completes the handshake into a plain SESSION KEY PEM. */
    /* TODO #456: the responder step takes no --our.  It publishes hint[i], a
     * 2-bit readout of (s_B * lift(C_A))[i] for n/2 coefficients, and C_A is
     * PEER-SUPPLIED, so a REUSED s_B is recovered outright -- three handshakes
     * whose C_A's are each individually uniform over Z_p^n suffice, and no
     * per-element guard sees it.  The responder never needed a stored key:
     * C_B = round_p(m_A * s_B) is derived from ALICE's m_blind.  Refusing --our
     * rather than ignoring it keeps an old script from silently passing a key
     * that is no longer read. */
    private static void kexNoResponderKey(String algo, String ourPath) {
        if (ourPath != null) {
            throw new CliError("kex " + algo + ": the responder step takes no --our "
                + "(TODO #456): its HKEX-RNL private key is sampled per handshake and "
                + "discarded, so there is no key to reuse.  Re-run without --our; "
                + "`--their` stays the peer's PUBLIC KEY and `--out` the RESPONSE PEM.  "
                + "(--our is still required for the initiator's completing step, where "
                + "`--their` is a RESPONSE PEM.)");
        }
    }

    /* The initiator's completing step, which DOES read a stored key: --our
     * stopped being required up front when the responder stopped taking one. */
    private static Codec.RnlPrivKey kexOurRnlKey(String algo, String ourPath)
            throws IOException {
        if (ourPath == null) {
            throw new CliError("kex " + algo + ": --our required (the initiator's own "
                + "HKEX-RNL private key)");
        }
        String ourPem = readString(ourPath);
        Codec.PemBlock ourBlock = Codec.pemUnwrap(ourPem);
        if (!ourBlock.label.equals(Codec.PEM_HKEX_RNL_PRIV)) {
            throw new CliError("kex " + algo + ": --our must be an HKEX-RNL PRIVATE KEY, got "
                + ourBlock.label);
        }
        return Codec.decodeRnlPrivKey(ourPem);
    }


    private static void cmdKexRnl(Map<String, String> opt) throws IOException {
        boolean sp800227 = "sp800227".equals(opt.get("kdf"));   // TODO #442
        boolean kdfOn = !sp800227 && kdfRequested(opt);
        String ourPath = opt.get("our");          // TODO #456: responder takes none
        String theirPath = req(opt, "their", "kex");
        String out = req(opt, "out", "kex");

        String theirPem = readString(theirPath);
        Codec.PemBlock theirBlock = Codec.pemUnwrap(theirPem);

        if (theirBlock.label.equals(Codec.PEM_HKEX_RNL_PUB)) {
            // ── STEP 1: Bob responds to Alice's public key ──────────────
            kexNoResponderKey("hkex-rnl", ourPath);
            Codec.RnlPubKey their = Codec.decodeRnlPubKey(theirPem);
            if (!HerraduraNl.rnlValidateMBlind(their.mBlind, HerraduraNl.RNLQ)) {
                throw new CliError("kex hkex-rnl: peer m_blind failed entropy check — possible substitution attack");
            }
            // TODO #456: sample (s_B, C_B = round_p(m_A * s_B)) for THIS
            // handshake.  A stored s_B would be recovered from the hint.
            HerraduraNl.RnlKeypair bob = HerraduraNl.rnlKeygen(
                their.mBlind, their.n, HerraduraNl.RNLQ, HerraduraNl.RNLP, RNG);
            int[] cB = bob.c;
            if (!HerraduraNl.rnlValidatePub(their.c)) {
                throw new CliError("kex hkex-rnl: peer C failed entropy check (rejected: degenerate key)");
            }
            HerraduraNl.RnlAgreeResult agree = HerraduraNl.rnlAgree(
                bob.s, their.c, HerraduraNl.RNLQ, HerraduraNl.RNLP, HerraduraNl.RNLPP,
                their.n, rnlKeyBits(their.n));
            byte[] nB = new byte[32];
            RNG.nextBytes(nB);
            BigInteger kB = HerraduraNl.rnlContributoryKdf(agree.key, rnlKeyBits(their.n), their.nA, nB);
            kB = sp800227
                ? rnlSp800227Kdf(kB, their.c, their.mBlind, cB, agree.hint, their.n)
                : applyKdf(kB, rnlSessionBits(their.n), kdfOn);
            writeString(out, Codec.encodeRnlResponse(kB, cB, agree.hint, their.n, nB));
        } else if (theirBlock.label.equals(Codec.PEM_RNL_RESPONSE)) {
            // ── STEP 2: Alice completes the handshake ────────────────────
            Codec.RnlPrivKey our = kexOurRnlKey("hkex-rnl", ourPath);
            Codec.RnlResponse resp = Codec.decodeRnlResponse(theirPem);
            if (our.n != resp.n) {
                throw new CliError("kex hkex-rnl: ring size mismatch (ours=" + our.n + ", response=" + resp.n + ")");
            }
            if (!HerraduraNl.rnlValidatePub(resp.cB)) {
                throw new CliError("kex hkex-rnl: peer C failed entropy check (rejected: degenerate key)");
            }
            BigInteger kA = HerraduraNl.rnlAgree(
                our.s, resp.cB, HerraduraNl.RNLQ, HerraduraNl.RNLP, HerraduraNl.RNLPP,
                our.n, rnlKeyBits(our.n), resp.hint);
            BigInteger kAInt = HerraduraNl.rnlContributoryKdf(kA, rnlKeyBits(our.n), our.nA, resp.nB);
            if (sp800227) {
                // C_A is not in the response: re-derive it as Python does.
                int[] cA = HerraduraNl.hkexRnlDeriveC(our.mBlind, our.s, our.n);
                kAInt = rnlSp800227Kdf(kAInt, cA, our.mBlind, resp.cB, resp.hint, our.n);
            } else {
                kAInt = applyKdf(kAInt, rnlSessionBits(our.n), kdfOn);
            }
            writeString(out, Codec.encodeSessionKey(kAInt, rnlSessionBits(our.n)));
        } else {
            throw new CliError("kex hkex-rnl: --their must be an HKEX-RNL PUBLIC KEY or RESPONSE PEM, got "
                + theirBlock.label);
        }
    }


    /**
     * {@code kex --algo hybrid-rnl-stern} (TODO #162/#165; ported TODO #261).
     *
     * <p>Two independent post-quantum assumptions run side by side — HKEX-RNL
     * (lattice) and HPKE-Stern-KEM/QC-MDPC (code-based) — combined through the
     * SP 800-227 §4.6-shaped combiner in
     * {@link HerraduraNl#hybridRnlSternCombine}, which binds both secrets to the
     * whole public transcript rather than naively hashing K1||K2.
     *
     * <p>Alice therefore needs TWO stored keys: her HKEX-RNL keypair (--our /
     * --their) and her QC-MDPC KEM keypair (--our-kem / --their-kem).  Bob stores
     * NEITHER as a long-lived key: since v22.0.0 his RNL secret is sampled for the
     * handshake (--our is refused on the responder step, TODO #456) and the KEM half
     * only ever needed Alice's public key.
     *
     * <p>Demo-only, as in the other three CLIs: the KEM half's decoding-failure
     * rate at r = 523 is ~2^-8.6 where IND-CCA2 needs 2^-128 (SECURITY.md).
     * Since TODO #235 a decoding failure is SILENT — implicit rejection means
     * decapsulation always returns a key, so a DFR event surfaces as a session
     * key the peer disagrees with, never as an error here.
     */
    private static void cmdKexHybrid(Map<String, String> opt) throws IOException {
        boolean kdfOn = kdfRequested(opt);
        String ourPath = opt.get("our");          // TODO #456: responder takes none
        String theirPath = req(opt, "their", "kex");
        String out = req(opt, "out", "kex");

        String theirPem = readString(theirPath);
        Codec.PemBlock theirBlock = Codec.pemUnwrap(theirPem);

        if (theirBlock.label.equals(Codec.PEM_HKEX_RNL_PUB)) {
            // ── STEP 1: Bob responds — encapsulator for both components ──
            kexNoResponderKey("hybrid-rnl-stern", ourPath);
            String theirKem = opt.get("their-kem");
            if (theirKem == null) {
                throw new CliError("kex hybrid-rnl-stern: --their-kem required "
                    + "(Alice's HPKE-Stern-KEM public key)");
            }
            Codec.RnlPubKey their = Codec.decodeRnlPubKey(theirPem);
            if (!HerraduraNl.rnlValidateMBlind(their.mBlind, HerraduraNl.RNLQ)) {
                throw new CliError("kex hybrid-rnl-stern: peer m_blind failed entropy check "
                    + "— possible substitution attack");
            }
            Codec.KemPubKey kemPub = Codec.decodeKemPubKey(readString(theirKem));

            // TODO #456: the RNL half's responder keypair, sampled per handshake.
            HerraduraNl.RnlKeypair bob = HerraduraNl.rnlKeygen(
                their.mBlind, their.n, HerraduraNl.RNLQ, HerraduraNl.RNLP, RNG);
            int[] cB = bob.c;
            if (!HerraduraNl.rnlValidatePub(their.c)) {
                throw new CliError("kex hybrid-rnl-stern: peer C failed entropy check (rejected: degenerate key)");
            }
            HerraduraNl.RnlAgreeResult agree = HerraduraNl.rnlAgree(
                bob.s, their.c, HerraduraNl.RNLQ, HerraduraNl.RNLP, HerraduraNl.RNLPP,
                their.n, rnlKeyBits(their.n));
            byte[] nB = new byte[32];
            RNG.nextBytes(nB);
            BigInteger k1 = HerraduraNl.rnlContributoryKdf(agree.key, rnlKeyBits(their.n),
                                                            their.nA, nB);
            k1 = applyKdf(k1, rnlSessionBits(their.n), kdfOn);

            Stern.QcMdpcEncapResult enc = Stern.qcmdpcEncap(kemPub.hPub, RNG);

            int[] hintUsed = java.util.Arrays.copyOf(agree.hint,
                Math.min(agree.hint.length, their.n / 2));
            BigInteger k = HerraduraNl.hybridRnlSternCombine(
                k1, enc.k, their.c, their.mBlind, cB, hintUsed,
                kemPub.hPub, enc.syn, enc.c1, rnlSessionBits(their.n), Stern.QCMDPC_R);
            writeString(out, Codec.encodeHybridResponse(k, cB, hintUsed, their.n, nB,
                                                         enc.syn, enc.c1, Stern.QCMDPC_R));
        } else if (theirBlock.label.equals(Codec.PEM_HYBRID_RESPONSE)) {
            // ── STEP 2: Alice completes — decapsulator for the KEM half ──
            Codec.RnlPrivKey our = kexOurRnlKey("hybrid-rnl-stern", ourPath);
            String ourKem = opt.get("our-kem");
            if (ourKem == null) {
                throw new CliError("kex hybrid-rnl-stern: --our-kem required "
                    + "(Alice's own HPKE-Stern-KEM private key)");
            }
            Codec.HybridResponse resp = Codec.decodeHybridResponse(theirPem);
            if (our.n != resp.n) {
                throw new CliError("kex hybrid-rnl-stern: ring size mismatch (ours=" + our.n
                    + ", response=" + resp.n + ")");
            }
            Codec.KemPrivKey kemPriv = Codec.decodeKemPrivKey(readString(ourKem));
            BigInteger hPub = Stern.qcmdpcPubFromPriv(kemPriv.h0, kemPriv.h1);
            int[] cA = HerraduraNl.hkexRnlDeriveC(our.mBlind, our.s, our.n);

            if (!HerraduraNl.rnlValidatePub(resp.cB)) {
                throw new CliError("kex hybrid-rnl-stern: peer C failed entropy check (rejected: degenerate key)");
            }
            BigInteger k1raw = HerraduraNl.rnlAgree(
                our.s, resp.cB, HerraduraNl.RNLQ, HerraduraNl.RNLP, HerraduraNl.RNLPP,
                our.n, rnlKeyBits(our.n), resp.hint);
            BigInteger k1 = HerraduraNl.rnlContributoryKdf(k1raw, rnlKeyBits(our.n),
                                                            our.nA, resp.nB);
            k1 = applyKdf(k1, rnlSessionBits(our.n), kdfOn);

            // Implicit rejection (TODO #235): decapsulation always yields a key.
            BigInteger k2 = Stern.qcmdpcDecapBgf(resp.syn, resp.c1, kemPriv.sup0, kemPriv.sup1);

            BigInteger k = HerraduraNl.hybridRnlSternCombine(
                k1, k2, cA, our.mBlind, resp.cB, resp.hint, hPub, resp.syn, resp.c1,
                rnlSessionBits(our.n), resp.rQc);
            writeString(out, Codec.encodeSessionKey(k, rnlSessionBits(our.n)));
        } else {
            throw new CliError("kex hybrid-rnl-stern: --their must be an HKEX-RNL PUBLIC KEY "
                + "or HYBRID-RNL-STERN RESPONSE PEM, got " + theirBlock.label);
        }
    }

    // -----------------------------------------------------------------
    // enc / dec (hske symmetric, hpke asymmetric)
    // -----------------------------------------------------------------

    /** Symmetric-ciphertext DER: SEQUENCE(format_tag=0, E, nbits) — matches
     * src/python/herradura_cli.py's _encode_sym_ct's format-tag-0 case (no
     * nonce/tag; hske-nla1/nla2's tagged variants are out of scope here). */
    private static String encodeSymCt(BigInteger e, int nbits) {
        byte[] der = Codec.derSeq(Codec.derInt(BigInteger.ZERO, -1),
                                   Codec.derInt(e, nbits / 8),
                                   Codec.derInt(BigInteger.valueOf(nbits), -1));
        return Codec.pemWrap(Codec.PEM_CIPHERTEXT, der);
    }

    /** Symmetric-ciphertext DER with a nonce, format tag 1 — matches
     * src/python/herradura_cli.py's _encode_sym_ct's hske-nla1 (non-AEAD) case. */
    private static String encodeSymCtNonce(BigInteger e, BigInteger nonce, int nbits) {
        byte[] der = Codec.derSeq(Codec.derInt(BigInteger.ONE, -1),
                                   Codec.derInt(nonce, nbits / 8),
                                   Codec.derInt(e, nbits / 8),
                                   Codec.derInt(BigInteger.valueOf(nbits), -1));
        return Codec.pemWrap(Codec.PEM_CIPHERTEXT, der);
    }

    /** Symmetric-ciphertext DER with a nonce and a 32-byte auth tag, format
     * tag 2 — matches herradura_cli.py's _encode_sym_ct's hske-nla1 AEAD case
     * (TODO #273).  The auth tag is a fixed 32 bytes regardless of nbits: it
     * is an HFSCX-256 output, not a key-width-sized field. */
    private static String encodeSymCtAead(BigInteger e, BigInteger nonce,
                                          BigInteger authTag, int nbits) {
        byte[] der = Codec.derSeq(Codec.derInt(BigInteger.valueOf(2), -1),
                                   Codec.derInt(nonce, nbits / 8),
                                   Codec.derInt(e, nbits / 8),
                                   Codec.derInt(authTag, 32),
                                   Codec.derInt(BigInteger.valueOf(nbits), -1));
        return Codec.pemWrap(Codec.PEM_CIPHERTEXT, der);
    }

    /** Returns {E, nbits, nonce_or_null, authTag_or_null} for format tags
     * 0, 1 and 2 (TODO #273 added 2). */
    /** HSKE-NL-A1's plain mode ran at any width but 256 only by accident until
     * TODO #314: below 256 the four ports produced four different keystreams,
     * so #313 refused every width but 256 in all four CLIs.  Pass 6 RELAXED
     * that refusal — C, Go, Python and this port now agree octet for octet at
     * 32, 64, 128 and 256 — and what is left is the width's own validity
     * (BITARRAY.md §2) plus the rule that a width is never coerced (§3).  The
     * refusal is not merely deleted: a width that is not a legal BitArray
     * width was never representable, and a ciphertext whose declared width
     * disagrees with the key is a MIXED WIDTH, which §3 makes an error rather
     * than something to resolve by preferring one of the two.  This port is
     * the one whose {@code dec} used to return an ALL-ZERO plaintext and exit
     * 0 at a narrow width.  See MIGRATING.md §23. */
    private static final int NLA1_MIN_WIDTH = 16;
    private static final int NLA1_MAX_WIDTH = BitArray.BA_MAX_BITS;

    /**
     * Throws unless {@code nbits} is 256 (TODO #356).  hske, hske-nla2,
     * hske-nla3 and twk (both tweak forms) agree across the four CLIs at 256 bits only: below
     * it C zero-extended the key while Go and Python ran at its width, and
     * NL-FSCX v2's inverse M^(n/2 - 1) is M^-1 only at powers of two.
     * MIGRATING.md §27.
     */
    private static void sym256OK(int nbits, String ctx, String carrier) {
        if (nbits != Herradura.N) {
            throw new CliError(ctx + ": requires a " + Herradura.N + "-bit " + carrier
                + "; got " + nbits + "-bit");
        }
    }

    /** The ciphertext's declared width as an int, saturating (a DER INTEGER is unbounded). */
    private static int declaredWidth(BigInteger nbits) {
        return nbits.min(BigInteger.valueOf(Integer.MAX_VALUE)).intValue();
    }

    /** Throws unless {@code nbits} is a legal BitArray width (BITARRAY.md §2). */
    private static void nla1WidthOK(int nbits, String ctx, String carrier) {
        if (nbits % 8 != 0 || nbits < NLA1_MIN_WIDTH || nbits > NLA1_MAX_WIDTH) {
            throw new CliError(ctx + ": hske-nla1 " + carrier + " width must be a "
                + "multiple of 8 between " + NLA1_MIN_WIDTH + " and " + NLA1_MAX_WIDTH
                + "; got " + nbits + "-bit (BITARRAY.md §2)");
        }
    }

    /** Throws unless the ciphertext's declared width matches the key's. */
    private static void nla1SameWidth(int keyN, int ctN, String ctx) {
        if (keyN != ctN) {
            throw new CliError(ctx + ": hske-nla1 ciphertext declares " + ctN
                + "-bit, key is " + keyN + "-bit (BITARRAY.md §3: a mixed width "
                + "is never coerced)");
        }
    }

    /** TODO #459: the format tags each symmetric --algo writes, and each tag's
     * item count.  A reader accepts only its own tags: before #459 hske /
     * hske-nla2 / hske-nla3 read tag 1 or 2 ignoring the nonce and auth tag.
     * Tag 0 stays shared by hske, hske-nla2 and hske-nla3 (SPEC.md 5.1).  Same
     * rule and words as the other three CLIs.  Returns the tag. */
    private static int symCtTagOK(String algo, List<BigInteger> ints) {
        String[] writers = { "hske, hske-nla2 or hske-nla3", "hske-nla1",
                             "hske-nla1 or hske-nla3 with --aead" };
        String[] elsewhere = { "hske-duplex", "hske-duplex3", "hske-otp" };
        int[] items = { 3, 4, 5 };
        if (ints.isEmpty()) throw new CliError("dec: empty ciphertext");
        if (ints.get(0).compareTo(BigInteger.valueOf(255)) > 0) {
            throw new CliError("dec: unknown ciphertext format tag (above 255)");
        }
        int t = ints.get(0).intValue();
        if (t >= 3 && t <= 5) {
            throw new CliError("dec: this is an " + elsewhere[t - 3] + " ciphertext (format tag "
                + t + "); use --algo " + elsewhere[t - 3]);
        }
        if (t > 2) throw new CliError("dec: unknown ciphertext format tag " + t);
        boolean ok = algo.equals("hske-nla1") ? (t == 1 || t == 2)
                   : algo.equals("hske-nla3") ? (t == 0 || t == 2)
                   : t == 0;
        if (!ok) {
            throw new CliError("dec: --algo " + algo + " does not read format tag " + t
                + " (written by " + writers[t] + ")");
        }
        if (ints.size() != items[t]) {
            throw new CliError("dec: format tag " + t + " has " + items[t]
                + " items, this ciphertext has " + ints.size());
        }
        return t;
    }

    private static BigInteger[] decodeSymCt(String pem, String algo) {
        Codec.PemBlock b = Codec.pemUnwrap(pem);
        if (!b.label.equals(Codec.PEM_CIPHERTEXT)) {
            throw new CliError("expected " + Codec.PEM_CIPHERTEXT + ", got " + b.label);
        }
        List<BigInteger> ints = Codec.derParseSeq(b);
        int formatTag = symCtTagOK(algo, ints);
        if (formatTag == 0) {
            return new BigInteger[] { ints.get(1), ints.get(2), null, null };
        } else if (formatTag == 1) {
            return new BigInteger[] { ints.get(2), ints.get(3), ints.get(1), null };
        }
        // format tag 2: E, nbits, nonce, authTag
        return new BigInteger[] { ints.get(2), ints.get(4), ints.get(1), ints.get(3) };
    }

    /** HSKE-OTP ciphertext (TODO #444), format tag 5: SEQUENCE(5, steps, E,
     * nbits) -- matches herradura_cli.py's _encode_otp_ct.  steps = n/4 + 1. */
    private static String encodeOtpCt(BigInteger e, int nbits) {
        byte[] der = Codec.derSeq(Codec.derInt(BigInteger.valueOf(5), -1),
                                   Codec.derInt(BigInteger.valueOf(nbits / 4 + 1), -1),
                                   Codec.derInt(e, nbits / 8),
                                   Codec.derInt(BigInteger.valueOf(nbits), -1));
        return Codec.pemWrap(Codec.PEM_CIPHERTEXT, der);
    }

    /** Returns {E, nbits} of an hske-otp ciphertext; refuses any other layout. */
    private static BigInteger[] decodeOtpCt(String pem) {
        Codec.PemBlock b = Codec.pemUnwrap(pem);
        if (!b.label.equals(Codec.PEM_CIPHERTEXT)) {
            throw new CliError("expected " + Codec.PEM_CIPHERTEXT + ", got " + b.label);
        }
        List<BigInteger> ints = Codec.derParseSeq(b);
        if (ints.size() != 4 || !ints.get(0).equals(BigInteger.valueOf(5))) {
            throw new CliError("dec: not an hske-otp ciphertext (format tag 5); "
                               + "use the --algo that produced it");
        }
        return new BigInteger[] { ints.get(2), ints.get(3) };
    }

    /** HSKE-NL-V2/V3-Duplex AEAD ciphertext DER, format tag 3 (v2) or 4 (v3)
     * — matches herradura_cli.py's _encode_duplex_ct: SEQUENCE(tag, nonce[32B],
     * ct_len (minimal), ct (ct_len bytes, or a single 0x00 if empty), tag[32B],
     * nbits (minimal)). Unlike the fixed-block sym formats, ct is
     * arbitrary-length, so its own length is DER-encoded ahead of it. */
    private static String encodeDuplexCt(BigInteger nonce, byte[] ct, byte[] tagBytes, int nbits, boolean v3) {
        int ctLen = ct.length;
        byte[] der = Codec.derSeq(
            Codec.derInt(BigInteger.valueOf(v3 ? 4 : 3), -1),
            Codec.derInt(nonce, nbits / 8),
            Codec.derInt(BigInteger.valueOf(ctLen), -1),
            Codec.derInt(new BigInteger(1, ct), Math.max(1, ctLen)),
            Codec.derInt(new BigInteger(1, tagBytes), 32),
            Codec.derInt(BigInteger.valueOf(nbits), -1));
        return Codec.pemWrap(Codec.PEM_CIPHERTEXT, der);
    }

    /** Returns {nonce, ct, tag, nbits}. */
    private static final class DuplexCt {
        final BigInteger nonce;
        final byte[] ct;
        final byte[] tag;
        final int nbits;
        DuplexCt(BigInteger nonce, byte[] ct, byte[] tag, int nbits) {
            this.nonce = nonce; this.ct = ct; this.tag = tag; this.nbits = nbits;
        }
    }

    private static DuplexCt decodeDuplexCt(String pem, boolean v3) {
        Codec.PemBlock b = Codec.pemUnwrap(pem);
        if (!b.label.equals(Codec.PEM_CIPHERTEXT)) {
            throw new CliError("expected " + Codec.PEM_CIPHERTEXT + ", got " + b.label);
        }
        List<BigInteger> ints = Codec.derParseSeq(b);
        int want = v3 ? 4 : 3;
        int got = ints.get(0).intValueExact();
        if (got != want) {
            throw new CliError("expected " + (v3 ? "V3" : "V2") + "-Duplex ciphertext (format "
                + want + "), got " + got);
        }
        BigInteger nonce = ints.get(1);
        int ctLen = ints.get(2).intValueExact();
        byte[] ct = ctLen == 0 ? new byte[0] : toFixedBytes(ints.get(3), ctLen);
        byte[] tag = toFixedBytes(ints.get(4), 32);
        int nbits = ints.get(5).intValueExact();
        return new DuplexCt(nonce, ct, tag, nbits);
    }

    /** TODO #413 (v20.0.0): {@code enc}/{@code dec --algo hpke-stern} are gone.  The
     *  demo ciphertext carried the error vector e', and K = hash(seed, e') needs only
     *  the PUBLIC seed, so anyone holding the ciphertext and the public key decrypted it. */
    private static void retiredHpkeStern(String sub, String algo) {
        if (algo.equals("hpke-stern"))
            throw new CliError(sub + ": --algo hpke-stern was removed in v20.0.0 (TODO #413): "
                + "its ciphertext carried the error vector, so anyone could decrypt it; "
                + "use --algo hpke-stern-kem");
    }

    /** TODO #414: say on stderr that this mode cannot detect a modified ciphertext
     *  or a wrong key, from the generated KeyLabelTable.ENC_INTEGRITY table. */
    private static void warnNoIntegrity(String sub, String algo, boolean authenticated) {
        for (String[] r : KeyLabelTable.ENC_INTEGRITY) {
            if (!r[0].equals(algo)) continue;
            if (r[1].equals("none") || (r[1].equals("aead-flag") && !authenticated))
                System.err.println(sub + ": warning: " + r[2]);
            return;
        }
    }

    private static void cmdEnc(Map<String, String> opt) throws IOException {
        String algo = req(opt, "algo", "enc");
        retiredHpkeStern("enc", algo);
        byte[] inBytes = readBytes(req(opt, "in", "enc"));
        String out = req(opt, "out", "enc");
        aeadFlagsOK("enc", algo, opt);
        warnNoIntegrity("enc", algo, opt.containsKey("aead"));

        if (algo.equals("hske-duplex") || algo.equals("hske-duplex3")) {
            boolean v3 = algo.equals("hske-duplex3");
            BitArray key = loadKey(req(opt, "key", "enc"));
            int nbits = key.size();
            if (nbits != Herradura.N) throw new CliError("enc " + algo + ": requires a " + Herradura.N + "-bit key");
            byte[] ad = opt.getOrDefault("ad", "").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            Duplex.EncResult r = v3
                ? Duplex.v3Encrypt(key, inBytes, ad, RNG)
                : Duplex.v2Encrypt(key, inBytes, ad, RNG);
            writeString(out, encodeDuplexCt(r.nonce.toBigInteger(), r.ct, r.tag, nbits, v3));
        } else if (algo.equals("hske-otp")) {
            // TODO #444: format tag 5.
            BitArray key = loadKey(req(opt, "key", "enc"));
            int nbits = key.size();
            sym256OK(nbits, "enc hske-otp", "key");
            int nbytes = nbits / 8;
            oneBlockOK(algo, inBytes.length, nbytes);
            BitArray p = BitArray.fromBytes(padTrunc(inBytes, nbytes), nbits);
            writeString(out, encodeOtpCt(Herradura.hskeOtpEncrypt(p, key).toBigInteger(), nbits));
        } else if (algo.equals("hske")) {
            BitArray key = loadKey(req(opt, "key", "enc"));
            int nbits = key.size();
            sym256OK(nbits, "enc hske", "key");
            int nbytes = nbits / 8;
            oneBlockOK(algo, inBytes.length, nbytes);
            BitArray p = BitArray.fromBytes(padTrunc(inBytes, nbytes), nbits);
            BitArray e = Herradura.hskeEncrypt(p, key);
            writeString(out, encodeSymCt(e.toBigInteger(), nbits));
        } else if (algo.equals("hske-nla1")) {
            BitArray key = loadKey(req(opt, "key", "enc"));
            int nbits = key.size();
            int nbytes = nbits / 8;
            oneBlockOK(algo, inBytes.length, nbytes);
            byte[] block = padTrunc(inBytes, nbytes);
            BitArray nonce = BitArray.random(nbits, RNG);
            if (opt.containsKey("aead")) {
                // TODO #273.  --ad is only meaningful with --aead: format tag 1
                // has nowhere to put associated data, so accepting it there
                // would silently drop it.
                byte[] ad = opt.getOrDefault("ad", "").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                HerraduraNl.AeadCt c = HerraduraNl.hskeNlAeadEncrypt(key, nonce, ad, block);
                writeString(out, encodeSymCtAead(new BigInteger(1, c.ct), nonce.toBigInteger(),
                                                 new BigInteger(1, c.tag), nbits));
            } else {
                if (opt.containsKey("ad")) {
                    throw new CliError("enc: --ad requires --aead");
                }
                nla1WidthOK(nbits, "enc", "key");
                BitArray p = BitArray.fromBytes(block, nbits);
                BitArray e = HerraduraNl.hskeNlA1Encrypt(p, key, nonce);
                writeString(out, encodeSymCtNonce(e.toBigInteger(), nonce.toBigInteger(), nbits));
            }
        } else if (algo.equals("hske-nla2")) {
            BitArray key = loadKey(req(opt, "key", "enc"));
            int nbits = key.size();
            sym256OK(nbits, "enc hske-nla2", "key");
            if (!HerraduraNl.nlV2KeyIsValid(key)) {
                throw new CliError("enc hske-nla2: NL-FSCX v2 weak key (delta(K) has a cyclic arc of at most n/4 bits; TODO #354)");
            }
            int nbytes = nbits / 8;
            oneBlockOK(algo, inBytes.length, nbytes);
            BitArray p = BitArray.fromBytes(padTrunc(inBytes, nbytes), nbits);
            BitArray e = HerraduraNl.hskeNlA2Encrypt(p, key);
            writeString(out, encodeSymCt(e.toBigInteger(), nbits));
        } else if (algo.equals("hske-nla3")) {
            // No key check: v3 has no weak class (TODO #255).
            BitArray key = loadKey(req(opt, "key", "enc"));
            int nbits = key.size();
            sym256OK(nbits, "enc hske-nla3", "key");
            oneBlockOK(algo, inBytes.length, nbits / 8);
            byte[] block = padTrunc(inBytes, nbits / 8);
            if (opt.containsKey("aead")) {
                // HSKE-NL-A3-AEAD (TODO #430): format tag 2 with auth tag;
                // sym256OK above already holds the key to 256 bits.
                byte[] ad = opt.getOrDefault("ad", "").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                BitArray nonce = BitArray.random(nbits, RNG);
                HerraduraNl.AeadCt c = HerraduraNl.hskeNla3AeadEncrypt(key, nonce, ad, block);
                writeString(out, encodeSymCtAead(new BigInteger(1, c.ct), nonce.toBigInteger(),
                                                 new BigInteger(1, c.tag), nbits));
            } else {
                if (opt.containsKey("ad")) {
                    throw new CliError("enc: --ad requires --aead");
                }
                BitArray p = BitArray.fromBytes(block, nbits);
                writeString(out, encodeSymCt(HerraduraNl.hskeNlA3Encrypt(p, key).toBigInteger(), nbits));
            }
        } else if (algo.equals("hpke")) {
            String pubPath = req(opt, "pubkey", "enc");
            String pubPem = readString(pubPath);
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            Codec.PubKey pub = Codec.decodePubKey(pubPem, pubBlock.label);
            int nbytes = pub.nbits / 8;
            oneBlockOK(algo, inBytes.length, nbytes);
            BitArray p = BitArray.fromBytes(padTrunc(inBytes, nbytes), pub.nbits);
            gfPeerOK(pub.pub, pub.nbits, "enc: public key");
            Herradura.Ciphertext ct = Herradura.hpkeEncrypt(p, BitArray.fromBigInteger(pub.pub, pub.nbits), RNG);
            if (ct == null) throw new CliError("enc: public key is the GF(2^n)* identity/zero element (rejected: degenerate key)");
            writeString(out, Codec.encodeAsymCt(ct.r.toBigInteger(), ct.ct.toBigInteger(), pub.nbits));
        } else if (algo.equals("hpke-nl")) {
            String pubPath = req(opt, "pubkey", "enc");
            String pubPem = readString(pubPath);
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            Codec.PubKey pub = Codec.decodePubKey(pubPem, pubBlock.label);
            int nbytes = pub.nbits / 8;
            oneBlockOK(algo, inBytes.length, nbytes);
            BitArray p = BitArray.fromBytes(padTrunc(inBytes, nbytes), pub.nbits);
            gfPeerOK(pub.pub, pub.nbits, "enc: public key");
            Herradura.Ciphertext ct = HerraduraNl.hpkeNlEncrypt(p, BitArray.fromBigInteger(pub.pub, pub.nbits), RNG);
            if (ct == null) throw new CliError("enc: could not sample a non-degenerate ephemeral key");
            writeString(out, Codec.encodeAsymCt(ct.r.toBigInteger(), ct.ct.toBigInteger(), pub.nbits));
        } else if (algo.equals("hpke-nl3")) {
            String pubPem = readString(req(opt, "pubkey", "enc"));
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            Codec.PubKey pub = Codec.decodePubKey(pubPem, pubBlock.label);
            oneBlockOK(algo, inBytes.length, pub.nbits / 8);
            BigInteger p = new BigInteger(1, padTrunc(inBytes, pub.nbits / 8));
            gfPeerOK(pub.pub, pub.nbits, "enc: public key");
            Herradura.Ciphertext ct = HerraduraNl.hpkeNl3Encrypt(BitArray.fromBytes(padTrunc(inBytes, pub.nbits / 8), pub.nbits), BitArray.fromBigInteger(pub.pub, pub.nbits), RNG);
            if (ct == null) throw new CliError("enc: public key is the GF(2^n)* identity/zero element (rejected: degenerate key)");
            writeString(out, Codec.encodeAsymCt(ct.r.toBigInteger(), ct.ct.toBigInteger(), pub.nbits));
        } else if (algo.equals("hpke-stern-kem")) {
            String pubPem = readString(req(opt, "pubkey", "enc"));
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            if (!pubBlock.label.equals(Codec.PEM_HPKE_STERN_KEM_PUB)) {
                throw new CliError("enc hpke-stern-kem: --pubkey must be an HPKE-STERN-KEM PUBLIC KEY, got " + pubBlock.label);
            }
            Codec.KemPubKey pub = Codec.decodeKemPubKey(pubPem);
            oneBlockOK(algo, inBytes.length, Herradura.N / 8);
            BigInteger p = new BigInteger(1, padTrunc(inBytes, Herradura.N / 8));
            Stern.QcMdpcEncapResult enc = Stern.qcmdpcEncap(pub.hPub, RNG);
            BitArray e = Herradura.fscxRevolve(BitArray.fromBigInteger(p, Herradura.N), BitArray.fromBigInteger(enc.k, Herradura.N), Herradura.I_STEPS);
            writeString(out, Codec.encodeKemCt(enc.syn, enc.c1, e.toBigInteger()));
        } else if (algo.equals("hpke-rnl-kem")) {   // TODO #455
            String pubPem = readString(req(opt, "pubkey", "enc"));
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            if (!pubBlock.label.equals(Codec.PEM_HPKE_RNL_KEM_PUB)) {
                throw new CliError("enc hpke-rnl-kem: --pubkey must be an HPKE-RNL-KEM PUBLIC KEY, got " + pubBlock.label);
            }
            byte[] pk = Codec.decodeRkemPubKey(pubPem);
            oneBlockOK(algo, inBytes.length, Herradura.N / 8);
            BigInteger p = new BigInteger(1, padTrunc(inBytes, Herradura.N / 8));
            byte[][] enc = RnlKem.encap(pk, RNG);
            BitArray e = Herradura.fscxRevolve(BitArray.fromBigInteger(p, Herradura.N),
                BitArray.fromBigInteger(new BigInteger(1, enc[1]), Herradura.N), Herradura.I_STEPS);
            writeString(out, Codec.encodeRkemCt(enc[0], e.toBigInteger()));
        } else {
            throw new CliError("enc: unsupported --algo " + algo
                + " (this Java CLI covers hske, hske-nla1, hske-nla2, hske-nla3, hske-duplex, hske-duplex3, hpke, hpke-nl, hpke-nl3, hpke-stern-kem, hpke-rnl-kem)");
        }
    }

    private static void cmdDec(Map<String, String> opt) throws IOException {
        String algo = req(opt, "algo", "dec");
        retiredHpkeStern("dec", algo);
        String out = req(opt, "out", "dec");
        aeadFlagsOK("dec", algo, opt);
        // hske-nla1/-nla3 integrity is the ciphertext's (format tag 2): warned below.
        warnNoIntegrity("dec", algo, aeadAlgo(algo));

        if (algo.equals("hske-duplex") || algo.equals("hske-duplex3")) {
            boolean v3 = algo.equals("hske-duplex3");
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            if (nbits != Herradura.N) throw new CliError("dec " + algo + ": requires a " + Herradura.N + "-bit key");
            DuplexCt ct = decodeDuplexCt(readString(req(opt, "in", "dec")), v3);
            byte[] ad = opt.getOrDefault("ad", "").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            byte[] pt = v3
                ? Duplex.v3Decrypt(key, BitArray.fromBigInteger(ct.nonce, nbits), ct.ct, ct.tag, ad)
                : Duplex.v2Decrypt(key, BitArray.fromBigInteger(ct.nonce, nbits), ct.ct, ct.tag, ad);
            if (pt == null) {
                throw new CliError("dec: authentication tag mismatch — ciphertext corrupt, wrong key, or wrong --ad");
            }
            writeBytes(out, pt);
        } else if (algo.equals("hske-otp")) {
            // TODO #444: format tag 5.
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            sym256OK(nbits, "dec hske-otp", "key");
            BigInteger[] ct = decodeOtpCt(readString(req(opt, "in", "dec")));
            sym256OK(declaredWidth(ct[1]), "dec hske-otp", "ciphertext");
            BitArray d = Herradura.hskeOtpDecrypt(BitArray.fromBytes(toFixedBytes(ct[0], nbits / 8), nbits), key);
            writeBytes(out, d.toBytes());
        } else if (algo.equals("hske")) {
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            sym256OK(nbits, "dec hske", "key");
            BigInteger[] ct = decodeSymCt(readString(req(opt, "in", "dec")), algo);
            sym256OK(declaredWidth(ct[1]), "dec hske", "ciphertext");
            BitArray d = Herradura.hskeDecrypt(BitArray.fromBytes(toFixedBytes(ct[0], nbits / 8), nbits), key);
            writeBytes(out, d.toBytes());
        } else if (algo.equals("hske-nla1")) {
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            BigInteger[] ct = decodeSymCt(readString(req(opt, "in", "dec")), algo);
            if (ct[2] == null) throw new CliError("hske-nla1 ciphertext missing nonce");
            if (ct[3] != null) {
                // TODO #273.  An authenticated ciphertext is decrypted through
                // the AEAD path whether or not --aead was passed: the format
                // tag is what the artifact IS, and verifying is never optional.
                byte[] ad = opt.getOrDefault("ad", "").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                byte[] pt = HerraduraNl.hskeNlAeadDecrypt(
                    key, BitArray.fromBytes(toFixedBytes(ct[2], nbits / 8), nbits),
                    ad, toFixedBytes(ct[0], nbits / 8),
                    toFixedBytes(ct[3], 32));
                if (pt == null) {
                    throw new CliError("dec hske-nla1: authentication tag mismatch — "
                        + "ciphertext corrupt, wrong key, or wrong --ad");
                }
                writeBytes(out, pt);
            } else {
                // TODO #378: format tag 1 has no tag to bind associated data to.
                if (opt.containsKey("ad")) {
                    throw new CliError("dec: --ad given, but this hske-nla1 ciphertext "
                        + "is not an AEAD one (it has no tag to bind it to)");
                }
                warnNoIntegrity("dec", algo, false);
                // No --aead on dec, in any of the four CLIs: the format tag is
                // what the artifact IS, so decryption never needs telling.
                nla1WidthOK(nbits, "dec", "key");
                nla1WidthOK(ct[1].intValueExact(), "dec", "ciphertext");
                nla1SameWidth(nbits, ct[1].intValueExact(), "dec");
                BitArray d = HerraduraNl.hskeNlA1Decrypt(
                    BitArray.fromBytes(toFixedBytes(ct[0], nbits / 8), nbits), key,
                    BitArray.fromBytes(toFixedBytes(ct[2], nbits / 8), nbits));
                writeBytes(out, d.toBytes());
            }
        } else if (algo.equals("hske-nla2")) {
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            sym256OK(nbits, "dec hske-nla2", "key");
            if (!HerraduraNl.nlV2KeyIsValid(key)) {
                throw new CliError("dec hske-nla2: NL-FSCX v2 weak key (delta(K) has a cyclic arc of at most n/4 bits; TODO #354)");
            }
            BigInteger[] ct = decodeSymCt(readString(req(opt, "in", "dec")), algo);
            sym256OK(declaredWidth(ct[1]), "dec hske-nla2", "ciphertext");
            BitArray d = HerraduraNl.hskeNlA2Decrypt(BitArray.fromBytes(toFixedBytes(ct[0], nbits / 8), nbits), key);
            writeBytes(out, d.toBytes());
        } else if (algo.equals("hske-nla3")) {
            // No key check: v3 has no weak class (TODO #255).
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            sym256OK(nbits, "dec hske-nla3", "key");
            BigInteger[] ct = decodeSymCt(readString(req(opt, "in", "dec")), algo);
            sym256OK(declaredWidth(ct[1]), "dec hske-nla3", "ciphertext");
            if (ct[3] != null) {
                // HSKE-NL-A3-AEAD (TODO #430): verify-then-decrypt.
                byte[] ad = opt.getOrDefault("ad", "").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                byte[] pt = HerraduraNl.hskeNla3AeadDecrypt(
                    key, BitArray.fromBytes(toFixedBytes(ct[2], nbits / 8), nbits),
                    ad, toFixedBytes(ct[0], nbits / 8), toFixedBytes(ct[3], 32));
                if (pt == null) {
                    throw new CliError("dec: authentication tag mismatch — "
                        + "ciphertext corrupt, wrong key, or wrong --ad");
                }
                writeBytes(out, pt);
                return;
            }
            // TODO #378 / #430: a ciphertext without a tag has nothing to bind
            // associated data to.
            if (opt.containsKey("ad")) {
                throw new CliError("dec: --ad given, but this hske-nla3 ciphertext "
                    + "is not an AEAD one (it has no tag to bind it to)");
            }
            warnNoIntegrity("dec", algo, false);
            writeBytes(out, toFixedBytes(
                HerraduraNl.hskeNlA3Decrypt(
                    BitArray.fromBytes(toFixedBytes(ct[0], nbits / 8), nbits), key).toBigInteger(), nbits / 8));
        } else if (algo.equals("hpke")) {
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            Codec.AsymCt ct = Codec.decodeAsymCt(readString(req(opt, "in", "dec")));
            asymSameWidth(ct.nbits, nbits);
            gfPeerOK(ct.r, nbits, "dec: ciphertext R");
            BitArray d = Herradura.hpkeDecrypt(BitArray.fromBigInteger(ct.e, nbits), BitArray.fromBigInteger(ct.r, nbits), key);
            if (d == null) throw new CliError("dec: ciphertext R is the GF(2^n)* identity/zero element (rejected: degenerate key)");
            writeBytes(out, d.toBytes());
        } else if (algo.equals("hpke-nl")) {
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            Codec.AsymCt ct = Codec.decodeAsymCt(readString(req(opt, "in", "dec")));
            asymSameWidth(ct.nbits, nbits);
            gfPeerOK(ct.r, nbits, "dec: ciphertext R");
            BitArray d = HerraduraNl.hpkeNlDecrypt(BitArray.fromBigInteger(ct.e, nbits), BitArray.fromBigInteger(ct.r, nbits), key);
            if (d == null) throw new CliError("dec: the derived key is NL-FSCX v2 weak (TODO #354)");
            writeBytes(out, d.toBytes());
        } else if (algo.equals("hpke-nl3")) {
            BitArray key = loadKey(req(opt, "key", "dec"));
            int nbits = key.size();
            Codec.AsymCt ct = Codec.decodeAsymCt(readString(req(opt, "in", "dec")));
            asymSameWidth(ct.nbits, nbits);
            gfPeerOK(ct.r, nbits, "dec: ciphertext R");
            BitArray d = HerraduraNl.hpkeNl3Decrypt(BitArray.fromBigInteger(ct.e, nbits), BitArray.fromBigInteger(ct.r, nbits), key);
            if (d == null) throw new CliError("dec: ciphertext R is the GF(2^n)* identity/zero element (rejected: degenerate key)");
            writeBytes(out, d.toBytes());
        } else if (algo.equals("hpke-stern-kem")) {
            String pem = readString(req(opt, "key", "dec"));
            Codec.PemBlock block = Codec.pemUnwrap(pem);
            if (!block.label.equals(Codec.PEM_HPKE_STERN_KEM_PRIV)) {
                throw new CliError("dec hpke-stern-kem: --key must be an HPKE-STERN-KEM PRIVATE KEY, got " + block.label);
            }
            Codec.KemPrivKey pk = Codec.decodeKemPrivKey(pem);
            Codec.KemCt ct = Codec.decodeKemCt(readString(req(opt, "in", "dec")));
            // Implicit rejection (TODO #235): no failure path — a DFR event
            // or a corrupt ciphertext decrypts to garbage rather than
            // reporting.
            BigInteger k = Stern.qcmdpcDecapBgf(ct.syn, ct.c1, pk.sup0, pk.sup1);
            BitArray d = Herradura.fscxRevolve(BitArray.fromBigInteger(ct.e, Herradura.N), BitArray.fromBigInteger(k, Herradura.N), Herradura.R_STEPS);
            writeBytes(out, d.toBytes());
        } else if (algo.equals("hpke-rnl-kem")) {   // TODO #455
            String pem = readString(req(opt, "key", "dec"));
            Codec.PemBlock block = Codec.pemUnwrap(pem);
            if (!block.label.equals(Codec.PEM_HPKE_RNL_KEM_PRIV)) {
                throw new CliError("dec hpke-rnl-kem: --key must be an HPKE-RNL-KEM PRIVATE KEY, got " + block.label);
            }
            byte[] sk = Codec.decodeRkemPrivKey(pem);
            byte[][] ct = Codec.decodeRkemCt(readString(req(opt, "in", "dec")));
            // Implicit rejection: a tampered ciphertext decrypts to garbage.
            byte[] k = RnlKem.decap(sk, ct[0]);
            BitArray d = Herradura.fscxRevolve(BitArray.fromBigInteger(new BigInteger(1, ct[1]), Herradura.N),
                BitArray.fromBigInteger(new BigInteger(1, k), Herradura.N), Herradura.R_STEPS);
            Arrays.fill(sk, (byte) 0);
            writeBytes(out, d.toBytes());
        } else {
            throw new CliError("dec: unsupported --algo " + algo
                + " (this Java CLI covers hske, hske-nla1, hske-nla2, hske-nla3, hske-duplex, hske-duplex3, hpke, hpke-nl, hpke-nl3, hpke-stern-kem, hpke-rnl-kem)");
        }
    }

    /** TODO #383/#384: a ciphertext at another width than the key is refused by
     *  name, worded as in the other three CLIs. */
    private static void asymSameWidth(int ctN, int keyN) {
        if (ctN != keyN) throw new CliError("dec: ciphertext n is " + ctN + ", private key n is " + keyN);
    }

    /** Loads a private key PEM and returns {priv, BigInteger(nbits)}. */
    /**
     * Loads a symmetric/session key as a BitArray (TODO #314 pass 5).
     *
     * <p>This returned {@code BigInteger[] { value, nbits }} until pass 5 — the
     * width as a SEPARATE array element, travelling alongside the value rather
     * than with it.  That is TODO #313's defect shape exactly: "two ports that
     * were handed a declared width and ignored it, which is only possible when
     * the width and the value can be separated" (BITARRAY.md §1).  A BitArray
     * cannot be separated from its width, so the class of bug is gone rather
     * than avoided by care at each of the nineteen call sites that read
     * {@code key[1]}.
     */
    private static BitArray loadKey(String path) throws IOException {
        String pem = readString(path);
        // A plain 0x... hex string is a key too (TODO #355; Python and Go always
        // read it).  Its width is set by its DIGIT COUNT, rounded up to a
        // multiple of 32 (at least 32), never by its value: 64 hex digits are a
        // 256-bit key even when the top digits are zero.
        String t = pem.trim();
        if (t.startsWith("0x") || t.startsWith("0X")) {
            String digits = t.substring(2);
            if (digits.isEmpty() || !digits.matches("[0-9a-fA-F]+")) {
                throw new CliError(path + ": invalid hex key (expected 0x followed by hex digits)");
            }
            int nb = Math.max(32, ((4 * digits.length() + 31) / 32) * 32);
            if (digits.length() > BitArray.BA_MAX_BITS / 4 || nb > BitArray.BA_MAX_BITS) {
                throw new CliError(path + ": hex key is " + (4L * digits.length())
                    + "-bit or more; the maximum is " + BitArray.BA_MAX_BITS);
            }
            return BitArray.fromBigInteger(new BigInteger(digits, 16), nb);
        }
        Codec.PemBlock block = Codec.pemUnwrap(pem);
        // FAIL CLOSED (TODO #268), as cmdPkey does: an envelope parses as a
        // valid DER SEQUENCE, so it must be named rather than misread.
        if (block.label.equals(Codec.PEM_ENC_PRIV)) {
            throw new CliError(path + " is a passphrase-encrypted private key; decrypt it "
                + "first with `pkey --decrypt --passphrase ... --in " + path + " --out plain.pem`");
        }
        // A raw session-key PEM (from `kex`) has no dedicated decode helper
        // distinct from PubKey's shape (value, nbits) — reuse it.
        if (block.label.equals(Codec.PEM_SESSION_KEY)) {
            Codec.PubKey sk = Codec.decodeSessionKey(pem);
            return BitArray.fromBigInteger(sk.pub, sk.nbits);
        }
        // A two-round kex leaves the RESPONDER holding a RESPONSE PEM, not a
        // SESSION KEY PEM: Bob's derived key K is the response's first field,
        // and `enc --key bob_response.pem` is how Bob encrypts to Alice in the
        // other three CLIs (herradura_cli.py's _decode_session_key takes both
        // labels, and tests/cli/test_rnl_sp800227_kdf.sh exercises exactly that
        // flow).  This port accepted only the SESSION KEY label, so Bob's half
        // of every hkex-rnl and hybrid-rnl-stern exchange was unreachable here:
        // the response fell through to decodePrivKey, which read the ring
        // polynomial as an nbits field and died with "BigInteger out of int
        // range" -- an error that names a DER width, not the missing capability.
        // Found by TODO #269's --kdf matrix, which needs Bob to encrypt.
        //
        // NOTE the width, which is the trap Python documents: the response's
        // `n` is the RING dimension (1024 since TODO #223), NOT the key width.
        // The derived key is rnlSessionBits(n) = 256 wide, and returning the
        // ring dimension instead makes `enc` run at 1024 bits against a peer's
        // 256-bit SESSION KEY PEM -- a round trip that fails with two keys that
        // are in fact equal.
        if (block.label.equals(Codec.PEM_RNL_RESPONSE)) {
            Codec.RnlResponse r = Codec.decodeRnlResponse(pem);
            return BitArray.fromBigInteger(r.k, rnlSessionBits(r.n));
        }
        if (block.label.equals(Codec.PEM_HYBRID_RESPONSE)) {
            Codec.HybridResponse r = Codec.decodeHybridResponse(pem);
            return BitArray.fromBigInteger(r.k, rnlSessionBits(r.n));
        }
        Codec.PrivKey pk = Codec.decodePrivKey(pem, block.label);
        return BitArray.fromBigInteger(pk.priv, pk.nbits);
    }

    // -----------------------------------------------------------------
    // sign / verify (hpks only)
    // -----------------------------------------------------------------

    /** Parses a comma-separated list of hpks-stern public-key PEM paths for
     * hpks-ring sign/verify, matching herradura_cli.py's _load_ring_pubkeys: 1 to
     * RING_MAX_K members of one width (returned in nOut[0]), none repeated. */
    private static List<SternRing.RingKey> loadRingPubkeys(String ringArg, int[] nOut) throws IOException {
        List<String> paths = new java.util.ArrayList<>();
        for (String p : ringArg.split(",")) if (!p.isEmpty()) paths.add(p);
        if (paths.isEmpty()) throw new CliError("hpks-ring: --ring needs at least one member public key");
        if (paths.size() > RING_MAX_K) {
            throw new CliError("hpks-ring: --ring lists " + paths.size() + " members, at most "
                + RING_MAX_K + " supported");
        }
        List<SternRing.RingKey> keys = new java.util.ArrayList<>();
        int n = 0;
        for (String p : paths) {
            String pem = readString(p);
            Codec.PemBlock block = Codec.pemUnwrap(pem);
            if (!block.label.equals(Codec.PEM_HPKS_STERN_PUB)) {
                throw new CliError("hpks-ring: ring member '" + p + "' is " + block.label + ", expected hpks-stern");
            }
            Codec.SternPubKey pub = Codec.decodeSternPubKey(pem, block.label);
            if (n == 0) n = pub.nbits;
            if (pub.nbits != n) {
                throw new CliError("hpks-ring: all ring members must share the same n");
            }
            SternRing.RingKey m = new SternRing.RingKey(pub.seed, pub.syndrome, n);
            for (SternRing.RingKey o : keys) {
                if (java.util.Arrays.equals(o.seed, m.seed) && java.util.Arrays.equals(o.syndrome, m.syndrome))
                    throw new CliError("hpks-ring: --ring lists the member '" + p + "' twice");
            }
            keys.add(m);
        }
        nOut[0] = n;
        return keys;
    }

    /** Matches herradura_cli.c's RING_MAX_K and herradura_cli.py's _RING_MAX_K (TODO #415). */
    private static final int RING_MAX_K = 1024;

    private static void cmdSign(Map<String, String> opt) throws IOException {
        String algo = req(opt, "algo", "sign");
        // ── TODO #261: the three ZKP-backed signature tags ──────────────
        if (algo.equals("nl-zkboo") || algo.equals("nl-zkbpp")) {
            String keyPath = req(opt, "key", "sign");
            byte[] msg = readMessage(opt, "sign");
            String out = req(opt, "out", "sign");
            int rounds = roundsArg(opt, ZKP_CLI_ROUNDS, "sign");

            String pem = readString(keyPath);
            Codec.PemBlock block = Codec.pemUnwrap(pem);
            if (!block.label.equals(Codec.PEM_ZKP_NL_PRIV)) {
                throw new CliError(algo + " sign: expected hpks-zkp-nl key, got " + block.label);
            }
            Codec.ZkpNlPrivKey pk = Codec.decodeZkpNlPrivKey(pem);
            // BOTH tags bind a FIXED 32-byte message block: C passes
            // `msg_bytes, KEYBYTES` and Go `msgPad(inBytes, 32)` for each.  A
            // Java that hashed the raw length would produce proofs neither
            // accepts -- which is exactly the split TODO #261 found between
            // Python's unpadded nl-zkboo and C/Go's padded one.
            byte[] m32 = padTrunc(msg, 32);
            if (algo.equals("nl-zkboo")) {
                List<ZkpNl.ProofRound> pr =
                    ZkpNl.prove(pk.a, pk.b, pk.y, pk.n, rounds, m32, RNG);
                writeString(out, Codec.encodeZkpNlProof(pr, pk.n));
            } else {
                List<ZkpNl.PpRound> pr =
                    ZkpNl.provePp(pk.a, pk.b, pk.y, pk.n, rounds, m32, RNG);
                writeString(out, Codec.encodeZkpNlPpProof(pr, pk.n));
            }
            return;
        }
        if (algo.equals("rnl-sigma")) {
            String keyPath = req(opt, "key", "sign");
            byte[] msg = readMessage(opt, "sign");
            String out = req(opt, "out", "sign");

            String pem = readString(keyPath);
            Codec.PemBlock block = Codec.pemUnwrap(pem);
            if (!block.label.equals(Codec.PEM_HKEX_RNL_PRIV)) {
                throw new CliError("rnl-sigma sign: expected hkex-rnl key, got " + block.label);
            }
            Codec.RnlPrivKey pk = Codec.decodeRnlPrivKey(pem);
            int[] c = HerraduraNl.hkexRnlDeriveC(pk.mBlind, pk.s, pk.n);
            // 32-byte message block, as C (`msg.b, KEYBYTES`) and Go
            // (`msgPad(inBytes, 32)`) both use -- see the nl-zkboo note above.
            HerraduraNl.SigmaProof pr =
                HerraduraNl.rnlSigmaSign(pk.s, pk.mBlind, c, pk.n, padTrunc(msg, 32), RNG);
            if (pr == null) {
                throw new CliError("rnl-sigma sign: rejection sampling limit reached "
                    + "(1000 attempts) -- retry, or check the ring parameters");
            }
            writeString(out, Codec.encodeZkpRnlProof(pr.w, pr.c, pr.z, pk.n));
            return;
        }
        if (algo.equals("hpks-ring")) {
            String keyPath = req(opt, "key", "sign");
            byte[] msg = readMessage(opt, "sign");
            String out = req(opt, "out", "sign");
            int rounds = roundsArg(opt, STERN_CLI_ROUNDS, "sign");

            String pem = readString(keyPath);
            Codec.PemBlock block = Codec.pemUnwrap(pem);
            if (!block.label.equals(Codec.PEM_HPKS_STERN_PRIV)) {
                throw new CliError("hpks-ring sign: signer key must be hpks-stern, got " + block.label);
            }
            Codec.SternPrivKey pk = Codec.decodeSternPrivKey(pem, block.label);
            sternDemoWarning(pk.nbits);
            int[] ringNOut = new int[1];
            List<SternRing.RingKey> ring = loadRingPubkeys(req(opt, "ring", "sign"), ringNOut);
            int ringN = ringNOut[0];
            if (ringN != pk.nbits) {   // worded as Python's (TODO #384)
                throw new CliError("hpks-ring sign: signer n=" + pk.nbits + " != ring n=" + ringN);
            }
            // The signer's own public key, matched by seed AND syndrome.
            BigInteger syn = SternL.isLong(pk.nbits) ? SternL.syndrome(pk.seed, pk.e, pk.nbits)
                : Stern.sternSyndromeH(Stern.sternBuildH(pk.seed, pk.nbits / 2, pk.nbits), pk.e);
            SternRing.RingKey own = new SternRing.RingKey(pk.seed, syn, pk.nbits);
            int j = -1;
            for (int i = 0; i < ring.size(); i++) {
                if (java.util.Arrays.equals(ring.get(i).seed, own.seed)
                        && java.util.Arrays.equals(ring.get(i).syndrome, own.syndrome)) { j = i; break; }
            }
            if (j < 0) {
                throw new CliError("hpks-ring sign: signer's public key is not in --ring "
                    + "(run pkey --pubout on the signer key and include it)");
            }
            byte[] sig = SternRing.sign(padTrunc(msg, 32), pk.e, j, ring, pk.nbits, rounds, RNG);
            writeString(out, Codec.encodeRingSig(sig, pk.nbits, ring.size(), rounds));
            System.err.println("Ring signature created (k=" + ring.size() + "); signer index is hidden.");
            return;
        }
        if (algo.equals("hpks-stern")) {
            String keyPath = req(opt, "key", "sign");
            byte[] msg = readMessage(opt, "sign");
            String out = req(opt, "out", "sign");
            int rounds = roundsArg(opt, STERN_CLI_ROUNDS, "sign");

            String pem = readString(keyPath);
            Codec.PemBlock block = Codec.pemUnwrap(pem);
            Codec.SternPrivKey pk = Codec.decodeSternPrivKey(pem, block.label);
            sternDemoWarning(pk.nbits);
            BigInteger msgInt = new BigInteger(1, padTrunc(msg, Math.min(pk.nbits, 256) / 8));
            Stern.SternSignature sig = SternL.isLong(pk.nbits)       // TODO #382
                ? SternL.sign(msgInt, pk.e, pk.seed, rounds, pk.nbits, RNG)
                : Stern.hpksSternFSign(msgInt, pk.e, pk.seed, rounds, pk.nbits, RNG);
            writeString(out, Codec.encodeSternSig(sig, pk.nbits));
            return;
        }
        if (algo.equals("hpks-xmss")) {
            String keyPath = req(opt, "key", "sign");
            byte[] msg = readMessage(opt, "sign");
            String out = req(opt, "out", "sign");
            otsRequireKeyFile("sign", keyPath, "--key");   // TODO #420 (before the key is read)
            Codec.XmssPrivKey pk = Codec.decodeXmssPrivKey(readString(keyPath));
            int numLeaves = 1 << pk.h;
            int leafIdx = (int) readIdxState(keyPath, numLeaves);   // TODO #419
            if (leafIdx >= numLeaves) {
                throw new CliError("sign: XMSS key exhausted (" + numLeaves + " leaves used). Generate a new key.");
            }
            writeIdxState(keyPath, leafIdx + 1); // TODO #417: consume the leaf first
            Xmss.Signature sig = Xmss.sign(msg, pk.masterSeed, pk.leafHashes, leafIdx);
            writeString(out, Codec.encodeXmssSig(sig));
            System.err.println("XMSS leaf " + leafIdx + " used; " + (numLeaves - leafIdx - 1) + " leaves remaining.");
            return;
        }
        if (algo.equals("hpks-wots")) {
            String keyPath = req(opt, "key", "sign");
            byte[] msg = readMessage(opt, "sign");
            String out = req(opt, "out", "sign");
            otsRequireKeyFile("sign", keyPath, "--key");   // TODO #420
            Codec.WotsPrivKey pk = Codec.decodeWotsPrivKey(readString(keyPath));
            if (readIdxState(keyPath, 1) != 0) {   // TODO #419
                throw new CliError("sign: this HPKS-WOTS key was already used — WOTS keys are "
                    + "ONE-TIME. Generate a fresh key (genpkey --algo hpks-wots).");
            }
            writeIdxState(keyPath, 1); // TODO #417: burn the key first
            Wots.Signature sig = Wots.sign(msg, pk.masterSeed, pk.leafIdx);
            writeString(out, Codec.encodeWotsSig(sig.sig));
            System.err.println("HPKS-WOTS key burned (one-time use); do not sign again with it.");
            return;
        }
        if (!algo.equals("hpks") && !algo.equals("hpks-nl")) {
            throw new CliError("sign: unsupported --algo " + algo
                + " (this Java CLI covers hpks, hpks-nl, hpks-stern, hpks-ring, hpks-xmss, "
                + "hpks-wots, nl-zkboo, nl-zkbpp, rnl-sigma)");
        }
        String keyPath = req(opt, "key", "sign");
        byte[] msg = readMessage(opt, "sign");
        String out = req(opt, "out", "sign");

        String pem = readString(keyPath);
        Codec.PemBlock block = Codec.pemUnwrap(pem);
        Codec.PrivKey pk = Codec.decodePrivKey(pem, block.label);
        BigInteger msgInt = new BigInteger(1, padTrunc(msg, pk.nbits / 8));
        if (algo.equals("hpks")) {
            Herradura.Signature sig = Herradura.hpksSign(BitArray.fromBigInteger(msgInt, pk.nbits), BitArray.fromBigInteger(pk.priv, pk.nbits), RNG);
            writeString(out, Codec.encodeSchnorrSig(sig.s.toBigInteger(), sig.r.toBigInteger(),
                Herradura.fscxRevolve(sig.r, BitArray.fromBigInteger(msgInt, pk.nbits), Herradura.iSteps(pk.nbits)).toBigInteger(), pk.nbits));
        } else {
            Herradura.Signature sig = HerraduraNl.hpksNlSign(BitArray.fromBigInteger(msgInt, pk.nbits), BitArray.fromBigInteger(pk.priv, pk.nbits), RNG);
            writeString(out, Codec.encodeSchnorrSig(sig.s.toBigInteger(), sig.r.toBigInteger(),
                HerraduraNl.hpksNlChallenge(sig.r, BitArray.fromBigInteger(msgInt, pk.nbits)).toBigInteger(), pk.nbits));
        }
    }

    /** Prints the verify verdict and sets the exit status, matching the other
     *  three CLIs exactly: "Signature OK" + status 0, or "Verification FAILED"
     *  + status 1.  A caller that only checks output text and not the status
     *  is not testing verification (TODO #261). */
    private static void reportVerify(boolean ok) {
        if (ok) {
            System.out.println("Signature OK");
        } else {
            System.out.println("Verification FAILED");
            throw new CliExit(1);
        }
    }

    private static void cmdVerify(Map<String, String> opt) throws IOException {
        String algo = req(opt, "algo", "verify");
        // ── TODO #261: the three ZKP-backed signature tags ──────────────
        if (algo.equals("nl-zkboo") || algo.equals("nl-zkbpp")) {
            String pubPath = req(opt, "pubkey", "verify");
            byte[] msg = readMessage(opt, "verify");
            String sigPath = req(opt, "sig", "verify");

            String pubPem = readString(pubPath);
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            if (!pubBlock.label.equals(Codec.PEM_ZKP_NL_PUB)) {
                throw new CliError(algo + " verify: expected hpks-zkp-nl pubkey, got " + pubBlock.label);
            }
            Codec.ZkpNlPubKey pub = Codec.decodeZkpNlPubKey(pubPem);
            boolean ok;
            // TODO #408: a proof over another n is not about this key, and its
            // fields are sized from its own n, so compare before reading them.
            String sigPem = readString(sigPath);
            int hn = Codec.rawBodyN(sigPem);
            if (hn >= 0 && hn != pub.n)
                throw new CliError("verify: proof n mismatch with pubkey n (" + hn + " vs " + pub.n + ")");
            if (algo.equals("nl-zkboo")) {
                Codec.ZkpNlProof pr = Codec.decodeZkpNlProof(sigPem);
                requireRounds(pr.rounds.size(), minRounds(opt, "verify"), "nl-zkboo proof", "verify");
                // The round count travels in the PEM, as it does for Stern-F
                // (TODO #236); the verifier holds it to --min-rounds (TODO #364).
                // The WIDTH is different -- a proof about another n is not a
                // proof about this key, and nb aliasing hides it (TODO #275).
                if (pr.n != pub.n)
                    throw new CliError("verify: proof n mismatch with pubkey n ("
                                       + pr.n + " vs " + pub.n + ")");
                ok = ZkpNl.verify(pub.b, pub.y, pub.n, pr.rounds.size(),
                                  padTrunc(msg, 32), pr.rounds);
            } else {
                Codec.ZkpNlPpProof pr = Codec.decodeZkpNlPpProof(sigPem);
                requireRounds(pr.rounds.size(), minRounds(opt, "verify"), "nl-zkbpp proof", "verify");
                if (pr.n != pub.n)
                    throw new CliError("verify: proof n mismatch with pubkey n ("
                                       + pr.n + " vs " + pub.n + ")");
                ok = ZkpNl.verifyPp(pub.b, pub.y, pub.n, pr.rounds.size(),
                                    padTrunc(msg, 32), pr.rounds);
            }
            reportVerify(ok);
            return;
        }
        if (algo.equals("rnl-sigma")) {
            String pubPath = req(opt, "pubkey", "verify");
            byte[] msg = readMessage(opt, "verify");
            String sigPath = req(opt, "sig", "verify");

            String pubPem = readString(pubPath);
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            if (!pubBlock.label.equals(Codec.PEM_HKEX_RNL_PUB)) {
                throw new CliError("rnl-sigma verify: expected hkex-rnl pubkey, got " + pubBlock.label);
            }
            Codec.RnlPubKey pub = Codec.decodeRnlPubKey(pubPem);
            Codec.ZkpRnlProof pr = Codec.decodeZkpRnlProof(readString(sigPath));
            if (pr.n != pub.n) {
                throw new CliError("rnl-sigma verify: ring size mismatch (pubkey n=" + pub.n
                    + ", proof n=" + pr.n + ")");
            }
            boolean ok = HerraduraNl.rnlSigmaVerify(pub.mBlind, pub.c, pub.n,
                                                     padTrunc(msg, 32), pr.w, pr.c, pr.z);
            reportVerify(ok);
            return;
        }
        if (algo.equals("hpks-stern")) {
            String pubPath = req(opt, "pubkey", "verify");
            byte[] msg = readMessage(opt, "verify");
            String sigPath = req(opt, "sig", "verify");

            String pubPem = readString(pubPath);
            Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
            Codec.SternPubKey pub = Codec.decodeSternPubKey(pubPem, pubBlock.label);
            sternDemoWarning(pub.nbits);
            Codec.SternSigDecoded sig = Codec.decodeSternSig(readString(sigPath));
            requireRounds(sig.sig.challenges.length, sternMinRounds(opt, "verify"),
                          "hpks-stern signature", "verify", MIN_STERN_ROUNDS);
            if (sig.nbits != pub.nbits) {   // TODO #384, worded as the other CLIs
                throw new CliError("verify: signature n is " + sig.nbits + ", public key n is " + pub.nbits);
            }
            BigInteger msgInt = new BigInteger(1, padTrunc(msg, Math.min(pub.nbits, 256) / 8));

            boolean ok = SternL.isLong(pub.nbits)                    // TODO #382
                ? SternL.verify(msgInt, sig.sig, pub.seed, pub.syndrome, pub.nbits)
                : Stern.hpksSternFVerify(msgInt, sig.sig, pub.seed, pub.syndrome, pub.nbits);
            if (ok) {
                System.out.println("Signature OK");
            } else {
                System.out.println("Verification FAILED");
                throw new CliExit(1);
            }
            return;
        }
        if (algo.equals("hpks-xmss")) {
            Codec.XmssPubKey pub = Codec.decodeXmssPubKey(readString(req(opt, "pubkey", "verify")));
            byte[] msg = readMessage(opt, "verify");
            Xmss.Signature sig = Codec.decodeXmssSig(readString(req(opt, "sig", "verify")));
            boolean ok = Xmss.verify(msg, sig, pub.root);
            if (ok) { System.out.println("Signature OK"); } else { System.out.println("Verification FAILED"); throw new CliExit(1); }
            return;
        }
        if (algo.equals("hpks-wots")) {
            BigInteger[] pub = Codec.decodeWotsPubKey(readString(req(opt, "pubkey", "verify")));
            byte[] msg = readMessage(opt, "verify");
            BigInteger[] sig = Codec.decodeWotsSig(readString(req(opt, "sig", "verify")));
            boolean ok = Wots.verify(msg, sig, pub);
            if (ok) { System.out.println("Signature OK"); } else { System.out.println("Verification FAILED"); throw new CliExit(1); }
            return;
        }
        if (algo.equals("hpks-t")) {
            Codec.HpkstSig sig = Codec.decodeHpkstSig(readString(req(opt, "sig", "verify")));
            // TODO #412: the signature carries its aggregate key, and checking it
            // against that key alone proves only that SOME group signed.  The
            // group to trust is --pubkey's: every member's public key, comma-
            // separated (L is built sorted, so their order does not matter).  The
            // signature must carry exactly the aggregate those keys give.
            String group = opt.get("pubkey");
            if (group == null || group.isEmpty()) {
                throw new CliError("verify: hpks-t needs --pubkey: the signing group's public keys, comma-separated");
            }
            List<BigInteger> members = new ArrayList<>();
            for (String p : group.split(",", -1)) {
                String path = p.trim();
                String pem = readString(path);
                Codec.PubKey pk = Codec.decodePubKey(pem, Codec.pemUnwrap(pem).label);
                if (pk.nbits != sig.nbits) {
                    throw new CliError("verify: hpks-t public keys are " + sig.nbits + "-bit; "
                        + path + " is " + pk.nbits + "-bit");
                }
                gfPeerOK(pk.pub, pk.nbits, "verify: public key");
                members.add(pk.pub);
            }
            if (!HpksT.aggregatePublicKeys(members).cAgg.equals(sig.cAgg)) {
                System.err.println("verify: the signature's aggregate key is not the one --pubkey gives");
                System.out.println("Verification FAILED");
                throw new CliExit(1);
            }
            byte[] msg = readMessage(opt, "verify");
            BigInteger msgInt = new BigInteger(1, padTrunc(msg, sig.nbits / 8));
            boolean ok = HpksT.verify(sig.cAgg, sig.r, sig.s, msgInt);
            if (ok) { System.out.println("Signature OK"); } else { System.out.println("Verification FAILED"); throw new CliExit(1); }
            return;
        }
        if (algo.equals("hpks-ring")) {
            int[] ringNOut = new int[1];
            List<SternRing.RingKey> ring = loadRingPubkeys(req(opt, "ring", "verify"), ringNOut);
            int ringN = ringNOut[0];
            Codec.RingSigDecoded sig = Codec.decodeRingSig(readString(req(opt, "sig", "verify")));
            requireRounds(sig.rounds, sternMinRounds(opt, "verify"), "hpks-ring signature", "verify",
                          MIN_STERN_ROUNDS);
            if (sig.nbits != ringN) {
                throw new CliError("hpks-ring verify: signature n=" + sig.nbits + " != ring n=" + ringN);
            }
            if (sig.k != ring.size()) {
                throw new CliError("hpks-ring verify: signature ring size " + sig.k
                    + " != " + ring.size() + " provided members");
            }
            byte[] msg = readMessage(opt, "verify");
            boolean ok = SternRing.verify(padTrunc(msg, 32), sig.sig, ring, ringN, sig.rounds);
            if (ok) { System.out.println("Signature OK"); } else { System.out.println("Verification FAILED"); throw new CliExit(1); }
            return;
        }
        if (!algo.equals("hpks") && !algo.equals("hpks-nl")) {
            throw new CliError("verify: unsupported --algo " + algo
                + " (this Java CLI covers hpks, hpks-nl, hpks-stern, hpks-ring, hpks-xmss, "
                + "hpks-wots, hpks-t, nl-zkboo, nl-zkbpp, rnl-sigma)");
        }
        String pubPath = req(opt, "pubkey", "verify");
        byte[] msg = readMessage(opt, "verify");
        String sigPath = req(opt, "sig", "verify");

        String pubPem = readString(pubPath);
        Codec.PemBlock pubBlock = Codec.pemUnwrap(pubPem);
        Codec.PubKey pub = Codec.decodePubKey(pubPem, pubBlock.label);
        gfPeerOK(pub.pub, pub.nbits, "verify: public key");
        Codec.SchnorrSig sig = Codec.decodeSchnorrSig(readString(sigPath));
        BigInteger msgInt = new BigInteger(1, padTrunc(msg, pub.nbits / 8));
        if (sig.nbits != pub.nbits) {
            throw new CliError("verify: signature n is " + sig.nbits + ", public key n is " + pub.nbits);
        }
        BitArray rBa = BitArray.fromBigInteger(sig.r, pub.nbits);
        BitArray mBa = BitArray.fromBigInteger(msgInt, pub.nbits);
        // TODO #423: checked AFTER the algebra and e below, in the other three
        // CLIs' order and words, so the suite verifier's own s bound must not
        // turn this into a plain "Verification FAILED" first.
        boolean sCanonical = sig.s.compareTo(Herradura.genOrder(pub.nbits)) < 0;
        BigInteger sAlg = sCanonical ? sig.s : sig.s.mod(Herradura.genOrder(pub.nbits));
        BitArray eV = algo.equals("hpks") ? Herradura.fscxRevolve(rBa, mBa, pub.nbits / 4)
                                          : HerraduraNl.hpksNlChallenge(rBa, mBa);
        boolean ok = algo.equals("hpks")
            ? Herradura.hpksVerify(BitArray.fromBigInteger(msgInt, pub.nbits),
                                   BitArray.fromBigInteger(pub.pub, pub.nbits),
                                   BitArray.fromBigInteger(sig.r, pub.nbits), BitArray.fromBigInteger(sAlg, pub.nbits))
            : HerraduraNl.hpksNlVerify(BitArray.fromBigInteger(msgInt, pub.nbits),
                                   BitArray.fromBigInteger(pub.pub, pub.nbits),
                                   BitArray.fromBigInteger(sig.r, pub.nbits), BitArray.fromBigInteger(sAlg, pub.nbits));
        if (!ok) {
            System.out.println("Verification FAILED");
            throw new CliExit(1);
        }
        // TODO #372: the stored challenge is part of the signature's bytes, so
        // one that is not the recomputed e is a second encoding of the same
        // signature -- refused, as every CLI does.  Checked only once the
        // algebra holds: a wrong message or key changes e too, and stays an
        // ordinary "Verification FAILED".
        if (!eV.toBigInteger().equals(sig.e)) {
            throw new CliError("verify: signature challenge e is not the recomputed one "
                + "(rejected: non-canonical signature)");
        }
        if (!sCanonical) {
            throw new CliError("verify: signature scalar s is not below the order of g "
                + "(rejected: non-canonical signature)");
        }
        System.out.println("Signature OK");
    }

    // -----------------------------------------------------------------
    // dgst (hfscx-256 / hfscx-256-ds)
    // -----------------------------------------------------------------

    private static void cmdDgst(Map<String, String> opt) throws IOException {
        String algo = opt.getOrDefault("algo", "hfscx-256");
        byte[] inBytes = readBytes(req(opt, "in", "dgst"));
        String out = opt.getOrDefault("out", "-");

        byte[] digest;
        if (algo.equals("hfscx-256")) {
            digest = Hfscx256.hash(inBytes);
        } else if (algo.equals("hfscx-256-ds")) {
            // ds=0x01 domain separation, matching hfscx_256_ds(0x01, data) — implemented
            // as a one-byte-prefixed hash, mirroring the suite's construction.
            byte[] tagged = new byte[inBytes.length + 1];
            tagged[0] = 0x01;
            System.arraycopy(inBytes, 0, tagged, 1, inBytes.length);
            digest = Hfscx256.hash(tagged);
        } else {
            throw new CliError("dgst: unsupported --algo " + algo);
        }

        if (out.equals("-")) {
            System.out.println(hexBytes(digest));
        } else {
            byte[] der = Codec.derSeq(Codec.derInt(new BigInteger(1, digest), 32));
            writeString(out, Codec.pemWrap(Codec.PEM_DIGEST, der));
        }
    }

    // -----------------------------------------------------------------
    // encfile / decfile (hske-nla1 .hkx container)
    // -----------------------------------------------------------------

    /** `rand` — HDRBG deterministic byte generation (TODO #119; ported to Java
     *  by TODO #269).
     *
     *  Java shipped the Hdrbg primitive and no `rand` subcommand, so this was a
     *  CLI-surface gap rather than a missing construction — the shape TODO #267's
     *  flag matrix exists to surface, and the reason its subcommand rows are
     *  checked separately from #261's primitive manifest, which passed here
     *  because the primitive was present all along.
     *
     *  Semantics follow the other three exactly, including the two ways to do
     *  nothing: `--seed` or `--state` is required, and `--bytes` or `--reseed`
     *  is required, each with the same message. `--state` is both the resume
     *  source AND the checkpoint destination — it is rewritten with the advanced
     *  state after generating, which is what makes DRBG_MAX_BLOCKS accounting
     *  survive across invocations. */
    private static void cmdRand(Map<String, String> opt) throws IOException {
        String seedPath = opt.get("seed");
        String statePath = opt.get("state");
        String reseedPath = opt.get("reseed");
        String out = opt.getOrDefault("out", "-");
        boolean hex = opt.containsKey("hex");

        Hdrbg drbg;
        if (seedPath != null) {
            byte[] pers = opt.getOrDefault("personalization", "")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            drbg = Hdrbg.seed(readBytes(seedPath), pers);
        } else if (statePath != null) {
            Codec.HdrbgState st = Codec.decodeHdrbgState(readString(statePath));
            drbg = Hdrbg.resume(BitArray.fromBigInteger(st.state, Herradura.N), st.blocks);
        } else {
            throw new CliError("rand: one of --seed or --state is required");
        }

        if (reseedPath != null) {
            drbg.reseed(readBytes(reseedPath));
        }

        if (opt.containsKey("bytes")) {
            // TODO #380: at most one seed's worth of output, the most a single
            // request can ever return.
            int n = numArg(opt, "bytes", 0, (int) (Hdrbg.DRBG_MAX_BLOCKS * 32), 0, "rand");
            byte[] data;
            try {
                data = drbg.generate(n);
            } catch (IllegalStateException e) {
                throw new CliError("rand: output limit reached — reseed required");
            }
            // Hex goes out with a trailing newline in all four CLIs, to a file
            // as well as to stdout -- Python writes (out.hex() + '\n') either
            // way, and C writes n*2+1 bytes.  Dropping it for the file case
            // would make a hex artifact one CLI writes differ from another's.
            writeBytes(out, hex ? (hexBytes(data) + "\n")
                                     .getBytes(java.nio.charset.StandardCharsets.US_ASCII)
                               : data);
        } else if (reseedPath == null) {
            throw new CliError("rand: nothing to do (specify --bytes and/or --reseed)");
        }

        if (statePath != null) {
            writeString(statePath, Codec.encodeHdrbgState(drbg.stateValue().toBigInteger(), drbg.blocksGenerated()));
        }
    }

    private static void cmdEncfile(Map<String, String> opt) throws IOException {
        String algo = opt.getOrDefault("algo", "hske-nla1");
        if (!algo.equals("hske-nla1")) {
            throw new CliError("encfile: unsupported --algo " + algo + " (only hske-nla1 is supported)");
        }
        BitArray key = loadKey(req(opt, "key", "encfile"));
        if (key.size() != 256) {
            throw new CliError("encfile: key must be 256-bit; got " + key.size() + "-bit");
        }
        byte[] pt = readBytes(req(opt, "in", "encfile"));
        byte[] out = Hfscx256.encFile(key, pt, RNG);
        writeBytes(req(opt, "out", "encfile"), out);
    }

    private static void cmdDecfile(Map<String, String> opt) throws IOException {
        String algo = opt.getOrDefault("algo", "hske-nla1");
        if (!algo.equals("hske-nla1")) {
            throw new CliError("decfile: unsupported --algo " + algo + " (only hske-nla1 is supported)");
        }
        BitArray key = loadKey(req(opt, "key", "decfile"));
        if (key.size() != 256) {
            throw new CliError("decfile: key must be 256-bit; got " + key.size() + "-bit");
        }
        byte[] raw = readBytes(req(opt, "in", "decfile"));
        byte[] pt;
        try {
            pt = Hfscx256.decFile(key, raw);
        } catch (IllegalArgumentException e) {
            throw new CliError("decfile: " + e.getMessage());
        }
        writeBytes(req(opt, "out", "decfile"), pt);
    }

    // -----------------------------------------------------------------
    // threshold-commit / threshold-aggregate / threshold-respond /
    // threshold-combine — HPKS-T (TODO #98/#106/#260), mirrors
    // herradura_cli.py's cmd_threshold_commit / _aggregate / _respond /
    // _combine exactly, in the same four-phase shape: each signer runs
    // commit (phase 1) and respond (phase 3); a coordinator runs
    // aggregate (phase 2) and combine (phase 4). Only 256-bit hpks/hpks-nl
    // keys are supported — {@link HpksT}'s port, like the rest of this
    // CLI, is fixed at Herradura.N rather than Python's variable nbits.
    // -----------------------------------------------------------------

    /** Loads an hpks or hpks-nl private key PEM (the two algos HPKS-T
     * threshold-signs over); returns {priv, pub, nbits}. */
    private static Codec.PrivKey loadHpksPrivKeyForThreshold(String path) throws IOException {
        String pem = readString(path);
        Codec.PemBlock block = Codec.pemUnwrap(pem);
        if (!block.label.equals(Codec.PEM_HPKS_PRIV) && !block.label.equals(Codec.PEM_HPKS_NL_PRIV)) {
            throw new CliError("threshold: expected an hpks or hpks-nl private key PEM, got " + block.label);
        }
        return Codec.decodePrivKey(pem, block.label);
    }

    private static void cmdThresholdCommit(Map<String, String> opt) throws IOException {
        Codec.PrivKey pk = loadHpksPrivKeyForThreshold(req(opt, "key", "threshold-commit"));
        // Both outputs are named before either is written (TODO #381): asking
        // for --nonce-out only after writing the commitment left a commitment
        // on disk whose nonce was never saved.
        String commitOut = req(opt, "commit-out", "threshold-commit");
        String nonceOut  = req(opt, "nonce-out", "threshold-commit");
        if (pk.nbits != Herradura.N) {
            // worded as in the other three CLIs (TODO #388; Java reads the key since #384)
            throw new CliError("threshold: the key is " + pk.nbits + "-bit; threshold signing runs at 256 bits only");
        }
        // TODO #466: two nonces per signer (MuSig2), drawn k_j1 then k_j2
        BigInteger kJ1 = new BigInteger(Herradura.N, RNG).and(Herradura.MASK);
        BigInteger kJ2 = new BigInteger(Herradura.N, RNG).and(Herradura.MASK);
        BigInteger rJ1 = Herradura.gfPow(Herradura.GF_GEN, BitArray.fromBigInteger(kJ1, Herradura.N)).toBigInteger();
        BigInteger rJ2 = Herradura.gfPow(Herradura.GF_GEN, BitArray.fromBigInteger(kJ2, Herradura.N)).toBigInteger();
        writeString(commitOut, Codec.encodeHpkstCommit(rJ1, rJ2, pk.pub, pk.nbits));
        writeString(nonceOut, Codec.encodeHpkstNonce(kJ1, kJ2, pk.nbits));
    }

    /** The HPKS-T session nonce (MuSig2, TODO #466): R1 = prod R_j1,
     * R2 = prod R_j2, b = hpkstNonceCoeff(C_agg, R1, R2, msg), R = R1 * R2^b.
     * ONE helper for aggregate and respond, so a signer recomputes R exactly
     * as the coordinator did.  Returns {b, R}. */
    private static BigInteger[] hpkstSessionNonce(List<Codec.HpkstCommit> commits, BigInteger cAgg, BigInteger msg) {
        int n = Herradura.N;
        BigInteger r1 = BigInteger.ONE, r2 = BigInteger.ONE;
        for (Codec.HpkstCommit c : commits) {
            r1 = Herradura.gfMul(BitArray.fromBigInteger(r1, n), BitArray.fromBigInteger(c.rJ1, n)).toBigInteger();
            r2 = Herradura.gfMul(BitArray.fromBigInteger(r2, n), BitArray.fromBigInteger(c.rJ2, n)).toBigInteger();
        }
        BigInteger b = HerraduraNl.hpkstNonceCoeff(BitArray.fromBigInteger(cAgg, n), BitArray.fromBigInteger(r1, n),
                BitArray.fromBigInteger(r2, n), BitArray.fromBigInteger(msg, n)).toBigInteger();
        BigInteger r = Herradura.gfMul(BitArray.fromBigInteger(r1, n),
                Herradura.gfPow(BitArray.fromBigInteger(r2, n), BitArray.fromBigInteger(b, n))).toBigInteger();
        return new BigInteger[] { b, r };
    }

    private static void cmdThresholdAggregate(Map<String, String> opt) throws IOException {
        String[] commitPaths = multiPaths(opt, "threshold-aggregate", "commits", "commit");
        List<Codec.HpkstCommit> commits = new java.util.ArrayList<>();
        Integer nbits = null;
        for (String cp : commitPaths) {
            Codec.HpkstCommit c = Codec.decodeHpkstCommit(readString(cp));
            if (nbits == null) nbits = c.nbits;
            else if (!nbits.equals(c.nbits)) throw new CliError("threshold-aggregate: commitment n mismatch");
            commits.add(c);
        }
        if (nbits == null || nbits != Herradura.N) {
            throw new CliError("threshold-aggregate: HPKS-T requires " + Herradura.N + "-bit commitments");
        }
        byte[] inBytes = readMessage(opt, "threshold-aggregate");
        BigInteger msg = new BigInteger(1, padTrunc(inBytes, Herradura.N / 8));

        List<BigInteger> pubkeys = new java.util.ArrayList<>();
        for (Codec.HpkstCommit c : commits) pubkeys.add(c.cJ);
        HpksT.Aggregate agg = HpksT.aggregatePublicKeys(pubkeys);
        BigInteger rVal = hpkstSessionNonce(commits, agg.cAgg, msg)[1];
        BigInteger e = HerraduraNl.hpksNlChallenge(BitArray.fromBigInteger(rVal, Herradura.N),
                BitArray.fromBigInteger(msg, Herradura.N)).toBigInteger();
        writeString(req(opt, "out", "threshold-aggregate"), Codec.encodeHpkstAggregate(rVal, agg.cAgg, e, nbits));
    }

    /** TODO #461: a threshold nonce is used ONCE.  Two partials s = k - x*mu*e
     * under one k and two challenges give x = (s1 - s2) / (mu * (e2 - e1)), the
     * signer's private key.  threshold-respond overwrites the nonce file with
     * this marker before it computes s_j, so a second respond on the same file
     * refuses.  The bytes are the same in all four CLIs. */
    static final String HPKST_NONCE_CONSUMED = "HERRADURA HPKST NONCE CONSUMED\n";

    /** The ONE reader of a threshold nonce file (TODO #461).  It fails CLOSED:
     * the file must be a regular file (not stdin, a link, a pipe or a device),
     * since it is overwritten when used, and must not hold the consumed marker.
     * The bytes it returns are the ones it judged. */
    private static String hpkstNonceRead(String path) {
        if (path == null || path.equals("-")) {
            throw new CliError("threshold-respond: --nonce must be a regular file (it is consumed "
                + "when used); it cannot be stdin, a pipe or a device");
        }
        RegularRead rr = openReadRegular(Paths.get(path), 1 << 20);
        if (rr.why != null) {
            throw new CliError("threshold-respond: nonce file " + path + " is " + rr.why);
        }
        String text = new String(rr.b, java.nio.charset.StandardCharsets.ISO_8859_1);
        if (text.equals(HPKST_NONCE_CONSUMED)) {
            throw new CliError("threshold-respond: nonce file " + path + " was already consumed by "
                + "threshold-respond; run threshold-commit again (two responses under one nonce "
                + "reveal the private key)");
        }
        return new String(rr.b, java.nio.charset.StandardCharsets.US_ASCII);
    }

    /** Overwrite a threshold nonce file with the consumed marker, durably, or
     * stop (TODO #461).  Runs BEFORE the partial signature exists; a failure
     * after the burn only wastes the nonce, which is the safe side. */
    private static void hpkstNonceBurn(String path) {
        try {
            writeOutFile(path, HPKST_NONCE_CONSUMED.getBytes(java.nio.charset.StandardCharsets.US_ASCII), true);
        } catch (IOException | CliError e) {
            throw new CliError("threshold-respond: cannot consume nonce file " + path
                + "; no partial signature written");
        }
    }

    private static void cmdThresholdRespond(Map<String, String> opt) throws IOException {
        // Every flag is checked before the nonce is consumed (TODO #461).
        String outPath = req(opt, "out", "threshold-respond");
        if (!opt.containsKey("in")) {
            throw new CliError("threshold-respond: --in required (the message being signed; TODO #462)");
        }
        Codec.PrivKey pk = loadHpksPrivKeyForThreshold(req(opt, "key", "threshold-respond"));
        if (pk.nbits != Herradura.N) {
            // worded as in the other three CLIs (TODO #388; Java reads the key since #384)
            throw new CliError("threshold: the key is " + pk.nbits + "-bit; threshold signing runs at 256 bits only");
        }
        String[] commitPaths = multiPaths(opt, "threshold-respond", "commits", "commit");
        List<BigInteger> pubkeys = new java.util.ArrayList<>();
        List<Codec.HpkstCommit> commits = new java.util.ArrayList<>();
        for (String cp : commitPaths) {
            Codec.HpkstCommit c = Codec.decodeHpkstCommit(readString(cp));
            pubkeys.add(c.cJ);
            commits.add(c);
        }
        Codec.HpkstAggregate agg = Codec.decodeHpkstAggregate(readString(req(opt, "aggregate", "threshold-respond")));
        if (agg.nbits != pk.nbits) throw new CliError("threshold-respond: aggregate n mismatch with key");
        String noncePath = req(opt, "nonce", "threshold-respond");
        Codec.HpkstNonce nonce = Codec.decodeHpkstNonce(hpkstNonceRead(noncePath));   // TODO #461
        if (nonce.nbits != pk.nbits) throw new CliError("threshold-respond: nonce n mismatch with key");

        HpksT.Aggregate recomputed = HpksT.aggregatePublicKeys(pubkeys);
        int idx = -1;
        for (int i = 0; i < pubkeys.size(); i++) {
            if (pubkeys.get(i).equals(pk.pub)) { idx = i; break; }
        }
        if (idx < 0) throw new CliError("threshold-respond: our public key not found in commit list");
        BigInteger muJ = recomputed.coeffs[idx];

        // TODO #462: recompute what this signer is asked to sign and refuse a
        // mismatch, in this order (each check assumes the ones before it): C_agg
        // from the --commits members, our commitment's R_j1 = g^k_j1 and
        // R_j2 = g^k_j2, R = R1 * R2^b (MuSig2, TODO #466; b binds C_agg and the
        // message), e = H(R, msg) for --in.  Before #462 the coordinator's e was
        // signed as given, so a co-signer could not tell which message, R or
        // group it authorised.
        if (!recomputed.cAgg.equals(agg.cAgg)) {
            throw new CliError("threshold-respond: the aggregate's C_agg is not the key the --commits members aggregate to");
        }
        BigInteger rMine1 = Herradura.gfPow(Herradura.GF_GEN,
                BitArray.fromBigInteger(nonce.kJ1, Herradura.N)).toBigInteger();
        BigInteger rMine2 = Herradura.gfPow(Herradura.GF_GEN,
                BitArray.fromBigInteger(nonce.kJ2, Herradura.N)).toBigInteger();
        if (!rMine1.equals(commits.get(idx).rJ1) || !rMine2.equals(commits.get(idx).rJ2)) {
            throw new CliError("threshold-respond: our commitment in --commits does not carry this nonce's "
                + "R_j1 = g^k_j1 and R_j2 = g^k_j2");
        }
        BigInteger msg = new BigInteger(1, padTrunc(readMessage(opt, "threshold-respond"), Herradura.N / 8));
        BigInteger[] bR = hpkstSessionNonce(commits, recomputed.cAgg, msg);
        BigInteger bCoef = bR[0], rCalc = bR[1];
        if (!rCalc.equals(agg.r)) {
            throw new CliError("threshold-respond: the aggregate's R is not R1 * R2^b for the --commits "
                + "nonces and the message (--in, --digest)");
        }
        BigInteger eCalc = HerraduraNl.hpksNlChallenge(BitArray.fromBigInteger(rCalc, Herradura.N),
                BitArray.fromBigInteger(msg, Herradura.N)).toBigInteger();
        if (!eCalc.equals(agg.e)) {
            throw new CliError("threshold-respond: the aggregate's challenge e is not H(R, message) for --in; "
                + "it signs a different message (or --digest differs)");
        }

        // TODO #461: every input has been read and checked; consume the nonce
        // before s_j exists, so this file can never answer a second challenge.
        hpkstNonceBurn(noncePath);

        // s_j = k_j1 + b*k_j2 - a_j*mu_j*e mod ord (MuSig2, TODO #466)
        BigInteger sJ = nonce.kJ1.add(bCoef.multiply(nonce.kJ2))
                .subtract(pk.priv.multiply(muJ).multiply(agg.e)).mod(Herradura.GROUP_ORDER);
        writeString(outPath, Codec.encodeHpkstPartial(sJ, pk.nbits));
    }

    private static void cmdThresholdCombine(Map<String, String> opt) throws IOException {
        Codec.HpkstAggregate agg = Codec.decodeHpkstAggregate(readString(req(opt, "aggregate", "threshold-combine")));
        String[] partialPaths = multiPaths(opt, "threshold-combine", "partials", "partial");
        BigInteger sAcc = BigInteger.ZERO;
        for (String pp : partialPaths) {
            Codec.HpkstPartial part = Codec.decodeHpkstPartial(readString(pp));
            if (part.nbits != agg.nbits) throw new CliError("threshold-combine: partial n mismatch");
            sAcc = sAcc.add(part.sJ).mod(Herradura.GROUP_ORDER);
        }
        writeString(req(opt, "out", "threshold-combine"), Codec.encodeHpkstSig(agg.cAgg, agg.r, sAcc, agg.nbits));
    }

    // -----------------------------------------------------------------
    // twk (78.A / 78.B, TODO #260) — mirrors herradura_cli.py's cmd_twk and the
    // C/Go CLIs' cmd_twk / cmdTwk.  ONE subcommand with TWO tweak forms since
    // TODO #443 (v22.0.0): --context STR (78.A, tag 0x20, the former `fpe`
    // subcommand) and --sector/--bidx (78.B, tag 0x21).  They are different
    // permutations and are refused on one command line.  NOT format-preserving
    // in the FF1/FF3-1 sense: 32 raw bytes in, 32 raw bytes out, which is why
    // the `fpe` name retired.  --key takes a
    // HERRADURA SESSION KEY PEM (the same shape enc/dec use for hske); --v3
    // selects the NL-FSCX v3 round (TODO #255) instead of v2 — separate
    // subkey domain, so decrypt must pass --v3 too if encrypt did.
    // -----------------------------------------------------------------

    /** TODO #443: `fpe` was never format-preserving encryption -- no radix, no
     *  domain, 32 bytes to 32 raw bytes -- so it is renamed, not reimplemented.
     *  The construction and its tags (0x20, 0x22 under --v3) are unchanged and
     *  now live under {@code twk --context}, so every ciphertext `fpe` ever
     *  wrote still decrypts.  Refused rather than silently aliased: a script
     *  still calling `fpe` would otherwise never learn the name it should use.
     *  Takes no option map: it reads no flags, whatever follows the name. */
    private static void fpeRenamed() {
        throw new CliError(
            "fpe: renamed to `twk --context STR` in v22.0.0 (TODO #443): it was never "
            + "format-preserving encryption in the SP 800-38G sense -- no radix, no domain, "
            + "32 bytes in and 32 raw bytes out.  The construction is unchanged, so "
            + "`twk --context STR` reproduces and decrypts every ciphertext `fpe` wrote "
            + "(pass --v3 if the original did); `fpe` with no --context is `twk --context \"\"`.");
    }

    /** THE numeric-flag parser (TODO #375, #380): a decimal integer from
     *  {@code lo} to {@code hi}, both read as UNSIGNED 64-bit (so -1L is
     *  2^64 - 1): digits only (no sign, space, 0x, _ or exponent), refused by
     *  name otherwise, with the message the other three CLIs print. */
    static long decRangeArg(String s, long lo, long hi, String cmd, String flag) {
        boolean ok = s != null && !s.isEmpty() && s.chars().allMatch(c -> c >= '0' && c <= '9');
        long v = 0;
        if (ok) {
            try { v = Long.parseUnsignedLong(s); } catch (NumberFormatException e) { ok = false; }
        }
        if (!ok || Long.compareUnsigned(v, lo) < 0 || Long.compareUnsigned(v, hi) > 0)
            throw new CliError(cmd + ": " + flag + " must be a decimal integer from "
                               + Long.toUnsignedString(lo) + " to "
                               + Long.toUnsignedString(hi) + ", got '" + s + "'");
        return v;
    }

    /** {@code --name}'s value through decRangeArg, or {@code deflt} when omitted. */
    static int numArg(Map<String, String> opt, String name, int lo, int hi, int deflt, String cmd) {
        String v = opt.get(name);
        return v == null ? deflt : (int) decRangeArg(v, lo, hi, cmd, "--" + name);
    }

    /** Signing-side --rounds: held to the verifiers' 1..4096 (TODO #380). */
    private static int roundsArg(Map<String, String> opt, int deflt, String cmd) {
        return numArg(opt, "rounds", 1, SDF_MAX_ROUNDS, deflt, cmd);
    }

    private static void cmdTwk(Map<String, String> opt) throws IOException {
        boolean doEnc = opt.containsKey("encrypt");
        boolean doDec = opt.containsKey("decrypt");
        if (doEnc == doDec) throw new CliError("twk: exactly one of --encrypt or --decrypt required");
        // TODO #375: the tweak is sector_be64 || bidx_be32, both unsigned.  Signed
        // parseLong / parseInt refused valid sectors >= 2^63 and indices >= 2^31
        // and accepted -1; the other CLIs wrapped.  The bit patterns below are
        // the unsigned values, which is what FpeTwk.twkTweak encodes.
        // TODO #443: --context is the former `fpe` tweak.  Its own tag (0x20, 0x22
        // under --v3) and its own derivation, so it is a DIFFERENT permutation from
        // the (sector, bidx) tweak -- which is why the two forms are refused
        // together rather than merged.  containsKey, not a non-empty value:
        // `--context ""` is the former `fpe` with no --context.
        boolean ctxGiven = opt.containsKey("context");
        if (ctxGiven && (opt.containsKey("sector") || opt.containsKey("bidx")))
            throw new CliError(
                "twk: --context takes neither --sector nor --bidx (TODO #443): they are "
                + "separate tweak forms under separate tags, so no one value of the tweak "
                + "could serve both");
        long sector = opt.containsKey("sector")
            ? decRangeArg(opt.get("sector"), 0L, -1L, "twk", "--sector") : 0L;
        int bidx = opt.containsKey("bidx")
            ? (int) decRangeArg(opt.get("bidx"), 0L, 0xFFFFFFFFL, "twk", "--bidx") : 0;
        BitArray key = loadKey(req(opt, "key", "twk"));
        sym256OK(key.size(), "twk", "key");
        byte[] keyBytes = key.toBytes();
        byte[] inBytes = block32(readBytes(req(opt, "in", "twk")), "twk");
        boolean v3 = opt.containsKey("v3");
        BitArray pBa = BitArray.fromBytes(inBytes, Herradura.N);
        BitArray r;
        if (ctxGiven) {
            byte[] ctx = opt.get("context").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            r = doEnc
                ? (v3 ? FpeTwk.fpeV3Encrypt(pBa, keyBytes, ctx) : FpeTwk.fpeEncrypt(pBa, keyBytes, ctx))
                : (v3 ? FpeTwk.fpeV3Decrypt(pBa, keyBytes, ctx) : FpeTwk.fpeDecrypt(pBa, keyBytes, ctx));
        } else {
            r = doEnc
                ? (v3 ? FpeTwk.twkV3Encrypt(pBa, keyBytes, sector, bidx) : FpeTwk.twkEncrypt(pBa, keyBytes, sector, bidx))
                : (v3 ? FpeTwk.twkV3Decrypt(pBa, keyBytes, sector, bidx) : FpeTwk.twkDecrypt(pBa, keyBytes, sector, bidx));
        }
        writeBytes(opt.getOrDefault("out", "-"), r.toBytes());
    }

    /** TODO #377: fpe / twk map exactly one 32-byte block.  Longer input used to
     *  be cut to its first 32 bytes (exit 0, nothing round-tripped) and shorter
     *  input zero-padded, on the right here but on the LEFT in Go, so any other
     *  length is refused rather than reshaped. */
    private static byte[] block32(byte[] in, String cmd) {
        int blockLen = Herradura.N / 8;
        if (in.length != blockLen)
            throw new CliError(cmd + ": --in must be exactly " + blockLen
                               + " bytes (one block), got " + in.length);
        return in;
    }

    // -----------------------------------------------------------------
    // oprf-blind / oprf-eval / oprf-unblind
    // -----------------------------------------------------------------

    private static void cmdOprfBlind(Map<String, String> opt) throws IOException {
        byte[] inBytes = readBytes(req(opt, "in", "oprf-blind"));
        String out = req(opt, "out", "oprf-blind");
        // TODO #385: --bits is the GF(2^n) width, and must be the server key's n
        int n = (int) numArg(opt, "bits", 1, 1 << 16, Herradura.N, "oprf-blind");
        if (!Codec.gfWidthOk(n)) {
            throw new CliError("oprf-blind: --bits must be 32, 64, 128 or 256, got " + n);
        }
        Oprf.Blinded b = Oprf.blind(inBytes, n, RNG);
        writeString(out, Codec.encodeOprfState(b.r, b.alpha, n));
    }

    private static void cmdOprfEval(Map<String, String> opt) throws IOException {
        Codec.PubKey key = Codec.decodeOprfPrivKey(readString(req(opt, "key", "oprf-eval")));
        Codec.OprfState state = Codec.decodeOprfState(readString(req(opt, "in", "oprf-eval")));
        if (state.nbits != key.nbits) {
            throw new CliError("oprf-eval: client state n is " + state.nbits + ", key n is " + key.nbits);
        }
        BigInteger beta = Oprf.eval(state.alpha, key.pub, key.nbits);
        writeString(req(opt, "out", "oprf-eval"), Codec.encodeOprfEval(beta, key.nbits));
    }

    private static void cmdOprfUnblind(Map<String, String> opt) throws IOException {
        Codec.OprfState state = Codec.decodeOprfState(readString(req(opt, "state", "oprf-unblind")));
        Codec.PubKey eval = Codec.decodeOprfEval(readString(req(opt, "eval", "oprf-unblind")));
        if (eval.nbits != state.nbits) {
            throw new CliError("oprf-unblind: evaluation n is " + eval.nbits + ", client state n is " + state.nbits);
        }
        BigInteger f = Oprf.unblind(eval.pub, state.r, state.nbits);
        String out = opt.getOrDefault("out", "-");
        writeString(out, hexBytes(toFixedBytes(f, state.nbits / 8)) + "\n");
    }

    // -----------------------------------------------------------------
    // cred-issue / cred-prove / cred-verify (HCRED, TODO #202)
    // -----------------------------------------------------------------

    /** Loads (c, m, seedH, syndr) from an HCRED PUBLIC or PRIVATE KEY PEM. */
    private static Codec.HcredPubKey loadHcredPubkey(String path) throws IOException {
        String pem = readString(path);
        Codec.PemBlock block = Codec.pemUnwrap(pem);
        if (block.label.equals(Codec.PEM_HCRED_PRIV)) {
            Codec.HcredPrivKey pk = Codec.decodeHcredPrivKey(pem);
            return new Codec.HcredPubKey(pk.c, pk.m, pk.seedH, pk.syndr, pk.n);
        }
        if (!block.label.equals(Codec.PEM_HCRED_PUB)) {
            throw new CliError("Expected HCRED PUBLIC KEY (or PRIVATE KEY), got " + block.label);
        }
        return Codec.decodeHcredPubKey(pem);
    }

    private static final int HCRED_SIGN_ROUNDS = 206; // Stern-F: 128 bits with the 8-bit grinding (TODO #500)
    private static final int HCRED_CLI_ROUNDS = Hcred.CLI_ROUNDS; // production ZKBoo soundness

    private static void cmdCredIssue(Map<String, String> opt) throws IOException {
        Codec.HcredPubKey pub = loadHcredPubkey(req(opt, "in", "cred-issue"));
        String ourPem = readString(req(opt, "our", "cred-issue"));
        Codec.PemBlock ourBlock = Codec.pemUnwrap(ourPem);
        if (!ourBlock.label.equals(Codec.PEM_HPKS_STERN_PRIV) && !ourBlock.label.equals(Codec.PEM_HPKE_STERN_PRIV)) {
            throw new CliError("cred-issue: --our must be an hpks-stern private key, got " + ourBlock.label);
        }
        Codec.SternPrivKey issuer = Codec.decodeSternPrivKey(ourPem, ourBlock.label);
        int rounds = roundsArg(opt, HCRED_SIGN_ROUNDS, "cred-issue");
        sternDemoWarning(issuer.nbits);
        // TODO #384: the credential is an HPKS-Stern-F signature at the ISSUER
        // key's width, which need not be the hcred key's (Python's issuer_n).
        Stern.SternSignature credSig = Hcred.issue(pub.m, pub.c, pub.seedH, pub.syndr, pub.n,
            issuer.e, issuer.seed, rounds, issuer.nbits, RNG);
        writeString(opt.getOrDefault("out", "-"), Codec.encodeHcredCredential(credSig, issuer.nbits));
    }

    private static void cmdCredProve(Map<String, String> opt) throws IOException {
        String pem = readString(req(opt, "in", "cred-prove"));
        Codec.PemBlock block = Codec.pemUnwrap(pem);
        if (!block.label.equals(Codec.PEM_HCRED_PRIV)) {
            throw new CliError("cred-prove: --in must be an HCRED PRIVATE KEY PEM, got " + block.label);
        }
        Codec.HcredPrivKey pk = Codec.decodeHcredPrivKey(pem);
        byte[] msg = opt.getOrDefault("msg", "").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int rounds = roundsArg(opt, HCRED_CLI_ROUNDS, "cred-prove");
        Hcred.Proof proof;
        try {
            proof = Hcred.prove(pk.s, pk.m, pk.c, pk.seedH, pk.syndr, rounds, msg, pk.n, RNG);
        } catch (IllegalArgumentException e) {
            throw new CliError("cred-prove: " + e.getMessage());
        }
        writeString(opt.getOrDefault("out", "-"), Codec.encodeHcredProof(proof));
    }

    private static void cmdCredVerify(Map<String, String> opt) throws IOException {
        Hcred.Proof proof = Codec.decodeHcredProof(readString(req(opt, "proof", "cred-verify")));
        Codec.HcredPubKey pub = loadHcredPubkey(req(opt, "pubkey", "cred-verify"));
        byte[] msg = opt.getOrDefault("msg", "").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int rounds = proof.rounds.size();
        int floor = minRounds(opt, "cred-verify");
        if (proof.n != pub.n) {   // same text in all CLIs (TODO #383 stage 3)
            throw new CliError("cred-verify: proof n is " + proof.n + ", public key n is " + pub.n);
        }
        requireRounds(rounds, floor, "HCRED proof", "cred-verify");

        boolean okProof = Hcred.verify(pub.m, pub.c, pub.seedH, pub.syndr, proof, rounds, msg, pub.n);
        if (!okProof) {
            System.out.println("Verification FAILED (proof)");
            throw new CliExit(1);
        }

        if (opt.containsKey("cred")) {
            Codec.SternSigDecoded credSig = Codec.decodeHcredCredential(readString(opt.get("cred")));
            requireRounds(credSig.sig.challenges.length, sternMinRounds(opt, "cred-verify"),
                          "HCRED credential", "cred-verify", MIN_STERN_ROUNDS);
            String issuerPem = readString(req(opt, "issuer", "cred-verify"));
            Codec.PemBlock issuerBlock = Codec.pemUnwrap(issuerPem);
            if (!issuerBlock.label.equals(Codec.PEM_HPKS_STERN_PUB) && !issuerBlock.label.equals(Codec.PEM_HPKE_STERN_PUB)) {
                throw new CliError("cred-verify: --issuer must be an hpks-stern public key, got " + issuerBlock.label);
            }
            Codec.SternPubKey issuerPub = Codec.decodeSternPubKey(issuerPem, issuerBlock.label);
            // A credential at another width than its issuer key's failed as a
            // forgery; it is refused by name, as the other CLIs do (TODO #384).
            if (credSig.nbits != issuerPub.nbits) {
                throw new CliError("cred-verify: credential n is " + credSig.nbits
                    + ", issuer key n is " + issuerPub.nbits);
            }
            boolean okCred = Hcred.credVerify(pub.m, pub.c, pub.seedH, pub.syndr, pub.n,
                credSig.sig, issuerPub.seed, issuerPub.syndrome, issuerPub.nbits);
            if (!okCred) {
                System.out.println("Verification FAILED (credential)");
                throw new CliExit(1);
            }
            System.out.println("Credential OK");
        }
        System.out.println("Proof OK");
    }

    /** `shell`: the interactive shell (TODO #471), refused off a terminal. */
    private static void cmdShell(Map<String, String> opt) {
        throw new CliExit(Shell.run());
    }

    // -----------------------------------------------------------------
    // pake-register / pake-demo (aPAKE, TODO #203)
    // -----------------------------------------------------------------

    private static void cmdPakeRegister(Map<String, String> opt) throws IOException {
        resolveSecret(opt, "pake-register", "password", opt.get("password-file"),
                      "-".equals(opt.get("key")));
        Codec.PubKey key = Codec.decodeOprfPrivKey(readString(req(opt, "key", "pake-register")));
        String username = opt.getOrDefault("username", "user");
        String passwordOpt = opt.get("password");
        if (passwordOpt == null) {
            // TODO #471: an omitted --password prompts only when there is a
            // terminal to prompt on, asking twice (it is registered for good).
            if (!Shell.isTty(0)) {
                throw new CliError(String.format(ShellTable.MSG_SECRET_REQUIRED, "pake-register", "--password"));
            }
            passwordOpt = promptSecret("pake-register", "--password", true);
        }
        // TODO #376: never register the empty password.
        if (passwordOpt.isEmpty()) {
            throw new CliError("pake-register: --password must not be empty");
        }
        byte[] password = passwordOpt.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Hpake.Record record = Hpake.register(username, password, key.pub, key.nbits, RNG);
        writeString(opt.getOrDefault("out", "-"), Codec.encodePakeRecord(record.salt, record.b, record.y));
    }

    private static void cmdPakeDemo(Map<String, String> opt) throws IOException {
        resolveSecret(opt, "pake-demo", "password", opt.get("password-file"),
                      "-".equals(opt.get("key")));
        Codec.PubKey key = Codec.decodeOprfPrivKey(readString(req(opt, "key", "pake-demo")));
        String username = opt.getOrDefault("username", "demo-user");
        // TODO #376: omitted, the demo uses "demo-password"; given, it must be one.
        if (opt.containsKey("password") && opt.get("password").isEmpty()) {
            throw new CliError("pake-demo: --password must not be empty");
        }
        byte[] password = opt.getOrDefault("password", "demo-password").getBytes(java.nio.charset.StandardCharsets.UTF_8);

        Hpake.Record record = Hpake.register(username, password, key.pub, key.nbits, RNG);
        byte[] sk = Hpake.loginDemo(record, password, key.pub, key.nbits, RNG);
        if (sk != null) {
            System.out.println("- aPAKE login succeeded; session key: " + hexBytes(sk));
        } else {
            System.out.println("+ aPAKE login failed!");
            throw new CliExit(1);
        }
        byte[] wrongSk = Hpake.loginDemo(record, "wrong-password".getBytes(java.nio.charset.StandardCharsets.UTF_8), key.pub, key.nbits, RNG);
        if (wrongSk == null) {
            System.out.println("- aPAKE correctly rejects wrong password");
        } else {
            System.out.println("+ aPAKE accepted wrong password! (security failure)");
            throw new CliExit(1);
        }
    }

    // -----------------------------------------------------------------
    // I/O helpers ('-' means stdin/stdout, matching the other CLIs)
    // -----------------------------------------------------------------

    /** Read a signing/verifying subcommand's message file, applying the optional
     *  `--digest` pre-hash (TODO #269).
     *
     *  The Java CLI signed the RAW message only until v6.1.2, while the other
     *  three have taken `--digest hfscx-256` since well before it.  That was not
     *  a convenience gap: `--digest` exists precisely because every signature
     *  path here pads-or-TRUNCATES the message to the key width, so for any
     *  input longer than that the other three CLIs had a correct way to sign it
     *  and Java had none -- and a Java verifier rejected signatures the other
     *  three considered valid, silently, with a well-formed PEM on both sides.
     *  TODO #267's flag matrix is what surfaced it; no test could, because every
     *  signature test signed and verified within one language.
     *
     *  Applied at READ time, before any algo-specific handling, which is where
     *  Python and Go apply it and where C applies it in each of its three
     *  early-returning branches -- so the pre-hash reaches every --algo in all
     *  four CLIs, not just the ones whose branch remembered it.
     *
     *  Unknown values are REJECTED, matching Python's argparse `choices`.  C and
     *  Go used to ignore what they did not recognise, so a misspelled
     *  `--digest hfscx256` there silently signed the RAW message while reporting
     *  success -- fail-open on a security-relevant flag.  TODO #269 made both
     *  fail closed (`digest_value` in herradura_cli.c, `digestValue` in
     *  herradura_cli.go), so all four now reject the same value set; this
     *  paragraph is kept because the divergence is the reason the value-set axis
     *  in spec/generate_spec.py exists, not because it is still live. */
    /** TODO #364: the verifier's round-count floor.  The round count travels in
     *  the artifact (TODO #236), so a verifier taking it from there let the
     *  SIGNER choose the verifier's soundness: one Stern-F or ZKBoo-(2,3) round
     *  can be answered without the witness for two of its three challenges, and
     *  under Fiat-Shamir a forger grinds the commitment until the challenge is
     *  one of those.  219 is the 128-bit count ((2/3)^219 < 2^-128);
     *  `verify` / `cred-verify --min-rounds N` lowers it. */
    private static final int MIN_VERIFY_ROUNDS = 219; // == ZKP_NL_PROD_ROUNDS: nl-zkboo / nl-zkbpp / HCRED proof
    /** hpks-stern, hpks-ring and the HCRED credential grind Stern.STERN_GRIND_BITS
     *  bits (TODO #500), so 206 rounds reach the same 128 bits. */
    private static final int MIN_STERN_ROUNDS = 206;  // == Stern.STERN_F_PRODUCTION_ROUNDS
    /** sign --algo hpks-stern / hpks-ring default; was Stern.SDFR (32 demo), 219 before v26.0.0. */
    private static final int STERN_CLI_ROUNDS = 206;
    /** herradura.h SDF_MAX_ROUNDS: the most rounds any verifier accepts (TODO #236). */
    private static final int SDF_MAX_ROUNDS = 4096;

    private static int minRounds(Map<String, String> opt, String cmd) {
        return numArg(opt, "min-rounds", 1, SDF_MAX_ROUNDS, MIN_VERIFY_ROUNDS, cmd);
    }

    /** The floor for the Stern artifacts that grind (TODO #500). */
    private static int sternMinRounds(Map<String, String> opt, String cmd) {
        return numArg(opt, "min-rounds", 1, SDF_MAX_ROUNDS, MIN_STERN_ROUNDS, cmd);
    }

    private static void requireRounds(int rounds, int floor, String what, String cmd) {
        requireRounds(rounds, floor, what, cmd, MIN_VERIFY_ROUNDS);
    }

    /** full: the round count that is 128-bit soundness for this artifact. */
    private static void requireRounds(int rounds, int floor, String what, String cmd, int full) {
        if (rounds >= floor) return;
        throw new CliError(cmd + ": " + what + " declares " + rounds + " rounds, below the "
            + "--min-rounds floor of " + floor + " (" + full + " = 128-bit "
            + "Fiat-Shamir soundness); pass --min-rounds " + rounds + " to accept it anyway");
    }

    private static byte[] readMessage(Map<String, String> opt, String cmd) throws IOException {
        byte[] msg = readBytes(req(opt, "in", cmd));
        // TODO #365: an absent --digest means hfscx-256.  The old default, none,
        // padded/truncated the message to the key width, so a signature on one
        // file verified for every file sharing its first 32 bytes.
        String digest = opt.getOrDefault("digest", "hfscx-256");
        if (digest.equals("hfscx-256")) return Hfscx256.hash(msg);
        if (!digest.equals("none")) {
            throw new CliError(cmd + ": unsupported --digest " + digest
                + " (choices: none, hfscx-256)");
        }
        return msg;
    }

    private static byte[] readBytes(String path) throws IOException {
        if (path.equals("-")) {
            InputStream in = System.in;
            java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int n;
            while ((n = in.read(chunk)) >= 0) buf.write(chunk, 0, n);
            return buf.toByteArray();
        }
        return Files.readAllBytes(Paths.get(path));
    }

    private static String readString(String path) throws IOException {
        return new String(readBytes(path), java.nio.charset.StandardCharsets.US_ASCII);
    }

    /** The longest secret --passphrase-file / --password-file may hold (TODO #396). */
    static final int SECRET_FILE_MAX = 1024;

    /** TODO #471: the value parseOpts gives a secret flag given WITHOUT one;
     *  compared by identity, so no typed argument can be mistaken for it. */
    @SuppressWarnings("StringOperationCanBeSimplified")
    static final String PROMPT = new String("\u0001<prompt>");

    /** Read --FLAG from the terminal with echo off (TODO #471; the rule and
     *  texts every CLI shares).  Off a terminal it is refused by name and
     *  nothing is read: a secret is never taken from a pipe that was not named
     *  as its source (--FLAG-file -).  The char[] entries are zeroed. */
    static String promptSecret(String cmd, String flag, boolean confirm) {
        java.io.Console con = System.console();
        if (con == null || !Shell.isTty(0)) {
            throw new CliError(String.format(ShellTable.MSG_SECRET_NO_TTY, cmd, flag, flag));
        }
        Shell.beforePrompt();
        char[] a = con.readPassword(ShellTable.MSG_SECRET_PROMPT, cmd, flag);
        if (a == null) throw new CliError("\n" + String.format(ShellTable.MSG_SECRET_NONE, cmd, flag));
        try {
            if (confirm) {
                char[] b = con.readPassword(ShellTable.MSG_SECRET_AGAIN, cmd, flag);
                if (b == null) throw new CliError("\n" + String.format(ShellTable.MSG_SECRET_NONE, cmd, flag));
                boolean same = Arrays.equals(a, b);
                Arrays.fill(b, '\0');
                if (!same) throw new CliError(String.format(ShellTable.MSG_SECRET_DIFFER, cmd, flag));
            }
            for (char c : a) {
                if (c == 0) throw new CliError(String.format(ShellTable.MSG_SECRET_NUL, cmd, flag));
            }
            String s = new String(a);
            if (s.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > SECRET_FILE_MAX) {
                throw new CliError(String.format(ShellTable.MSG_SECRET_TOO_LONG, cmd, flag,
                                                 Integer.toString(SECRET_FILE_MAX)));
            }
            for (int i = 0; i < s.length(); i++) {      // a lone surrogate is not UTF-8
                char c = s.charAt(i);
                if (Character.isHighSurrogate(c) && i + 1 < s.length()
                        && Character.isLowSurrogate(s.charAt(i + 1))) { i++; continue; }
                if (Character.isSurrogate(c)) {
                    throw new CliError(String.format(ShellTable.MSG_SECRET_UTF8, cmd, flag));
                }
            }
            return s;
        } finally {
            Arrays.fill(a, '\0');
        }
    }

    /**
     * TODO #396: when --NAME-file was given, read it into opt as --NAME, so
     * every check the inline flag already has (#376) applies to it unchanged.
     * The file form keeps the secret off the command line, where any local
     * user can read it.  The secret is the file's bytes with at most one
     * trailing line ending removed; it must be one line of valid UTF-8 with
     * no NUL and at most SECRET_FILE_MAX bytes, so all four CLIs hash the
     * same bytes (a lenient decode would substitute U+FFFD).
     */
    private static void resolveSecret(Map<String, String> opt, String cmd, String name,
                                      String path, boolean stdinTaken) {
        resolveSecret(opt, cmd, name, path, stdinTaken, false);
    }

    /** setting: the caller SETS this secret (pkey --encrypt, TODO #487), so a
     * prompt asks twice even where CONFIRM_SECRET does not say so. */
    private static void resolveSecret(Map<String, String> opt, String cmd, String name,
                                      String path, boolean stdinTaken, boolean setting) {
        String fileFlag = name + "-file";
        // TODO #471: --NAME without a value prompts for it, twice where the
        // secret is being set.
        if (opt.get(name) == PROMPT) {
            if (path != null) {
                throw new CliError(cmd + ": give only one of --" + name + " or --" + fileFlag);
            }
            opt.put(name, promptSecret(cmd, "--" + name,
                Arrays.asList(ShellTable.CONFIRM_SECRET).contains(cmd) || setting));
            return;
        }
        if (path == null) return;
        if (opt.containsKey(name)) {
            throw new CliError(cmd + ": give only one of --" + name + " or --" + fileFlag);
        }
        if (path.equals("-") && stdinTaken) {
            throw new CliError(cmd + ": --" + fileFlag + " -: another input already reads stdin");
        }
        byte[] raw;
        try (InputStream in = path.equals("-") ? System.in : Files.newInputStream(Paths.get(path))) {
            raw = in.readNBytes(SECRET_FILE_MAX + 3);
        } catch (IOException | java.nio.file.InvalidPathException e) {
            throw new CliError(cmd + ": cannot read --" + fileFlag + " " + path);
        }
        int n = raw.length;
        if (n >= 2 && raw[n - 2] == '\r' && raw[n - 1] == '\n') n -= 2;
        else if (n >= 1 && raw[n - 1] == '\n') n -= 1;
        raw = Arrays.copyOf(raw, n);
        if (n > SECRET_FILE_MAX) {
            throw new CliError(cmd + ": --" + fileFlag + " holds more than " + SECRET_FILE_MAX + " bytes");
        }
        for (byte b : raw) {
            if (b == 0) throw new CliError(cmd + ": --" + fileFlag + " holds a NUL byte");
        }
        for (byte b : raw) {
            if (b == '\r' || b == '\n') throw new CliError(cmd + ": --" + fileFlag + " must hold one line");
        }
        String value;
        try {
            value = java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(raw)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new CliError(cmd + ": --" + fileFlag + " is not valid UTF-8");
        }
        opt.remove(fileFlag);
        opt.put(name, value);
    }

    private static void writeBytes(String path, byte[] data) throws IOException {
        if (path.equals("-")) {
            OutputStream out = System.out;
            out.write(data);
            out.flush();
            return;
        }
        writeOutFile(path, data, false);
    }

    /** Every output file (TODO #395, #417).  A new file is created 0600; an
     * existing regular file is overwritten and keeps its mode, as O_CREAT does
     * in the other three CLIs.  The last path component must not be a symbolic
     * link: following one truncated the link's target and left a private key in
     * whatever mode that target had (a world-readable file stayed
     * world-readable).  NOFOLLOW_LINKS is O_NOFOLLOW.  {@code durable} forces
     * the data to disk before returning (the one-time-signature sidecars).
     *
     * <p>TODO #486: on a filesystem with ACLs and no POSIX modes (NTFS), a NEW
     * file is created with one ACL entry, full access for the current user,
     * and that list is set again before a byte is written, which drops the
     * entries the directory passed down (NIO cannot mark a DACL protected at
     * creation, as the C, Go and Python CLIs do).  An existing file keeps its
     * ACL.  A symbolic link or a junction in the last component's place is
     * refused, with the Linux message. */
    static void writeOutFile(String path, byte[] data, boolean durable) throws IOException {
        Path p = Paths.get(path);
        Set<String> views = p.getFileSystem().supportedFileAttributeViews();
        boolean posix = views.contains("posix"), acl = !posix && views.contains("acl");
        // One catch for the creation AND the open: on Windows, creating over a
        // junction fails with AccessDeniedException, not FileAlreadyExists.
        try {
            try {
                if (posix) {
                    Files.createFile(p, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                            java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
                } else if (acl) {
                    List<java.nio.file.attribute.AclEntry> only = ownerOnlyAcl(path);
                    Files.createFile(p, aclAttribute(only));
                    java.nio.file.attribute.AclFileAttributeView v = Files.getFileAttributeView(p,
                            java.nio.file.attribute.AclFileAttributeView.class,
                            java.nio.file.LinkOption.NOFOLLOW_LINKS);
                    v.setAcl(only);
                }
            } catch (java.nio.file.FileAlreadyExistsException | UnsupportedOperationException e) {
                // existing entry (a link included -- refused below): keep its mode or
                // ACL; no POSIX or ACL attributes: default creation below
            }
            try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(p,
                    java.nio.file.StandardOpenOption.CREATE,
                    java.nio.file.StandardOpenOption.WRITE,
                    java.nio.file.StandardOpenOption.TRUNCATE_EXISTING,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                java.nio.ByteBuffer buf = java.nio.ByteBuffer.wrap(data);
                while (buf.hasRemaining()) ch.write(buf);
                if (durable) ch.force(true);
            }
        } catch (IOException e) {
            if (isLinkEntry(p, acl)) {
                throw new CliError(path + ": is a symbolic link; refusing to write through it "
                    + "(use - for stdout)");
            }
            throw e;
        }
    }

    /** The name, not followed, is a symbolic link -- or, on Windows (TODO #486),
     * any reparse point, a junction included: NIO calls a junction a directory,
     * so the file's own FILE_ATTRIBUTE_REPARSE_POINT bit (0x400) is read, through
     * the DOS view's "attributes". */
    private static boolean isLinkEntry(Path p, boolean windowsAcl) {
        try {
            if (Files.isSymbolicLink(p)) return true;
            if (!windowsAcl) return false;
            Object a = Files.getAttribute(p, "dos:attributes", java.nio.file.LinkOption.NOFOLLOW_LINKS);
            return a instanceof Integer && (((Integer) a) & 0x400) != 0;
        } catch (IOException | UnsupportedOperationException | IllegalArgumentException e) {
            return false;
        }
    }

    /** TODO #486: one ALLOW entry, every permission (FILE_ALL_ACCESS), for the
     * user running the CLI; fail closed when that user cannot be looked up. */
    private static List<java.nio.file.attribute.AclEntry> ownerOnlyAcl(String path) {
        java.nio.file.attribute.UserPrincipalLookupService look =
            java.nio.file.FileSystems.getDefault().getUserPrincipalLookupService();
        String user = System.getProperty("user.name"), dom = System.getenv("USERDOMAIN");
        java.nio.file.attribute.UserPrincipal me = null;
        for (String n : new String[] { dom == null ? null : dom + "\\" + user, user }) {
            if (n == null || me != null) continue;
            try {
                me = look.lookupPrincipalByName(n);
            } catch (IOException e) {
                // try the next form
            }
        }
        if (me == null) {
            throw new CliError(path + ": cannot build an owner-only ACL; refusing to write");
        }
        List<java.nio.file.attribute.AclEntry> l = new ArrayList<>();
        l.add(java.nio.file.attribute.AclEntry.newBuilder()
            .setType(java.nio.file.attribute.AclEntryType.ALLOW)
            .setPrincipal(me)
            .setPermissions(java.util.EnumSet.allOf(java.nio.file.attribute.AclEntryPermission.class))
            .build());
        return l;
    }

    private static java.nio.file.attribute.FileAttribute<List<java.nio.file.attribute.AclEntry>>
            aclAttribute(List<java.nio.file.attribute.AclEntry> acl) {
        return new java.nio.file.attribute.FileAttribute<List<java.nio.file.attribute.AclEntry>>() {
            public String name() { return "acl:acl"; }
            public List<java.nio.file.attribute.AclEntry> value() { return acl; }
        };
    }

    // -----------------------------------------------------------------
    // Passphrase-encrypted private-key envelope (TODO #166, ported by #268)
    //
    // The whole cleartext PEM -- label, base64 and all -- is encrypted as
    // opaque bytes, so this composes with every subcommand: decrypt, then feed
    // the exact original file to anything.  That is why the envelope carries no
    // algorithm field and needs none.
    //
    //   salt     16 random bytes
    //   key      PBKDF2-HFSCX-256(HFSCX-256(passphrase), salt, iterations)
    //   nonce    32 random bytes
    //   ct, tag  HSKE-NL-AEAD(key, nonce, ad = "", pt = the PEM text)
    //   DER      SEQUENCE(salt[16], iterations, nonce[32], ct[pt_len],
    //                     tag[32], pt_len)
    // -----------------------------------------------------------------

    private static final int PBKDF2_SALT_BYTES = 16;

    /** genpkey --passphrase's PBKDF2-HFSCX-256 count (TODO #464): about 1 s on
     *  the reference aarch64 SBC, as in C and Go.  It was 1000, the pure-Python
     *  demo value.  SP 800-132 wants >= 200,000; --kdf-iterations opts into
     *  that.  The count travels in the PEM, so a reader honours whatever the
     *  writer chose -- the contract Stern-F's round count has had since TODO
     *  #236 -- and Python, whose own default stays 1000 with a warning, reads
     *  these keys (in ~30 s there). */
    private static final int PBKDF2_ITER_DEFAULT = 20000;
    /** The most any writer may choose, and the most any reader honours. */
    private static final int PBKDF2_ITER_MAX = 100000000;

    /** RFC 8018 PBKDF2 with the suite's own HMAC-HFSCX-256 as the PRF: a
     *  standard, analysed shape rather than a bespoke construction, and
     *  dependency-free.  Only dklen == 32 (the PRF's native width, hence a
     *  single block) is ever needed. */
    private static byte[] pbkdf2Hfscx256(byte[] password, byte[] salt, int iterations) {
        // HMAC-HFSCX-256 takes an exactly-32-byte key, so an arbitrary-length
        // password is hashed down first -- standard HMAC over-length-key
        // handling, and identical in all four languages.
        byte[] key = Hfscx256.hash(password);
        byte[] block = new byte[salt.length + 4];
        System.arraycopy(salt, 0, block, 0, salt.length);
        block[salt.length + 3] = 1;
        byte[] u = Hfscx256.hmacHfscx256(key, block);
        byte[] t = u.clone();
        for (int i = 1; i < iterations; i++) {
            u = Hfscx256.hmacHfscx256(key, u);
            for (int j = 0; j < t.length; j++) t[j] ^= u[j];
        }
        return t;
    }

    private static String encryptPemText(String pemText, String passphrase, int iterations) {
        byte[] salt = new byte[PBKDF2_SALT_BYTES];
        RNG.nextBytes(salt);
        BitArray nonce = BitArray.random(Herradura.N, RNG);
        BitArray key = BitArray.fromBytes(pbkdf2Hfscx256(
                passphrase.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                salt, iterations), Herradura.N);
        byte[] pt = pemText.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        HerraduraNl.AeadCt c = HerraduraNl.hskeNlAeadEncrypt(key, nonce, new byte[0], pt);
        byte[] der = Codec.derSeq(
                Codec.derInt(new BigInteger(1, salt), PBKDF2_SALT_BYTES),
                Codec.derInt(BigInteger.valueOf(iterations), -1),
                Codec.derInt(nonce.toBigInteger(), Herradura.N / 8),
                Codec.derInt(new BigInteger(1, c.ct), c.ct.length),
                Codec.derInt(new BigInteger(1, c.tag), 32),
                Codec.derInt(BigInteger.valueOf(pt.length), -1));
        return Codec.pemWrap(Codec.PEM_ENC_PRIV, der);
    }

    /** Recovers the cleartext PEM, or throws -- never returns unverified bytes. */
    private static String decryptPemFile(String path, String passphrase) throws IOException {
        // TODO #397: every refusal here reads as the other three CLIs' does.
        Codec.PemBlock b;
        try {
            b = Codec.pemUnwrap(readString(path));
        } catch (IllegalArgumentException e) {
            // TODO #398, #400: every framing or base64 refusal keeps its name.
            throw new CliError("pkey --decrypt: cannot parse PEM from: " + path + ": " + e.getMessage());
        }
        if (b.der.length == 0) {
            throw new CliError("pkey --decrypt: cannot parse PEM from: " + path);
        }
        if (!b.label.equals(Codec.PEM_ENC_PRIV)) {
            throw new CliError("pkey --decrypt: expected PEM label '" + Codec.PEM_ENC_PRIV
                + "', got '" + b.label + "'");
        }
        List<BigInteger> it = Codec.derParseSeq(b);
        if (it.size() != 6) {   // behind Codec's #367 item check; kept in its words
            throw new CliError("malformed PEM '" + Codec.PEM_ENC_PRIV + "': "
                + it.size() + " DER items, expected 6");
        }
        // Both size work below, so both are bounded before use -- the field
        // class TODO #239/#240/#275 exist over.  The bounds are checked on the
        // BigInteger rather than after intValueExact(), which until TODO #280
        // threw a bare "BigInteger out of int range" on a declared 2^62: safe,
        // since nothing was allocated, but it named the stdlib instead of the
        // field.  The plaintext bound is the envelope's own length -- a
        // ciphertext cannot be longer than the file carrying it -- which is
        // what C, Go and Python check too; the old 1 << 24 was merely safe.
        if (it.get(1).signum() < 1 || it.get(1).compareTo(BigInteger.valueOf(PBKDF2_ITER_MAX)) > 0) {
            throw new CliError("pkey --decrypt: iteration count out of range ("
                + it.get(1) + ")");
        }
        if (it.get(5).signum() < 1
                || it.get(5).compareTo(BigInteger.valueOf(b.der.length)) > 0) {
            throw new CliError("pkey --decrypt: declared plaintext length does not match ciphertext");
        }
        int iterations = it.get(1).intValueExact();
        int ptLen = it.get(5).intValueExact();
        byte[] salt = toFixedBytes(it.get(0), PBKDF2_SALT_BYTES);
        BigInteger nonce = it.get(2);
        byte[] ct = toFixedBytes(it.get(3), ptLen);
        byte[] tag = toFixedBytes(it.get(4), 32);
        BitArray key = BitArray.fromBytes(pbkdf2Hfscx256(
                passphrase.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                salt, iterations), Herradura.N);
        byte[] pt = HerraduraNl.hskeNlAeadDecrypt(
                key, BitArray.fromBigInteger(nonce, Herradura.N), new byte[0], ct, tag);
        if (pt == null) {
            throw new CliError("pkey --decrypt: wrong passphrase or corrupted/tampered file");
        }
        return new String(pt, java.nio.charset.StandardCharsets.US_ASCII);
    }

    /** Set while genpkey holds a --passphrase, so writeString wraps whatever it
     *  was about to emit in the envelope instead.  Interposing at the single
     *  write point rather than in each of genpkey's ~20 algo branches is what
     *  keeps CLEARTEXT OFF DISK: the plaintext PEM only ever exists in memory. */
    private static String encPassphrase = null;
    private static int encIterations = PBKDF2_ITER_DEFAULT;

    /** TODO #487: pkey --encrypt runs pkey --pubout to refuse a key --pubout
     * would refuse; nothing is written while this is set. */
    private static boolean pkeyCheckOnly = false;

    private static void writeString(String path, String data) throws IOException {
        if (pkeyCheckOnly) return;
        if (encPassphrase != null) {
            String pass = encPassphrase;
            encPassphrase = null;          // the envelope's own write must not recurse
            try {
                data = encryptPemText(data, pass, encIterations);
            } finally {
                encPassphrase = pass;
            }
        }
        writeBytes(path, data.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }

    // -----------------------------------------------------------------
    // XMSS/WOTS state sidecar file (<keyfile>.idx), matching the Python
    // CLI's convention: XMSS stores the next-unused leaf index; WOTS
    // stores a 0/1 used flag (reusing the same file name convention).
    // -----------------------------------------------------------------

    /** TODO #417: a one-time-signature sidecar is written directly (never
     * through writeString's passphrase envelope) and forced to disk, BEFORE the
     * signature it accounts for is produced; a failure stops the command. */
    private static void writeIdxState(String keyPath, int value) throws IOException {
        String sp = keyPath + ".idx";   // TODO #420: no stdin key reaches here
        try {
            writeOutFile(sp, (value + "\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII), true);
        } catch (IOException e) {
            throw new CliError("cannot write one-time-signature state file " + sp + ": " + e.getMessage());
        }
    }

    /** TODO #420: a one-time-signature key must be a regular file, because its
     * state lives beside it in <key>.idx.  From stdin ({@code -}), a pipe or a
     * device there is no such place: C and Go used to keep it in ./-.idx, shared
     * by every key piped in from that directory, and this CLI kept none at all
     * (writeIdxState returned early), so a WOTS key read from stdin signed twice. */
    private static void otsRequireKeyFile(String cmd, String path, String flag) {
        boolean bad = path == null || path.equals("-");
        if (!bad) {
            java.nio.file.Path p = java.nio.file.Paths.get(path);
            bad = java.nio.file.Files.exists(p) && !java.nio.file.Files.isRegularFile(p);
        }
        if (bad) {
            throw new CliError(cmd + ": a one-time-signature key must be a regular file given by " + flag
                + " (its state lives in <key>.idx); it cannot be read from or written to "
                + "stdin, a pipe or a device");
        }
    }

    /** The ONE reader of a one-time-signature state sidecar, for WOTS (max 1)
     * and XMSS (max 2^h).  TODO #419: it fails CLOSED -- the file must exist, be
     * a regular file (not a link), and hold exactly one canonical decimal
     * ({@code 0}, or digits with no leading zero, at most 10, an optional single
     * trailing newline) no larger than max.  Anything else used to read as 0
     * (unused), so an empty file left by a crash let a WOTS key sign again. */
    /** TODO #427: how long a state sidecar's open may take before it is refused. */
    private static final long OTS_OPEN_WAIT_MS = 3000;

    /** What openReadRegular read: the bytes, or why it refused. */
    private static final class RegularRead {
        byte[] b;
        String why;
    }

    /** Open FIRST, then judge what was opened (TODO #426, #427), reading at most
     * {@code limit} bytes of a regular, non-link file.  Shared by the state
     * sidecar reader and the threshold nonce reader (TODO #461). */
    private static RegularRead openReadRegular(java.nio.file.Path p, int limit) {
        RegularRead r = new RegularRead();
        String why = null;
        // Open FIRST, then judge what was opened (TODO #426, #427): a check of the
        // name before the open left a window in which a FIFO swapped in made the
        // open block.  NIO has no O_NONBLOCK, so the open runs on a daemon thread
        // under a deadline: a regular file opens at once, and an open still
        // pending after OTS_OPEN_WAIT_MS is a FIFO with no writer (or a stalled
        // filesystem), refused -- fail closed, never a hang.
        byte[] b = null;
        java.util.concurrent.CompletableFuture<java.io.InputStream> fut =
            new java.util.concurrent.CompletableFuture<>();
        Thread opener = new Thread(() -> {
            try {
                fut.complete(java.nio.file.Files.newInputStream(p, java.nio.file.LinkOption.NOFOLLOW_LINKS));
            } catch (Throwable t) {
                fut.completeExceptionally(t);
            }
        }, "ots-state-open");
        opener.setDaemon(true);   // a blocked open must not keep the JVM alive
        opener.start();
        java.io.InputStream in = null;
        try {
            in = fut.get(OTS_OPEN_WAIT_MS, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            why = "not a regular file";
        } catch (java.util.concurrent.ExecutionException | InterruptedException e) {
            why = java.nio.file.Files.exists(p, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                ? "not a regular file" : "missing";
        }
        if (in != null) {
            // NIO cannot stat an open stream, so the type is read from the name
            // just after the open.  What is left is a swap between the open and
            // this check, which can only make a refusal or read a file whose
            // writer could have written <key>.idx itself.
            try (java.io.InputStream s = in) {
                if (!java.nio.file.Files.isRegularFile(p, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    why = "not a regular file";
                } else {
                    b = s.readNBytes(limit);
                }
            } catch (IOException e) {
                why = "unreadable";
            }
        }
        r.b = b;
        r.why = why;
        return r;
    }

    private static long readIdxState(String keyPath, long max) {
        String sp = keyPath + ".idx";
        java.nio.file.Path p = java.nio.file.Paths.get(sp);
        RegularRead rr = openReadRegular(p, 16);
        String why = rr.why;
        byte[] b = rr.b;
        long v = 0;
        if (why == null) {
            if (b != null) {
                int d = b.length;
                if (d > 0 && b[d - 1] == '\n') d--;
                boolean ok = b.length < 16 && d >= 1 && d <= 10 && !(d > 1 && b[0] == '0');
                for (int i = 0; ok && i < d; i++) {
                    if (b[i] < '0' || b[i] > '9') ok = false;
                    else v = v * 10 + (b[i] - '0');
                }
                if (!ok) why = "damaged (not one canonical decimal count)";
                else if (v > max) why = "damaged (count out of range)";
            }
        }
        if (why != null) {
            throw new CliError("sign: one-time-signature state file " + sp + " is " + why
                + "; refusing to sign (restore it, or generate a new key)");
        }
        return v;
    }

    /** Refuses --aead / --ad on an --algo that would ignore them (TODO #378).
     * --aead means something only to hske-nla1 and hske-nla3 (TODO #430),
     * --ad only to those and hske-duplex, hske-duplex3; anywhere else the flag
     * was dropped without a word.  Presence is what counts: {@code --ad ''} is
     * a flag given. */
    private static boolean aeadAlgo(String algo) {
        return algo.equals("hske-nla1") || algo.equals("hske-nla3");
    }

    private static void aeadFlagsOK(String cmd, String algo, Map<String, String> opt) {
        if (opt.containsKey("aead") && !aeadAlgo(algo)) {
            throw new CliError(cmd + ": --aead is only for --algo hske-nla1 or hske-nla3, not '" + algo + "'");
        }
        if (opt.containsKey("ad") && !algo.equals("hske-duplex") && !algo.equals("hske-duplex3")
                && !aeadAlgo(algo)) {
            throw new CliError(cmd + ": --ad is only for --algo hske-duplex, hske-duplex3, "
                + "hske-nla1 or hske-nla3, not '" + algo + "'");
        }
    }

    /** Refuses input longer than the one block a single-block --algo
     * encrypts (TODO #378); it used to be cut to its first block, exit 0. */
    private static void oneBlockOK(String algo, int inLen, int nbytes) {
        if (inLen > nbytes) {
            String hint = algo.startsWith("hske")
                ? "use encfile --algo hske-nla1 for longer input"
                : "for longer input, encrypt a session key with it and the message with encfile --algo hske-nla1";
            throw new CliError("enc: --algo " + algo + " encrypts one " + nbytes
                + "-byte block; --in is " + inLen + " bytes (" + hint + ")");
        }
    }

    private static byte[] padTrunc(byte[] data, int nbytes) {
        byte[] out = new byte[nbytes];
        System.arraycopy(data, 0, out, 0, Math.min(nbytes, data.length));
        return out;
    }

    /** {@code kex --kdf} (TODO #269).
     *
     *  <p>Returns true when the raw shared secret must be post-hashed with
     *  HFSCX-256 before it is encoded, false for {@code none} (the default, and
     *  the value the other three CLIs also treat as "leave the secret alone").
     *
     *  <p>Accepted value set is {none, hfscx-256, sp800227}, as in the other
     *  three CLIs.  {@code sp800227} (TODO #165, ported by #442) binds the whole
     *  HKEX-RNL transcript into the key ({@link #rnlSp800227Kdf}); cmdKexRnl
     *  handles it before calling here, so reaching here with it means another
     *  --algo, where it is undefined. */
    private static boolean kdfRequested(Map<String, String> opt) {
        String kdf = opt.getOrDefault("kdf", "none");
        if (kdf.equals("hfscx-256")) return true;
        if (kdf.equals("none")) return false;
        if (kdf.equals("sp800227")) {
            throw new CliError("kex: --kdf sp800227 is only defined for --algo hkex-rnl (TODO #165)");
        }
        throw new CliError("kex: unsupported --kdf value: " + kdf
            + " (choices: none, hfscx-256, sp800227)");
    }

    /** HKEX-RNL's opt-in context-bound KDF ({@code kex --kdf sp800227}, TODO
     *  #165; ported from Python's _hkex_rnl_sp800227_kdf by TODO #442):
     *  K' = HFSCX-256-DS(0x06, K || C_A || m_A || C_B || hint_used ||
     *  "HERRADURA-HKEX-RNL-SP800227-v1"), with K at the session-key width and
     *  hint_used the first n/2 reconciliation values, one byte each. */
    private static BigInteger rnlSp800227Kdf(BigInteger k, int[] cA, int[] mA, int[] cB,
                                             int[] hint, int n) {
        int hl = Math.min(hint.length, n / 2);
        byte[] kb = toFixedBytes(k, rnlSessionBits(n) / 8);
        byte[] ca = Codec.packPoly(cA, 2), ma = Codec.packPoly(mA, 4), cb = Codec.packPoly(cB, 2);
        byte[] tag = "HERRADURA-HKEX-RNL-SP800227-v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        java.io.ByteArrayOutputStream d = new java.io.ByteArrayOutputStream();
        d.write(kb, 0, kb.length);
        d.write(ca, 0, ca.length);
        d.write(ma, 0, ma.length);
        d.write(cb, 0, cb.length);
        for (int i = 0; i < hl; i++) d.write(hint[i] & 0xff);
        d.write(tag, 0, tag.length);
        return new BigInteger(1, Hfscx256.hashDs(0x06, d.toByteArray()));
    }

    /** The post-hash itself: HFSCX-256 over the secret at its OWN width, which
     *  is why {@code nbits} is passed rather than assumed. Python encodes
     *  {@code k.to_bytes(nbits // 8, 'big')} before hashing, and a narrower or
     *  wider buffer here would hash a different string and agree with nobody. */
    private static BigInteger applyKdf(BigInteger k, int nbits, boolean on) {
        if (!on) return k;
        return new BigInteger(1, Hfscx256.hash(toFixedBytes(k, nbits / 8)));
    }

    private static byte[] toFixedBytes(BigInteger v, int nbytes) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[nbytes];
        int rawStart = Math.max(0, raw.length - nbytes);
        int copyLen = raw.length - rawStart;
        System.arraycopy(raw, rawStart, out, nbytes - copyLen, copyLen);
        return out;
    }

    /** TODO #386: `pkey --text`'s closing lines, from the key's generated
     * key_parameter_sets row: `level` where the row has one, then `security`.
     * Nothing for a key no row describes (WOTS, XMSS). */
    private static void printParamLines(String algo, int width) {
        for (String[] r : KeyLabelTable.PARAM_SETS) {
            if (!r[0].equals(algo) || Integer.parseInt(r[1]) != width) continue;
            if (!r[2].isEmpty()) System.out.println("level     : " + r[2]);
            System.out.println("security  : " + r[5]);
            return;
        }
    }

    /** Coefficients as bpc big-endian bytes each, in hex (TODO #387). */
    private static String packedHex(int[] v, int bpc) {
        StringBuilder sb = new StringBuilder(v.length * bpc * 2);
        for (int x : v)
            for (int k = bpc - 1; k >= 0; k--) sb.append(String.format("%02x", (x >>> (8 * k)) & 0xFF));
        return sb.toString();
    }

    private static String hex(BigInteger v, int width) {
        String h = v.toString(16);
        if (h.length() < width) {
            StringBuilder sb = new StringBuilder();
            for (int i = h.length(); i < width; i++) sb.append('0');
            h = sb.append(h).toString();
        }
        return h;
    }

    private static String hexBytes(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
