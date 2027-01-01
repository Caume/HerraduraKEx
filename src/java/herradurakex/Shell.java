package herradurakex;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The Java CLI's interactive shell (TODO #471).
 *
 * <p>{@code herradurakex shell}, {@code -i}, or a bare {@code herradurakex} with stdin and
 * stdout both terminals.  The shell is a layer ON TOP of the one-shot CLI: every action is
 * one {@link HerraduraCli#runCli} call -- the function a one-shot invocation runs -- in THIS
 * JVM, so exits, refusals, files and formats are the CLI's own.  The shell only decides
 * WHICH arguments to run: a plain line is a subcommand; the session context (/algo, /use)
 * fills --algo and key flags the line left out, where the generated key-label table
 * accepts the key; a required flag still missing is asked for; whenever the arguments
 * differ from what was typed, the equivalent one-shot command is printed.
 *
 * <p>One design for the four CLIs: every string this shell prints and every table it reads
 * is {@link ShellTable}, generated from SHELL_SPEC in spec/generate_spec.py, the rows the
 * Python, C and Go shells read too; the line editor is the same raw-mode editor and keymap
 * as theirs.  Java has no termios without a dependency, so raw mode is the system's
 * {@code /bin/stty}, run by absolute path (never through PATH), on the terminal itself;
 * without it the shell reads plain lines and says so once.
 *
 * <p>Secrets: the shell never asks for a secret itself -- a passphrase flag given without a
 * value is prompted for by the CLI ({@link HerraduraCli#promptSecret}, echo off, the
 * char[] zeroed).  A typed secret is an in-memory argument: no process is started with it.
 * Java strings cannot be wiped, so such a secret may stay in this JVM's memory until it
 * ends (SECURITY.md).  A line carrying a secret VALUE is kept out of history, the history
 * file is written 0600 through the one output writer, and the echo shows --FLAG-file -.
 */
final class Shell {
    private Shell() { }

    /** Held to the current release by spec/check_docs_consistency.py A5 (TODO #363). */
    static final String VERSION_BANNER = "Herradura Suite CLI v25.4.6";
    static final String VERSION = VERSION_BANNER.substring("Herradura Suite CLI v".length());
    static final String TARGET = "java";
    static final String PROG = "herradura_java";
    static final String STTY = "/bin/stty";

    private static final int NONE = 0, T16 = 1, T256 = 2, TRUE = 3;

    // ── The terminal ─────────────────────────────────────────────────────

    private static final Boolean[] TTY = new Boolean[3];

    /** Whether fd 0, 1 or 2 is a terminal: /bin/sh's {@code test -t}, run by absolute
     *  path on the inherited descriptors (Java has no isatty).  No secret is ever in its
     *  arguments. */
    static synchronized boolean isTty(int fd) {
        if (TTY[fd] != null) return TTY[fd];
        boolean r;
        try {
            Process p = new ProcessBuilder("/bin/sh", "-c", "test -t " + fd).inheritIO().start();
            r = p.waitFor() == 0;
        } catch (IOException e) {
            r = System.console() != null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            r = false;
        }
        TTY[fd] = r;
        return r;
    }

    /** Run /bin/stty on the terminal; its output, or null when it failed. */
    private static String stty(String... args) {
        if (!new File(STTY).canExecute()) return null;
        List<String> cmd = new ArrayList<>();
        cmd.add(STTY);
        cmd.addAll(Arrays.asList(args));
        try {
            Process p = new ProcessBuilder(cmd).redirectInput(ProcessBuilder.Redirect.INHERIT)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
            byte[] out = p.getInputStream().readAllBytes();
            return p.waitFor() == 0 ? new String(out, StandardCharsets.US_ASCII).trim() : null;
        } catch (IOException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    static int termCols() {
        String s = stty("size");
        if (s != null) {
            String[] p = s.split("\\s+");
            try {
                int c = Integer.parseInt(p[p.length - 1]);
                if (c > 0) return c;
            } catch (NumberFormatException ignored) { }
        }
        try { return Integer.parseInt(System.getenv("COLUMNS")); } catch (Exception e) { return 80; }
    }

    // ── Session ──────────────────────────────────────────────────────────

    private static final PrintStream OUT = new PrintStream(new FileOutputStream(FileDescriptor.out), true,
                                                           StandardCharsets.UTF_8);
    private static final PrintStream ERR = new PrintStream(new FileOutputStream(FileDescriptor.err), true,
                                                           StandardCharsets.UTF_8);
    private static final InputStream IN = new FileInputStream(FileDescriptor.in);

    private static int tier;
    private static String algo = "", key = "", pubkey = "";
    private static final List<String> HIST = new ArrayList<>();
    private static String histPath;
    private static String cooked;          // stty -g at the start; null without /bin/stty
    private static boolean lineMode;       // no /bin/stty: plain lines
    private static volatile boolean active;
    private static boolean inShell;
    private static volatile Relay relay;

    // ── Theme: blue-favouring, three tiers (TODO #467 "Look") ────────────

    private static int colorTier() {
        String nc = System.getenv("NO_COLOR"), term = System.getenv("TERM"), ct = System.getenv("COLORTERM");
        if (!isTty(1) || (nc != null && !nc.isEmpty()) || "dumb".equals(term)) return NONE;
        if (ct != null && (ct.equalsIgnoreCase("truecolor") || ct.equalsIgnoreCase("24bit"))) return TRUE;
        if (term != null && term.contains("256")) return T256;
        return T16;
    }

    private static int[] rgb(String hex) {
        int v = Integer.parseInt(hex, 16);
        return new int[] {(v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF};
    }

    private static String sgr(int role) {
        String[] r = ShellTable.ROLES[role];
        if (tier == TRUE) {
            int[] c = rgb(r[1]);
            return "\033[38;2;" + c[0] + ";" + c[1] + ";" + c[2] + "m";
        }
        if (tier == T256) return "\033[38;5;" + r[2] + "m";
        return "\033[" + r[3] + "m";
    }

    static String paint(int role, String text) {
        if (tier == NONE || role < 0 || text.isEmpty()) return text;
        return sgr(role) + text + "\033[0m";
    }

    private static void say(int role, String text) {
        OUT.print(paint(role, text) + "\n");
        OUT.flush();
    }

    private static void err(String text) {
        ERR.print(paint(ShellTable.ROLE_ERROR, text) + "\n");
        ERR.flush();
    }

    /** Gradient stop i of n: the computation every shell makes, rounding half up. */
    private static String stop(int i, int n, String text) {
        if (tier == NONE) return text;
        int den = Math.max(n - 1, 1);
        if (tier == TRUE) {
            int ng = ShellTable.GRADIENT.length;
            double x = (double) i * (ng - 1) / den;
            int seg = Math.min((int) x, ng - 2);
            double u = x - seg;
            int[] a = rgb(ShellTable.GRADIENT[seg]), b = rgb(ShellTable.GRADIENT[seg + 1]);
            int[] c = new int[3];
            for (int k = 0; k < 3; k++) c[k] = (int) (a[k] + (b[k] - a[k]) * u + 0.5);
            return "\033[38;2;" + c[0] + ";" + c[1] + ";" + c[2] + "m" + text + "\033[0m";
        }
        int k = (int) ((double) i * (ShellTable.GRADIENT_16.length - 1) / den + 0.5);
        if (tier == T256) return "\033[38;5;" + ShellTable.GRADIENT_256[k] + "m" + text + "\033[0m";
        return "\033[" + ShellTable.GRADIENT_16[k] + "m" + text + "\033[0m";
    }

    private static void banner() {
        if (tier == NONE || termCols() < ShellTable.LOGO_WIDTH) {
            say(-1, String.format(ShellTable.MSG_BANNER_LINE, VERSION, TARGET));
            return;
        }
        int n = ShellTable.LOGO_LETTERS[0].length + 1;
        for (int row = 0; row < ShellTable.LOGO_MARK.length; row++) {
            StringBuilder line = new StringBuilder("  ").append(stop(0, n, ShellTable.LOGO_MARK[row]));
            if (row < ShellTable.LOGO_LETTERS.length) {
                line.append("   ");
                String[] letters = ShellTable.LOGO_LETTERS[row];
                for (int i = 0; i < letters.length; i++) {
                    if (i > 0) line.append(' ');
                    line.append(stop(i + 1, n, letters[i]));
                }
            }
            say(-1, line.toString());
        }
        say(-1, "          " + paint(ShellTable.ROLE_HINT, String.format(ShellTable.MSG_BANNER_TAIL, VERSION, TARGET)));
    }

    // ── Tokens ───────────────────────────────────────────────────────────

    /** Split a line as POSIX shell quoting does; null with err[0] set on an unclosed quote. */
    static List<String> split(String line, String[] err) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inTok = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                if (inTok) { out.add(cur.toString()); cur.setLength(0); inTok = false; }
            } else if (c == '\'') {
                inTok = true;
                int j = line.indexOf('\'', i + 1);
                if (j < 0) { err[0] = "No closing quotation"; return null; }
                cur.append(line, i + 1, j);
                i = j;
            } else if (c == '"') {
                inTok = true;
                for (i++; i < line.length() && line.charAt(i) != '"'; i++) {
                    if (line.charAt(i) == '\\' && i + 1 < line.length() && "\"\\$`".indexOf(line.charAt(i + 1)) >= 0) i++;
                    cur.append(line.charAt(i));
                }
                if (i >= line.length()) { err[0] = "No closing quotation"; return null; }
            } else if (c == '\\' && i + 1 < line.length()) {
                inTok = true;
                cur.append(line.charAt(++i));
            } else {
                inTok = true;
                cur.append(c);
            }
        }
        if (inTok) out.add(cur.toString());
        return out;
    }

    private static final Pattern SAFE = Pattern.compile("^[A-Za-z0-9@%+=:,./_-]+$");

    static String quote(String s) {
        return SAFE.matcher(s).matches() ? s : "'" + s.replace("'", "'\"'\"'") + "'";
    }

    // ── The CLI, as the generated table describes it ─────────────────────

    static ShellTable.Cmd findCmd(String cmd) {
        for (ShellTable.Cmd c : ShellTable.CMDS) if (c.cmd.equals(cmd)) return c;
        return null;
    }

    private static boolean has(String[] list, String s) {
        for (String x : list) if (x.equals(s)) return true;
        return false;
    }

    private static List<String> allAlgos() {
        TreeSet<String> t = new TreeSet<>();
        for (ShellTable.Cmd c : ShellTable.CMDS) t.addAll(Arrays.asList(c.algos));
        return new ArrayList<>(t);
    }

    private static boolean acceptsKey(String cmd, String algo, String slot, String path) {
        String label = HerraduraCli.pemFileLabel(resolve(path));
        if (label == null || label.isEmpty()) return false;
        for (String[] r : KeyLabelTable.SITES) {
            if (r[0].equals(cmd) && r[1].equals(algo == null ? "" : algo) && r[2].equals(slot)) {
                for (int k = 4; k < r.length; k++) if (r[k].equals(label)) return true;
                return false;
            }
        }
        return false;
    }

    private static String tokValue(List<String> t, String flag) {
        for (int i = 1; i < t.size(); i++) {
            if (t.get(i).equals(flag) && i + 1 < t.size() && !t.get(i + 1).startsWith("--")) return t.get(i + 1);
            if (t.get(i).startsWith(flag + "=")) return t.get(i).substring(flag.length() + 1);
        }
        return null;
    }

    private static boolean tokPresent(List<String> t, String flag) {
        for (int i = 1; i < t.size(); i++) {
            if (t.get(i).equals(flag) || t.get(i).startsWith(flag + "=")) return true;
        }
        return false;
    }

    /** Token i is a secret flag given WITH a value: --FLAG=v, or --FLAG v where v is
     *  not a flag this subcommand has (every shell's rule). */
    private static boolean secretAt(List<String> t, int i) {
        String a = t.get(i);
        for (String f : ShellTable.SECRET_FLAGS) if (a.startsWith(f + "=")) return true;
        ShellTable.Cmd c = findCmd(t.get(0));
        return has(ShellTable.SECRET_FLAGS, a) && i + 1 < t.size() && (c == null || !has(c.flags, t.get(i + 1)));
    }

    private static boolean carriesSecret(List<String> t) {
        for (int i = 1; i < t.size(); i++) if (secretAt(t, i)) return true;
        return false;
    }

    private static List<String> redact(List<String> t) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < t.size(); i++) {
            if (i > 0 && secretAt(t, i)) {
                String a = t.get(i);
                out.add(a.split("=", 2)[0] + "-file");
                out.add("-");
                if (!a.contains("=")) i++;
                continue;
            }
            out.add(t.get(i));
        }
        return out;
    }

    private static void echo(List<String> t) {
        StringBuilder b = new StringBuilder(PROG);
        for (String a : redact(t)) b.append(' ').append(quote(a));
        say(ShellTable.ROLE_HINT, String.format(ShellTable.MSG_ECHO, b));
    }

    // ── History ──────────────────────────────────────────────────────────

    private static void histAdd(String line) {
        if (line.isEmpty()) return;
        HIST.add(line);
        while (HIST.size() > ShellTable.HISTORY_MAX) HIST.remove(0);
    }

    /** TODO #481: the history file is a symbolic link, so it is neither read,
     *  narrowed nor saved this session (the one output writer refuses it). */
    private static boolean histLink;

    /** TODO #481, the same rule in all four shells: no history FILE with HOME
     *  unset (unless HERRADURA_HISTORY names one); a history file that is a
     *  symbolic link is neither read, narrowed nor saved, and that is said once
     *  at start; an existing file wider than 0600 is narrowed BEFORE anything
     *  is written to it, never through a link to its target. */
    private static void histLoad() {
        String env = System.getenv(ShellTable.HISTORY_ENV);
        String home = System.getenv("HOME");
        histPath = env != null && !env.isEmpty() ? new File(env).getAbsolutePath()
                 : home != null && !home.isEmpty() ? Paths.get(home, ShellTable.HISTORY_FILE).toString()
                 : null;
        if (histPath == null) return;
        Path p = Paths.get(histPath);
        if (Files.isSymbolicLink(p)) { histLink = true; return; }
        if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) return;
        try {
            PosixFileAttributeView v = Files.getFileAttributeView(p, PosixFileAttributeView.class,
                                                                  LinkOption.NOFOLLOW_LINKS);
            if (v != null) {
                java.util.Set<PosixFilePermission> perms = v.readAttributes().permissions();
                if (perms.stream().anyMatch(x -> !x.name().startsWith("OWNER_"))) {
                    v.setPermissions(PosixFilePermissions.fromString("rw-------"));
                }
            }
        } catch (IOException | UnsupportedOperationException ignored) { }
        byte[] raw;
        try (InputStream in = Files.newInputStream(p, LinkOption.NOFOLLOW_LINKS)) {
            raw = in.readAllBytes();
        } catch (IOException e) {
            return;
        }
        for (String line : new String(raw, StandardCharsets.UTF_8).split("\n")) {
            line = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
            if (!line.isEmpty() && !line.startsWith("_HiStOrY_V2_")) histAdd(line);
        }
    }

    private static synchronized void histSave() {
        if (histPath == null || histLink) return;
        StringBuilder b = new StringBuilder();
        for (String l : HIST) b.append(l).append('\n');
        try {
            HerraduraCli.writeOutFile(histPath, b.toString().getBytes(StandardCharsets.UTF_8), false);  // the one writer
        } catch (IOException | RuntimeException ignored) { }
    }

    private static void remember(String line) {
        List<String> t = split(line, new String[1]);
        if (t == null || (!t.isEmpty() && carriesSecret(t))) return;
        histAdd(line);
    }

    // ── Line editor: raw mode, Tab completion, history ───────────────────

    private static void addPool(List<String> c, Iterable<String> pool, String text) {
        for (String s : pool) if (s.startsWith(text) && !c.contains(s)) c.add(s);
    }

    private static void files(List<String> c, String text, boolean onlyDirs) {
        String dir = ".", base = text, prefix = "";
        int k = text.lastIndexOf('/');
        if (k >= 0) {
            dir = k == 0 ? "/" : text.substring(0, k);
            base = text.substring(k + 1);
            prefix = text.substring(0, k + 1);
        }
        String[] names = new File(resolve(dir)).list();
        if (names == null) return;
        for (String n : names) {
            if ((n.startsWith(".") && !base.startsWith(".")) || !n.startsWith(base)) continue;
            if (needsEscape(n)) continue;                 // TODO #479: never typed in
            boolean isDir = new File(resolve(dir), n).isDirectory();
            if (onlyDirs && !isDir) continue;
            String s = prefix + n + (isDir ? "/" : "");
            if (!c.contains(s)) c.add(s);
        }
    }

    private static List<String> cmdNames() {
        List<String> out = new ArrayList<>();
        for (ShellTable.Cmd c : ShellTable.CMDS) out.add(c.cmd);
        return out;
    }

    private static List<String> candidates(String before, String text) {
        List<String> w = split(before, new String[1]);
        if (w == null) w = new ArrayList<>();
        List<String> c = new ArrayList<>();
        if (w.isEmpty()) {
            addPool(c, cmdNames(), text);
            for (String[] s : ShellTable.SLASH) addPool(c, Collections.singletonList(s[0]), text);
            addPool(c, Collections.singletonList("/quit"), text);
        } else if (w.get(0).startsWith("/")) {
            switch (w.get(0)) {
                case "/algo": addPool(c, allAlgos(), text); break;
                case "/use":
                    if (w.size() == 1) addPool(c, Arrays.asList("key", "pubkey"), text);
                    else files(c, text, false);
                    break;
                case "/help": addPool(c, cmdNames(), text); break;
                case "/explain": addPool(c, cmdNames(), text); addPool(c, allAlgos(), text); break;
                case "/cd": files(c, text, true); break;
                default: break;
            }
        } else {
            ShellTable.Cmd sc = findCmd(w.get(0));
            if (sc != null) {
                String prev = w.get(w.size() - 1);
                if (prev.equals("--algo")) addPool(c, Arrays.asList(sc.algos), text);
                else if (text.startsWith("-")) addPool(c, Arrays.asList(sc.flags), text);
                else if (prev.startsWith("--") && has(sc.valued, prev)) files(c, text, false);
                else {
                    addPool(c, Arrays.asList(sc.flags), text);
                    if (c.isEmpty()) files(c, text, false);
                }
            }
        }
        Collections.sort(c);
        return c;
    }

    private static void redraw(String prompt, String buf) {
        OUT.print("\r" + prompt + buf + "\033[K");
        OUT.flush();
    }

    private static String complete(String prompt, String buf, boolean[] listed) {
        int ws = buf.length();
        while (ws > 0 && " \t=".indexOf(buf.charAt(ws - 1)) < 0) ws--;
        String before = buf.substring(0, ws), text = buf.substring(ws);
        List<String> c = candidates(before, text);
        if (c.size() == 1) {
            buf = before + c.get(0) + (c.get(0).endsWith("/") ? "" : " ");
        } else if (c.size() > 1) {
            String common = c.get(0);
            for (String s : c) {
                int k = 0;
                while (k < common.length() && k < s.length() && common.charAt(k) == s.charAt(k)) k++;
                common = common.substring(0, k);
            }
            if (common.length() > text.length()) buf = before + common;
            else if (!listed[0]) {
                OUT.print("\r\n" + String.join("  ", c) + "\r\n");
                listed[0] = true;
            }
        } else {
            OUT.print("\007");
        }
        redraw(prompt, buf);
        return buf;
    }

    private static int readByte() {
        try { return IN.read(); } catch (IOException e) { return -1; }
    }

    /** {line, "1"}; {"", "0"} at EOF or Ctrl-D on an empty line; {"", "-1"} on Ctrl-C. */
    private static String[] readLine(String prompt, boolean useHist) {
        if (lineMode) return readPlainLine(prompt);
        stty("-icanon", "-echo", "-isig", "-iexten", "-ixon", "-icrnl", "min", "1", "time", "0");
        try {
            StringBuilder buf = new StringBuilder();
            ByteArrayOutputStream pending = new ByteArrayOutputStream();
            String saved = "";
            int hi = HIST.size();
            boolean[] listed = {false};
            OUT.print(prompt);
            OUT.flush();
            for (;;) {
                int ch = readByte();
                if (ch < 0) { OUT.print("\r\n"); return new String[] {"", "0"}; }
                if (ch != '\t') listed[0] = false;
                if (ch == '\r' || ch == '\n') { OUT.print("\r\n"); return new String[] {buf.toString(), "1"}; }
                if (ch == 3) { OUT.print("^C\r\n"); return new String[] {"", "-1"}; }
                if (ch == 4) {
                    if (buf.length() == 0) { OUT.print("\r\n"); return new String[] {"", "0"}; }
                } else if (ch == 127 || ch == 8) {
                    if (buf.length() > 0) buf.setLength(buf.offsetByCodePoints(buf.length(), -1));
                    redraw(prompt, buf.toString());
                } else if (ch == 21) {
                    buf.setLength(0);
                    redraw(prompt, "");
                } else if (ch == 23) {
                    String s = buf.toString().replaceAll(" +$", "");
                    buf.setLength(0);
                    buf.append(s, 0, s.lastIndexOf(' ') + 1);
                    redraw(prompt, buf.toString());
                } else if (ch == '\t') {
                    String s = complete(prompt, buf.toString(), listed);
                    buf.setLength(0);
                    buf.append(s);
                } else if (ch == 27) {
                    int b1 = readByte();
                    if (b1 != '[' && b1 != 'O') continue;
                    int b2 = readByte();
                    while (b2 >= '0' && b2 <= '9') b2 = readByte();
                    if (!useHist || (b2 != 'A' && b2 != 'B')) continue;
                    if (b2 == 'A' && hi > 0) {
                        if (hi == HIST.size()) saved = buf.toString();
                        hi--;
                        buf.setLength(0);
                        buf.append(HIST.get(hi));
                    } else if (b2 == 'B' && hi < HIST.size()) {
                        hi++;
                        buf.setLength(0);
                        buf.append(hi == HIST.size() ? saved : HIST.get(hi));
                    }
                    redraw(prompt, buf.toString());
                } else if (ch >= 32) {
                    pending.write(ch);
                    byte[] p = pending.toByteArray();
                    String s = new String(p, StandardCharsets.UTF_8);
                    if (s.indexOf('\uFFFD') >= 0 && p.length < 4) continue;   // a partial UTF-8 character
                    pending.reset();
                    buf.append(s);
                    OUT.print(s);
                    OUT.flush();
                }
            }
        } finally {
            restoreTty();
        }
    }

    /** Without /bin/stty: a plain line, no completion or history keys. */
    private static String[] readPlainLine(String prompt) {
        OUT.print(prompt);
        OUT.flush();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (;;) {
            int ch = readByte();
            if (ch < 0) { OUT.print("\n"); return new String[] {"", "0"}; }
            if (ch == '\n') break;
            b.write(ch);
        }
        String s = new String(b.toByteArray(), StandardCharsets.UTF_8);
        return new String[] {s.endsWith("\r") ? s.substring(0, s.length() - 1) : s, "1"};
    }

    private static void restoreTty() {
        if (cooked != null) stty(cooked);
    }

    private static String ask(String prompt) {
        String[] r = readLine(prompt, false);
        return r[1].equals("1") ? r[0].trim() : null;
    }

    /** The question on its own line, then a short prompt (TODO #467). */
    private static boolean confirm(String text) {
        say(ShellTable.ROLE_WARN, text);
        String a = ask(ShellTable.MSG_CONFIRM_PROMPT);
        return a != null && (a.equalsIgnoreCase("y") || a.equalsIgnoreCase("yes"));
    }

    // ── Banner, status, prompt ───────────────────────────────────────────

    private static String dash(String s) { return s.isEmpty() ? "-" : s; }

    private static void status() {
        String cwd = System.getProperty("user.dir");
        String home = System.getenv("HOME");
        if (home != null && !home.isEmpty() && (cwd.equals(home) || cwd.startsWith(home + "/"))) {
            cwd = "~" + cwd.substring(home.length());
        }
        say(ShellTable.ROLE_HINT, String.format(ShellTable.MSG_STATUS, cwd, dash(algo), dash(key), dash(pubkey)));
    }

    private static String prompt() {
        String ctx = algo.isEmpty() ? "" : String.format(ShellTable.MSG_PROMPT_CTX, algo);
        return paint(ShellTable.ROLE_PROMPT, String.format(ShellTable.MSG_PROMPT, ctx));
    }

    // ── Slash commands ───────────────────────────────────────────────────

    private static void help(List<String> t) {
        if (t.size() > 1) {
            ShellTable.Cmd c = findCmd(t.get(1));
            if (c == null) { err(String.format(ShellTable.MSG_HELP_UNKNOWN, t.get(1))); return; }
            say(ShellTable.ROLE_HEADING, String.format(ShellTable.MSG_HELP_TITLE, c.cmd, c.help));
            say(-1, String.format(ShellTable.MSG_HELP_FLAGS, String.join(" ", c.flags)));
            if (c.req.length > 0) {
                List<String> r = new ArrayList<>();
                for (ShellTable.Req q : c.req) r.add(q.flag);
                say(-1, String.format(ShellTable.MSG_HELP_REQUIRED, String.join(" ", r)));
            }
            if (c.algos.length > 0) say(-1, String.format(ShellTable.MSG_HELP_ALGOS, String.join(" ", c.algos)));
            return;
        }
        say(ShellTable.ROLE_HINT, ShellTable.MSG_HELP_INTRO);
        say(ShellTable.ROLE_HEADING, ShellTable.MSG_HELP_SUBCOMMANDS);
        int w = 0;
        for (ShellTable.Cmd c : ShellTable.CMDS) w = Math.max(w, c.cmd.length());
        for (ShellTable.Cmd c : ShellTable.CMDS) say(-1, String.format("  %-" + w + "s  %s", c.cmd, c.help));
        say(ShellTable.ROLE_HEADING, ShellTable.MSG_HELP_SHELL);
        for (String[] s : ShellTable.SLASH) say(-1, String.format("  %-9s %s", s[0], s[1]));
    }

    /** textwrap.wrap's rule: break at the last space that fits, a longer word split hard. */
    private static void wrap(String text, int width) {
        String p = text.replaceAll("^ +", "");
        while (!p.isEmpty()) {
            if (p.length() <= width) { say(-1, "  " + p); return; }
            int cut = width;
            while (cut > 0 && p.charAt(cut) != ' ') cut--;
            if (cut == 0) cut = width;
            say(-1, "  " + p.substring(0, cut).replaceAll(" +$", ""));
            p = p.substring(cut).replaceAll("^ +", "");
        }
    }

    private static void explain(List<String> t) {
        if (t.size() < 2) { err(ShellTable.MSG_EXPLAIN_USAGE); return; }
        String what = t.get(1);
        int hits = 0, width = Math.min(termCols(), 100) - 4;
        for (String[] p : ShellTable.PROTOCOLS) {
            if (!p[0].equals(what) && !p[2].equals(what) && !Arrays.asList(p[3].split(" ")).contains(what)) continue;
            hits++;
            say(ShellTable.ROLE_HEADING, p[1]);
            int role = p[4].equals("production") ? ShellTable.ROLE_OK : ShellTable.ROLE_WARN;
            String line = String.format(ShellTable.MSG_EXPLAIN_STATUS, paint(role, p[4]), p[5]);
            if (!p[6].isEmpty()) line += String.format(ShellTable.MSG_EXPLAIN_CLASSICAL, p[6]);
            say(-1, line);
            wrap(p[7], width);
        }
        if (hits == 0) err(String.format(ShellTable.MSG_EXPLAIN_NONE, what));
    }

    /** A file name as the shell prints it (TODO #479): each byte of a control
     *  character (C0, DEL, C1) becomes {@code \\xNN}, so a name another user chose
     *  cannot drive the terminal.  The same rule in all four shells; a byte the JVM
     *  could not decode is already U+FFFD here, so it shows as that. */
    static String shown(String name) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < name.length(); ) {
            int cp = name.codePointAt(i);
            int n = Character.charCount(cp);
            if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {
                for (byte x : name.substring(i, i + n).getBytes(StandardCharsets.UTF_8))
                    b.append(String.format("\\x%02x", x & 0xFF));
            } else {
                b.append(name, i, i + n);
            }
            i += n;
        }
        return b.toString();
    }

    private static boolean needsEscape(String name) { return !shown(name).equals(name); }

    /** The visible regular files here ending in an artifact suffix, sorted. */
    private static List<String> artifacts() {
        List<String> out = new ArrayList<>();
        String[] names = new File(resolve(".")).list();
        if (names == null) return out;
        for (String n : names) {
            if (n.startsWith(".") || !new File(resolve(n)).isFile()) continue;
            for (String suf : ShellTable.ARTIFACT_SUFFIXES) {
                if (n.endsWith(suf)) { out.add(n); break; }
            }
        }
        Collections.sort(out);
        return out;
    }

    private static boolean same(String a, String b) {
        if (a.isEmpty()) return false;
        try {
            return Paths.get(resolve(a)).toRealPath().equals(Paths.get(resolve(b)).toRealPath());
        } catch (IOException e) {
            return false;
        }
    }

    private static void keys() {
        List<String> names = artifacts();
        if (names.isEmpty()) { say(ShellTable.ROLE_HINT, ShellTable.MSG_KEYS_NONE); return; }
        int w = 0;
        for (String n : names) w = Math.max(w, shown(n).length());
        for (String n : names) {
            String label = HerraduraCli.pemFileLabel(resolve(n));
            if (label == null || label.isEmpty()) label = ShellTable.MSG_KEYS_NOT_PEM;
            String mark = same(key, n) ? paint(ShellTable.ROLE_PROMPT, ShellTable.MSG_KEYS_MARK_KEY)
                        : same(pubkey, n) ? paint(ShellTable.ROLE_PROMPT, ShellTable.MSG_KEYS_MARK_PUBKEY) : "";
            say(-1, String.format("  %-" + w + "s  %s", shown(n), label) + mark);
        }
    }

    /** False ends the session. */
    private static boolean slash(List<String> t) {
        String c = t.get(0);
        switch (c) {
            case "/exit": case "/quit": return false;
            case "/help": help(t); break;
            case "/algo":
                if (t.size() < 2) say(-1, String.format(ShellTable.MSG_ALGO_SHOW, dash(algo)));
                else if (t.get(1).equals("-")) algo = "";
                else if (allAlgos().contains(t.get(1))) algo = t.get(1);
                else err(String.format(ShellTable.MSG_ALGO_UNKNOWN, t.get(1)));
                break;
            case "/use":
                if (t.size() != 3 || !(t.get(1).equals("key") || t.get(1).equals("pubkey"))) {
                    err(ShellTable.MSG_USE_USAGE);
                } else if (!t.get(2).equals("-") && !new File(resolve(t.get(2))).isFile()) {
                    err(String.format(ShellTable.MSG_USE_MISSING, t.get(2)));
                } else {
                    String v = t.get(2).equals("-") ? "" : t.get(2);
                    if (t.get(1).equals("key")) key = v; else pubkey = v;
                    status();
                }
                break;
            case "/keys": keys(); break;
            case "/explain": explain(t); break;
            case "/cd": {
                String home = System.getenv("HOME");
                String dir = t.size() > 1 ? t.get(1) : (home == null ? "." : home);
                File d = new File(resolve(dir));
                if (!d.isDirectory()) { err(String.format(ShellTable.MSG_CD_ERROR, dir)); break; }
                try {
                    System.setProperty("user.dir", d.getCanonicalPath());
                } catch (IOException e) {
                    err(String.format(ShellTable.MSG_CD_ERROR, dir));
                    break;
                }
                status();
                break;
            }
            case "/history": {
                for (int i = Math.max(0, HIST.size() - 20); i < HIST.size(); i++) say(-1, "  " + HIST.get(i));
                break;
            }
            case "/clear": OUT.print("\033[2J\033[H"); status(); break;
            default: err(String.format(ShellTable.MSG_SLASH_UNKNOWN, c));
        }
        return true;
    }

    /** A path against the shell's directory.  The JVM cannot change its working
     *  directory, so /cd moves user.dir, which java.io.File and NIO resolve against
     *  only in part; the shell resolves every path itself. */
    static String resolve(String p) {
        if (p.isEmpty() || p.equals("-") || new File(p).isAbsolute()) return p;
        return new File(System.getProperty("user.dir"), p).getPath();
    }

    // ── Preparing and running a subcommand ───────────────────────────────

    private static List<String> cancelled() {
        say(ShellTable.ROLE_HINT, ShellTable.MSG_CANCELLED);
        return null;
    }

    /** Ask for one missing required flag; null cancels. */
    private static String guide(String cmd, ShellTable.Req rq, String algoNow) {
        ShellTable.Cmd sc = findCmd(cmd);
        String hint = rq.hint.isEmpty() ? "" : String.format(ShellTable.MSG_GUIDE_HINT, rq.hint);
        if (rq.flag.equals("--algo") && sc != null && sc.algos.length > 0) {
            say(ShellTable.ROLE_HEADING, String.format(ShellTable.MSG_GUIDE_HEADING, "--algo" + hint));
            int w = 0;
            for (String a : sc.algos) w = Math.max(w, a.length());
            w += 6;
            int per = Math.max(1, (termCols() - 2) / w);
            for (int k = 0; k < sc.algos.length; k += per) {
                StringBuilder row = new StringBuilder("  ");
                for (int j = k; j < k + per && j < sc.algos.length; j++) {
                    row.append(String.format(ShellTable.MSG_GUIDE_CHOICE, Integer.toString(j + 1),
                                             String.format("%-" + (w - 5) + "s", sc.algos[j])));
                }
                say(-1, row.toString().replaceAll(" +$", ""));
            }
            String a = ask(ShellTable.MSG_GUIDE_ALGO_PROMPT);
            if (a == null || a.isEmpty()) return null;
            if (a.matches("[0-9]+")) {
                try {
                    int n = Integer.parseInt(a);
                    if (n >= 1 && n <= sc.algos.length) return sc.algos[n - 1];
                } catch (NumberFormatException ignored) { }
            }
            if (!has(sc.algos, a)) { err(String.format(ShellTable.MSG_GUIDE_BAD_CHOICE, a)); return null; }
            return a;
        }
        List<String> fits = new ArrayList<>();
        for (String n : artifacts()) {
            if (fits.size() < ShellTable.FITS_MAX && acceptsKey(cmd, algoNow, rq.flag, n)) fits.add(n);
        }
        String head = rq.flag + hint;
        if (!fits.isEmpty()) {
            List<String> sf = new ArrayList<>();
            for (String n : fits) sf.add(shown(n));
            head += String.format(ShellTable.MSG_GUIDE_FITS, String.join(", ", sf));
        }
        say(ShellTable.ROLE_HEADING, String.format(ShellTable.MSG_GUIDE_HEADING, head));
        String a = ask(String.format(ShellTable.MSG_GUIDE_PROMPT, rq.flag));
        return a == null || a.isEmpty() ? null : a;
    }

    /** The arguments to run: context filled, required flags asked for, one-time state
     *  and overwrites confirmed.  null cancels. */
    private static List<String> prepare(List<String> t) {
        String cmd = t.get(0);
        ShellTable.Cmd sc = findCmd(cmd);
        if (sc == null) return t;
        if (!tokPresent(t, "--algo") && !algo.isEmpty() && has(sc.algos, algo)) { t.add("--algo"); t.add(algo); }
        String al = tokValue(t, "--algo");
        String[][] ctx = {{key}, {pubkey}};
        String[][] slots = {ShellTable.PRIVATE_SLOTS, ShellTable.PUBLIC_SLOTS};
        for (int c = 0; c < 2; c++) {
            if (ctx[c][0].isEmpty()) continue;
            for (String slot : slots[c]) {
                if (tokPresent(t, slot) || !has(sc.flags, slot)) continue;
                if (acceptsKey(cmd, al, slot, ctx[c][0])) { t.add(slot); t.add(ctx[c][0]); break; }
            }
        }
        for (int i = 1; i < t.size(); i++) if (t.get(i).equals("--help") || t.get(i).equals("-h")) return t;
        // A flag the subcommand does not have goes straight to the CLI, whose refusal names it.
        for (int i = 1; i < t.size(); i++) {
            String a = t.get(i);
            if (a.startsWith("--") && !has(sc.flags, a.split("=", 2)[0]) && !has(sc.valued, t.get(i - 1))) return t;
        }
        for (ShellTable.Req rq : sc.req) {       // --algo first: it decides which keys fit
            if (tokPresent(t, rq.flag)) continue;
            String a = guide(cmd, rq, tokValue(t, "--algo"));
            if (a == null) return cancelled();
            t.add(rq.flag);
            t.add(a);
        }
        boolean secretOut = cmd.equals("genpkey")
            || (cmd.equals("pkey") && !tokPresent(t, "--pubout") && !tokPresent(t, "--text"));
        if (secretOut && has(sc.flags, "--out") && !tokPresent(t, "--out")) {
            say(ShellTable.ROLE_HEADING, ShellTable.MSG_OUT_HEADING);
            String a = ask(ShellTable.MSG_OUT_PROMPT);
            if (a == null || a.isEmpty()) return cancelled();
            t.add("--out");
            t.add(a);
        }
        if (cmd.equals("threshold-respond")) {
            String n = tokValue(t, "--nonce");
            if (n != null && !confirm(String.format(ShellTable.MSG_CONFIRM_NONCE, n))) return cancelled();
        }
        String a2 = tokValue(t, "--algo");
        if (cmd.equals("sign") && a2 != null && has(ShellTable.ONE_TIME_ALGOS, a2)) {
            String k = tokValue(t, "--key");
            if (k == null) k = "?";
            if (!confirm(String.format(ShellTable.MSG_CONFIRM_ONE_TIME, k, k))) return cancelled();
        }
        for (String flag : sc.valued) {
            if (!flag.endsWith("out")) continue;
            String p = tokValue(t, flag);
            if (p != null && !p.equals("-") && new File(resolve(p)).exists()
                    && !confirm(String.format(ShellTable.MSG_CONFIRM_OVERWRITE, flag, p))) {
                return cancelled();
            }
        }
        return t;
    }

    private static final Pattern OK_VERDICT = Pattern.compile("^[A-Z][A-Za-z0-9_ -]* OK$");

    /** A complete short ASCII line keeps its text and takes a colour when it is a
     *  verdict -- the one rule every shell applies. */
    static int verdictRole(String line) {
        if (line.isEmpty() || line.length() > 120) return -1;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch < 32 || ch > 126) return -1;
        }
        if (OK_VERDICT.matcher(line).matches()) return ShellTable.ROLE_OK;
        if (line.contains("FAILED")) return ShellTable.ROLE_ERROR;
        if (line.startsWith("WARNING")) return ShellTable.ROLE_WARN;
        return -1;
    }

    /** The action's stdout and stderr, for the length of the action: written to the
     *  terminal a line at a time (a partial line on a pause -- a prompt waiting for
     *  input), verdicts coloured; the first byte stands the spinner aside. */
    private static final class Relay extends OutputStream {
        private final ByteArrayOutputStream part = new ByteArrayOutputStream();
        private final long t0 = System.nanoTime();
        private long last = System.nanoTime();
        private boolean stopped, drawn, done;
        private int frame;
        private final String label;
        private final Thread ticker;

        Relay(String label) {
            this.label = label;
            ticker = new Thread(this::tick, "shell-relay");
            ticker.setDaemon(true);
            ticker.start();
        }

        private void tick() {
            for (;;) {
                try { Thread.sleep(100); } catch (InterruptedException e) { return; }
                synchronized (this) {
                    if (done) return;
                    if (part.size() > 0 && System.nanoTime() - last > 100_000_000L) {
                        emit(false);
                    } else if (!stopped && isTty(2)
                            && (System.nanoTime() - t0) / 1_000_000L > ShellTable.SPINNER_DELAY_MS) {
                        ERR.print("\r" + paint(ShellTable.ROLE_PROMPT, ShellTable.FRAMES[frame++ % ShellTable.FRAMES.length])
                            + " " + label + " "
                            + paint(ShellTable.ROLE_HINT, String.format("%4.1fs", (System.nanoTime() - t0) / 1e9))
                            + "\033[K");
                        ERR.flush();
                        drawn = true;
                    }
                }
            }
        }

        private void standAside() {
            if (!stopped) {
                if (drawn) { ERR.print("\r\033[K"); ERR.flush(); }
                stopped = true;
            }
        }

        private void emit(boolean nl) {
            String s = new String(part.toByteArray(), StandardCharsets.UTF_8);
            part.reset();
            int r = tier == NONE ? -1 : verdictRole(s);
            OUT.print((r >= 0 ? paint(r, s) : s) + (nl ? "\n" : ""));
            OUT.flush();
        }

        @Override public synchronized void write(int b) {
            standAside();
            last = System.nanoTime();
            if (b == '\n') emit(true);
            else part.write(b);
        }

        @Override public synchronized void write(byte[] b, int off, int len) {
            for (int i = off; i < off + len; i++) write(b[i]);
        }

        /** Before a prompt waits on the terminal: the spinner and any held text out of the way. */
        synchronized void beforePrompt() {
            standAside();
            if (part.size() > 0) emit(false);
        }

        synchronized void finish() {
            done = true;
            ticker.interrupt();
            if (part.size() > 0) emit(false);
            if (!stopped && drawn) { ERR.print("\r\033[K"); ERR.flush(); }
        }
    }

    /** Called by the CLI's secret prompt (HerraduraCli.promptSecret). */
    static void beforePrompt() {
        Relay r = relay;
        if (r != null) r.beforePrompt();
    }

    /** One action, in this JVM: HerraduraCli.runCli with System.out and System.err
     *  pointed at the relay for its length; stdin stays the terminal. */
    private static int run(List<String> t, boolean changed) {
        if (changed) echo(t);
        PrintStream realOut = System.out, realErr = System.err;
        Relay r = new Relay(t.get(0));
        PrintStream ps = new PrintStream(r, true, StandardCharsets.UTF_8);
        relay = r;
        System.setOut(ps);
        System.setErr(ps);
        long t0 = System.nanoTime();
        int code;
        String[] argv = resolvePaths(t).toArray(new String[0]);
        try {
            code = HerraduraCli.runCli(argv);
        } finally {
            ps.flush();
            r.finish();
            relay = null;
            System.setOut(realOut);
            System.setErr(realErr);
        }
        double el = (System.nanoTime() - t0) / 1e9;
        if (code != 0) err(String.format(ShellTable.MSG_EXIT_STATUS, Integer.toString(code)));
        else if (el >= 1.0) say(ShellTable.ROLE_OK, String.format(ShellTable.MSG_ELAPSED, String.format("%.1f", el)));
        return code;
    }

    private static final String START_DIR = System.getProperty("user.dir");

    /** After /cd, every FILE a path flag names is resolved against the shell's
     *  directory (ShellTable.PATH_FLAGS), comma and space lists included: the
     *  JVM's own working directory cannot move.  Nothing else is touched. */
    private static List<String> resolvePaths(List<String> t) {
        if (System.getProperty("user.dir").equals(START_DIR)) return t;
        List<String> out = new ArrayList<>();
        out.add(t.get(0));
        String flag = null;
        for (int i = 1; i < t.size(); i++) {
            String a = t.get(i);
            if (a.startsWith("--")) {
                int eq = a.indexOf('=');
                String name = eq < 0 ? a : a.substring(0, eq);
                flag = has(ShellTable.PATH_FLAGS, name) ? name : null;
                out.add(eq < 0 || flag == null ? a : name + "=" + resolveList(a.substring(eq + 1)));
                if (eq >= 0) flag = null;
                continue;
            }
            out.add(flag == null ? a : resolveList(a));
            if (flag != null && !Arrays.asList("--commit", "--commits", "--partial", "--partials").contains(flag)) {
                flag = null;
            }
        }
        return out;
    }

    private static String resolveList(String v) {
        if (!v.contains(",")) return resolve(v);
        List<String> parts = new ArrayList<>();
        for (String p : v.split(",", -1)) parts.add(p.isEmpty() ? p : resolve(p));
        return String.join(",", parts);
    }

    /** False ends the session. */
    private static boolean handle(String line) {
        String[] e = new String[1];
        List<String> t = split(line, e);
        if (t == null) { err(String.format(ShellTable.MSG_PARSE_ERROR, e[0])); return true; }
        if (!t.isEmpty() && (t.get(0).equals(PROG) || t.get(0).equals("herradura"))) t.remove(0);
        if (t.isEmpty()) return true;
        if (t.get(0).startsWith("/")) return slash(t);
        if (t.get(0).equals("exit") || t.get(0).equals("quit")) return false;
        if (t.get(0).equals("shell")) err(ShellTable.MSG_ALREADY_IN_SHELL);
        else if (findCmd(t.get(0)) == null) err(String.format(ShellTable.MSG_NOT_SUBCOMMAND, t.get(0)));
        else {
            int typed = t.size();
            List<String> u = prepare(new ArrayList<>(t));
            if (u != null) run(u, u.size() != typed);
        }
        return true;
    }

    /** `herradurakex shell`, -i, or a bare call on a terminal. */
    static int run() {
        if (!isTty(0) || !isTty(1)) { System.err.println(ShellTable.MSG_NEEDS_TERMINAL); return 1; }
        if (inShell) { System.err.println(ShellTable.MSG_ALREADY_IN_SHELL); return 1; }
        inShell = true;
        cooked = stty("-g");
        lineMode = cooked == null;
        tier = colorTier();
        histLoad();
        active = true;
        // Ctrl-C during an action ends the JVM (an action cannot be cancelled
        // mid-run): put the terminal back and keep the history first.
        Thread hook = new Thread(() -> {
            if (!active) return;
            restoreTty();
            ERR.print("\n" + paint(ShellTable.ROLE_ERROR, ShellTable.MSG_INTERRUPTED) + "\n");
            ERR.flush();
            histSave();
        }, "shell-exit");
        Runtime.getRuntime().addShutdownHook(hook);
        try {
            banner();
            status();
            if (lineMode) say(ShellTable.ROLE_HINT, ShellTable.MSG_LINE_MODE);
            if (histLink) say(ShellTable.ROLE_HINT, String.format(ShellTable.MSG_HISTORY_LINK, shown(histPath)));  // TODO #479: escaped
            for (;;) {
                String[] r = readLine(prompt(), true);
                if (r[1].equals("0")) break;
                if (r[1].equals("-1")) continue;
                remember(r[0]);
                if (!handle(r[0])) break;
            }
            histSave();
        } finally {
            active = false;
            restoreTty();
            inShell = false;
            try { Runtime.getRuntime().removeShutdownHook(hook); } catch (IllegalStateException ignored) { }
        }
        return 0;
    }
}
