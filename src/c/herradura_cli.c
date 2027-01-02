/* src/c/herradura_cli.c — OpenSSL-style CLI for the Herradura Cryptographic Suite
 *
 * Build: gcc -O2 -o bin/herradura_c src/c/herradura_cli.c
 *
 * Usage:
 *   herradura_cli genpkey --algo hkex-gf  --out alice.pem
 *   herradura_cli pkey    --in alice.pem --pubout --out alice_pub.pem
 *   herradura_cli pkey    --in alice.pem --text
 *   herradura_cli kex     --algo hkex-gf  --our alice.pem --their bob_pub.pem --out sk.pem
 *   herradura_cli kex     --algo hkex-gf  --our alice.pem --their bob_pub.pem --kdf hfscx-256 --out sk.pem
 *   herradura_cli kex     --algo hkex-rnl                 --their alice_pub.pem --out bob_resp.pem
 *     (the responder takes NO --our and refuses one: TODO #456.  Its RNL private
 *      key is sampled for the handshake and discarded with it.)
 *   herradura_cli kex     --algo hkex-rnl --our alice.pem --their bob_resp.pem  --out sk.pem
 *
 * PEM files are byte-for-byte compatible with src/python/herradura_cli.py.
 */

#include "herradura.h"
#include "herradura_codec.h"
#include "cli_flag_table.h"
#include "key_label_table.h"   /* TODO #366 */
#include <sys/stat.h>          /* TODO #381: read_binary_file refuses a directory */
#include <stdarg.h>            /* dievf */
#ifndef _WIN32
#include <termios.h>           /* TODO #467/#468: echo-off secret prompts, the shell */
#include <signal.h>
#include <sys/wait.h>          /* TODO #480: the tty trap reaps the shell's child */
#include <errno.h>
#endif

/* ─────────────────────────────────────────────────────────────────────────────
 * I/O helpers
 * ───────────────────────────────────────────────────────────────────────────── */

static void die(const char *msg) { fputs(msg, stderr); fputc('\n', stderr); exit(1); }

/* NL-FSCX v2 short-arc weak-key class arc(delta(K)) <= n/4 (TODO #168, #354). */
#define WEAK_V2_KEY_MSG \
    "NL-FSCX v2 weak key - the set bits of delta(K) lie in a cyclic arc of at " \
    "most n/4 bits (this includes delta(K) = 0 and 2^(n-1), which make the " \
    "permutation GF(2)-affine); use a uniformly random key " \
    "(SecurityProofs-10.md 11.81, TODO #168, #354)"
static void dief(const char *fmt, const char *s)
{ fprintf(stderr, fmt, s); fputc('\n', stderr); exit(1); }
/* printf-style die for a message with numeric fields (TODO #383 stage 4). */
__attribute__((format(printf, 1, 2), noreturn))
static void dievf(const char *fmt, ...)
{ va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
  fputc('\n', stderr); exit(1); }

/* TODO #268, #397: an envelope handed to a subcommand that wants a cleartext
 * key is refused by name, with the path (C printed `<file>` until #397), in
 * the same words as the other three CLIs. */
static void die_encrypted_key(const char *path)
{
    fprintf(stderr, "%s is a passphrase-encrypted private key; decrypt it first with "
            "`pkey --decrypt --passphrase ... --in %s --out plain.pem`\n", path, path);
    exit(1);
}

/* TODO #405: the first structural fault of a DER SEQUENCE, in the text all
 * four CLIs print (SPEC.md section 10.2).  Covers #372's trailing bytes and
 * #373's lengths and signs, so der_scan_or_die and der_parse_seq cannot fail
 * after it. */
static void der_check_or_die(const char *label, const uint8_t *der, size_t len)
{
    char msg[256];
    if (!der_seq_check(label, der, len, msg, sizeof msg)) return;
    fprintf(stderr, "%s\n", msg);
    exit(1);
}
/* TODO #373: a SEQUENCE's lengths and signs have one encoding each.  Fills
 * ew / lz (see der_seq_scan) for the field checks. */
static void der_scan_or_die(const char *label, const uint8_t *der, size_t len,
                            size_t *ew, unsigned char *lz)
{
    int bad = 0, rc = der_seq_scan(der, len, ew, lz, 16, &bad);
    if (rc == 1)
        fprintf(stderr, "malformed PEM '%s': DER length not in its shortest form\n", label);
    else if (rc == 2)
        fprintf(stderr, "malformed PEM '%s': field %d is a negative INTEGER\n", label, bad);
    else if (rc == 3)
        fprintf(stderr, "malformed PEM '%s': field %d is an empty INTEGER\n", label, bad);
    else
        return;
    exit(1);
}
/* The same rule for a raw-body PEM (ZKP-NL, ZKP-RNL, HCRED): its body ends at
 * its last field. */
static void die_raw_trailing(const char *label, size_t extra)
{
    fprintf(stderr, "malformed PEM '%s': %zu bytes after its last field\n", label, extra);
    exit(1);
}

/* TODO #407, #408: a per-round length byte other than the size n fixes.  A
 * shorter field was read past (the verifiers read the full size for n: a heap
 * over-read under ASan, #407); a longer one carried bytes nothing reads, a
 * second encoding of the same artifact (#408).  Refused at the length byte,
 * before the truncation checks, with one text in all four CLIs. */
static void die_raw_len(const char *label, int round, const char *field,
                        size_t got, int n, size_t need)
{
    fprintf(stderr, "malformed PEM '%s': round %d %s is %zu bytes, n=%d needs %zu\n",
            label, round, field, got, n, need);
    exit(1);
}

/* TODO #408: an nb-byte big-endian field of an n-bit value has no bit above n;
 * the writers mask every one, and the readers do not look at the extra bits,
 * so a set one is a second encoding.  `round` < 0 for a key field. */
static void raw_bits_or_die(const char *label, int round, const char *field,
                            const uint8_t *v, int n)
{
    int nb = (n + 7) / 8, spare = nb * 8 - n;
    if (spare && (v[0] >> (8 - spare))) {
        if (round >= 0)
            fprintf(stderr, "malformed PEM '%s': round %d %s has bits above n=%d\n",
                    label, round, field, n);
        else
            fprintf(stderr, "malformed PEM '%s': %s has bits above n=%d\n", label, field, n);
        exit(1);
    }
}

/* TODO #408: every HCRED coefficient is written reduced, Z_q (3 bytes) below
 * q = 65537 and Z_p (2 bytes) below p = 4096; a larger one names the same
 * value twice.  Walks `cnt` values from *off, same text in all four CLIs. */
static void hcred_vals_or_die(const char *label, const uint8_t *b, size_t len,
                              size_t *off, int cnt, int w)
{
    const uint32_t lim = w == 3 ? 65537u : 4096u;
    int i;
    for (i = 0; i < cnt; i++) {
        if (*off + (size_t)w > len) return;      /* the reader's truncation check */
        uint32_t v = w == 3 ? ((uint32_t)b[*off] << 16) | ((uint32_t)b[*off+1] << 8) | b[*off+2]
                            : ((uint32_t)b[*off] << 8) | b[*off+1];
        if (v >= lim) {
            fprintf(stderr, "malformed PEM '%s': value %u at byte %zu is not below %u\n",
                    label, (unsigned)v, *off, (unsigned)lim);
            exit(1);
        }
        *off += (size_t)w;
    }
}

static uint8_t *read_binary_file(const char *path, size_t *len_out)
{
    FILE *f = (strcmp(path, "-") == 0) ? stdin : fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open: %s\n", path); exit(1); }
    /* TODO #381: fopen succeeds on a directory and fread then returns 0, so
     * `sign --in .` signed the empty message and `dgst --in .` printed the
     * empty-input digest, exit 0.  Python, Go and Java refuse; so does C now. */
    {
        struct stat st;
        if (fstat(fileno(f), &st) == 0 && S_ISDIR(st.st_mode)) {
            fprintf(stderr, "error: %s: Is a directory\n", path);
            exit(1);
        }
    }
    size_t cap = 4096, n = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) die("out of memory");
    size_t r;
    while ((r = fread(buf + n, 1, cap - n, f)) > 0) {
        n += r;
        if (n == cap) { cap *= 2; uint8_t *nb = realloc(buf, cap);
            if (!nb) { free(buf); die("out of memory"); } buf = nb; }
    }
    if (f != stdin) fclose(f);
    *len_out = n;
    return buf;
}

/* When genpkey is given --passphrase these are set, and write_pem_file wraps
 * whatever it was about to emit in the encrypted envelope instead.  Doing it
 * at the single write choke point rather than in each of genpkey's ~20 algo
 * branches is what keeps CLEARTEXT OFF DISK: the plaintext PEM only ever
 * exists as a string in memory (TODO #268). */
static const char *g_enc_passphrase = NULL;
static uint32_t    g_enc_iterations = 0;
/* TODO #487: pkey --encrypt derives the public key exactly as --pubout does,
 * to refuse a key --pubout would refuse, and writes nothing while this is set. */
static int         g_pkey_check = 0;
static void encrypt_pem_text_to_file(const char *pem_text, const char *passphrase,
                                     uint32_t iterations, const char *out_path);

static void write_pem_file(const char *path, const char *label,
                           const uint8_t *der, size_t der_len)
{
    if (g_pkey_check) return;
    if (g_enc_passphrase) {
        size_t llen = strlen(label);
        size_t bufsz = PEM_WRAP_LEN(der_len, llen);
        char *buf = malloc(bufsz);
        if (!buf) die("out of memory");
        pem_wrap(label, der, der_len, buf, NULL);
        const char *pass = g_enc_passphrase;
        uint32_t iters = g_enc_iterations;
        g_enc_passphrase = NULL;   /* the envelope's own write must not recurse */
        encrypt_pem_text_to_file(buf, pass, iters, path);
        memset(buf, 0, bufsz);
        free(buf);
        g_enc_passphrase = pass;
        return;
    }
    if (!path || strcmp(path, "-") == 0) {
        size_t llen = strlen(label);
        size_t bufsz = PEM_WRAP_LEN(der_len, llen);
        char *buf = malloc(bufsz);
        if (!buf) die("out of memory");
        pem_wrap(label, der, der_len, buf, NULL);
        fputs(buf, stdout);
        free(buf);
    } else {
        if (pem_write_file(path, label, der, der_len) != 0)
            dief("cannot write: %s", path);
    }
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Argument parsing
 * ───────────────────────────────────────────────────────────────────────────── */

static const char *get_arg(int argc, char **argv, const char *flag)
{
    for (int i = 1; i < argc - 1; i++)
        if (strcmp(argv[i], flag) == 0) return argv[i + 1];
    return NULL;
}
static int has_flag(int argc, char **argv, const char *flag)
{
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], flag) == 0) return 1;
    return 0;
}

/* TODO #396: the longest secret --passphrase-file / --password-file may hold. */
#define SECRET_FILE_MAX 1024

/* Strict UTF-8 (RFC 3629): no overlong forms, no surrogates, nothing above
 * U+10FFFF -- what Go's utf8.Valid, Python's decode and Java's REPORTing
 * decoder accept, so the four CLIs agree on which files are refused. */
static int utf8_valid(const unsigned char *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        unsigned c = s[i];
        size_t len; unsigned lo = 0x80, hi = 0xBF;
        if (c < 0x80) { i++; continue; }
        else if (c >= 0xC2 && c <= 0xDF) len = 2;
        else if (c >= 0xE0 && c <= 0xEF) { len = 3; if (c == 0xE0) lo = 0xA0; if (c == 0xED) hi = 0x9F; }
        else if (c >= 0xF0 && c <= 0xF4) { len = 4; if (c == 0xF0) lo = 0x90; if (c == 0xF4) hi = 0x8F; }
        else return 0;
        if (i + len > n) return 0;
        if (s[i + 1] < lo || s[i + 1] > hi) return 0;
        for (size_t k = 2; k < len; k++)
            if (s[i + k] < 0x80 || s[i + k] > 0xBF) return 0;
        i += len;
    }
    return 1;
}

/* TODO #467/#468: the value get_arg returns for a secret flag given WITHOUT a
 * value (mark_secret_prompts puts it in argv).  Compared by pointer, so no
 * typed argument can be mistaken for it. */
static const char HKX_PROMPT[] = "\001<prompt>";

/* TODO #471: the shells' shared strings and tables, generated from SHELL_SPEC;
 * the prompt and refusal texts below come from it too, so all four CLIs print
 * the same words. */
#include "herradura_shell_table.h"

#ifndef _WIN32
static struct termios hkx_tty_saved;
static volatile sig_atomic_t hkx_tty_changed = 0;
/* The shell's running action (TODO #480): a signal that ends the shell ends it
 * first, so the child's own handler puts its echo-off prompt back. */
static volatile pid_t hkx_tty_child = 0;

static void hkx_tty_restore(void)
{
    if (hkx_tty_changed) { tcsetattr(0, TCSANOW, &hkx_tty_saved); hkx_tty_changed = 0; }
}

/* Interrupted while the terminal is changed: put it back, then die of the
 * signal.  Only async-signal-safe calls (kill, waitpid, tcsetattr, raise). */
static void hkx_tty_on_signal(int sig)
{
    pid_t child = hkx_tty_child;
    if (child > 0) {
        kill(child, sig);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    }
    hkx_tty_restore();
    signal(sig, SIG_DFL);
    raise(sig);
}

/* TODO #480: the signals that end a program, trapped while the terminal is
 * changed (raw mode, echo off) or a child holds it.  SIGINT only where asked:
 * the shell's raw mode reads Ctrl-C as a byte, and its parent ignores it. */
static const int hkx_tty_sigs[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };
#define HKX_TTY_NSIGS ((int)(sizeof hkx_tty_sigs / sizeof hkx_tty_sigs[0]))
static struct sigaction hkx_tty_old[HKX_TTY_NSIGS];
static int hkx_tty_trapped[HKX_TTY_NSIGS];

/* Trap: on any of the signals, restore *saved and re-raise.  Call
 * hkx_tty_untrap() once the terminal is back. */
static void hkx_tty_trap(const struct termios *saved, int with_int)
{
    hkx_tty_saved = *saved;
    hkx_tty_changed = 1;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = hkx_tty_on_signal;
    sigfillset(&sa.sa_mask);
    for (int i = 0; i < HKX_TTY_NSIGS; i++) {
        hkx_tty_trapped[i] = 0;
        if (hkx_tty_sigs[i] == SIGINT && !with_int) continue;
        if (sigaction(hkx_tty_sigs[i], &sa, &hkx_tty_old[i]) == 0) hkx_tty_trapped[i] = 1;
    }
}

static void hkx_tty_untrap(void)
{
    for (int i = 0; i < HKX_TTY_NSIGS; i++)
        if (hkx_tty_trapped[i]) { sigaction(hkx_tty_sigs[i], &hkx_tty_old[i], NULL); hkx_tty_trapped[i] = 0; }
    hkx_tty_changed = 0;
    hkx_tty_child = 0;
}

/* One line from the terminal with echo off.  Returns its length, -1 at EOF,
 * -2 when it is longer than cap - 1 bytes (the rest is read and dropped).
 * *has_nul is set when the line held a NUL byte. */
static long read_secret_line(const char *prompt, char *buf, size_t cap, int *has_nul)
{
    fputs(prompt, stderr);
    fflush(stderr);
    struct termios t;
    int have_tty = tcgetattr(0, &t) == 0;
    if (have_tty) {
        hkx_tty_trap(&t, 1);
        t.c_lflag &= (tcflag_t)~ECHO;
        tcsetattr(0, TCSADRAIN, &t);
    }
    size_t n = 0;
    int c, over = 0, any = 0;
    *has_nul = 0;
    while ((c = getchar()) != EOF) {
        any = 1;
        if (c == '\n') break;
        if (c == '\0') *has_nul = 1;
        if (n + 1 < cap) buf[n++] = (char)c; else over = 1;
    }
    if (have_tty) {
        hkx_tty_restore();
        hkx_tty_untrap();
    }
    fputc('\n', stderr);
    if (!any && c == EOF) return -1;
    if (n && buf[n - 1] == '\r') n--;
    buf[n] = '\0';
    return over ? -2 : (long)n;
}
#endif

#ifndef _WIN32
static int hkx_stdin_is_terminal(void) { return isatty(0); }
#else
/* TODO #486: the Windows console, for the typed secrets.  isatty() is not the
 * test there: the C runtime calls the NUL device a terminal too.  A console is
 * what GetConsoleMode accepts. */
static int hkx_stdin_is_terminal(void)
{
    DWORD m;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &m) != 0;
}

/* The console mode in force before echo was turned off; restored by the
 * Ctrl-C / Ctrl-Break / close handler as well as on every return. */
static HANDLE hkx_con_in = INVALID_HANDLE_VALUE;
static DWORD hkx_con_saved;
static volatile LONG hkx_con_changed = 0;

static BOOL WINAPI hkx_con_on_ctrl(DWORD type)
{
    (void)type;
    if (InterlockedExchange(&hkx_con_changed, 0)) {
        SetConsoleMode(hkx_con_in, hkx_con_saved);
        fputc('\n', stderr);
    }
    return FALSE;   /* then the default handler ends the process */
}

/* One line from the console with echo off (SetConsoleMode without
 * ENABLE_ECHO_INPUT), the POSIX version's contract: its length, -1 at EOF, -2
 * when longer than cap - 1 bytes; *has_nul set when it held a NUL.  stdin is in
 * binary mode (main), so the console's \r\n arrives as both bytes. */
static long read_secret_line(const char *prompt, char *buf, size_t cap, int *has_nul)
{
    fputs(prompt, stderr);
    fflush(stderr);
    hkx_con_in = GetStdHandle(STD_INPUT_HANDLE);
    int have_con = GetConsoleMode(hkx_con_in, &hkx_con_saved) != 0;
    if (have_con) {
        SetConsoleCtrlHandler(hkx_con_on_ctrl, TRUE);
        InterlockedExchange(&hkx_con_changed, 1);
        SetConsoleMode(hkx_con_in, hkx_con_saved & ~(DWORD)ENABLE_ECHO_INPUT);
    }
    size_t n = 0;
    int c, over = 0, any = 0;
    *has_nul = 0;
    while ((c = getchar()) != EOF) {
        any = 1;
        if (c == '\n') break;
        if (c == '\0') *has_nul = 1;
        if (n + 1 < cap) buf[n++] = (char)c; else over = 1;
    }
    if (have_con) {
        if (InterlockedExchange(&hkx_con_changed, 0)) SetConsoleMode(hkx_con_in, hkx_con_saved);
        SetConsoleCtrlHandler(hkx_con_on_ctrl, FALSE);
    }
    fputc('\n', stderr);
    if (!any && c == EOF) return -1;
    if (n && buf[n - 1] == '\r') n--;
    buf[n] = '\0';
    return over ? -2 : (long)n;
}
#endif

/* TODO #467/#468: read --FLAG's secret from the terminal with echo off, the
 * Python CLI's rule and messages.  Off a terminal it is refused by name and
 * nothing is read: a secret is never taken from a pipe that was not named as
 * its source (--FLAG-file -).  When the secret is being SET (confirm), it is
 * asked for twice and two entries that differ are refused. */
static const char *prompt_secret(const char *cmd, const char *flag, int confirm)
{
    if (!hkx_stdin_is_terminal()) {
        fprintf(stderr, HS_MSG_SECRET_NO_TTY "\n", cmd, flag, flag);
        exit(1);
    }
    /* TODO #471: the entry lives in this static buffer until the process ends
     * (a one-shot run, or the shell's forked child); the confirmation copy
     * and every early exit are wiped. */
    static char a[SECRET_FILE_MAX + 2];
    char b[SECRET_FILE_MAX + 2], p[96], lim[16];
    int nul_a = 0, nul_b = 0;
    snprintf(p, sizeof p, HS_MSG_SECRET_PROMPT, cmd, flag);
    long n = read_secret_line(p, a, sizeof a, &nul_a);
    if (n == -1) { fprintf(stderr, "\n" HS_MSG_SECRET_NONE "\n", cmd, flag); exit(1); }
    if (confirm) {
        snprintf(p, sizeof p, HS_MSG_SECRET_AGAIN, cmd, flag);
        long m = read_secret_line(p, b, sizeof b, &nul_b);
        int same = m == n && nul_a == nul_b && memcmp(a, b, n > 0 ? (size_t)n : 0) == 0;
        explicit_bzero(b, sizeof b);
        if (m == -1) {
            explicit_bzero(a, sizeof a);
            fprintf(stderr, "\n" HS_MSG_SECRET_NONE "\n", cmd, flag);
            exit(1);
        }
        if (!same) {
            explicit_bzero(a, sizeof a);
            fprintf(stderr, HS_MSG_SECRET_DIFFER "\n", cmd, flag);
            exit(1);
        }
    }
    const char *why = NULL;
    if (n == -2 || n > SECRET_FILE_MAX) why = HS_MSG_SECRET_TOO_LONG;
    else if (nul_a) why = HS_MSG_SECRET_NUL;
    else if (!utf8_valid((const unsigned char *)a, (size_t)n)) why = HS_MSG_SECRET_UTF8;
    if (why) {
        explicit_bzero(a, sizeof a);
        snprintf(lim, sizeof lim, "%d", SECRET_FILE_MAX);
        fprintf(stderr, why, cmd, flag, lim);
        fputc('\n', stderr);
        exit(1);
    }
    return a;
}

/* TODO #396: the value of --NAME (`inline`) or --NAME-file (`path`), whichever
 * was given; NULL when neither was.  The file form keeps the secret off the
 * command line, where any local user can read it.  The secret is the file's
 * bytes with at most one trailing line ending removed; it must be one line of
 * valid UTF-8 with no NUL and at most SECRET_FILE_MAX bytes, so all four CLIs
 * hash the same bytes.  The caller applies the inline flag's own checks
 * (#376) to the result.  `flag` is the inline flag's name, e.g. "--passphrase". */
static const char *secret_arg(const char *cmd, const char *flag, const char *inline_val,
                              const char *path, int stdin_taken, int confirm)
{
    /* TODO #467/#468: --FLAG without a value prompts for it, twice when the
     * secret is being set (confirm). */
    if (inline_val == HKX_PROMPT) {
        if (path) {
            fprintf(stderr, "%s: give only one of %s or %s-file\n", cmd, flag, flag);
            exit(1);
        }
        return prompt_secret(cmd, flag, confirm);
    }
    if (!path) return inline_val;
    if (inline_val) {
        fprintf(stderr, "%s: give only one of %s or %s-file\n", cmd, flag, flag);
        exit(1);
    }
    if (strcmp(path, "-") == 0 && stdin_taken) {
        fprintf(stderr, "%s: %s-file -: another input already reads stdin\n", cmd, flag);
        exit(1);
    }
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    if (!f) { fprintf(stderr, "%s: cannot read %s-file %s\n", cmd, flag, path); exit(1); }
    static char buf[SECRET_FILE_MAX + 4];
    size_t n = fread(buf, 1, SECRET_FILE_MAX + 3, f);
    int err = ferror(f);
    if (f != stdin) fclose(f);
    if (err) { fprintf(stderr, "%s: cannot read %s-file %s\n", cmd, flag, path); exit(1); }
    if (n >= 2 && buf[n - 2] == '\r' && buf[n - 1] == '\n') n -= 2;
    else if (n >= 1 && buf[n - 1] == '\n') n -= 1;
    buf[n] = '\0';
    if (n > SECRET_FILE_MAX) {
        fprintf(stderr, "%s: %s-file holds more than %d bytes\n", cmd, flag, SECRET_FILE_MAX);
        exit(1);
    }
    if (memchr(buf, '\0', n)) {
        fprintf(stderr, "%s: %s-file holds a NUL byte\n", cmd, flag); exit(1);
    }
    if (memchr(buf, '\r', n) || memchr(buf, '\n', n)) {
        fprintf(stderr, "%s: %s-file must hold one line\n", cmd, flag); exit(1);
    }
    if (!utf8_valid((const unsigned char *)buf, n)) {
        fprintf(stderr, "%s: %s-file is not valid UTF-8\n", cmd, flag); exit(1);
    }
    return buf;
}

/* TODO #274: refuse a flag this subcommand does not read.
 *
 * get_arg/has_flag SCAN for the flags they want and say nothing about the rest,
 * so until now every unrecognised flag was accepted silently -- and the damage
 * was not hypothetical: `enc --aeadx` (one typo) exited 0 and wrote an
 * UNAUTHENTICATED ciphertext, because the AEAD branch is selected by the flag's
 * presence.  Fail-open on the weaker branch, the same shape as TODO #269's
 * `--digest`, one granularity up.
 *
 * HKX_FLAG_SETS is GENERATED from the same extractor that builds spec/'s
 * cli_flag_matrix, so it is definitionally the set this parser reads; adding a
 * get_arg() call without regenerating fails `generate_spec.py --check`.
 *
 * Only tokens starting with "--" are examined, and one that follows a
 * value-taking flag is treated as that flag's VALUE rather than as a flag. */
static void check_unknown_flags(const char *cmd, int argc, char **argv)
{
    const HkxFlagSet *set = NULL;
    for (int i = 0; i < HKX_FLAG_SETS_N; i++)
        if (strcmp(HKX_FLAG_SETS[i].cmd, cmd) == 0) { set = &HKX_FLAG_SETS[i]; break; }
    if (!set) return;              /* unknown SUBCOMMAND: main() reports that */

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (a[0] != '-' || a[1] != '-' || a[2] == '\0') continue;
        if (strcmp(a, "--help") == 0) continue;
        int known = 0;
        for (int j = 0; j < set->n; j++)
            if (strcmp(a, set->flags[j]) == 0) { known = 1; break; }
        if (known) continue;
        /* Skip a token that is the VALUE of the flag before it, so a file
         * literally named "--weird.pem" is not reported as an unknown flag --
         * Python and Go both accept such a value, so C must too.
         *
         * The preceding flag must be one that TAKES a value.  Skipping after any
         * known flag would reopen the hole on the boolean ones: `enc --aead
         * --typo` would treat --typo as --aead's value, and --aead consumes
         * nothing.  hkx_valued_* is generated from the value-taking accessors
         * (get_arg / get_arg_multi / get_arg_multi2) and excludes has_flag. */
        if (i > 2) {
            const char *prev = argv[i - 1];
            int prev_takes_value = 0;
            for (int j = 0; j < set->nv; j++)
                if (strcmp(prev, set->valued[j]) == 0) { prev_takes_value = 1; break; }
            if (prev_takes_value) continue;
        }
        fprintf(stderr, "%s: unrecognised flag %s\n", cmd, a);
        exit(2);
    }
}

/* TODO #381: the shape of the argument list, in one rule shared by all four CLIs.
 *
 *   - `--flag=value` is `--flag value` (Python and Go always took it; C and Java
 *     refused it as an unknown flag).  A boolean flag takes no value, so
 *     `--aead=x` is refused rather than read as --aead.
 *   - A value-taking flag needs a value: at the end of argv, or followed by
 *     another flag this subcommand knows, it is refused.  C used to ignore a
 *     trailing `--out` and write to stdout; Java stored it as the string "true"
 *     and wrote a file of that name.
 *   - A token that is neither a flag nor a flag's value is refused.  C ignored
 *     `genpkey --algo hpks extra`.
 *
 * A flag-shaped VALUE that is not a flag of this subcommand (a file literally
 * named "--weird.pem") is still a value, as check_unknown_flags has it.  The
 * threshold path lists take every following token that does not start with
 * "--" (TODO #270), and need at least one. */
static int hkx_set_has(const char *const *v, int n, const char *a)
{
    for (int j = 0; j < n; j++) if (strcmp(a, v[j]) == 0) return 1;
    return 0;
}

static int hkx_multi_flag(const char *a)
{
    return strcmp(a, "--commits") == 0 || strcmp(a, "--commit") == 0 ||
           strcmp(a, "--partials") == 0 || strcmp(a, "--partial") == 0;
}

/* Split each `--name=value` whose --name is a flag of cmd into two tokens.
 * Returns a new argv (argc updated); the strings are never freed -- they live
 * for the whole run, as argv does. */
/* The rewritten argv lives for the whole run.  Held in a file-scope static so it stays
 * reachable after main returns: LeakSanitizer otherwise reports it (and the flag names
 * it points to) as leaked, which fails the sanitizers CI job. */
static char **hkx_split_argv;

static char **split_eq_args(const char *cmd, int *argc_io, char **argv)
{
    const HkxFlagSet *set = NULL;
    for (int i = 0; i < HKX_FLAG_SETS_N; i++)
        if (strcmp(HKX_FLAG_SETS[i].cmd, cmd) == 0) { set = &HKX_FLAG_SETS[i]; break; }
    int argc = *argc_io;
    if (!set) return argv;
    char **out = malloc(sizeof(char *) * (size_t)(2 * argc + 1));
    if (!out) die("out of memory");
    hkx_split_argv = out;
    int n = 0;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        const char *eq = (i >= 2 && a[0] == '-' && a[1] == '-') ? strchr(a, '=') : NULL;
        if (eq) {
            size_t k = (size_t)(eq - a);
            char *name = malloc(k + 1);
            if (!name) die("out of memory");
            memcpy(name, a, k); name[k] = '\0';
            if (hkx_set_has(set->flags, set->n, name)) {
                if (!hkx_set_has(set->valued, set->nv, name)) {
                    fprintf(stderr, "%s: %s takes no value\n", cmd, name);
                    exit(2);
                }
                out[n++] = name;
                out[n++] = (char *)(eq + 1);
                continue;
            }
            free(name);
        }
        out[n++] = argv[i];
    }
    out[n] = NULL;
    *argc_io = n;
    return out;
}

/* TODO #467/#468: a secret flag (--passphrase, --password) given WITHOUT a
 * value -- at the end of argv, or followed by a flag this subcommand knows,
 * check_arg_shape's own test -- gets HKX_PROMPT as its value, so secret_arg
 * prompts for it instead of check_arg_shape refusing it.  The rewritten argv
 * lives for the whole run, as split_eq_args's does. */
static char **hkx_prompt_argv;

static char **mark_secret_prompts(const char *cmd, int *argc_io, char **argv)
{
    const HkxFlagSet *set = NULL;
    for (int i = 0; i < HKX_FLAG_SETS_N; i++)
        if (strcmp(HKX_FLAG_SETS[i].cmd, cmd) == 0) { set = &HKX_FLAG_SETS[i]; break; }
    int argc = *argc_io;
    if (!set) return argv;
    char **out = NULL;
    int n = 0;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        int secret = i >= 2 && (strcmp(a, "--passphrase") == 0 || strcmp(a, "--password") == 0)
                     && hkx_set_has(set->valued, set->nv, a)
                     && (i + 1 >= argc || hkx_set_has(set->flags, set->n, argv[i + 1]));
        if (secret && !out) {
            out = malloc(sizeof(char *) * (size_t)(2 * argc + 1));
            if (!out) die("out of memory");
            hkx_prompt_argv = out;
            for (int k = 0; k < i; k++) out[n++] = argv[k];
        }
        if (out) {
            out[n++] = argv[i];
            if (secret) out[n++] = (char *)HKX_PROMPT;
        }
    }
    if (!out) return argv;
    out[n] = NULL;
    *argc_io = n;
    return out;
}

static void check_arg_shape(const char *cmd, int argc, char **argv)
{
    const HkxFlagSet *set = NULL;
    for (int i = 0; i < HKX_FLAG_SETS_N; i++)
        if (strcmp(HKX_FLAG_SETS[i].cmd, cmd) == 0) { set = &HKX_FLAG_SETS[i]; break; }
    if (!set) return;
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0) continue;
        if (hkx_set_has(set->valued, set->nv, a)) {
            if (hkx_multi_flag(a)) {
                int j = i + 1;
                while (j < argc && strncmp(argv[j], "--", 2) != 0) j++;
                if (j == i + 1) {
                    fprintf(stderr, "%s: %s needs a value\n", cmd, a);
                    exit(2);
                }
                i = j - 1;
                continue;
            }
            if (i + 1 >= argc || hkx_set_has(set->flags, set->n, argv[i + 1])) {
                fprintf(stderr, "%s: %s needs a value\n", cmd, a);
                exit(2);
            }
            i++;                          /* its value */
            continue;
        }
        if (hkx_set_has(set->flags, set->n, a)) continue;   /* boolean */
        /* check_unknown_flags has already refused an unknown "--" token that
         * is not a value, so what is left here is a stray positional. */
        fprintf(stderr, "%s: unexpected argument '%s'\n", cmd, a);
        exit(2);
    }
}

/* TODO #366: refuse a key whose PEM label this operation does not accept.
 *
 * HKX_KEY_SITES is generated from spec/generate_spec.py's KEY_LABEL_SITES, which
 * holds the reasoning; Python, Go and Java carry the same rows.  Only KEY labels
 * are judged (ending in PRIVATE KEY or PUBLIC KEY, other than the passphrase
 * envelope): a response, session key or hex key goes on to the loader, whose
 * own message is the more specific one.  pem_file_label writes "" when *path*
 * is unreadable or not PEM. */
static void pem_file_label(const char *path, char *out, size_t cap)
{
    char buf[512];
    out[0] = '\0';
    FILE *f = fopen(path, "rb");
    if (!f) return;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    const char *b = strstr(buf, "-----BEGIN ");
    if (!b) return;
    b += 11;
    const char *e = strstr(b, "-----");
    if (!e || e == b || (size_t)(e - b) >= cap) return;
    /* TODO #479: a label is printable ASCII, the PEM parser's own rule.  A byte
     * outside 0x20-0x7E is a peer's terminal escape, not a label: no label, so
     * nothing echoes it and the loader refuses the file as malformed. */
    for (const char *p = b; p < e; p++)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p > 0x7E) return;
    memcpy(out, b, (size_t)(e - b));
    out[e - b] = '\0';
}

static int ends_with(const char *s, const char *suffix)
{
    size_t ls = strlen(s), lx = strlen(suffix);
    return ls >= lx && strcmp(s + ls - lx, suffix) == 0;
}

static void check_key_label(const HkxKeySite *r, const char *cmd, const char *algo,
                            const char *path)
{
    char label[128];
    pem_file_label(path, label, sizeof(label));
    /* TODO #397: an envelope is refused HERE, by name, in every key slot.  It
     * used to be passed on to the loader "for its more specific message", but
     * an envelope is a valid DER SEQUENCE and four slots' loaders (nl-zkboo /
     * nl-zkbpp --key, cred-issue / cred-prove --in) read it as key material and
     * exited 0 -- TODO #268's failure, in every CLI. */
    if (strcmp(label, PEM_ENC_PRIV) == 0) {
        if (algo[0]) fprintf(stderr, "%s --algo %s: ", cmd, algo);
        else         fprintf(stderr, "%s: ", cmd);
        die_encrypted_key(path);
    }
    if (!label[0] ||
        !(ends_with(label, "PRIVATE KEY") || ends_with(label, "PUBLIC KEY")))
        return;
    for (int k = 0; r->labels[k]; k++)
        if (strcmp(r->labels[k], label) == 0) return;
    if (algo[0])
        fprintf(stderr, "%s --algo %s: wrong key type: %s holds '%s'; accepted: %s\n",
                cmd, algo, r->flag, label, r->tags);
    else
        fprintf(stderr, "%s: wrong key type: %s holds '%s'; accepted: %s\n",
                cmd, r->flag, label, r->tags);
    exit(1);
}

static void check_key_labels(const char *cmd, int argc, char **argv)
{
    const char *algo = get_arg(argc, argv, "--algo");
    if (!algo) algo = "";
    for (int i = 0; i < HKX_KEY_SITES_N; i++) {
        const HkxKeySite *r = &HKX_KEY_SITES[i];
        if (strcmp(r->cmd, cmd) != 0 || strcmp(r->algo, algo) != 0) continue;
        const char *v = get_arg(argc, argv, r->flag);
        if (!v || !*v) continue;
        /* A key LIST: hpks-ring's --ring, and hpks-t's --pubkey (TODO #412). */
        int is_list = strcmp(r->flag, "--ring") == 0 ||
                      (strcmp(r->flag, "--pubkey") == 0 && strcmp(algo, "hpks-t") == 0);
        if (!is_list) { check_key_label(r, cmd, algo, v); continue; }
        char path[4096];
        for (const char *p = v; *p; ) {
            const char *c = strchr(p, ',');
            size_t len = c ? (size_t)(c - p) : strlen(p);
            if (len < sizeof(path)) {
                memcpy(path, p, len); path[len] = '\0';
                check_key_label(r, cmd, algo, path);
            }
            p += len + (c ? 1 : 0);
        }
    }
}

/* --digest's value set, validated in one place (TODO #269).
 *
 * Every call site below tests `strcmp(digest, "hfscx-256") == 0` and falls
 * through to the raw-message path otherwise, so an unrecognised value used to be
 * accepted SILENTLY and signed the message unhashed -- `--digest hfscx256`, one
 * missing hyphen, produced a raw signature while reporting success.  That is
 * fail-OPEN on the weaker branch, and it is invisible to TODO #267's flag matrix,
 * which sees only that the flag exists.  Python rejects via argparse choices= and
 * Java by name; this makes C agree.  Returns the value normalised to NULL for
 * "no pre-hash", so the `if (digest && ...)` sites are unchanged. */
static const char *digest_value(const char *cmd, const char *digest)
{
    /* TODO #365: an absent --digest means hfscx-256.  The old default, none,
     * padded/truncated the message to KEYBYTES, so a signature on one file
     * verified for every file sharing its first 32 bytes. */
    if (!digest) return "hfscx-256";
    if (strcmp(digest, "none") == 0) return NULL;
    if (strcmp(digest, "hfscx-256") == 0) return digest;
    fprintf(stderr, "%s: unsupported --digest %s (choices: none, hfscx-256)\n",
            cmd, digest);
    exit(1);
}

/* Fiat-Shamir round counts on the command line (TODO #364).
 *
 * The round count travels in the artifact (TODO #236), so a verifier that takes
 * it from there lets the SIGNER choose the verifier's soundness: one Stern-F or
 * ZKBoo-(2,3) round can be answered without the witness for two of its three
 * challenges, and under Fiat-Shamir a forger grinds the commitment until the
 * challenge is one of those.  `verify` and `cred-verify` therefore refuse an
 * artifact declaring fewer than CLI_MIN_VERIFY_ROUNDS rounds, the 128-bit count
 * ((2/3)^219 < 2^-128; 206 for the Stern artifacts, which grind 8 bits, TODO #500),
 * unless the verifier asks for less with --min-rounds.
 * Every signing default meets the floor, so default flags interoperate. */
#define CLI_MIN_VERIFY_ROUNDS 219   /* == ZKP_NL_PROD_ROUNDS: nl-zkboo / nl-zkbpp / HCRED proof */
/* hpks-stern, hpks-ring and the HCRED credential grind STERN_GRIND_BITS bits
 * (TODO #500, v26.0.0), so 206 rounds reach the same 128 bits. */
#define CLI_MIN_STERN_ROUNDS  206   /* == SDF_PRODUCTION_ROUNDS */

/* A Stern-F signature, ring signature or HCRED credential from before v26.0.0
 * has one DER item fewer: no grinding counter.  Named, then refused. */
static void stern_pre_grind_refuse(const char *cmd, const char *what)
{
    fprintf(stderr, "%s: this %s was made before v26.0.0 and has no grinding counter "
                    "(TODO #500); re-sign it with this release\n", cmd, what);
    exit(1);
}

/* THE numeric-flag parser (TODO #375, #380): a decimal integer in [lo, hi],
 * digits only (no sign, space, 0x, _ or exponent), refused by name otherwise.
 * Every numeric flag goes through it, so an explicit value is never read as
 * "omitted" and never wraps.  The message is shared with the other three CLIs. */
static uint64_t dec_range_arg(const char *s, uint64_t lo, uint64_t hi,
                              const char *cmd, const char *flag)
{
    uint64_t v = 0;
    const char *p = s;
    int ok = *p != '\0';
    for (; ok && *p; p++) {
        unsigned d = (unsigned)(*p - '0');
        if (*p < '0' || *p > '9' || v > (hi - d) / 10) ok = 0;
        else v = v * 10 + d;
    }
    if (!ok || v < lo) {
        fprintf(stderr, "%s: %s must be a decimal integer from %llu to %llu, got '%s'\n",
                cmd, flag, (unsigned long long)lo, (unsigned long long)hi, s);
        exit(1);
    }
    return v;
}

/* The flag's value through dec_range_arg, or deflt when it is omitted. */
static uint64_t num_arg(int argc, char **argv, const char *flag, const char *cmd,
                        uint64_t lo, uint64_t hi, uint64_t deflt)
{
    const char *a = get_arg(argc, argv, flag);
    return a ? dec_range_arg(a, lo, hi, cmd, flag) : deflt;
}

static int rounds_arg(int argc, char **argv, const char *flag, const char *cmd,
                      int deflt)
{
    return (int)num_arg(argc, argv, flag, cmd, 1, SDF_MAX_ROUNDS, (uint64_t)deflt);
}

/* full: the round count that is 128-bit soundness for this artifact
 * (CLI_MIN_STERN_ROUNDS with the grinding, TODO #500; CLI_MIN_VERIFY_ROUNDS). */
static void require_rounds_full(int rounds, int floor, const char *what, const char *cmd,
                                int full)
{
    if (rounds >= floor) return;
    fprintf(stderr, "%s: %s declares %d rounds, below the --min-rounds floor of %d "
                    "(%d = 128-bit Fiat-Shamir soundness); pass --min-rounds %d to "
                    "accept it anyway\n",
            cmd, what, rounds, floor, full, rounds);
    exit(1);
}

static void require_rounds(int rounds, int floor, const char *what, const char *cmd)
{
    require_rounds_full(rounds, floor, what, cmd, CLI_MIN_VERIFY_ROUNDS);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * BitArray / polynomial packing helpers
 * ───────────────────────────────────────────────────────────────────────────── */

/* Right-align src_len bytes into a KEYBYTES-wide BitArray (big-endian). */
static void ba_from_ra(BitArray *ba, const uint8_t *src, size_t src_len)
{
    /* TODO #314: the width is now STATED rather than implied.  This decoder
       zero-extends a narrower DER INTEGER to the default width, which is the
       behaviour TODO #313 recorded as a known unmeasured asymmetry and which
       pass 2 preserves exactly -- the change is that the width a caller gets
       is now carried by the value instead of being assumed by every reader. */
    ba_set_width(ba, KEYBITS);
    memset(ba->b, 0, KEYBYTES);
    size_t cp = (src_len < KEYBYTES) ? src_len : KEYBYTES;
    memcpy(ba->b + KEYBYTES - cp, src, cp);
}

/* ba_from_ra at a STATED width (TODO #314 pass 6).  ba_from_ra above
   zero-extends to KEYBITS, which is what every algo still fixed at 256 wants;
   hske-nla1's plain mode is the one path that now runs at the key's OWN
   declared width, so it needs the value placed in nbits/8 octets rather than
   in 32.  A DER INTEGER may carry a leading 0x00 sign octet, so the LOW nb
   octets are the value. */
static void ba_from_ra_n(BitArray *ba, const uint8_t *src, size_t src_len, int nbits)
{
    int nb;
    ba_set_width(ba, nbits);
    nb = ba_nbytes(ba);
    memset(ba->b, 0, sizeof ba->b);
    {
        size_t cp = (src_len < (size_t)nb) ? src_len : (size_t)nb;
        memcpy(ba->b + nb - cp, src + (src_len - cp), cp);
    }
}

/* Pack n Z_q polynomial coefficients into bpc-bytes-per-coeff big-endian blob
 * of n * bpc bytes (n is the ring dimension, TODO #383 stage 4).
 * bpc=4 for s and m (Z_q, q=65537 ≤ 17 bits); bpc=2 for C (Z_p, p=4096 ≤ 12 bits). */
static void poly_pack(uint8_t *out, const int32_t *p, int n, int bpc)
{
    int i, k;
    for (i = 0; i < n; i++) {
        uint32_t v = (uint32_t)p[i];
        for (k = bpc - 1; k >= 0; k--) { out[i * bpc + k] = (uint8_t)(v & 0xFF); v >>= 8; }
    }
}

/* Unpack a bpc-bytes-per-coeff big-endian blob into n coefficients.  The
 * loader's field caps (TODO #372) already hold the blob to n * bpc bytes. */
static void poly_unpack(rnl_poly_t p, const uint8_t *src, size_t src_len, int n, int bpc)
{
    uint8_t aligned[RNL_N * 4];
    int total = n * bpc;
    /* Right-align in case sign byte was stripped (src_len may be total-1). */
    memset(aligned, 0, (size_t)total);
    if ((int)src_len > total) src_len = (size_t)total;
    memcpy(aligned + total - (int)src_len, src, src_len);
    int i, k;
    memset(p, 0, sizeof(rnl_poly_t));
    for (i = 0; i < n; i++) {
        uint32_t v = 0;
        for (k = 0; k < bpc; k++) v = (v << 8) | aligned[i * bpc + k];
        p[i] = (int32_t)v;
    }
}

/* DER INTEGER for a 32-byte (256-bit) value. */
static int der_i32(const uint8_t bytes[KEYBYTES], uint8_t *out, size_t *olen)
{ return der_int_enc(bytes, KEYBYTES, out, olen); }

/* DER INTEGER for n = 256 (minimal: 0x01 0x00).  Used for the classical algos,
 * whose n IS the 256-bit key width. */
static int der_i_n256(uint8_t *out, size_t *olen)
{ static const uint8_t n[2] = {0x01, 0x00}; return der_int_enc(n, 2, out, olen); }

/* DER INTEGER for the HKEX-RNL ring dimension n and for the transmitted hint
 * length (n/2 coefficients, matching Python's hint[:n//2]).  Since TODO #383
 * stage 4 n is the key's own, not RNL_N. */
static int der_i_uint(uint64_t v, uint8_t *out, size_t *olen);
static int der_i_rnl_n(int n, uint8_t *out, size_t *olen)
{ return der_i_uint((uint64_t)n, out, olen); }
static int der_i_rnl_hintlen(int n, uint8_t *out, size_t *olen)
{ return der_i_uint((uint64_t)(n / 2), out, olen); }

/* DER INTEGER for an unsigned value, minimal big-endian width (matches Python der_int).
 * Used for the variable ciphertext length in the HSKE-NL-V2-Duplex format. */
static int der_i_uint(uint64_t v, uint8_t *out, size_t *olen)
{
    uint8_t tmp[8]; int n = 0;
    if (v == 0) { tmp[0] = 0; n = 1; }
    else {
        uint8_t b[8]; int i = 0, j;
        while (v) { b[i++] = (uint8_t)(v & 0xFF); v >>= 8; }
        for (j = i - 1; j >= 0; j--) tmp[n++] = b[j];
    }
    return der_int_enc(tmp, (size_t)n, out, olen);
}

/* Parse a big-endian unsigned integer from DER value bytes (small lengths only). */
static uint64_t parse_be_uint(const uint8_t *p, size_t l)
{
    uint64_t v = 0; size_t i;
    for (i = 0; i < l; i++) v = (v << 8) | p[i];
    return v;
}

/* Right-align src (big-endian DER integer, leading zeros stripped) into dst[dst_len].
   Pads with leading zeros if src_len < dst_len. */
static void der_right_align(uint8_t *dst, size_t dst_len,
                             const uint8_t *src, size_t src_len) {
    memset(dst, 0, dst_len);
    if (src_len >= dst_len)
        memcpy(dst, src + src_len - dst_len, dst_len);
    else
        memcpy(dst + dst_len - src_len, src, src_len);
}

/* Decode item[5] of an HPKE-Stern-KEM private key as the QC-MDPC row weight.
 * It sizes der_right_align()'s writes into QCMDPC_D*2-byte stack buffers, so an
 * unbounded value off the wire is a stack overflow, not merely a large read
 * (TODO #239, same shape as ring_sig_load's k/rounds).  Reject rather than
 * clamp — a key declaring a weight this build cannot hold is malformed. */
static int qcmdpc_decode_d(const uint8_t *v, size_t vl, const char *who)
{
    uint64_t d = parse_be_uint(v, vl);
    if (vl == 0 || vl > 4 || d < 1 || d > (uint64_t)QCMDPC_D) {
        fprintf(stderr, "%s: HPKE-Stern-KEM private key declares row weight "
                        "%llu (expected 1..%d)\n",
                who, (unsigned long long)d, QCMDPC_D);
        exit(1);
    }
    return (int)d;
}

/* Wrap items into SEQUENCE DER, then PEM-wrap and write. */
static void seq_and_write(const uint8_t **it, const size_t *il, int ni,
                          const char *label, const char *out_path)
{
    size_t body = 0; int i;
    for (i = 0; i < ni; i++) body += il[i];
    size_t der_sz = DER_SEQ_LEN(body);
    uint8_t *der = malloc(der_sz);
    if (!der) die("out of memory");
    size_t der_len;
    if (der_seq_enc(it, il, ni, der, &der_len) != 0) die("DER encode error");
    write_pem_file(out_path, label, der, der_len);
    free(der);
}

/* HPKE-RNL-KEM (TODO #455).  Each field is one fixed-width DER INTEGER: the
 * private key (d, z), the public key (seed_a, b packed 10 bits a coefficient),
 * the ciphertext (u, v, E).  PEM_DER_FIELD_CAPS holds every field to exactly
 * its width before these run, so der_right_align only copies. */
static void rkem_write_priv(const uint8_t sk[RNL_KEM_SKBYTES], const char *out_path)
{
    uint8_t i0[DER_INT_LEN(32)], i1[DER_INT_LEN(32)];
    size_t l0, l1;
    der_int_enc(sk, 32, i0, &l0);
    der_int_enc(sk + 32, 32, i1, &l1);
    const uint8_t *it[2] = {i0, i1}; size_t il[2] = {l0, l1};
    seq_and_write(it, il, 2, PEM_HPKE_RNL_KEM_PRIV, out_path);
    explicit_bzero(i0, sizeof i0); explicit_bzero(i1, sizeof i1);
}

static void rkem_write_pub(const uint8_t pk[RNL_KEM_PKBYTES], const char *out_path)
{
    uint8_t i0[DER_INT_LEN(RNL_KEM_SEEDBYTES)], i1[DER_INT_LEN(RNL_KEM_UBYTES)];
    size_t l0, l1;
    der_int_enc(pk, RNL_KEM_SEEDBYTES, i0, &l0);
    der_int_enc(pk + RNL_KEM_SEEDBYTES, RNL_KEM_UBYTES, i1, &l1);
    const uint8_t *it[2] = {i0, i1}; size_t il[2] = {l0, l1};
    seq_and_write(it, il, 2, PEM_HPKE_RNL_KEM_PUB, out_path);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Passphrase-encrypted private-key envelope (TODO #166, ported by TODO #268)
 *
 * The whole cleartext PEM -- label, base64 and all -- is encrypted as opaque
 * bytes, so this composes with every subcommand: decrypt, then feed the exact
 * original file to anything.  That is why the envelope has no algorithm field
 * and needs none.
 *
 *   salt      16 random bytes
 *   key       PBKDF2-HFSCX-256(HFSCX-256(passphrase), salt, iterations)
 *   nonce     32 random bytes
 *   ct, tag   HSKE-NL-AEAD(key, nonce, ad = "", pt = the PEM text)
 *   DER       SEQUENCE(salt[16], iterations, nonce[32], ct[pt_len],
 *                      tag[32], pt_len)
 *
 * PBKDF2 (RFC 8018) with the suite's own HMAC-HFSCX-256 as the PRF: a standard,
 * analysed shape rather than a bespoke construction, and dependency-free.  Only
 * dklen == 32 (the PRF's native width, so a single block) is ever needed.
 * ───────────────────────────────────────────────────────────────────────────── */

/* Defined below with the other raw-PEM readers; declared here because the
 * envelope is the first consumer in file order. */
static uint8_t *zkp_raw_pem_read(const char *path, const char *expect_label,
                                 size_t *olen);
static void zkp_pem_peek_label(const char *path, char *label_out);

#define PBKDF2_SALT_BYTES 16
/* Default PBKDF2-HFSCX-256 count for genpkey --passphrase (TODO #464): about
 * 1 s here on the reference aarch64 SBC, as in Go and Java.  It was 1000, the
 * pure-Python demo value, which let an offline guesser running this code try
 * ~23 passphrases per second per core.  SP 800-132 wants >= 200,000;
 * --kdf-iterations opts into that.  The count travels in the PEM, so a reader
 * honours whatever the writer chose regardless of its own default -- the
 * contract Stern-F's round count has had since TODO #236 -- and Python, whose
 * own default stays 1000 with a warning, reads these keys (in ~30 s there). */
#define PBKDF2_ITER_DEFAULT 20000
/* The most any writer may choose, and the most any reader honours. */
#define PBKDF2_ITER_MAX   100000000ULL

static void pbkdf2_hfscx256(const uint8_t *password, size_t pw_len,
                            const uint8_t salt[PBKDF2_SALT_BYTES],
                            uint32_t iterations, uint8_t out[32])
{
    uint8_t key[32], block[PBKDF2_SALT_BYTES + 4], u[32], t[32];
    uint32_t i;
    int j;
    /* HMAC-HFSCX-256 takes an exactly-32-byte key, so an arbitrary-length
     * password is hashed down first -- standard HMAC over-length-key handling,
     * and identical in all four languages. */
    hfscx_256(password, pw_len, NULL, key);
    memcpy(block, salt, PBKDF2_SALT_BYTES);
    block[PBKDF2_SALT_BYTES + 0] = 0; block[PBKDF2_SALT_BYTES + 1] = 0;
    block[PBKDF2_SALT_BYTES + 2] = 0; block[PBKDF2_SALT_BYTES + 3] = 1;
    hmac_hfscx_256(key, block, sizeof(block), u);
    memcpy(t, u, 32);
    for (i = 1; i < iterations; i++) {
        hmac_hfscx_256(key, u, 32, u);
        for (j = 0; j < 32; j++) t[j] ^= u[j];
    }
    memcpy(out, t, 32);
}

/* Encrypt cleartext PEM text under a passphrase and write the envelope. */
static void encrypt_pem_text_to_file(const char *pem_text, const char *passphrase,
                                     uint32_t iterations, const char *out_path)
{
    size_t pt_len = strlen(pem_text);
    uint8_t salt[PBKDF2_SALT_BYTES], keyb[32], tag[32];
    BitArray key = BA_INIT, nonce = BA_INIT;
    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");
    if (fread(salt, 1, PBKDF2_SALT_BYTES, urnd) != (size_t)PBKDF2_SALT_BYTES)
        die("cannot read /dev/urandom");
    ba_rand(&nonce, urnd);
    fclose(urnd);

    pbkdf2_hfscx256((const uint8_t *)passphrase, strlen(passphrase),
                    salt, iterations, keyb);
    memcpy(key.b, keyb, KEYBYTES);

    uint8_t *ct = malloc(pt_len ? pt_len : 1);
    if (!ct) die("out of memory");
    hske_nl_aead_encrypt(&key, &nonce, NULL, 0,
                         (const uint8_t *)pem_text, pt_len, ct, tag);

    uint8_t iter_be[4], len_be[8];
    iter_be[0] = (uint8_t)(iterations >> 24); iter_be[1] = (uint8_t)(iterations >> 16);
    iter_be[2] = (uint8_t)(iterations >> 8);  iter_be[3] = (uint8_t)iterations;
    { int k; for (k = 0; k < 8; k++) len_be[k] = (uint8_t)(((uint64_t)pt_len) >> (8 * (7 - k))); }

    /* iterations and pt_len are MINIMAL DER integers, as Python's der_int(x)
     * with no width emits them -- see TODO #271 for why a fixed width here is
     * a byte-level divergence rather than a harmless choice. */
    size_t io = 0; while (io < 3 && iter_be[io] == 0) io++;
    size_t lo = 0; while (lo < 7 && len_be[lo] == 0) lo++;

    const uint8_t *it[6];
    size_t il[6];
    uint8_t enc[6][512];
    size_t n;
    const uint8_t *raw[6];  size_t rawlen[6];
    raw[0] = salt;            rawlen[0] = PBKDF2_SALT_BYTES;
    raw[1] = iter_be + io;    rawlen[1] = 4 - io;
    raw[2] = nonce.b;         rawlen[2] = KEYBYTES;
    raw[3] = ct;              rawlen[3] = pt_len ? pt_len : 1;
    raw[4] = tag;             rawlen[4] = 32;
    raw[5] = len_be + lo;     rawlen[5] = 8 - lo;

    /* The ciphertext item is the only unbounded one, so it is encoded into a
     * heap buffer while the five small ones use the stack. */
    uint8_t *ct_item = malloc(DER_SEQ_LEN(rawlen[3]) + 16);
    if (!ct_item) die("out of memory");
    int i;
    for (i = 0; i < 6; i++) {
        uint8_t *dst = (i == 3) ? ct_item : enc[i];
        if (der_int_enc(raw[i], rawlen[i], dst, &n) != 0) die("DER encode error");
        it[i] = dst; il[i] = n;
    }
    seq_and_write(it, il, 6, PEM_ENC_PRIV, out_path);
    free(ct_item);
    free(ct);
}

/* Read an envelope and return the recovered cleartext PEM text (heap, NUL-
 * terminated).  Exits with a one-line diagnostic on a wrong passphrase or a
 * tampered envelope -- never returns unverified bytes. */
static void check_der_items(const char *label, int n_items);   /* TODO #367 */
static void check_der_caps(const char *label, int n, const uint8_t *const *vals,
                           const size_t *vlens, const size_t *ew,
                           const unsigned char *lz);             /* TODO #372, #373 */

/* A PEM that will not unwrap, named in the text all four CLIs share: the
 * framing (TODO #400) or the base64 body (TODO #398). */
__attribute__((noreturn))
static void die_pem_parse(const char *prefix, const char *path, int rc)
{
    const char *why = pem_strerror(rc);
    if (why) dievf("%scannot parse PEM from: %s: %s", prefix, path, why);
    dievf("%scannot parse PEM from: %s", prefix, path);
}

static char *decrypt_pem_file(const char *in_path, const char *passphrase)
{
    /* TODO #397: every refusal this function owns reads `pkey --decrypt: ...`,
     * in the same words as the other three CLIs.  It reads the file itself
     * rather than through zkp_raw_pem_read, whose texts other readers share. */
    size_t raw_len, blen = 0;
    uint8_t *raw = read_binary_file(in_path, &raw_len);
    char enc_label[80] = {0};
    uint8_t *body = (uint8_t *)malloc(raw_len ? raw_len : 1);
    if (!body) die("out of memory");
    int prc = pem_unwrap((char *)raw, raw_len, enc_label, body, raw_len ? raw_len : 1, &blen);
    if (prc != 0 || blen == 0)
        die_pem_parse("pkey --decrypt: ", in_path, prc);
    free(raw);
    if (strcmp(enc_label, PEM_ENC_PRIV) != 0) {
        fprintf(stderr, "pkey --decrypt: expected PEM label '%s', got '%s'\n",
                PEM_ENC_PRIV, enc_label);
        exit(1);
    }
    /* Room for more than six, so a seventh item is SEEN and refused rather
     * than silently dropped by der_parse_seq's max_items cap (TODO #367). */
    const uint8_t *vals[16];
    size_t vlens[16], ew[16];
    unsigned char lz[16];
    int n_out = 0;
    der_check_or_die(PEM_ENC_PRIV, body, blen);          /* TODO #405 */
    der_scan_or_die(PEM_ENC_PRIV, body, blen, ew, lz);   /* TODO #373 */
    int drc = der_parse_seq(body, blen, vals, vlens, 16, &n_out);
    if (drc == DER_ERR_ITEMS) {                      /* TODO #404: the true count */
        check_der_items(PEM_ENC_PRIV, n_out);
        die("pkey --decrypt: malformed ENCRYPTED PRIVATE KEY envelope");
    }
    if (drc != 0)
        die("pkey --decrypt: malformed ENCRYPTED PRIVATE KEY envelope");
    check_der_items(PEM_ENC_PRIV, n_out);
    check_der_caps(PEM_ENC_PRIV, n_out, vals, vlens, ew, lz);
    /* The salt, nonce, ciphertext and tag are FIXED-WIDTH byte strings carried
     * as DER INTEGERs, and a DER INTEGER has no leading zero to carry: a field
     * whose first byte is 0x00 encodes one significant byte SHORT, and
     * der_parse_seq's single sign-byte strip cannot put it back.  So a length
     * here is an upper bound to check and then LEFT-PAD from, never an equality
     * to assert.  Asserting it rejected roughly one envelope in 64 -- P(any of
     * four random fields starts with 0x00) -- which Python and Java both read
     * back correctly, because both restore the width from an integer
     * (`int.to_bytes(N)` / `BigInteger` left-padding).  TODO #280. */
    if (vlens[0] > PBKDF2_SALT_BYTES || vlens[2] > KEYBYTES || vlens[4] > 32)
        die("pkey --decrypt: malformed ENCRYPTED PRIVATE KEY envelope (field width)");
    uint8_t salt_b[PBKDF2_SALT_BYTES], nonce_b[KEYBYTES], tag_b[32];
    memset(salt_b, 0, sizeof salt_b);
    memset(nonce_b, 0, sizeof nonce_b);
    memset(tag_b, 0, sizeof tag_b);
    memcpy(salt_b + (PBKDF2_SALT_BYTES - vlens[0]), vals[0], vlens[0]);
    memcpy(nonce_b + (KEYBYTES - vlens[2]), vals[2], vlens[2]);
    memcpy(tag_b + (32 - vlens[4]), vals[4], vlens[4]);

    uint64_t iterations = 0, pt_len = 0;
    size_t i;
    if (vlens[1] == 0 || vlens[1] > 4 || vlens[5] > 8)
        die("pkey --decrypt: malformed ENCRYPTED PRIVATE KEY envelope (header width)");
    for (i = 0; i < vlens[1]; i++) iterations = (iterations << 8) | vals[1][i];
    for (i = 0; i < vlens[5]; i++) pt_len = (pt_len << 8) | vals[5][i];
    if (iterations < 1 || iterations > PBKDF2_ITER_MAX)
        dievf("pkey --decrypt: iteration count out of range (%llu)",
              (unsigned long long)iterations);
    /* pt_len sizes the allocation below and must agree with the ciphertext
     * actually present -- the field class TODO #239/#240/#275 exist over.
     * The comparison runs the other way from the pre-TODO-#280 form: the
     * ciphertext is pt_len bytes LEFT-PADDED from vlens[3] significant ones, so
     * a shorter field is a leading zero byte and a LONGER one is malformed.
     *
     * That reversal also removes the bound the old form gave for free: with
     * `pt_len > vlens[3]` rejected, pt_len could never exceed the ciphertext
     * actually present.  It can now, so it is bounded explicitly against the
     * envelope body -- the ciphertext cannot be longer than the file carrying
     * it -- or a hostile PEM naming 2^62 bytes sizes the allocation below.
     * TODO #239/#240 exist over exactly this. */
    if (pt_len == 0 || vlens[3] > pt_len || pt_len > blen)
        die("pkey --decrypt: declared plaintext length does not match ciphertext");

    uint8_t keyb[32];
    BitArray key = BA_INIT, nonce = BA_INIT;
    pbkdf2_hfscx256((const uint8_t *)passphrase, strlen(passphrase),
                    salt_b, (uint32_t)iterations, keyb);
    memcpy(key.b, keyb, KEYBYTES);
    memcpy(nonce.b, nonce_b, KEYBYTES);

    /* pt_len >= 1 and >= vlens[3] by the check above, so the offset is in
       range and the zero-fill is the leading zero the encoding could not carry. */
    uint8_t *ct_b = calloc((size_t)pt_len, 1);
    if (!ct_b) die("out of memory");
    memcpy(ct_b + ((size_t)pt_len - vlens[3]), vals[3], vlens[3]);

    char *pt = malloc((size_t)pt_len + 1);
    if (!pt) die("out of memory");
    /* Returns 1 on SUCCESS, 0 on tag mismatch -- the opposite of the
     * 0-means-ok convention most of this file uses. */
    if (!hske_nl_aead_decrypt(&key, &nonce, NULL, 0,
                              ct_b, (size_t)pt_len,
                              tag_b, (uint8_t *)pt))
        die("pkey --decrypt: wrong passphrase or corrupted/tampered file");
    free(ct_b);
    pt[pt_len] = '\0';
    free(body);
    return pt;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * PEM read helpers
 * ───────────────────────────────────────────────────────────────────────────── */

/* HKEX-RNL PEMs carry their ring dimension explicitly.  Until TODO #383 stage 4
 * this build ran RNL_N alone and refused every other n (TODO #227: before that a
 * PEM from another ring was misread with exit 0).  It now runs every power of
 * two from 8 to RNL_N, as Python, Go and Java do: check_der_width screens the
 * field at load, rnl_key_n reads it, rnl_same_ring holds a peer artifact to
 * our key's n. */
static int rnl_key_n(const void *pk, int idx, const char *what);

/* Read PEM from path or stdin; allocate DER buffer; parse DER SEQUENCE. */
typedef struct {
    char     label[80];
    uint8_t *der;    /* heap-allocated */
    size_t   der_len;
    const uint8_t *vals[16];
    size_t   vlens[16];
    size_t   ew[16];      /* TODO #373: encoded width of each item */
    unsigned char lz[16]; /* TODO #373: item carries an unneeded 0x00 */
    int      n_items;
} PemKey;

static int rnl_n_ok(long n) { return n >= 8 && n <= RNL_N && (n & (n - 1)) == 0; }

static int rnl_key_n(const void *pkv, int idx, const char *what)
{
    const PemKey *k = (const PemKey *)pkv;
    uint64_t got = 0;
    size_t i;
    if (k->n_items <= idx)
        dief("%s: malformed HKEX-RNL PEM (no ring-dimension field)", what);
    if (k->vlens[idx] > 4)
        dievf("%s: ring dimension n is wider than 32 bits (this CLI runs n = 8..%d, "
             "a power of two)", what, RNL_N);
    for (i = 0; i < k->vlens[idx]; i++)
        got = (got << 8) | k->vals[idx][i];
    if (!rnl_n_ok((long)got))
        dievf("%s: ring dimension n is %llu (this CLI runs n = 8..%d, a power of two)",
             what, (unsigned long long)got, RNL_N);
    return (int)got;
}

/* A peer artifact over another ring is not one this key can complete with:
 * refused with Python's text (TODO #383 stage 4).  `kind` is "theirs" for a
 * public key and "response" for a response. */
static void rnl_same_ring(int ours, int theirs, const char *kind)
{
    if (ours != theirs)
        dievf("Ring size mismatch: ours n=%d, %s n=%d", ours, kind, theirs);
}

/* A Stern/ring signature carries its own key width in item[idx].  This build
 * has exactly one (KEYBITS), and the readers below size every blob from it
 * rather than from the field — so an unread field is a field the Python, Go and
 * Java readers now bound and this one does not (TODO #240).  A signature
 * declaring a different width is not one this build can check: fail loudly
 * instead of verifying it against the wrong geometry.  Same reasoning as
 * TODO #227's ring-dimension check above. */
static void stern_require_n(const void *pkv, int idx, const char *what)
{
    const PemKey *k = (const PemKey *)pkv;
    uint64_t got = 0;
    size_t i;
    if (k->n_items <= idx)
        dief("%s: malformed Stern PEM (no key-width field)", what);
    for (i = 0; i < k->vlens[idx] && i < 8; i++)
        got = (got << 8) | k->vals[idx][i];
    if (got != (uint64_t)KEYBITS) {
        fprintf(stderr, "%s: key width mismatch — PEM declares n=%llu but this "
                        "build is compiled for KEYBITS=%d\n",
                what, (unsigned long long)got, KEYBITS);
        exit(1);
    }
}

/* TODO #367: a DER SEQUENCE's item count, against the generated table, before
 * any reader indexes it.  Same text in all four CLIs. */
static void check_der_items(const char *label, int n_items)
{
    for (int i = 0; i < HKX_DER_ITEMS_N; i++) {
        const HkxDerItems *r = &HKX_DER_ITEMS[i];
        if (strcmp(r->label, label) != 0) continue;
        if (n_items < r->min || n_items > r->max) {
            if (r->min == r->max)
                fprintf(stderr, "malformed PEM '%s': %d DER items, expected %d\n",
                        label, n_items, r->min);
            else
                fprintf(stderr, "malformed PEM '%s': %d DER items, expected %d..%d\n",
                        label, n_items, r->min, r->max);
            exit(1);
        }
        return;
    }
}

/* TODO #372: no field wider than its writer pads it to (the generated
 * PEM_DER_FIELD_CAPS table, hkx_der_field_caps); same text in all four CLIs. */
static void check_der_caps(const char *label, int n, const uint8_t *const *vals,
                           const size_t *vlens, const size_t *ew,
                           const unsigned char *lz)
{
    /* TODO #372 widths, #373 encodings and value rules: one generated check. */
    char msg[256];
    if (!hkx_der_field_check(label, n, vals, vlens, ew, lz, msg, sizeof msg)) return;
    fprintf(stderr, "%s\n", msg);
    exit(1);
}

/* TODO #371: the width a key or exchange artifact DECLARES must be the width
 * this build runs.  This CLI is compiled for one width per family (KEYBITS,
 * RNL_N, QCMDPC_R) and sized every operation from it, so a 128-bit key from
 * the Go or Python CLI -- which do run 32/64/128 -- used to be read as 256 bits
 * and exit 0 with a wrong answer: a different shared key, a ciphertext nobody
 * could decrypt, a valid signature refused.  item < 0 counts from the end.
 * CIPHERTEXT and SIGNATURE are shared labels whose width sits in different
 * places per algorithm; their sites check it themselves. */
typedef struct { const char *label; int item; long want; const char *what; } HkxWidthRow;
/* TODO #383: want = HKX_W_GF is "any width with a GF(2^n) polynomial" (32, 64,
 * 128, 256 -- BITARRAY.md 4.6), the widths the GF(2^n) family runs at. */
#define HKX_W_GF (-1L)
/* want = HKX_W_RNL: an HKEX-RNL ring dimension, a power of two 8..RNL_N. */
#define HKX_W_RNL (-2L)
/* want = HKX_W_STERN: a Stern-F code length, a GF width or STERN_LONG_N. */
#define HKX_W_STERN (-3L)
static const HkxWidthRow HKX_WIDTH[] = {
    { PEM_HKEX_GF_PRIV, -1, HKX_W_GF, "n" },   { PEM_HKEX_GF_PUB, -1, HKX_W_GF, "n" },
    { PEM_HPKS_PRIV, -1, HKX_W_GF, "n" },      { PEM_HPKS_PUB, -1, HKX_W_GF, "n" },
    { PEM_HPKS_NL_PRIV, -1, HKX_W_GF, "n" },   { PEM_HPKS_NL_PUB, -1, HKX_W_GF, "n" },
    { PEM_HPKE_PRIV, -1, HKX_W_GF, "n" },      { PEM_HPKE_PUB, -1, HKX_W_GF, "n" },
    { PEM_HPKE_NL_PRIV, -1, HKX_W_GF, "n" },   { PEM_HPKE_NL_PUB, -1, HKX_W_GF, "n" },
    { PEM_HPKE_NL3_PRIV, -1, HKX_W_GF, "n" },  { PEM_HPKE_NL3_PUB, -1, HKX_W_GF, "n" },
    /* TODO #383 stage 2: Stern-F runs at the same four widths, and (TODO #382)
     * at the long form's N = 2304 */
    { PEM_HPKS_STERN_PRIV, -1, HKX_W_STERN, "n" }, { PEM_HPKS_STERN_PUB, -1, HKX_W_STERN, "n" },
    { PEM_HPKE_STERN_PRIV, -1, HKX_W_STERN, "n" }, { PEM_HPKE_STERN_PUB, -1, HKX_W_STERN, "n" },
    /* TODO #385: the OPRF runs at the same four widths */
    { PEM_OPRF_PRIV, -1, HKX_W_GF, "n" },     { PEM_OPRF_STATE, -1, HKX_W_GF, "n" },
    { PEM_OPRF_EVAL, -1, HKX_W_GF, "n" },
    { PEM_HPKST_COMMIT, -1, KEYBITS, "n" },   { PEM_HPKST_NONCE, -1, KEYBITS, "n" },
    { PEM_HPKST_PARTIAL, -1, KEYBITS, "n" },  { PEM_HPKST_AGGREGATE, -1, KEYBITS, "n" },
    { PEM_HPKST_SIG, -1, KEYBITS, "n" },
    { PEM_HPKE_STERN_KEM_PUB, 1, QCMDPC_R, "r" },
    { PEM_HPKE_STERN_KEM_PRIV, 4, QCMDPC_R, "r" },
    { PEM_HPKE_STERN_KEM_CT, 3, QCMDPC_R, "r" },
    /* TODO #383 stage 4: HKEX-RNL runs every power-of-two ring up to RNL_N */
    { PEM_HKEX_RNL_PRIV, 2, HKX_W_RNL, "n" },  { PEM_HKEX_RNL_PUB, 2, HKX_W_RNL, "n" },
    { PEM_RNL_RESPONSE, 3, HKX_W_RNL, "n" },
    { PEM_HYBRID_RESPONSE, 3, HKX_W_RNL, "n" }, { PEM_HYBRID_RESPONSE, 8, QCMDPC_R, "r" },
};

/* A DER INTEGER's value bytes as a width, or -1 if it is too wide to be one. */
static long der_small(const uint8_t *v, size_t len)
{
    long x = 0;
    while (len > 0 && *v == 0) { v++; len--; }
    if (len > 4) return -1;
    while (len--) x = (x << 8) | *v++;
    return x;
}

static void width_refuse(const char *label, const char *what, long got, long want)
{
    if (got < 0)
        fprintf(stderr, "PEM '%s': %s is wider than 32 bits (this CLI runs %s = %ld)\n",
                label, what, what, want);
    else
        fprintf(stderr, "PEM '%s': %s is %ld (this CLI runs %s = %ld)\n",
                label, what, got, what, want);
    exit(1);
}

/* A GF(2^n) width this build runs: one with a listed polynomial (TODO #383). */
static int gf_width_ok(long n)
{
    BitArray p = BA_INIT;
    return n >= 16 && n <= BA_MAX_BITS && ba_gf_poly(&p, (int)n) == BA_OK;
}

static void gf_width_refuse(const char *label, long got)
{
    if (got < 0)
        fprintf(stderr, "PEM '%s': n is wider than 32 bits (this CLI runs n = 32, 64, "
                        "128 or 256)\n", label);
    else
        fprintf(stderr, "PEM '%s': n is %ld (this CLI runs n = 32, 64, 128 or 256)\n",
                label, got);
    exit(1);
}

/* A Stern-F code length: a GF width (the short form) or the long form's N. */
static int stern_width_ok(long n) { return gf_width_ok(n) || n == STERN_LONG_N; }

static void check_der_width(const PemKey *k)
{
    for (size_t i = 0; i < sizeof HKX_WIDTH / sizeof HKX_WIDTH[0]; i++) {
        const HkxWidthRow *r = &HKX_WIDTH[i];
        if (strcmp(r->label, k->label) != 0) continue;
        int idx = r->item < 0 ? k->n_items + r->item : r->item;
        if (idx < 0 || idx >= k->n_items) continue;   /* arity is check_der_items' job */
        long got = der_small(k->vals[idx], k->vlens[idx]);
        if (r->want == HKX_W_GF) {
            if (!gf_width_ok(got)) gf_width_refuse(k->label, got);
        } else if (r->want == HKX_W_STERN) {
            if (!stern_width_ok(got)) gf_width_refuse(k->label, got);
        } else if (r->want == HKX_W_RNL) {
            if (got < 0)
                dievf("PEM '%s': ring dimension n is wider than 32 bits (this CLI runs "
                     "n = 8..%d, a power of two)", k->label, RNL_N);
            if (!rnl_n_ok(got))
                dievf("PEM '%s': ring dimension n is %ld (this CLI runs n = 8..%d, "
                     "a power of two)", k->label, got, RNL_N);
        } else if (got != r->want) width_refuse(k->label, r->what, got, r->want);
    }
}

/* The same check for a site that knows where its width sits (CIPHERTEXT,
 * SIGNATURE, and the KEM ciphertext's r). */
static void check_item_width(const PemKey *k, int idx, long want, const char *what)
{
    if (idx < 0 || idx >= k->n_items) return;
    long got = der_small(k->vals[idx], k->vlens[idx]);
    if (got != want) width_refuse(k->label, what, got, want);
}

/* A GF(2^n)-family key's width n: its last DER item, already screened by
 * check_der_width at load (TODO #383). */
static int gf_key_width(const PemKey *k)
{
    long n = k->n_items > 0 ? der_small(k->vals[k->n_items - 1], k->vlens[k->n_items - 1]) : -1;
    if (!gf_width_ok(n)) gf_width_refuse(k->label, n);
    return (int)n;
}

/* A Stern-F key's N: gf_key_width's widths, or the long form's (TODO #382). */
static int stern_key_width(const PemKey *k)
{
    long n = k->n_items > 0 ? der_small(k->vals[k->n_items - 1], k->vlens[k->n_items - 1]) : -1;
    if (!stern_width_ok(n)) gf_width_refuse(k->label, n);
    return (int)n;
}

/* TODO #488: Stern-F's stderr warning, built from the key's own N and the
 * HKX_PARAM_SETS table; the same words in all four CLIs. */
static void stern_demo_warning(int n)
{
    const char *sec = "not estimated";
    int n128 = 0;
    for (int i = 0; i < HKX_PARAM_SETS_N; i++) {
        const HkxParamSet *r = &HKX_PARAM_SETS[i];
        if (strcmp(r->algo, "hpks-stern") != 0) continue;
        if (r->level && strcmp(r->level, "128") == 0) n128 = r->bits;
        if (r->bits == n) sec = r->security;
    }
    if (n >= n128)
        fprintf(stderr, "WARNING: Stern-F at N=%d is the 128-bit parameter set, but the "
                        "implementation is demo-only (its secret-dependent steps are not all "
                        "constant-time). Do not use for production.\n", n);
    else
        fprintf(stderr, "WARNING: Stern-F at N=%d is a demonstration parameter set "
                        "(estimated security: %s); the 128-bit set is N=%d "
                        "(genpkey --level 128). Do not use for production.\n", n, sec, n128);
}

/* A long-form field at exactly N/8 bytes (the loader's field caps hold it). */
static void stern_l_field(uint8_t *dst, const PemKey *k, int idx, int n)
{
    der_right_align(dst, (size_t)n / 8, k->vals[idx], k->vlens[idx]);
}

/* (e or syndrome, seed, n) under `label`. */
static void stern_l_write_key(const uint8_t *first, const uint8_t *seed, int n,
                              const char *label, const char *out_path)
{
    uint8_t i1[DER_INT_LEN(STERN_L_MAXB)], i2[DER_INT_LEN(STERN_L_MAXB)], in[8];
    size_t l1, l2, ln;
    der_int_enc(first, (size_t)n / 8, i1, &l1);
    der_int_enc(seed,  (size_t)n / 8, i2, &l2);
    der_i_uint((uint64_t)n, in, &ln);
    const uint8_t *it[3] = {i1, i2, in};
    size_t il[3] = {l1, l2, ln};
    seq_and_write(it, il, 3, label, out_path);
}

/* A GF(2^n) artifact's width field at a known index must be a GF width, and
 * the width of the key it is used with (TODO #383).  The refusal reads as
 * Python's, Go's and Java's: "<cmd>: <what> n is X, <key> n is Y". */
static void check_item_gf_width(const PemKey *k, int idx, int want,
                                const char *what, const char *key)
{
    if (idx < 0 || idx >= k->n_items) return;
    long got = der_small(k->vals[idx], k->vlens[idx]);
    if (!gf_width_ok(got)) gf_width_refuse(k->label, got);
    if (got != want) {
        fprintf(stderr, "%s n is %ld, %s n is %d\n", what, got, key, want);
        exit(1);
    }
}

/* DER INTEGER of a BitArray at its own width (nbits/8 octets, plus a sign
 * octet when the top bit is set) -- Python's der_int(v, nbits // 8). */
static int der_ba(const BitArray *ba, uint8_t *out, size_t *olen)
{ return der_int_enc(ba->b, (size_t)(ba->nbits / 8), out, olen); }

/* The message block at width n: the first n/8 octets, zero-padded on the
 * right -- Python's in_bytes[:n // 8].ljust(n // 8, b'\x00'). */
static void make_msg_ba_n(BitArray *msg, const uint8_t *data, size_t len, int nbits)
{
    size_t nb = (size_t)nbits / 8, cp = len < nb ? len : nb;
    ba_zero_w(msg, nbits);
    memcpy(msg->b, data, cp);
}

/* Parse already-read PEM bytes (raw is freed here).  pem_key_load is the
 * usual entry; the threshold nonce reader (TODO #461) parses the bytes it has
 * judged instead of reopening the name. */
static void pem_key_load_raw(PemKey *k, uint8_t *raw, size_t raw_len, const char *path)
{
    size_t der_cap = raw_len ? raw_len : 1;  /* base64 expands ≤ raw, so DER ≤ raw_len */
    k->der = malloc(der_cap);
    if (!k->der) die("out of memory");
    int prc = pem_unwrap((char *)raw, raw_len, k->label, k->der, der_cap, &k->der_len);
    if (prc != 0)
        die_pem_parse("", path, prc);
    free(raw);
    /* FAIL CLOSED (TODO #268).  An encrypted envelope IS a DER SEQUENCE, so
     * without this it parses cleanly and its salt/iterations/nonce are read as
     * though they were key material -- a wrong answer with exit 0, which is
     * exactly the failure mode #274 found for the flag itself. */
    if (strcmp(k->label, PEM_ENC_PRIV) == 0)
        die_encrypted_key(path);
    der_check_or_die(k->label, k->der, k->der_len);   /* TODO #405 */
    der_scan_or_die(k->label, k->der, k->der_len, k->ew, k->lz);   /* TODO #373 */
    int prc2 = der_parse_seq(k->der, k->der_len, k->vals, k->vlens, 16, &k->n_items);
    if (prc2 == DER_ERR_ITEMS) {                     /* TODO #404: the true count */
        check_der_items(k->label, k->n_items);       /* every listed label exits */
        dievf("malformed PEM '%s': %d DER items, more than this CLI reads", k->label, k->n_items);
    }
    if (prc2 != 0)
        dief("cannot parse DER from: %s", path);
    check_der_items(k->label, k->n_items);
    check_der_width(k);
    check_der_caps(k->label, k->n_items, k->vals, k->vlens, k->ew, k->lz);
}
static void pem_key_load(PemKey *k, const char *path)
{
    size_t raw_len;
    uint8_t *raw = read_binary_file(path, &raw_len);
    pem_key_load_raw(k, raw, raw_len, path);
}
static void pem_key_free(PemKey *k) { free(k->der); k->der = NULL; }

/* Read raw-binary PEM (no DER parse). Returns heap buffer; *olen = byte count. */
static uint8_t *zkp_raw_pem_read(const char *path, const char *expect_label, size_t *olen)
{
    /* The label mismatch below would already refuse an envelope, but it would
     * say "expected X, got Y", which sends the reader looking for the wrong
     * problem.  Naming it is the whole point of failing closed (TODO #268). */
    if (expect_label && strcmp(expect_label, PEM_ENC_PRIV) != 0) {
        char peek_lbl[80] = {0};
        zkp_pem_peek_label(path, peek_lbl);
        if (strcmp(peek_lbl, PEM_ENC_PRIV) == 0)
            die_encrypted_key(path);
    }
    size_t raw_len;
    uint8_t *raw = read_binary_file(path, &raw_len);
    char label[80] = {0};
    size_t cap = raw_len;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) die("out of memory");
    /* pem_read_file opens the file itself; raw is only for sizing */
    free(raw);
    size_t written;
    int prc = pem_read_file(path, label, buf, cap, &written);
    if (prc != 0)
        die_pem_parse("", path, prc);
    cap = written;
    if (expect_label && strcmp(label, expect_label) != 0) {
        free(buf);
        fprintf(stderr, "expected PEM label '%s', got '%s'\n", expect_label, label);
        exit(1);
    }
    /* TODO #372: a fixed-layout body is exactly as long as its header says.
     * A SHORT body is left to each reader's own truncation check; the
     * variable-length proofs are checked where they are unpacked. */
    if (cap >= 4) {
        uint32_t hn = ((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|
                      ((uint32_t)buf[2]<<8)|buf[3];
        size_t want = 0;
        if (hn > 0 && hn <= ZKP_NL_MAX_N && strcmp(label, PEM_ZKP_NL_PRIV) == 0)
            want = 4 + 3 * (size_t)((hn + 7) / 8);
        else if (hn > 0 && hn <= ZKP_NL_MAX_N && strcmp(label, PEM_ZKP_NL_PUB) == 0)
            want = 4 + 2 * (size_t)((hn + 7) / 8);
        else if (hn <= RNL_N && strcmp(label, PEM_ZKP_RNL_PROOF) == 0)
            want = 4 + (size_t)hn * 12;
        else if (hcred_n_ok((int)hn) && strcmp(label, PEM_HCRED_PRIV) == 0)
            want = 4 + (size_t)hn * 8 + hn / 8 + (hn / 2 + 7) / 8;
        else if (hcred_n_ok((int)hn) && strcmp(label, PEM_HCRED_PUB) == 0)
            want = 4 + (size_t)hn * 5 + hn / 8 + (hn / 2 + 7) / 8;
        if (want && cap > want) die_raw_trailing(label, cap - want);
        /* TODO #408: then each field holds a value its writer could write. */
        if (want && cap == want) {
            int nb = (int)(hn + 7) / 8;
            if (strcmp(label, PEM_ZKP_NL_PRIV) == 0) {
                raw_bits_or_die(label, -1, "A", buf + 4, (int)hn);
                raw_bits_or_die(label, -1, "B", buf + 4 + nb, (int)hn);
                raw_bits_or_die(label, -1, "y", buf + 4 + 2 * nb, (int)hn);
            } else if (strcmp(label, PEM_ZKP_NL_PUB) == 0) {
                raw_bits_or_die(label, -1, "B", buf + 4, (int)hn);
                raw_bits_or_die(label, -1, "y", buf + 4 + nb, (int)hn);
            } else if (strcmp(label, PEM_HCRED_PRIV) == 0) {
                size_t off = 4;
                hcred_vals_or_die(label, buf, cap, &off, (int)hn, 3);   /* s */
                hcred_vals_or_die(label, buf, cap, &off, (int)hn, 2);   /* C */
                hcred_vals_or_die(label, buf, cap, &off, (int)hn, 3);   /* m */
            } else if (strcmp(label, PEM_HCRED_PUB) == 0) {
                size_t off = 4;
                hcred_vals_or_die(label, buf, cap, &off, (int)hn, 2);   /* C */
                hcred_vals_or_die(label, buf, cap, &off, (int)hn, 3);   /* m */
            }
        }
    }
    *olen = cap;
    return buf;
}

/* Peek at a PEM label without DER-parsing the body. */
static void zkp_pem_peek_label(const char *path, char label_out[80])
{
    size_t dummy_len;
    uint8_t dummy[4096];
    memset(label_out, 0, 80);
    pem_read_file(path, label_out, dummy, sizeof(dummy), &dummy_len);
}

/* Serialize ZkpNlRound[] to raw bytes (matches Python encode_zkp_nl_proof). */
static uint8_t *zkp_nl_pack_proof(const ZkpNlRound *proof, int rounds, int n, size_t *olen)
{
    size_t vl = proof[0].view_len;
    size_t per = 96 + 1 + 2 + vl + 2 + vl;
    size_t total = 8 + (size_t)rounds * per;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) die("out of memory");
    buf[0]=(uint8_t)(n>>24);      buf[1]=(uint8_t)(n>>16);
    buf[2]=(uint8_t)(n>>8);       buf[3]=(uint8_t)n;
    buf[4]=(uint8_t)(rounds>>24); buf[5]=(uint8_t)(rounds>>16);
    buf[6]=(uint8_t)(rounds>>8);  buf[7]=(uint8_t)rounds;
    uint8_t *p = buf + 8;
    int j;
    for (j = 0; j < rounds; j++) {
        memcpy(p, proof[j].com_0, 32); p += 32;
        memcpy(p, proof[j].com_1, 32); p += 32;
        memcpy(p, proof[j].com_2, 32); p += 32;
        *p++ = proof[j].e;
        *p++ = (uint8_t)(vl >> 8); *p++ = (uint8_t)vl;
        memcpy(p, proof[j].view_p1, vl); p += vl;
        *p++ = (uint8_t)(vl >> 8); *p++ = (uint8_t)vl;
        memcpy(p, proof[j].view_p2, vl); p += vl;
    }
    *olen = total;
    return buf;
}

/* Deserialize ZkpNlRound[] from raw bytes. */
static ZkpNlRound *zkp_nl_unpack_proof(const uint8_t *buf, size_t blen,
                                        int *n_out, int *rounds_out)
{
    if (blen < 8) die("ZKP-NL proof too short");
    int n = (int)(((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|
                  ((uint32_t)buf[2]<<8)|buf[3]);
    int rounds = (int)(((uint32_t)buf[4]<<24)|((uint32_t)buf[5]<<16)|
                       ((uint32_t)buf[6]<<8)|buf[7]);
    if (n <= 0 || n > ZKP_NL_MAX_N)
        die("ZKP-NL proof: n out of range");
    if (rounds <= 0 || rounds > 4096)
        die("ZKP-NL proof: rounds out of range");
    *n_out = n; *rounds_out = rounds;
    ZkpNlRound *proof = (ZkpNlRound *)malloc((size_t)rounds * sizeof(ZkpNlRound));
    if (!proof) die("out of memory");
    const uint8_t *p = buf + 8;
    /* The view size zkp_nl_verify reads for n (herradura.h zkp_nl_prove). */
    const int nb = (n + 7) / 8;
    const size_t view_need = (size_t)(2 * nb) + 32 + (n > 1 ? (size_t)(n - 1) : 0);
    int j;
    for (j = 0; j < rounds; j++) {
        /* 96B commitments + 1B e + 2B len_p1 = 99 must be present before the
         * first length can be read; len_p2's own 2 bytes are checked below,
         * after l1 is known, because l1 may consume the rest of the body. */
        if (p + 99 > buf + blen) die("truncated ZKP-NL proof");
        memcpy(proof[j].com_0, p, 32); p += 32;
        memcpy(proof[j].com_1, p, 32); p += 32;
        memcpy(proof[j].com_2, p, 32); p += 32;
        proof[j].e = *p++;
        size_t l1 = ((size_t)p[0] << 8) | p[1]; p += 2;
        if (l1 != view_need) die_raw_len(PEM_ZKP_NL_PROOF, j, "view_p1", l1, n, view_need);
        if (p + l1 > buf + blen) die("truncated ZKP-NL proof view");
        raw_bits_or_die(PEM_ZKP_NL_PROOF, j, "view_p1 share", p, n);
        raw_bits_or_die(PEM_ZKP_NL_PROOF, j, "view_p1 out", p + nb + 32, n);
        proof[j].view_p1  = (uint8_t *)malloc(l1);
        if (!proof[j].view_p1) die("out of memory");
        memcpy(proof[j].view_p1, p, l1); p += l1;
        proof[j].view_len = l1;
        /* Without this, l1 == the remaining byte count leaves p exactly at the
         * end and the two bytes below are read past it (TODO #275).  The PEM
         * buffer is over-allocated, so this read stale bytes rather than
         * running off the allocation -- latent, not a memory-safety fault. */
        if (p + 2 > buf + blen) die("truncated ZKP-NL proof view");
        size_t l2 = ((size_t)p[0] << 8) | p[1]; p += 2;
        if (l2 != view_need) die_raw_len(PEM_ZKP_NL_PROOF, j, "view_p2", l2, n, view_need);
        if (p + l2 > buf + blen) die("truncated ZKP-NL proof view");
        raw_bits_or_die(PEM_ZKP_NL_PROOF, j, "view_p2 share", p, n);
        raw_bits_or_die(PEM_ZKP_NL_PROOF, j, "view_p2 out", p + nb + 32, n);
        proof[j].view_p2  = (uint8_t *)malloc(l2);
        if (!proof[j].view_p2) die("out of memory");
        memcpy(proof[j].view_p2, p, l2); p += l2;
    }
    if (p < buf + blen) die_raw_trailing(PEM_ZKP_NL_PROOF, (size_t)(buf + blen - p));
    return proof;
}

/* Serialize ZkpNlPpRound[] to raw bytes (ZKB++ wire format).
 * Format: 4B n | 4B rounds | per-round:
 *   32B com_e | 1B e | nb B out_e | 16B seed_p1 | 16B seed_p2
 *   | 1B gates_len | gates_p2 | 1B has_share2 | [nb B share2 if has_share2]
 */
static uint8_t *zkp_nl_pp_pack_proof(const ZkpNlPpRound *proof, int rounds, int n, size_t *olen)
{
    int nb = (n + 7) / 8, j;
    /* Compute exact size */
    size_t total = 8;
    for (j = 0; j < rounds; j++) {
        total += 32 + 1 + (size_t)nb + ZKPP_SEED_BYTES + ZKPP_SEED_BYTES
               + 1 + proof[j].gates_len
               + 1 + (proof[j].has_share2 ? (size_t)nb : 0);
    }
    uint8_t *buf = (uint8_t *)malloc(total);
    uint8_t *p;
    if (!buf) die("out of memory");
    buf[0]=(uint8_t)(n>>24);      buf[1]=(uint8_t)(n>>16);
    buf[2]=(uint8_t)(n>>8);       buf[3]=(uint8_t)n;
    buf[4]=(uint8_t)(rounds>>24); buf[5]=(uint8_t)(rounds>>16);
    buf[6]=(uint8_t)(rounds>>8);  buf[7]=(uint8_t)rounds;
    p = buf + 8;
    for (j = 0; j < rounds; j++) {
        int k;
        memcpy(p, proof[j].com_e, 32); p += 32;
        *p++ = proof[j].e;
        for (k = 0; k < nb; k++) *p++ = proof[j].out_e[k];
        memcpy(p, proof[j].seed_p1, ZKPP_SEED_BYTES); p += ZKPP_SEED_BYTES;
        memcpy(p, proof[j].seed_p2, ZKPP_SEED_BYTES); p += ZKPP_SEED_BYTES;
        *p++ = (uint8_t)proof[j].gates_len;
        memcpy(p, proof[j].gates_p2, proof[j].gates_len); p += proof[j].gates_len;
        *p++ = (uint8_t)proof[j].has_share2;
        if (proof[j].has_share2) {
            for (k = 0; k < nb; k++) *p++ = proof[j].share2[k];
        }
    }
    *olen = total;
    return buf;
}

/* Deserialize ZkpNlPpRound[] from raw bytes. */
static ZkpNlPpRound *zkp_nl_pp_unpack_proof(const uint8_t *buf, size_t blen,
                                              int *n_out, int *rounds_out)
{
    int n, rounds, nb, j;
    size_t gates_need;
    ZkpNlPpRound *proof;
    const uint8_t *p;
    if (blen < 8) die("ZKP-NL-PP proof too short");
    n      = (int)(((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|
                   ((uint32_t)buf[2]<<8)|buf[3]);
    rounds = (int)(((uint32_t)buf[4]<<24)|((uint32_t)buf[5]<<16)|
                   ((uint32_t)buf[6]<<8)|buf[7]);
    if (n <= 0 || n > ZKP_NL_MAX_N)
        die("ZKP-NL-PP proof: n out of range");
    if (rounds <= 0 || rounds > 4096)
        die("ZKP-NL-PP proof: rounds out of range");
    *n_out = n; *rounds_out = rounds;
    nb = (n + 7) / 8;
    /* The gate bytes zkp_nl_pp_verify reads for n (TODO #407). */
    gates_need = (size_t)((n > 1 ? n - 1 : 1) + 7) / 8;
    proof = (ZkpNlPpRound *)malloc((size_t)rounds * sizeof(ZkpNlPpRound));
    if (!proof) die("out of memory");
    p = buf + 8;
    for (j = 0; j < rounds; j++) {
        int k;
        size_t gl;
        if (p + 32 + 1 + nb + ZKPP_SEED_BYTES + ZKPP_SEED_BYTES > buf + blen)
            die("truncated ZKP-NL-PP proof");
        memcpy(proof[j].com_e, p, 32); p += 32;
        proof[j].e = *p++;
        raw_bits_or_die(PEM_ZKP_NL_PP_SIG, j, "out_e", p, n);
        for (k = 0; k < nb; k++) proof[j].out_e[k] = *p++;
        memcpy(proof[j].seed_p1, p, ZKPP_SEED_BYTES); p += ZKPP_SEED_BYTES;
        memcpy(proof[j].seed_p2, p, ZKPP_SEED_BYTES); p += ZKPP_SEED_BYTES;
        if (p >= buf + blen) die("truncated ZKP-NL-PP proof (gates_len)");
        gl = *p++;
        if (gl != gates_need) die_raw_len(PEM_ZKP_NL_PP_SIG, j, "gates_p2", gl, n, gates_need);
        if (p + gl + 1 > buf + blen) die("truncated ZKP-NL-PP proof (gates)");
        proof[j].gates_p2 = (uint8_t *)malloc(gl ? gl : 1);
        if (!proof[j].gates_p2) die("out of memory");
        memcpy(proof[j].gates_p2, p, gl); p += gl;
        proof[j].gates_len = gl;
        proof[j].has_share2 = *p++;
        /* TODO #408: the writer sends share2 exactly when e != 2 (the opened
         * parties are then 0 and 1 and nothing reads it otherwise). */
        if (proof[j].has_share2 != (proof[j].e != 2 ? 1 : 0)) {
            fprintf(stderr, "malformed PEM '%s': round %d has_share2 is %d, e=%d needs %d\n",
                    PEM_ZKP_NL_PP_SIG, j, proof[j].has_share2, proof[j].e, proof[j].e != 2 ? 1 : 0);
            exit(1);
        }
        if (proof[j].has_share2) {
            if (p + nb > buf + blen) die("truncated ZKP-NL-PP proof (share2)");
            raw_bits_or_die(PEM_ZKP_NL_PP_SIG, j, "share2", p, n);
            for (k = 0; k < nb; k++) proof[j].share2[k] = *p++;
        } else {
            memset(proof[j].share2, 0, sizeof(proof[j].share2));
        }
    }
    if (p < buf + blen) die_raw_trailing(PEM_ZKP_NL_PP_SIG, (size_t)(buf + blen - p));
    return proof;
}

/* Get integer n=256 from a val. Returns 0 on success. */
static int pem_key_get_n(const PemKey *k, int idx)
{
    if (idx >= k->n_items || k->vlens[idx] == 0) return -1;
    const uint8_t *v = k->vals[idx];
    size_t vl = k->vlens[idx];
    int n = 0; size_t i;
    for (i = 0; i < vl; i++) n = (n << 8) | v[i];
    return n;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HPKS-WOTS-F one-time signature helpers (TODO #120)
 *
 * One-time use is enforced via a `<key>.idx` state file (0 = unused, 1 = burned),
 * mirroring the Python CLI.  A WOTS public key / signature is ℓ=WOTS_L chain
 * values, serialised as a single (WOTS_L * KEYBYTES)-byte DER INTEGER blob.
 * ───────────────────────────────────────────────────────────────────────────── */

static void wots_idx_path(const char *key_path, char *buf, size_t buflen)
{
    snprintf(buf, buflen, "%s.idx", key_path);
}

/* TODO #420: a one-time-signature key must be a regular file, because its
 * state lives beside it in <key>.idx.  From stdin (`-`), a pipe or a device
 * there is no such place: C and Go used to keep it in ./-.idx, shared by every
 * key ever piped in from that directory, and Java kept none at all. */
static void ots_require_key_file(const char *cmd, const char *path, const char *flag)
{
    struct stat st;
    if (!path || strcmp(path, "-") == 0 || (stat(path, &st) == 0 && !S_ISREG(st.st_mode)))
        dievf("%s: a one-time-signature key must be a regular file given by %s "
             "(its state lives in <key>.idx); it cannot be read from or written to "
             "stdin, a pipe or a device", cmd, flag);
}

/* TODO #419: the ONE reader of a one-time-signature state sidecar, for WOTS
 * (max 1) and XMSS (max 2^h).  It fails CLOSED: the file must exist, be a
 * regular file (not a link), and hold exactly one canonical decimal -- `0` or
 * a digit string with no leading zero, at most 10 digits, an optional single
 * trailing newline -- no larger than max.  Anything else used to read as 0
 * (unused), so an empty file left by a crash let a WOTS key sign again. */
static uint64_t ots_state_read(const char *key_path, uint64_t max)
{
    char p[4096]; wots_idx_path(key_path, p, sizeof p);
    const char *why = NULL;
    char buf[16]; size_t n = 0;
    struct stat st;
#ifndef _WIN32
    /* Open first, then judge what was OPENED (CodeQL cpp/toctou-race-condition):
     * an lstat of the name followed by an fopen of the same name let the entry
     * be swapped in between.  O_NOFOLLOW refuses a link at the open itself, and
     * O_NONBLOCK keeps a FIFO from hanging the open before fstat refuses it. */
#ifdef O_NOFOLLOW
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
#else
    int fd = open(p, O_RDONLY | O_NONBLOCK);
#endif
    if (fd < 0) {
        if (errno == ENOENT) why = "missing";
        else if (errno == ELOOP || errno == EMLINK) why = "not a regular file";  /* EMLINK: FreeBSD */
        else why = "unreadable";
    } else {
        if (fstat(fd, &st) != 0) why = "unreadable";
        else if (!S_ISREG(st.st_mode)) why = "not a regular file";
        else {
            ssize_t r = 0;
            while (n < sizeof buf && (r = read(fd, buf + n, sizeof buf - n)) > 0) n += (size_t)r;
            if (r < 0) why = "unreadable";
        }
        close(fd);
    }
#else
    /* TODO #486: the last component not followed; the opened handle judged. */
    (void)st;
    FILE *f = hkx_win_open_regular(p, &why);
    if (f) {
        n = fread(buf, 1, sizeof buf, f);
        if (ferror(f)) why = "unreadable";
        fclose(f);
    }
#endif
    uint64_t v = 0;
    if (!why) {
        size_t d = n;
        if (d > 0 && buf[d - 1] == '\n') d--;
        int ok = d >= 1 && d <= 10 && n < sizeof buf && !(d > 1 && buf[0] == '0');
        for (size_t i = 0; ok && i < d; i++) {
            if (buf[i] < '0' || buf[i] > '9') ok = 0;
            else v = v * 10 + (uint64_t)(buf[i] - '0');
        }
        if (!ok) why = "damaged (not one canonical decimal count)";
        else if (v > max) why = "damaged (count out of range)";
    }
    if (why)
        dievf("sign: one-time-signature state file %s is %s; refusing to sign "
             "(restore it, or generate a new key)", p, why);
    return v;
}

static int wots_is_used(const char *key_path)
{
    return ots_state_read(key_path, 1) != 0;
}

/* Write a one-time-signature state sidecar, or die.  TODO #417: this used to
 * drop a failed open silently, and sign wrote the signature BEFORE burning the
 * leaf -- so an unwritable .idx (read-only directory, full disk, or a symlink
 * hkx_fopen_out now refuses) released a signature and left its WOTS leaf
 * unconsumed, and the next sign reused it.  Now the state is written, flushed
 * and fsync'd first, and any failure stops the command before a signature
 * exists.  A failure AFTER the burn wastes the leaf, which is the safe side. */
static void idx_state_write_or_die(const char *p, int val)
{
    FILE *f = hkx_fopen_out(p, "w");
    if (!f) dief("cannot write one-time-signature state file %s", p);
    int bad = fprintf(f, "%d\n", val) < 0 || fflush(f) != 0;
#ifndef _WIN32
    if (!bad && fsync(fileno(f)) != 0) bad = 1;
#endif
    if (fclose(f) != 0) bad = 1;
    if (bad) dief("cannot write one-time-signature state file %s", p);
}

static void wots_write_idx(const char *key_path, int val)
{
    char p[4096]; wots_idx_path(key_path, p, sizeof p);
    idx_state_write_or_die(p, val);
}

/* Serialise ℓ WOTS chain values into a flat (WOTS_L * KEYBYTES)-byte blob. */
static void wots_blob_pack(uint8_t *blob, const BitArray vals[WOTS_L])
{
    for (int i = 0; i < WOTS_L; i++)
        memcpy(blob + (size_t)i * KEYBYTES, vals[i].b, KEYBYTES);
}

/* Recover ℓ BitArrays from a parsed DER value (right-aligned into the blob,
 * since integer encoding may have dropped leading zero bytes). */
static void wots_blob_unpack(BitArray vals[WOTS_L], const uint8_t *v, size_t vl)
{
    uint8_t blob[WOTS_L * KEYBYTES];
    memset(blob, 0, sizeof blob);
    if (vl > sizeof blob) vl = sizeof blob;
    memcpy(blob + (sizeof blob - vl), v, vl);
    for (int i = 0; i < WOTS_L; i++)
        ba_from_ra(&vals[i], blob + (size_t)i * KEYBYTES, KEYBYTES);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HPKS-XMSS-F helpers (TODO #208)
 *
 * Leaf-index one-time-use state is tracked in a `<key>.idx` sidecar file
 * (0-based next-unused-leaf, one integer per line), mirroring the Python CLI's
 * `_xmss_read_idx`/`_xmss_write_idx`.  The same `<key>.idx` convention is
 * reused by HPKS-WOTS-F (see wots_idx_path above) for its 0/1 burned flag.
 * ───────────────────────────────────────────────────────────────────────────── */

static uint32_t xmss_read_idx(const char *key_path, size_t num_leaves)
{
    return (uint32_t)ots_state_read(key_path, (uint64_t)num_leaves);   /* TODO #419 */
}

static void xmss_write_idx(const char *key_path, int val)
{
    char p[4096]; wots_idx_path(key_path, p, sizeof p);
    idx_state_write_or_die(p, val);
}

/* Upper bound on the XMSS tree height this build accepts, on the wire and on
 * the genpkey command line alike.  A height read from a PEM sizes
 * `num_leaves = 1 << h` and the `num_leaves * KEYBYTES` allocation behind it,
 * and `1 << h` is undefined for h >= 32, so the readers bound it too (TODO
 * #239) rather than trusting that only genpkey ever wrote the field. */
#define XMSS_MAX_H 20

static int xmss_decode_h(const uint8_t *v, size_t vl,
                         const char *who, const char *what)
{
    uint64_t h = parse_be_uint(v, vl);
    if (vl == 0 || vl > 4 || h < 1 || h > (uint64_t)XMSS_MAX_H) {
        fprintf(stderr, "%s: HPKS-XMSS %s is %llu (expected 1..%d)\n",
                who, what, (unsigned long long)h, XMSS_MAX_H);
        exit(1);
    }
    return (int)h;
}

/* Right-align a variable-length DER integer value into a fixed-size buffer
 * (generic version of wots_blob_unpack's alignment, for arbitrary blob sizes). */
static void xmss_blob_align(uint8_t *dst, size_t dst_len,
                             const uint8_t *src, size_t src_len)
{
    memset(dst, 0, dst_len);
    if (src_len > dst_len) src_len = dst_len;
    memcpy(dst + (dst_len - src_len), src, src_len);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * genpkey
 * ───────────────────────────────────────────────────────────────────────────── */

/* TODO #379: resolve genpkey's --bits / --level against HKX_PARAM_SETS (the
 * generated table in key_label_table.h).  Returns the row's bits (-1 for a row
 * with no width), 0 when the algorithm has fixed parameters and neither flag was
 * given, or -2 when --bits goes to the algorithm's own rule (hpks-zkp-nl).
 * Every refusal happens here, before any key is generated, with the message the
 * other three CLIs print.  This CLI runs only each algorithm's default row so
 * far; the others are refused naming TODO #383. */
static int psl_has(const char *const *list, const char *s)
{
    for (; *list; list++) if (strcmp(*list, s) == 0) return 1;
    return 0;
}

static int ports_has(const char *ports, const char *port)
{
    size_t n = strlen(port);
    for (const char *p = ports; *p; ) {
        while (*p == ' ') p++;
        const char *e = p;
        while (*e && *e != ' ') e++;
        if ((size_t)(e - p) == n && strncmp(p, port, n) == 0) return 1;
        p = e;
    }
    return 0;
}

static int resolve_key_params(const char *algo, const char *bits_s, const char *level_s)
{
    char msg[1024];
    if (psl_has(HKX_PARAM_FIXED, algo)) {
        if (bits_s || level_s) {
            snprintf(msg, sizeof msg, "genpkey: --algo %s has fixed parameters; "
                     "--bits and --level do not apply", algo);
            die(msg);
        }
        return 0;
    }
    if (bits_s && level_s) die("genpkey: give --bits or --level, not both");
    const HkxParamSet *row = NULL, *dflt = NULL;
    int nrows = 0;
    for (int i = 0; i < HKX_PARAM_SETS_N; i++) {
        if (strcmp(HKX_PARAM_SETS[i].algo, algo) != 0) continue;
        nrows++;
        if (HKX_PARAM_SETS[i].is_default) dflt = &HKX_PARAM_SETS[i];
    }
    if (!nrows) return 0;
    if (level_s) {
        if (!psl_has(HKX_PARAM_LEVELS, level_s)) {
            snprintf(msg, sizeof msg, "genpkey: --level must be one of ");
            for (int l = 0; HKX_PARAM_LEVELS[l]; l++)
                snprintf(msg + strlen(msg), sizeof msg - strlen(msg), "%s%s",
                         l ? ", " : "", HKX_PARAM_LEVELS[l]);
            snprintf(msg + strlen(msg), sizeof msg - strlen(msg), ", got '%s'", level_s);
            die(msg);
        }
        for (int i = 0; i < HKX_PARAM_SETS_N; i++)
            if (strcmp(HKX_PARAM_SETS[i].algo, algo) == 0 && HKX_PARAM_SETS[i].level
                && strcmp(HKX_PARAM_SETS[i].level, level_s) == 0)
                row = &HKX_PARAM_SETS[i];
        if (!row) {
            snprintf(msg, sizeof msg, "genpkey: --level %s is not available for --algo %s "
                     "(available: ", level_s, algo);
            int first = 1;
            for (int l = 0; HKX_PARAM_LEVELS[l]; l++)
                for (int i = 0; i < HKX_PARAM_SETS_N; i++)
                    if (strcmp(HKX_PARAM_SETS[i].algo, algo) == 0 && HKX_PARAM_SETS[i].level
                        && strcmp(HKX_PARAM_SETS[i].level, HKX_PARAM_LEVELS[l]) == 0) {
                        snprintf(msg + strlen(msg), sizeof msg - strlen(msg), "%s%s",
                                 first ? "" : ", ", HKX_PARAM_LEVELS[l]);
                        first = 0;
                        break;
                    }
            snprintf(msg + strlen(msg), sizeof msg - strlen(msg), ")");
            for (int k = 0; HKX_PARAM_LEVEL_NOTES[k]; k += 2)
                if (strcmp(HKX_PARAM_LEVEL_NOTES[k], algo) == 0)
                    snprintf(msg + strlen(msg), sizeof msg - strlen(msg), "; %s",
                             HKX_PARAM_LEVEL_NOTES[k + 1]);
            die(msg);
        }
    } else if (bits_s) {
        if (psl_has(HKX_PARAM_OWN_BITS, algo)) return -2;
        char listed[256] = "";
        const char *first_level = NULL;
        for (int i = 0; i < HKX_PARAM_SETS_N; i++) {
            const HkxParamSet *r = &HKX_PARAM_SETS[i];
            if (strcmp(r->algo, algo) != 0) continue;
            if (!first_level && r->level) first_level = r->level;
            if (r->bits > 0 && !r->withdrawn)
                snprintf(listed + strlen(listed), sizeof listed - strlen(listed), "%s%d",
                         listed[0] ? ", " : "", r->bits);
            if (r->bits > 0) {
                char b[16];
                snprintf(b, sizeof b, "%d", r->bits);
                if (strcmp(b, bits_s) == 0) row = r;
            }
        }
        if (!listed[0]) {
            snprintf(msg, sizeof msg, "genpkey: --bits does not apply to --algo %s "
                     "(use --level %s)", algo, first_level ? first_level : "");
            die(msg);
        }
        if (!row) {
            snprintf(msg, sizeof msg, "genpkey: --bits must be one of %s for --algo %s, "
                     "got '%s'", listed, algo, bits_s);
            die(msg);
        }
        if (row->withdrawn) {
            snprintf(msg, sizeof msg, "genpkey: --bits %d for --algo %s is withdrawn: %s",
                     row->bits, algo, row->withdrawn);
            die(msg);
        }
    } else {
        row = dflt;
    }
    if (!ports_has(row->ports, "c")) {
        char here[256] = "";
        for (int i = 0; i < HKX_PARAM_SETS_N; i++) {
            const HkxParamSet *r = &HKX_PARAM_SETS[i];
            if (strcmp(r->algo, algo) == 0 && r->bits > 0 && ports_has(r->ports, "c"))
                snprintf(here + strlen(here), sizeof here - strlen(here), "%s%d",
                         here[0] ? ", " : "", r->bits);
        }
        snprintf(msg, sizeof msg, "genpkey: --algo %s at %d bits is not yet supported by "
                 "this CLI (supported here: %s; TODO #%d)", algo, row->bits, here,
                 HKX_PARAM_GAP_TODO);
        die(msg);
    }
    if (row->bits > 0 && dflt && row->bits < dflt->bits)
        fprintf(stderr, "WARNING: --algo %s at %d bits is a demonstration width "
                "(estimated security: %s)\n", algo, row->bits, row->security);
    return row->bits;
}

static void rkem_load_priv(uint8_t sk[RNL_KEM_SKBYTES], const PemKey *k, const char *who)
{
    if (strcmp(k->label, PEM_HPKE_RNL_KEM_PRIV) != 0 || k->n_items != 2)
        dievf("%s: expected an HPKE-RNL-KEM PRIVATE KEY", who);
    der_right_align(sk, 32, k->vals[0], k->vlens[0]);
    der_right_align(sk + 32, 32, k->vals[1], k->vlens[1]);
}

static void cmd_genpkey(int argc, char **argv)
{
    const char *algo = get_arg(argc, argv, "--algo");
    const char *out  = get_arg(argc, argv, "--out");
    if (!algo) die("genpkey: --algo required");

    /* TODO #268.  The count travels in the PEM, so a reader honours whatever
     * the writer chose -- this default only affects what THIS build writes. */
    const char *pass_arg = secret_arg("genpkey", "--passphrase",
                                      get_arg(argc, argv, "--passphrase"),
                                      get_arg(argc, argv, "--passphrase-file"), 0, 1);
    if (pass_arg) {
        /* TODO #376: an empty passphrase is refused, not "encrypted" under ''
         * -- it protects nothing, and before #376 Python and Go read it as
         * no passphrase at all and wrote the key in the clear. */
        if (!*pass_arg) die("genpkey: --passphrase must not be empty");
        g_enc_iterations = (uint32_t)num_arg(argc, argv, "--kdf-iterations", "genpkey",
                                             1, PBKDF2_ITER_MAX, PBKDF2_ITER_DEFAULT);
        g_enc_passphrase = pass_arg;
    } else if (get_arg(argc, argv, "--kdf-iterations")) {
        die("genpkey: --kdf-iterations requires --passphrase");
    }
    /* TODO #379: every width comes from the parameter-set table. */
    const char *bits_arg = get_arg(argc, argv, "--bits");
    const int pbits = resolve_key_params(algo, bits_arg, get_arg(argc, argv, "--level"));

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    /* Classical GF key: (priv, pub=g^priv, n) */
    static const char *const classical[] = {
        "hkex-gf","hpks","hpks-nl","hpke","hpke-nl","hpke-nl3", NULL };
    static const char *const classical_labels[] = {
        PEM_HKEX_GF_PRIV, PEM_HPKS_PRIV, PEM_HPKS_NL_PRIV,
        PEM_HPKE_PRIV, PEM_HPKE_NL_PRIV, PEM_HPKE_NL3_PRIV };
    for (int ci = 0; classical[ci]; ci++) {
        if (strcmp(algo, classical[ci]) != 0) continue;
        BitArray a = BA_INIT, C = BA_INIT;
        ba_zero_w(&a, pbits);   /* TODO #383: the row's width */
        ba_rand(&a, urnd);
        hkex_gf_pubkey(&a, &C);
        uint8_t ia[DER_INT_LEN(KEYBYTES)], iC[DER_INT_LEN(KEYBYTES)], in[8];
        size_t la, lC, ln;
        der_ba(&a, ia, &la); der_ba(&C, iC, &lC); der_i_uint((uint64_t)pbits, in, &ln);
        const uint8_t *it[3] = {ia, iC, in};
        size_t il[3] = {la, lC, ln};
        seq_and_write(it, il, 3, classical_labels[ci], out);
        fclose(urnd); return;
    }

    if (strcmp(algo, "hkex-rnl") == 0) {
        /* TODO #383 stage 4: the row's ring dimension (1024 by default) */
        const int n = pbits;
        rnl_poly_t m_base, a_rand, m_blind, s_poly, C_poly;
        rnl_m_poly_dim(m_base, n);
        rnl_rand_poly_dim(a_rand, urnd, n);
        rnl_poly_add_dim(m_blind, m_base, a_rand, n);
        rnl_keygen_dim(s_poly, C_poly, m_blind, urnd, n);

        /* Alice's contributory nonce n_A */
        uint8_t n_A[KEYBYTES];
        if (fread(n_A, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");

        uint8_t s_buf[RNL_N * 4], m_buf[RNL_N * 4];
        const size_t pb = (size_t)n * 4;
        poly_pack(s_buf, s_poly, n, 4);
        poly_pack(m_buf, m_blind, n, 4);

        size_t is_sz = DER_INT_LEN(pb);
        size_t im_sz = DER_INT_LEN(pb);
        size_t ina_sz = DER_INT_LEN(KEYBYTES);
        uint8_t *is_der = malloc(is_sz), *im_der = malloc(im_sz), *ina_der = malloc(ina_sz);
        uint8_t in_der[8]; size_t ls, lm, ln, lna;
        if (!is_der || !im_der || !ina_der) die("out of memory");
        der_int_enc(s_buf, pb, is_der, &ls);
        der_int_enc(m_buf, pb, im_der, &lm);
        der_i_rnl_n(n, in_der, &ln);
        der_int_enc(n_A, KEYBYTES, ina_der, &lna);
        const uint8_t *it[4] = {is_der, im_der, in_der, ina_der};
        size_t il[4] = {ls, lm, ln, lna};
        seq_and_write(it, il, 4, PEM_HKEX_RNL_PRIV, out);
        explicit_bzero(n_A, KEYBYTES);
        free(is_der); free(im_der); free(ina_der);
        fclose(urnd); return;
    }

    if (strcmp(algo, "hpks-stern") == 0 || strcmp(algo, "hpke-stern") == 0) {
        stern_demo_warning(pbits);
        const char *label = (strcmp(algo,"hpks-stern")==0)
                             ? PEM_HPKS_STERN_PRIV : PEM_HPKE_STERN_PRIV;
        if (stern_is_long(pbits)) {              /* TODO #382: the long form */
            uint8_t lseed[STERN_L_MAXB], le[STERN_L_MAXB], lsyn[STERN_L_MAXB];
            stern_l_keygen(lseed, le, lsyn, pbits, urnd);
            stern_l_write_key(le, lseed, pbits, label, out);
            fclose(urnd); return;
        }
        BitArray seed = BA_INIT, e = BA_INIT;
        uint8_t syndr[SDF_SYNBYTES];
        ba_zero_w(&seed, pbits);                 /* TODO #383: the row's N */
        stern_f_keygen(&seed, &e, syndr, urnd);
        uint8_t ie[DER_INT_LEN(KEYBYTES)], is[DER_INT_LEN(KEYBYTES)], in[8];
        size_t le, ls, ln;
        der_ba(&e, ie, &le); der_ba(&seed, is, &ls); der_i_uint((uint64_t)pbits, in, &ln);
        const uint8_t *it[3] = {ie, is, in};
        size_t il[3] = {le, ls, ln};
        seq_and_write(it, il, 3, label, out);
        fclose(urnd); return;
    }

    /* ZKP-NL keypair: raw binary PEM (A, B, y, n) */
    if (strcmp(algo, "hpks-zkp-nl") == 0) {
        /* TODO #379: C now honours --bits here too (even, <= ZKP_NL_MAX_N, the
         * same rule and message as the other three); zkp_nl_keygen's n is a
         * runtime parameter, and C always read every n the others write. */
        int nl_n = ZKP_NL_DEFAULT_N;
        if (pbits == -2) {
            int ok = bits_arg[0] != '\0' && strlen(bits_arg) <= 6;
            for (const char *c = bits_arg; ok && *c; c++) ok = *c >= '0' && *c <= '9';
            nl_n = ok ? atoi(bits_arg) : -1;
            if (nl_n <= 0 || nl_n % 2 != 0 || nl_n > ZKP_NL_MAX_N) {
                char zmsg[160];
                snprintf(zmsg, sizeof zmsg, "genpkey hpks-zkp-nl: --bits must be a positive "
                         "even integer <= %d, got %s", ZKP_NL_MAX_N, bits_arg);
                die(zmsg);
            }
        }
        int nb = (nl_n+7)/8, k;
        uint64_t A, B, y;
        zkp_nl_keygen(nl_n, urnd, &A, &B, &y);
        size_t blen = 4 + (size_t)3*nb;
        uint8_t *body = (uint8_t *)malloc(blen);
        if (!body) die("out of memory");
        body[0]=(uint8_t)(nl_n>>24); body[1]=(uint8_t)(nl_n>>16);
        body[2]=(uint8_t)(nl_n>>8);  body[3]=(uint8_t)nl_n;
        for (k=0;k<nb;k++) body[4+k]       = (uint8_t)(A>>(8*(nb-1-k)));
        for (k=0;k<nb;k++) body[4+nb+k]    = (uint8_t)(B>>(8*(nb-1-k)));
        for (k=0;k<nb;k++) body[4+2*nb+k]  = (uint8_t)(y>>(8*(nb-1-k)));
        /* TODO #399: through write_pem_file, the choke point that applies
         * --passphrase.  Calling the codec's pem_write_file directly wrote this
         * key IN THE CLEAR under --passphrase, exit 0. */
        write_pem_file(out ? out : "-", PEM_ZKP_NL_PRIV, body, blen);
        free(body); fclose(urnd); return;
    }

    /* OPRF server key: SEQUENCE(INTEGER(k), INTEGER(n)), n the row's width (TODO #385) */
    if (strcmp(algo, "oprf") == 0) {
        BitArray k = BA_INIT;
        ba_zero_w(&k, pbits);
        oprf_keygen(&k, urnd);
        uint8_t ik[DER_INT_LEN(KEYBYTES)], in[8];
        size_t lk, ln;
        der_ba(&k, ik, &lk);
        der_i_uint((uint64_t)pbits, in, &ln);
        const uint8_t *it[2] = {ik, in};
        size_t il[2] = {lk, ln};
        seq_and_write(it, il, 2, PEM_OPRF_PRIV, out);
        explicit_bzero(&k, sizeof(k));
        fclose(urnd); return;
    }

    /* HPKS-WOTS-F one-time key: SEQUENCE(INTEGER(seed,32), INTEGER(leaf_idx=0)) */
    if (strcmp(algo, "hpks-wots") == 0) {
        ots_require_key_file("genpkey", out, "--out");     /* TODO #420 */
        uint8_t seed[KEYBYTES];
        if (fread(seed, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");
        uint8_t is[DER_INT_LEN(KEYBYTES)], il0[DER_INT_LEN(8)];
        size_t ls, ll;
        der_i32(seed, is, &ls);
        der_i_uint(0, il0, &ll);
        const uint8_t *it[2] = {is, il0}; size_t ill[2] = {ls, ll};
        seq_and_write(it, ill, 2, PEM_HPKS_WOTS_PRIV, out);
        wots_write_idx(out, 0);
        fprintf(stderr, "HPKS-WOTS: ONE-TIME key — it may sign exactly one message.\n");
        explicit_bzero(seed, KEYBYTES);
        fclose(urnd); return;
    }

    /* HPKS-XMSS-F key: SEQUENCE(INTEGER(seed,32), INTEGER(h), INTEGER(next_idx=0),
     * INTEGER(leaf_hashes_blob, 32*2^h)) — mirrors the Python CLI exactly. */
    if (strcmp(algo, "hpks-xmss") == 0) {
        ots_require_key_file("genpkey", out, "--out");     /* TODO #420 */
        int h_val = (int)num_arg(argc, argv, "--xmss-height", "genpkey", 1, XMSS_MAX_H, 10);
        uint8_t seed[KEYBYTES];
        if (fread(seed, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");
        fprintf(stderr, "Generating XMSS tree (h=%d, %d leaves) — may take a moment...\n",
                h_val, 1 << h_val);
        uint8_t root[KEYBYTES];
        uint8_t *flat = NULL; size_t num_leaves = 0;
        hpks_xmss_keygen(root, &flat, &num_leaves, seed, h_val);

        size_t blob_len = num_leaves * KEYBYTES;
        uint8_t is[DER_INT_LEN(KEYBYTES)], ih[DER_INT_LEN(8)], iidx[DER_INT_LEN(8)];
        uint8_t *ib = (uint8_t *)malloc(DER_INT_LEN(blob_len));
        if (!ib) die("out of memory");
        size_t ls, lh, lidx, lb;
        der_i32(seed, is, &ls);
        der_i_uint((uint64_t)h_val, ih, &lh);
        der_i_uint(0, iidx, &lidx);
        der_int_enc(flat, blob_len, ib, &lb);
        const uint8_t *it[4] = {is, ih, iidx, ib};
        size_t ill[4] = {ls, lh, lidx, lb};
        seq_and_write(it, ill, 4, PEM_HPKS_XMSS_PRIV, out);
        xmss_write_idx(out, 0);
        free(ib); free(flat);
        explicit_bzero(seed, KEYBYTES);
        fclose(urnd); return;
    }

    /* HCRED user keypair (demo parameters) at n = 32, 64, 128 or 256 (TODO #383
     * stage 3; the width comes from the parameter-set table, 256 by default). */
    if (strcmp(algo, "hcred") == 0) {
        const int n = pbits > 0 ? pbits : HCRED_N;
        if (!hcred_n_ok(n)) die("genpkey: hcred supports n = 32, 64, 128 or 256");
        fprintf(stderr, "WARNING: HCRED at N=%d is a demonstration parameter set.\n", n);
        /* m = (1 + x + x^(n-1)) + a, a uniform in Z_q^n -- Python's construction */
        rnl_poly_t a_rand;
        rnl_rand_poly(a_rand, urnd);

        int32_t s_poly[HCRED_N], C_poly[HCRED_N], m_poly[HCRED_N];
        int k;
        for (k = 0; k < n; k++)
            m_poly[k] = (int32_t)(((int64_t)a_rand[k]
                                   + ((k == 0 || k == 1 || k == n - 1) ? 1 : 0)) % RNL_Q);
        BitArray e_ba = BA_INIT;
        hcred_user_keygen(s_poly, C_poly, &e_ba, m_poly, urnd, n);

        BitArray seed_H_ba = BA_INIT;
        ba_zero_w(&seed_H_ba, n);
        ba_rand(&seed_H_ba, urnd);
        uint8_t syndr[SDF_SYNBYTES];
        hcred_syndrome(syndr, &seed_H_ba, &e_ba);

        /* privkey: 4B n | n×3B s | n×2B C | n×3B m | n/8 seed_H | n/16 syndr */
        size_t blen = 4 + (size_t)3*n + (size_t)2*n + (size_t)3*n
                        + (size_t)n/8 + (size_t)n/16;
        uint8_t *body = (uint8_t *)malloc(blen);
        if (!body) die("out of memory");
        body[0]=(uint8_t)(n>>24); body[1]=(uint8_t)(n>>16);
        body[2]=(uint8_t)(n>>8);  body[3]=(uint8_t)n;
        size_t off = 4;
        hcred_ser(body + off, s_poly, n); off += (size_t)3*n;
        for (k = 0; k < n; k++) {
            uint16_t v = (uint16_t)((uint32_t)C_poly[k] & 0xFFFFu);
            body[off + 2*k]   = (uint8_t)(v >> 8);
            body[off + 2*k+1] = (uint8_t)(v);
        }
        off += (size_t)2*n;
        hcred_ser(body + off, m_poly, n); off += (size_t)3*n;
        memcpy(body + off, seed_H_ba.b, (size_t)n/8); off += (size_t)n/8;
        memcpy(body + off, syndr, (size_t)n/16);
        /* TODO #399: through write_pem_file, the choke point that applies
         * --passphrase.  Calling the codec's pem_write_file directly wrote this
         * key IN THE CLEAR under --passphrase, exit 0. */
        write_pem_file(out ? out : "-", PEM_HCRED_PRIV, body, blen);
        free(body);
        fclose(urnd); return;
    }

    /* HPKE-Stern-KEM: QC-MDPC Niederreiter KEM with BGF decoder (TODO #126, Batch 2) */
    if (strcmp(algo, "hpke-stern-kem") == 0) {
        uint8_t seed_bytes[KEYBYTES];
        if (fread(seed_bytes, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");
        QcMdpcPrf prf;
        qcprf_init(&prf, seed_bytes);
        QcMdpcPriv priv;
        QcMdpcPub  pub_k;
        qcmdpc_keygen(&priv, &pub_k, &prf);
        /* Encode: h0[66], h1[66], sup0[30], sup1[30], r, d */
        int i, k;
        uint8_t h0b[QCMDPC_RBYTES], h1b[QCMDPC_RBYTES];
        uint8_t s0b[QCMDPC_D * 2],  s1b[QCMDPC_D * 2];
        memset(h0b, 0, sizeof(h0b)); memset(h1b, 0, sizeof(h1b));
        for (i = 0; i < QCMDPC_RWORDS; i++) {
            for (k = 0; k < 8 && i*8+k < QCMDPC_RBYTES; k++) {
                h0b[i*8+k] = (uint8_t)(priv.h0.w[i] >> (k * 8));
                h1b[i*8+k] = (uint8_t)(priv.h1.w[i] >> (k * 8));
            }
        }
        for (k = 0; k < QCMDPC_D; k++) {
            s0b[k*2]   = (uint8_t)(priv.sup0[k] >> 8); s0b[k*2+1] = (uint8_t)priv.sup0[k];
            s1b[k*2]   = (uint8_t)(priv.sup1[k] >> 8); s1b[k*2+1] = (uint8_t)priv.sup1[k];
        }
        uint8_t ih0[DER_INT_LEN(QCMDPC_RBYTES)], ih1[DER_INT_LEN(QCMDPC_RBYTES)];
        uint8_t is0[DER_INT_LEN(QCMDPC_D*2)],    is1[DER_INT_LEN(QCMDPC_D*2)];
        uint8_t ir[8], id[8];
        size_t lh0, lh1, ls0, ls1, lr, ld;
        der_int_enc(h0b, QCMDPC_RBYTES, ih0, &lh0);
        der_int_enc(h1b, QCMDPC_RBYTES, ih1, &lh1);
        der_int_enc(s0b, (size_t)QCMDPC_D*2, is0, &ls0);
        der_int_enc(s1b, (size_t)QCMDPC_D*2, is1, &ls1);
        der_i_uint(QCMDPC_R, ir, &lr);
        der_i_uint(QCMDPC_D, id, &ld);
        const uint8_t *it[6] = {ih0, ih1, is0, is1, ir, id};
        size_t il[6] = {lh0, lh1, ls0, ls1, lr, ld};
        seq_and_write(it, il, 6, PEM_HPKE_STERN_KEM_PRIV, out);
        explicit_bzero(&priv, sizeof(priv));
        fclose(urnd); return;
    }

    /* HPKE-RNL-KEM (TODO #455): the private key is the seed pair (d, z). */
    if (strcmp(algo, "hpke-rnl-kem") == 0) {
        uint8_t pk[RNL_KEM_PKBYTES], sk[RNL_KEM_SKBYTES];
        rnl_kem_keygen(pk, sk, urnd);
        rkem_write_priv(sk, out);
        explicit_bzero(sk, sizeof sk);
        fclose(urnd); return;
    }

    fclose(urnd);
    dief("genpkey: unsupported algorithm: %s", algo);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * pkey
 * ───────────────────────────────────────────────────────────────────────────── */

static void print_hex_field(const char *name, const uint8_t *bytes, size_t len)
{
    printf("%-10s: ", name);
    for (size_t i = 0; i < len; i++) printf("%02x", bytes[i]);
    putchar('\n');
}

/* TODO #386: `pkey --text`'s closing lines, from the key's generated
 * key_parameter_sets row (HKX_PARAM_SETS): `level` where the row has one,
 * then `security`.  Nothing for a key no row describes (WOTS, XMSS). */
static void print_param_lines(const char *algo, int width)
{
    for (int i = 0; i < HKX_PARAM_SETS_N; i++) {
        const HkxParamSet *r = &HKX_PARAM_SETS[i];
        if (strcmp(r->algo, algo) != 0 || r->bits != width) continue;
        if (r->level) printf("%-10s: %s\n", "level", r->level);
        printf("%-10s: %s\n", "security", r->security);
        return;
    }
}

static void pkey_show(const char *in_path, const char *out_path, int pubout, int text);

/* TODO #487: do --in and --out name one file?  Compared by identity, so a
 * second path or a hard link to the key is caught as well as the same name.
 * A missing --out is not the same file. */
static int pkey_same_file(const char *a, const char *b)
{
#ifdef _WIN32
    /* mingw's stat has no inode; compare the full paths, case-insensitively. */
    char fa[4096], fb[4096];
    struct stat sb;
    if (stat(b, &sb) != 0) return 0;
    if (!_fullpath(fa, a, sizeof fa) || !_fullpath(fb, b, sizeof fb)) return 0;
    return _stricmp(fa, fb) == 0;
#else
    struct stat sa, sb;
    if (stat(a, &sa) != 0 || stat(b, &sb) != 0) return 0;
    return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
#endif
}

/* TODO #487: seal an existing cleartext private key in the envelope genpkey
 * --passphrase writes: the file's own bytes, so pkey --decrypt returns it
 * unchanged.  The refusals read the same in all four CLIs. */
static void pkey_encrypt(const char *in_path, const char *out_path,
                         const char *passphrase, uint32_t iters)
{
    if (strcmp(in_path, "-") == 0) die("pkey --encrypt: --in must name a file");
    if (!passphrase) die("pkey --encrypt: --passphrase required");
    if (!*passphrase) die("pkey --encrypt: --passphrase must not be empty");
    char peek[80];
    size_t pl;
    zkp_pem_peek_label(in_path, peek);
    pl = strlen(peek);
    if (pl >= 11 && strcmp(peek + pl - 11, " PUBLIC KEY") == 0)
        dief("pkey: '%s' is a public key (pkey reads a private key)", peek);
    if (strcmp(peek, PEM_ENC_PRIV) == 0)
        dief("pkey --encrypt: %s is already a passphrase-encrypted private key", in_path);
    if (out_path && strcmp(out_path, "-") != 0 && pkey_same_file(in_path, out_path))
        die("pkey --encrypt: --out names the same file as --in");
    /* The key must decode, and yield its public key, as pkey --pubout would. */
    g_pkey_check = 1;
    pkey_show(in_path, NULL, 1, 0);
    g_pkey_check = 0;
    size_t raw_len;
    uint8_t *raw = read_binary_file(in_path, &raw_len);
    char *text = (char *)malloc(raw_len + 1);
    if (!text) die("out of memory");
    memcpy(text, raw, raw_len);
    text[raw_len] = '\0';
    memset(raw, 0, raw_len);
    free(raw);
    if (strlen(text) != raw_len) die("pkey --encrypt: the key file holds a NUL byte");
    encrypt_pem_text_to_file(text, passphrase, iters, out_path ? out_path : "-");
    memset(text, 0, raw_len);
    free(text);
}

static void cmd_pkey(int argc, char **argv)
{
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    int pubout = has_flag(argc, argv, "--pubout");
    int text   = has_flag(argc, argv, "--text");
    int decrypt = has_flag(argc, argv, "--decrypt");
    int encrypt = has_flag(argc, argv, "--encrypt");
    if (!in_path) die("pkey: --in required");
    const char *passphrase = secret_arg("pkey", "--passphrase",
                                        get_arg(argc, argv, "--passphrase"),
                                        get_arg(argc, argv, "--passphrase-file"),
                                        strcmp(in_path, "-") == 0, encrypt);
    if (get_arg(argc, argv, "--kdf-iterations") && !encrypt)
        die("pkey: --kdf-iterations requires --encrypt");
    if (encrypt) {
        if (decrypt || pubout || text)
            die("pkey --encrypt: give it alone, without --decrypt, --pubout or --text");
        uint32_t iters = (uint32_t)num_arg(argc, argv, "--kdf-iterations", "pkey",
                                           1, PBKDF2_ITER_MAX, PBKDF2_ITER_DEFAULT);
        pkey_encrypt(in_path, out_path, passphrase, iters);
        return;
    }

    /* TODO #268: --decrypt reverses genpkey --passphrase, recovering the PEM
     * byte-for-byte so it can be fed to any other subcommand unmodified.  It is
     * its own mode, not a modifier of --pubout/--text, which is why the
     * "specify --pubout or --text" check moved below it. */
    if (decrypt) {
        if (!passphrase) die("pkey --decrypt: --passphrase required");
        char *plain = decrypt_pem_file(in_path, passphrase);
        if (!out_path || strcmp(out_path, "-") == 0) {
            fputs(plain, stdout);
        } else {
            FILE *f = hkx_fopen_out(out_path, "w");
            if (!f) dief("cannot write: %s", out_path);
            fputs(plain, f);
            fclose(f);
        }
        memset(plain, 0, strlen(plain));
        free(plain);
        return;
    }
    if (passphrase) die("pkey: --passphrase is only meaningful with --decrypt or --encrypt");
    if (!pubout && !text) die("pkey: specify --pubout or --text");
    pkey_show(in_path, out_path, pubout, text);
}

/* pkey --pubout / --text, and (g_pkey_check set) pkey --encrypt's check. */
static void pkey_show(const char *in_path, const char *out_path, int pubout, int text)
{

    /* TODO #386: a public key is refused by label, in the same words in all
     * four CLIs. */
    {
        char peek[80];
        size_t pl;
        zkp_pem_peek_label(in_path, peek);
        pl = strlen(peek);
        if (pl >= 11 && strcmp(peek + pl - 11, " PUBLIC KEY") == 0)
            dief("pkey: '%s' is a public key (pkey reads a private key)", peek);
    }

    /* ZKP-NL keys use raw binary PEM — handle before DER-based path. */
    {
        char peek[80];
        zkp_pem_peek_label(in_path, peek);
        if (strcmp(peek, PEM_ZKP_NL_PRIV) == 0) {
            size_t blen;
            uint8_t *body = zkp_raw_pem_read(in_path, PEM_ZKP_NL_PRIV, &blen);
            if (blen < 4) die("pkey: malformed ZKP-NL private key");
            int nl_n = (int)(((uint32_t)body[0]<<24)|((uint32_t)body[1]<<16)|
                             ((uint32_t)body[2]<<8)|body[3]);
            if (nl_n <= 0 || nl_n > ZKP_NL_MAX_N)
                die("ZKP-NL: n out of range");
            int nb = (nl_n+7)/8;
            if ((int)blen < 4+3*nb) die("pkey: malformed ZKP-NL private key (short)");
            uint64_t A=0, B=0, y=0; int k;
            for (k=0;k<nb;k++) A=(A<<8)|body[4+k];
            for (k=0;k<nb;k++) B=(B<<8)|body[4+nb+k];
            for (k=0;k<nb;k++) y=(y<<8)|body[4+2*nb+k];
            free(body);
            if (text) {
                printf("%-10s: %s\n", "algorithm", "hpks-zkp-nl");
                printf("%-10s: %d\n", "n", nl_n);
                printf("%-10s: %0*lx\n", "A (priv)", 2*nb, (unsigned long)A);
                printf("%-10s: %0*lx\n", "B (pub)",  2*nb, (unsigned long)B);
                printf("%-10s: %0*lx\n", "y (pub)",  2*nb, (unsigned long)y);
                print_param_lines("hpks-zkp-nl", nl_n);
            } else {
                size_t pub_len = 4 + (size_t)2*nb;
                uint8_t *pub = (uint8_t *)malloc(pub_len);
                if (!pub) die("out of memory");
                pub[0]=(uint8_t)(nl_n>>24); pub[1]=(uint8_t)(nl_n>>16);
                pub[2]=(uint8_t)(nl_n>>8);  pub[3]=(uint8_t)nl_n;
                for (k=0;k<nb;k++) pub[4+k]    = (uint8_t)(B>>(8*(nb-1-k)));
                for (k=0;k<nb;k++) pub[4+nb+k] = (uint8_t)(y>>(8*(nb-1-k)));
                if (!g_pkey_check &&
                    pem_write_file(out_path ? out_path : "-", PEM_ZKP_NL_PUB, pub, pub_len) != 0)
                    die("cannot write ZKP-NL public key");
                free(pub);
            }
            return;
        }
        /* HCRED keys also use raw binary PEM. */
        if (strcmp(peek, PEM_HCRED_PRIV) == 0) {
            size_t blen;
            uint8_t *body = zkp_raw_pem_read(in_path, PEM_HCRED_PRIV, &blen);
            if (!body || blen < 4) die("pkey: malformed HCRED private key");
            int n = (int)(((uint32_t)body[0]<<24)|((uint32_t)body[1]<<16)|
                          ((uint32_t)body[2]<<8)|body[3]);
            if (!hcred_n_ok(n)) die("pkey: unsupported HCRED n (expected 32, 64, 128 or 256)");
            /* layout: 4 | n×3 s | n×2 C | n×3 m | (n/8) seed_H | (n/16) syndr */
            size_t expected = 4 + (size_t)n*3 + (size_t)n*2 + (size_t)n*3
                              + (size_t)n/8 + (size_t)n/16;
            if (blen < expected) die("pkey: truncated HCRED private key");
            size_t off = 4;
            off += (size_t)n*3;         /* skip s_poly */
            /* C_poly: n×2 bytes */
            size_t c_off = off; off += (size_t)n*2;
            /* m_poly: n×3 bytes */
            size_t m_off = off; off += (size_t)n*3;
            /* seed_H: n/8 bytes */
            size_t sh_off = off; off += (size_t)n/8;
            /* syndr: n/16 bytes */
            size_t sy_off = off;
            if (text) {
                printf("%-10s: %s\n", "algorithm", "hcred");
                printf("%-10s: %d\n", "n", n);
                /* print seed_H as hex */
                printf("%-10s: ", "seed_H");
                for (int j = 0; j < n/8; j++) printf("%02x", body[sh_off+j]);
                printf("\n");
                /* the syndrome as a big-endian integer, as Python, Go and Java
                 * print it; the key stores it low byte first (TODO #386) */
                printf("%-10s: ", "syndr");
                for (int j = n/16 - 1; j >= 0; j--) printf("%02x", body[sy_off+j]);
                printf("\n");
                /* W = wt(phi(s)): the coefficients of s equal to 1 */
                {
                    int w = 0;
                    for (int j = 0; j < n; j++) {
                        const uint8_t *c3 = body + 4 + (size_t)j * 3;
                        w += (c3[0] == 0 && c3[1] == 0 && c3[2] == 1);
                    }
                    printf("%-10s: %d\n", "W (weight)", w);
                }
                print_param_lines("hcred", n);
            } else {
                /* pubkey: 4B n | n×2B C | n×3B m | n/8 seed_H | n/16 syndr */
                size_t pub_len = 4 + (size_t)n*2 + (size_t)n*3 + (size_t)n/8 + (size_t)n/16;
                uint8_t *pub = (uint8_t *)malloc(pub_len);
                if (!pub) die("out of memory");
                pub[0]=(uint8_t)(n>>24); pub[1]=(uint8_t)(n>>16);
                pub[2]=(uint8_t)(n>>8);  pub[3]=(uint8_t)n;
                memcpy(pub+4,                body+c_off, (size_t)n*2);
                memcpy(pub+4+(size_t)n*2,    body+m_off, (size_t)n*3);
                memcpy(pub+4+(size_t)n*5,    body+sh_off,(size_t)n/8);
                memcpy(pub+4+(size_t)n*5+(size_t)n/8, body+sy_off, (size_t)n/16);
                if (!g_pkey_check &&
                    pem_write_file(out_path ? out_path : "-", PEM_HCRED_PUB, pub, pub_len) != 0)
                    die("cannot write HCRED public key");
                free(pub);
            }
            free(body);
            return;
        }
    }

    /* HPKE-RNL-KEM (TODO #455): the public key is re-derived from d. */
    {
        char peek[80];
        zkp_pem_peek_label(in_path, peek);
        if (strcmp(peek, PEM_HPKE_RNL_KEM_PRIV) == 0) {
            PemKey pk; pem_key_load(&pk, in_path);
            uint8_t sk[RNL_KEM_SKBYTES];
            rkem_load_priv(sk, &pk, "pkey");
            pem_key_free(&pk);
            if (text) {
                printf("%-10s: %s\n", "algorithm", "hpke-rnl-kem");
                printf("%-10s: %d\n", "n", RNL_N);
                printf("%-10s: %d\n", "p", RNL_KEM_P);
                printf("%-10s: %d\n", "T", RNL_KEM_T);
                print_param_lines("hpke-rnl-kem", -1);
            } else {
                uint8_t pub[RNL_KEM_PKBYTES], sk2[RNL_KEM_SKBYTES];
                rnl_kem_keygen_det(pub, sk2, sk, sk + 32);
                rkem_write_pub(pub, out_path ? out_path : "-");
                explicit_bzero(sk2, sizeof sk2);
            }
            explicit_bzero(sk, sizeof sk);
            return;
        }
    }

    /* HPKE-Stern-KEM: DER-based private key, special pkey handling */
    {
        char peek[80];
        zkp_pem_peek_label(in_path, peek);
        if (strcmp(peek, PEM_HPKE_STERN_KEM_PRIV) == 0) {
            PemKey pk; pem_key_load(&pk, in_path);
            if (pk.n_items < 6) die("pkey: malformed HPKE-Stern-KEM private key");
            /* items: h0[66], h1[66], sup0[30], sup1[30], r, d */
            int i, k2;
            if (text) {
                printf("%-10s: %s\n", "algorithm", "hpke-stern-kem");
                printf("%-10s: %llu\n", "r", (unsigned long long)parse_be_uint(pk.vals[4], pk.vlens[4]));
                printf("%-10s: %llu\n", "d", (unsigned long long)parse_be_uint(pk.vals[5], pk.vlens[5]));
                print_param_lines("hpke-stern-kem", -1);
            } else {
                /* Public key: SEQUENCE(h_pub[66], r) */
                /* Reconstruct QcMdpcPriv, derive pub from priv */
                QcMdpcPriv priv;
                QcMdpcPub  pub_k;
                uint8_t buf66[QCMDPC_RBYTES];
                der_right_align(buf66, QCMDPC_RBYTES, pk.vals[0], pk.vlens[0]);
                qcp_zero(&priv.h0);
                for (i = 0; i < QCMDPC_RWORDS; i++)
                    for (k2 = 0; k2 < 8 && i*8+k2 < QCMDPC_RBYTES; k2++)
                        priv.h0.w[i] |= (uint64_t)buf66[i*8+k2] << (k2 * 8);
                der_right_align(buf66, QCMDPC_RBYTES, pk.vals[1], pk.vlens[1]);
                qcp_zero(&priv.h1);
                for (i = 0; i < QCMDPC_RWORDS; i++)
                    for (k2 = 0; k2 < 8 && i*8+k2 < QCMDPC_RBYTES; k2++)
                        priv.h1.w[i] |= (uint64_t)buf66[i*8+k2] << (k2 * 8);
                int d = qcmdpc_decode_d(pk.vals[5], pk.vlens[5], "pkey");
                uint8_t s0b[QCMDPC_D*2], s1b[QCMDPC_D*2];
                der_right_align(s0b, (size_t)d*2, pk.vals[2], pk.vlens[2]);
                der_right_align(s1b, (size_t)d*2, pk.vals[3], pk.vlens[3]);
                for (k2 = 0; k2 < d && k2 < QCMDPC_D; k2++) {
                    priv.sup0[k2] = (uint16_t)(((uint16_t)s0b[k2*2]<<8)|s0b[k2*2+1]);
                    priv.sup1[k2] = (uint16_t)(((uint16_t)s1b[k2*2]<<8)|s1b[k2*2+1]);
                }
                /* Recompute h_pub = h1 * h0^{-1} */
                QcPoly h0_inv;
                if (!qcp_inv(&h0_inv, &priv.h0)) die("pkey: HPKE-Stern-KEM h0 not invertible");
                qcp_mul(&pub_k.h_pub, &priv.h1, &h0_inv);
                /* Encode public key */
                uint8_t hpb[QCMDPC_RBYTES];
                memset(hpb, 0, sizeof(hpb));
                for (i = 0; i < QCMDPC_RWORDS; i++)
                    for (k2 = 0; k2 < 8 && i*8+k2 < QCMDPC_RBYTES; k2++)
                        hpb[i*8+k2] = (uint8_t)(pub_k.h_pub.w[i] >> (k2*8));
                uint8_t ihp[DER_INT_LEN(QCMDPC_RBYTES)], ir[8];
                size_t lhp, lr;
                der_int_enc(hpb, QCMDPC_RBYTES, ihp, &lhp);
                der_i_uint(QCMDPC_R, ir, &lr);
                const uint8_t *it[2] = {ihp, ir}; size_t il[2] = {lhp, lr};
                seq_and_write(it, il, 2, PEM_HPKE_STERN_KEM_PUB, out_path ? out_path : "-");
                explicit_bzero(&priv, sizeof(priv));
            }
            pem_key_free(&pk);
            return;
        }
    }

    PemKey k; pem_key_load(&k, in_path);

    /* TODO #374: an OPRF server key has --text but no public half; it fell
     * through to "unrecognised PEM label" here. */
    if (strcmp(k.label, PEM_OPRF_PRIV) == 0) {
        if (g_pkey_check) { pem_key_free(&k); return; }   /* decoded; no public half */
        if (!text) die("pkey --pubout: oprf has no public key");
        printf("%-10s: %s\n", "algorithm", "oprf");
        printf("%-10s: %d\n", "bits", gf_key_width(&k));   /* TODO #385: the key's own */
        print_param_lines("oprf", gf_key_width(&k));
        pem_key_free(&k);
        return;
    }

    /* Detect algo from label */
    static const struct { const char *priv_label; const char *pub_label;
                          const char *algo; int is_classical; } algos[] = {
        { PEM_HKEX_GF_PRIV,    PEM_HKEX_GF_PUB,    "hkex-gf",    1 },
        { PEM_HPKS_PRIV,       PEM_HPKS_PUB,        "hpks",       1 },
        { PEM_HPKS_NL_PRIV,    PEM_HPKS_NL_PUB,     "hpks-nl",    1 },
        { PEM_HPKE_PRIV,       PEM_HPKE_PUB,        "hpke",       1 },
        { PEM_HPKE_NL_PRIV,    PEM_HPKE_NL_PUB,     "hpke-nl",    1 },
        { PEM_HPKE_NL3_PRIV,   PEM_HPKE_NL3_PUB,    "hpke-nl3",   1 },
        { PEM_HKEX_RNL_PRIV,   PEM_HKEX_RNL_PUB,   "hkex-rnl",   0 },
        { PEM_HPKS_STERN_PRIV, PEM_HPKS_STERN_PUB, "hpks-stern", 2 },
        { PEM_HPKE_STERN_PRIV, PEM_HPKE_STERN_PUB, "hpke-stern", 2 },
        { PEM_HPKS_WOTS_PRIV,  PEM_HPKS_WOTS_PUB,  "hpks-wots",  3 },
        { PEM_HPKS_XMSS_PRIV,  PEM_HPKS_XMSS_PUB,  "hpks-xmss",  4 },
        { NULL, NULL, NULL, 0 }
    };

    int ai = -1;
    for (int i = 0; algos[i].algo; i++) {
        if (strcmp(k.label, algos[i].priv_label) == 0) { ai = i; break; }
    }
    if (ai < 0) dief("pkey: unrecognised PEM label: %s", k.label);

    const char *algo = algos[ai].algo;
    int kind = algos[ai].is_classical;  /* 1=classical, 0=rnl, 2=stern */

    /* ── Classical GF algorithms ─── */
    if (kind == 1) {
        if (k.n_items != 3) die("pkey: malformed classical private key");
        int gn = gf_key_width(&k);   /* TODO #383 */
        BitArray priv = BA_INIT, pub = BA_INIT;
        ba_from_ra_n(&priv, k.vals[0], k.vlens[0], gn);
        ba_from_ra_n(&pub,  k.vals[1], k.vlens[1], gn);

        if (text) {
            printf("%-10s: %s\n", "algorithm", algo);
            printf("%-10s: %d\n", "bits", gn);
            print_hex_field("private", priv.b, (size_t)gn / 8);
            print_hex_field("public",  pub.b,  (size_t)gn / 8);
            print_param_lines(algo, gn);
        } else {
            uint8_t ip[DER_INT_LEN(KEYBYTES)], in[8]; size_t lp, ln;
            der_ba(&pub, ip, &lp); der_i_uint((uint64_t)gn, in, &ln);
            const uint8_t *it[2] = {ip, in}; size_t il[2] = {lp, ln};
            seq_and_write(it, il, 2, algos[ai].pub_label, out_path);
        }
    }

    /* ── HKEX-RNL ─── */
    else if (kind == 0) {
        if (k.n_items < 3) die("pkey: malformed RNL private key");
        const int n = rnl_key_n(&k, 2, "pkey: HKEX-RNL private key");
        rnl_poly_t s_poly, m_poly, C_poly;
        poly_unpack(s_poly, k.vals[0], k.vlens[0], n, 4);
        poly_unpack(m_poly, k.vals[1], k.vlens[1], n, 4);

        /* Extract Alice's nonce n_A (index 3); zero if absent (old key format) */
        uint8_t n_A[KEYBYTES];
        memset(n_A, 0, KEYBYTES);
        if (k.n_items >= 4 && k.vlens[3] <= KEYBYTES)
            memcpy(n_A + KEYBYTES - k.vlens[3], k.vals[3], k.vlens[3]);

        if (text) {
            uint8_t s_buf[RNL_N * 4];
            poly_pack(s_buf, s_poly, n, 4);
            printf("%-10s: %s\n", "algorithm", algo);
            printf("%-10s: %d\n", "n", n);   /* was a literal 256 (TODO #374) */
            printf("%-10s: ", "s_packed");
            for (size_t j = 0; j < (size_t)n * 4; j++) printf("%02x", s_buf[j]);
            putchar('\n');
            /* TODO #387: C and n_A as well, as Go and Python print them */
            {
                rnl_poly_t ms;
                uint8_t C_buf[RNL_N * 2];
                rnl_poly_mul_dim(ms, m_poly, s_poly, n);
                rnl_round_dim(C_poly, ms, RNL_Q, RNL_P, n);
                poly_pack(C_buf, C_poly, n, 2);
                printf("%-10s: ", "C_packed");
                for (size_t j = 0; j < (size_t)n * 2; j++) printf("%02x", C_buf[j]);
                putchar('\n');
            }
            if (k.n_items >= 4) print_hex_field("n_A", n_A, KEYBYTES);
            print_param_lines(algo, n);
        } else {
            /* Derive C = round_p(m * s) */
            rnl_poly_t ms;
            rnl_poly_mul_dim(ms, m_poly, s_poly, n);
            rnl_round_dim(C_poly, ms, RNL_Q, RNL_P, n);

            uint8_t C_buf[RNL_N * 2], m_buf[RNL_N * 4];
            poly_pack(C_buf, C_poly, n, 2);
            poly_pack(m_buf, m_poly, n, 4);

            size_t ic_sz = DER_INT_LEN((size_t)n * 2);
            size_t im_sz = DER_INT_LEN((size_t)n * 4);
            size_t ina_sz = DER_INT_LEN(KEYBYTES);
            uint8_t *ic_der = malloc(ic_sz), *im_der = malloc(im_sz), *ina_der = malloc(ina_sz);
            uint8_t in_der[8]; size_t lc, lm, ln, lna;
            if (!ic_der || !im_der || !ina_der) die("out of memory");
            der_int_enc(C_buf, (size_t)n * 2, ic_der, &lc);
            der_int_enc(m_buf, (size_t)n * 4, im_der, &lm);
            der_i_rnl_n(n, in_der, &ln);
            der_int_enc(n_A, KEYBYTES, ina_der, &lna);
            const uint8_t *it[4] = {ic_der, im_der, in_der, ina_der};
            size_t il[4] = {lc, lm, ln, lna};
            seq_and_write(it, il, 4, PEM_HKEX_RNL_PUB, out_path);
            explicit_bzero(n_A, KEYBYTES);
            free(ic_der); free(im_der); free(ina_der);
        }
    }

    /* ── HPKS-WOTS-F one-time ─── */
    else if (kind == 3) {
        if (k.n_items < 1) die("pkey: malformed WOTS private key");
        BitArray seed_ba = BA_INIT;
        ba_from_ra(&seed_ba, k.vals[0], k.vlens[0]);
        uint32_t leaf_idx = (k.n_items >= 2)
            ? (uint32_t)parse_be_uint(k.vals[1], k.vlens[1]) : 0;
        BitArray sk[WOTS_L], pk[WOTS_L]; ba_init_array(sk, WOTS_L); ba_init_array(pk, WOTS_L);
        hpks_wots_keygen(sk, pk, seed_ba.b, leaf_idx);
        if (text) {
            printf("%-10s: %s\n", "algorithm", algo);
            printf("%-10s: %u\n", "leaf_idx", (unsigned)leaf_idx);   /* TODO #386 */
        } else {
            uint8_t blob[WOTS_L * KEYBYTES];
            wots_blob_pack(blob, pk);
            uint8_t *ib = (uint8_t *)malloc(DER_INT_LEN(sizeof blob));
            uint8_t iell[DER_INT_LEN(8)];
            size_t lb, lell;
            if (!ib) die("out of memory");
            der_int_enc(blob, sizeof blob, ib, &lb);
            der_i_uint(WOTS_L, iell, &lell);
            const uint8_t *it[2] = {ib, iell}; size_t il[2] = {lb, lell};
            seq_and_write(it, il, 2, PEM_HPKS_WOTS_PUB, out_path);
            free(ib);
        }
    }

    /* ── HPKS-XMSS-F ─── */
    else if (kind == 4) {
        if (k.n_items < 4) die("pkey: malformed XMSS private key");
        int h_val = xmss_decode_h(k.vals[1], k.vlens[1], "pkey", "height");
        size_t num_leaves = (size_t)1 << h_val;
        size_t blob_len = num_leaves * KEYBYTES;
        uint8_t *flat = (uint8_t *)malloc(blob_len);
        if (!flat) die("out of memory");
        xmss_blob_align(flat, blob_len, k.vals[3], k.vlens[3]);
        uint8_t root[KEYBYTES];
        haccum_root((const uint8_t (*)[KEYBYTES])flat, num_leaves, root);
        free(flat);
        if (text) {
            printf("%-10s: %s\n", "algorithm", algo);
            printf("%-10s: %d (%zu leaves)\n", "h", h_val, num_leaves);   /* TODO #386 */
            print_hex_field("root", root, KEYBYTES);
        } else {
            uint8_t ir[DER_INT_LEN(KEYBYTES)], ih[DER_INT_LEN(8)];
            size_t lr, lh;
            der_i32(root, ir, &lr);
            der_i_uint((uint64_t)h_val, ih, &lh);
            const uint8_t *it[2] = {ir, ih}; size_t il[2] = {lr, lh};
            seq_and_write(it, il, 2, PEM_HPKS_XMSS_PUB, out_path);
        }
    }

    /* ── Stern-F algorithms ─── */
    else {
        if (k.n_items != 3) die("pkey: malformed Stern private key");
        int sn = stern_key_width(&k);   /* TODO #383 stage 2: the key's N */
        if (stern_is_long(sn)) {        /* TODO #382: the long form */
            uint8_t le[STERN_L_MAXB], lseed[STERN_L_MAXB], lsyn[STERN_L_MAXB];
            stern_l_field(le, &k, 0, sn);
            stern_l_field(lseed, &k, 1, sn);
            if (text) {
                printf("%-10s: %s\n", "algorithm", algo);
                printf("%-10s: %d\n", "n", sn);
                print_hex_field("e_int", le,    (size_t)sn / 8);
                print_hex_field("seed",  lseed, (size_t)sn / 8);
                print_param_lines(algo, sn);
            } else {
                stern_l_syndrome(lsyn, lseed, le, sn);
                stern_l_write_key(lsyn, lseed, sn, algos[ai].pub_label, out_path);
            }
            pem_key_free(&k);
            return;
        }
        BitArray e = BA_INIT, seed = BA_INIT;
        ba_from_ra_n(&e,    k.vals[0], k.vlens[0], sn);
        ba_from_ra_n(&seed, k.vals[1], k.vlens[1], sn);

        if (text) {
            printf("%-10s: %s\n", "algorithm", algo);
            printf("%-10s: %d\n", "n", sn);
            print_hex_field("e_int", e.b,    (size_t)sn / 8);
            print_hex_field("seed",  seed.b, (size_t)sn / 8);
            print_param_lines(algo, sn);
        } else {
            uint8_t syndr[SDF_SYNBYTES];
            stern_syndrome(syndr, &seed, &e);

            /* The N/2-bit syndrome as an N-bit DER INTEGER where syndrome bit
             * i (= row i parity) occupies integer bit i -- matching Python/Go. */
            BitArray syn_ba = BA_INIT;
            syndr_to_ba_w(&syn_ba, syndr, sn);

            uint8_t isyn[DER_INT_LEN(KEYBYTES)], is[DER_INT_LEN(KEYBYTES)], in[8];
            size_t lsyn, ls, ln;
            der_ba(&syn_ba, isyn, &lsyn);
            der_ba(&seed, is, &ls);
            der_i_uint((uint64_t)sn, in, &ln);
            const uint8_t *it[3] = {isyn, is, in};
            size_t il[3] = {lsyn, ls, ln};
            seq_and_write(it, il, 3, algos[ai].pub_label, out_path);
        }
    }

    pem_key_free(&k);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * TODO #167: hybrid HKEX-RNL + HPKE-Stern-KEM combiner (port of TODO #162)
 * ───────────────────────────────────────────────────────────────────────────── */

/* Pack a QcPoly into QCMDPC_RBYTES big-endian bytes. */
static void qcpoly_to_be(uint8_t out[QCMDPC_RBYTES], const QcPoly *p)
{
    int i, k;
    memset(out, 0, QCMDPC_RBYTES);
    for (i = 0; i < QCMDPC_RWORDS; i++)
        for (k = 0; k < 8 && i*8+k < QCMDPC_RBYTES; k++)
            out[i*8+k] = (uint8_t)(p->w[i] >> (k*8));
}

/* Unpack QCMDPC_RBYTES big-endian bytes into a QcPoly. */
static void qcpoly_from_be(QcPoly *p, const uint8_t in[QCMDPC_RBYTES])
{
    int i, k;
    qcp_zero(p);
    for (i = 0; i < QCMDPC_RWORDS; i++)
        for (k = 0; k < 8 && i*8+k < QCMDPC_RBYTES; k++)
            p->w[i] |= (uint64_t)in[i*8+k] << (k*8);
}

/* qcpoly_to_be/qcpoly_from_be produce/consume the little-endian-swapped byte
 * layout used by the HPKE-Stern-KEM PUBLIC/PRIVATE KEY and CIPHERTEXT wire
 * formats (matching Python's `int.from_bytes(x.to_bytes(rb,'little'),'big')`
 * convention in _encode_kem_pubkey/_encode_kem_privkey/_encode_kem_ct).
 *
 * The hybrid-rnl-stern combiner (TODO #162 §11.16) and its RESPONSE PEM's
 * `syn` field do NOT use that convention — Python's _hybrid_rnl_stern_combine
 * and _encode_hybrid_response/_decode_hybrid_response serialize syn/h_pub via
 * a plain `.to_bytes(rb, 'big')` on the natural (unswapped) integer. Use
 * qcpoly_to_natural_be/qcpoly_from_natural_be for those instead. */
static void qcpoly_to_natural_be(uint8_t out[QCMDPC_RBYTES], const QcPoly *p)
{
    uint8_t le[QCMDPC_RBYTES];
    int i;
    qcpoly_to_be(le, p);
    for (i = 0; i < QCMDPC_RBYTES; i++) out[i] = le[QCMDPC_RBYTES - 1 - i];
}

static void qcpoly_from_natural_be(QcPoly *p, const uint8_t in[QCMDPC_RBYTES])
{
    uint8_t le[QCMDPC_RBYTES];
    int i;
    for (i = 0; i < QCMDPC_RBYTES; i++) le[i] = in[QCMDPC_RBYTES - 1 - i];
    qcpoly_from_be(p, le);
}

/* Load a HPKE-Stern-KEM public key PEM (SEQUENCE(h_pub[66], r)) into pub. */
static void kem_pub_load(QcMdpcPub *pub, const char *path)
{
    PemKey pk; pem_key_load(&pk, path);
    if (strcmp(pk.label, PEM_HPKE_STERN_KEM_PUB) != 0)
        dief("kex: --their-kem must be a HPKE-STERN-KEM PUBLIC KEY PEM (got %s)", pk.label);
    if (pk.n_items < 2) die("kex: malformed HPKE-Stern-KEM public key");
    uint8_t hpb[QCMDPC_RBYTES];
    der_right_align(hpb, QCMDPC_RBYTES, pk.vals[0], pk.vlens[0]);
    qcpoly_from_be(&pub->h_pub, hpb);
    pem_key_free(&pk);
}

/* Load a HPKE-Stern-KEM private key PEM into priv (and derive pub). */
static void kem_priv_load(QcMdpcPriv *priv, QcMdpcPub *pub, const char *path)
{
    PemKey pk; pem_key_load(&pk, path);
    if (strcmp(pk.label, PEM_HPKE_STERN_KEM_PRIV) != 0)
        dief("kex: --our-kem must be a HPKE-STERN-KEM PRIVATE KEY PEM (got %s)", pk.label);
    if (pk.n_items < 6) die("kex: malformed HPKE-Stern-KEM private key");
    uint8_t h0b[QCMDPC_RBYTES], h1b[QCMDPC_RBYTES];
    der_right_align(h0b, QCMDPC_RBYTES, pk.vals[0], pk.vlens[0]);
    der_right_align(h1b, QCMDPC_RBYTES, pk.vals[1], pk.vlens[1]);
    qcpoly_from_be(&priv->h0, h0b);
    qcpoly_from_be(&priv->h1, h1b);
    int d = qcmdpc_decode_d(pk.vals[5], pk.vlens[5], "kex");
    uint8_t s0b[QCMDPC_D*2], s1b[QCMDPC_D*2];
    der_right_align(s0b, (size_t)d*2, pk.vals[2], pk.vlens[2]);
    der_right_align(s1b, (size_t)d*2, pk.vals[3], pk.vlens[3]);
    int k2;
    for (k2 = 0; k2 < d && k2 < QCMDPC_D; k2++) {
        priv->sup0[k2] = (uint16_t)(((uint16_t)s0b[k2*2]<<8)|s0b[k2*2+1]);
        priv->sup1[k2] = (uint16_t)(((uint16_t)s1b[k2*2]<<8)|s1b[k2*2+1]);
    }
    pem_key_free(&pk);
    if (pub) {
        QcPoly h0_inv;
        if (!qcp_inv(&h0_inv, &priv->h0)) die("kex: --our-kem h0 not invertible");
        qcp_mul(&pub->h_pub, &priv->h1, &h0_inv);
    }
}

/* Unpack a packed 2-bit-per-coefficient hint (n/8 bytes) into n/2 raw
 * per-coefficient bytes (values 0..3), matching Python's `hint_used` transcript
 * representation used by the combiner (bytes(hint_used) in _hybrid_rnl_stern_combine). */
static void rnl_hint_to_raw(uint8_t raw[RNL_N / 2], const uint8_t hint[RNL_N / 8], int n)
{
    int i;
    for (i = 0; i < n / 2; i++)
        raw[i] = (hint[i / 4] >> ((i % 4) * 2)) & 3;
}

/* The contributory KDF over a reconciled K_raw (LSB-first, rnl_agree_dim's
 * layout) at ring dimension n: K_raw is serialised big-endian at
 * rnl_key_bits(n) / 8 bytes, as Python's rnl_contributory_kdf(K.uint,
 * _rnl_key_bits(n), n_a, n_b) does -- 32 bytes on every ring of at least 256,
 * n / 8 below (TODO #383 stage 4). */
static void rnl_kraw_kdf(uint8_t out[KEYBYTES], BitArray *K, int n,
                         const uint8_t n_A[KEYBYTES], const uint8_t n_B[KEYBYTES])
{
    const int kb = rnl_key_bits(n) / 8;
    uint8_t rev[KEYBYTES];
    int i;
    for (i = 0; i < kb; i++) rev[i] = K->b[kb - 1 - i];
    rnl_contributory_kdf_len(out, rev, (size_t)kb, n_A, n_B);
    explicit_bzero(rev, sizeof rev);
    explicit_bzero(K, sizeof *K);
}

/* A response's hint field (big-endian, Python's packing) into rnl_agree_dim's
 * LSB-first n/8 bytes. */
static void rnl_hint_from_der(uint8_t hint[RNL_N / 8], const uint8_t *v, size_t vl, int n)
{
    uint8_t hint_rev[RNL_N / 8];
    const size_t hb = (size_t)n / 8;
    size_t i;
    memset(hint_rev, 0, sizeof hint_rev);
    if (vl > hb) { v += vl - hb; vl = hb; }
    memcpy(hint_rev + hb - vl, v, vl);
    for (i = 0; i < hb; i++) hint[i] = hint_rev[hb - 1 - i];
}

/* hybrid_rnl_stern_combine implements the SP 800-227 §4.6-style IND-CCA-preserving
 * key combiner from TODO #162/§11.16, ported bit-for-bit from Python's
 * _hybrid_rnl_stern_combine:
 *   K = HFSCX-256-DS(0x05, K1 || K2 || C_A || m_A || C_B || hint || h_pub || syn ||
 *                     c1 || "HERRADURA-HYBRID-RNL-STERN-v2")
 * (c1 and v2 since TODO #447.)
 * K1 and K2 are each KEYBYTES (32) bytes, big-endian. */
static void hybrid_rnl_stern_combine(uint8_t out[KEYBYTES],
                                      const uint8_t K1[KEYBYTES], const uint8_t K2[KEYBYTES],
                                      const rnl_poly_t C_A, const rnl_poly_t m_A,
                                      const rnl_poly_t C_B, const uint8_t hint_used[RNL_N / 2],
                                      const QcPoly *h_pub, const QcPoly *syn,
                                      const uint8_t c1[QCMDPC_MBYTES], int n)
{
    /* v2 since TODO #447: the KEM ciphertext gained c1, and it is bound here. */
    static const char TAG[] = "HERRADURA-HYBRID-RNL-STERN-v2";
    uint8_t C_A_buf[RNL_N * 2], m_A_buf[RNL_N * 4], C_B_buf[RNL_N * 2];
    uint8_t h_pub_buf[QCMDPC_RBYTES], syn_buf[QCMDPC_RBYTES];
    const size_t cb = (size_t)n * 2, mb = (size_t)n * 4, hb = (size_t)n / 2;
    poly_pack(C_A_buf, C_A, n, 2);
    poly_pack(m_A_buf, m_A, n, 4);
    poly_pack(C_B_buf, C_B, n, 2);
    qcpoly_to_natural_be(h_pub_buf, h_pub);
    qcpoly_to_natural_be(syn_buf, syn);

    size_t total = KEYBYTES + KEYBYTES + cb + mb + cb + hb +
                   QCMDPC_RBYTES + QCMDPC_RBYTES + QCMDPC_MBYTES + (sizeof(TAG) - 1);
    uint8_t *data = malloc(total);
    if (!data) die("out of memory");
    size_t off = 0;
    memcpy(data + off, K1, KEYBYTES);              off += KEYBYTES;
    memcpy(data + off, K2, KEYBYTES);               off += KEYBYTES;
    memcpy(data + off, C_A_buf, cb);                 off += cb;
    memcpy(data + off, m_A_buf, mb);                 off += mb;
    memcpy(data + off, C_B_buf, cb);                 off += cb;
    memcpy(data + off, hint_used, hb);               off += hb;
    memcpy(data + off, h_pub_buf, QCMDPC_RBYTES);    off += QCMDPC_RBYTES;
    memcpy(data + off, syn_buf, QCMDPC_RBYTES);      off += QCMDPC_RBYTES;
    memcpy(data + off, c1, QCMDPC_MBYTES);           off += QCMDPC_MBYTES;
    memcpy(data + off, TAG, sizeof(TAG) - 1);        off += sizeof(TAG) - 1;

    hfscx_256_ds(0x05, data, off, NULL, out);
    explicit_bzero(data, total);
    free(data);
}

/* rnl_sp800227_kdf: HKEX-RNL's opt-in context-bound KDF (`kex --kdf sp800227`,
 * TODO #165; ported from Python's _hkex_rnl_sp800227_kdf by TODO #442):
 *   K' = HFSCX-256-DS(0x06, K || C_A || m_A || C_B || hint_used ||
 *                     "HERRADURA-HKEX-RNL-SP800227-v1")
 * K is the contributory KDF's KEYBYTES-byte output, big-endian; the polynomials
 * are packed as in hybrid_rnl_stern_combine, and hint_used is n/2 bytes, one
 * 2-bit reconciliation value per byte. */
static void rnl_sp800227_kdf(uint8_t out[KEYBYTES], const uint8_t K[KEYBYTES],
                             const rnl_poly_t C_A, const rnl_poly_t m_A,
                             const rnl_poly_t C_B, const uint8_t hint_used[RNL_N / 2], int n)
{
    static const char TAG[] = "HERRADURA-HKEX-RNL-SP800227-v1";
    const size_t cb = (size_t)n * 2, mb = (size_t)n * 4, hb = (size_t)n / 2;
    size_t total = KEYBYTES + cb + mb + cb + hb + (sizeof(TAG) - 1);
    uint8_t *data = malloc(total);
    if (!data) die("out of memory");
    size_t off = 0;
    memcpy(data + off, K, KEYBYTES);        off += KEYBYTES;
    poly_pack(data + off, C_A, n, 2);       off += cb;
    poly_pack(data + off, m_A, n, 4);       off += mb;
    poly_pack(data + off, C_B, n, 2);       off += cb;
    memcpy(data + off, hint_used, hb);      off += hb;
    memcpy(data + off, TAG, sizeof(TAG) - 1); off += sizeof(TAG) - 1;
    hfscx_256_ds(0x06, data, off, NULL, out);
    explicit_bzero(data, total);
    free(data);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * kex
 * ───────────────────────────────────────────────────────────────────────────── */

/* TODO #456: the responder step takes no --our.  It publishes hint[i], a 2-bit
   readout of (s_B * lift(C_A))[i] for n/2 coefficients, and C_A is PEER-SUPPLIED,
   so a REUSED s_B is recovered outright -- three handshakes whose C_A's are each
   individually uniform over Z_p^n suffice, and no per-element guard sees it.
   The responder never needed a stored key: C_B = round_p(m_A * s_B) is derived
   from ALICE's m_blind.  Refusing --our rather than ignoring it keeps an old
   script from silently passing a key that is no longer read. */
static void kex_no_responder_key(const char *algo, const char *our_path)
{
    if (our_path)
        dief("kex %s: the responder step takes no --our (TODO #456): its "
             "HKEX-RNL private key is sampled per handshake and discarded, so "
             "there is no key to reuse.  Re-run without --our; `--their` stays "
             "the peer's PUBLIC KEY and `--out` the RESPONSE PEM.  (--our is "
             "still required for the initiator's completing step, where "
             "`--their` is a RESPONSE PEM.)", algo);
}

/* The steps that DO read a stored key: --our stopped being checked up front
   when the responder stopped taking one (TODO #456). */
static void kex_require_our(const char *algo, const char *our_path,
                            const char *role)
{
    if (!our_path)
        dievf("kex %s: --our required (%s)", algo, role);
}

static void cmd_kex(int argc, char **argv)
{
    const char *algo       = get_arg(argc, argv, "--algo");
    const char *our_path   = get_arg(argc, argv, "--our");
    const char *their_path = get_arg(argc, argv, "--their");
    const char *out_path   = get_arg(argc, argv, "--out");
    const char *kdf        = get_arg(argc, argv, "--kdf");
    const char *their_kem  = get_arg(argc, argv, "--their-kem");
    const char *our_kem    = get_arg(argc, argv, "--our-kem");
    if (!algo || !their_path || !out_path)
        die("kex: --algo, --their, --out required");
    /* TODO #456: --our is no longer required here, because the RESPONDER step
       does not take one -- its HKEX-RNL private key is sampled per handshake.
       Every step that still reads a stored key requires it itself, and the
       responder step REFUSES one (kex_no_responder_key below). */
    /* TODO #269: `none` is Python's DEFAULT value for this flag, and was a hard
       error here -- so a command line copied from the Python CLI's own help text
       failed against this one.  Accept it, and normalise it to "flag absent" so
       the `if (kdf)` sites below keep reading as "apply the post-hash".  Any
       other value is still refused.  `sp800227` (TODO #165, ported by #442)
       binds the public transcript into an HKEX-RNL session key; it is tracked
       in kdf_sp and leaves `kdf` NULL, so no post-hash site applies it twice. */
    int kdf_sp = 0;
    if (kdf && strcmp(kdf, "none") == 0)
        kdf = NULL;
    else if (kdf && strcmp(kdf, "sp800227") == 0) {
        if (strcmp(algo, "hkex-rnl") != 0)
            die("kex: --kdf sp800227 is only defined for --algo hkex-rnl (TODO #165)");
        kdf = NULL;
        kdf_sp = 1;
    } else if (kdf && strcmp(kdf, "hfscx-256") != 0)
        dief("kex: unsupported --kdf value: %s (choices: none, hfscx-256, sp800227)", kdf);

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    /* ── HKEX-GF ─── */
    if (strcmp(algo, "hkex-gf") == 0) {
        PemKey our, their;
        kex_require_our("hkex-gf", our_path, "our HKEX-GF private key");
        pem_key_load(&our,   our_path);
        pem_key_load(&their, their_path);
        if (our.n_items < 1)   die("kex: malformed our private key");
        if (their.n_items < 1) die("kex: malformed their public key");
        /* TODO #383: at our key's width; their key must be that width too. */
        int gn = gf_key_width(&our);
        check_item_gf_width(&their, their.n_items - 1, gn, "kex: their public key", "our private key");
        BitArray priv = BA_INIT, pub_theirs = BA_INIT, sk = BA_INIT;
        ba_from_ra_n(&priv,       our.vals[0],   our.vlens[0],   gn);
        ba_from_ra_n(&pub_theirs, their.vals[0], their.vlens[0], gn);
        if (!gf_pub_is_valid(&pub_theirs))
            die("kex: their public key is the GF(2^n)* identity/zero element "
                "(rejected: degenerate key)");
        gf_pow_ba(&sk, &pub_theirs, &priv);
        pem_key_free(&our); pem_key_free(&their);

        /* Apply KDF if requested: sk = HFSCX-256(sk at n/8 bytes).  TODO #389:
         * the session key is the WHOLE 256-bit digest at every n and the PEM
         * declares n = 256 (sk.nbits), as HKEX-RNL's session key already does;
         * without --kdf it is the raw n-bit g^ab, declared n. */
        if (kdf) {
            uint8_t kdf_out[32];
            hfscx_256(sk.b, (size_t)gn / 8, NULL, kdf_out);
            ba_zero_w(&sk, 256);
            memcpy(sk.b, kdf_out, 32);
            explicit_bzero(kdf_out, sizeof(kdf_out));
        }

        const uint8_t *sk_start; size_t sk_len;
        {   /* minimal octets of sk at its own width */
            size_t nb = (size_t)sk.nbits / 8, i0 = 0;
            while (i0 + 1 < nb && sk.b[i0] == 0) i0++;
            sk_start = sk.b + i0; sk_len = nb - i0;
        }
        uint8_t isk[DER_INT_LEN(KEYBYTES)], in[8]; size_t lsk, ln;
        der_int_enc(sk_start, sk_len, isk, &lsk);
        der_i_uint((uint64_t)sk.nbits, in, &ln);
        const uint8_t *it[2] = {isk, in}; size_t il[2] = {lsk, ln};
        seq_and_write(it, il, 2, PEM_SESSION_KEY, out_path);
        explicit_bzero(&sk, sizeof(sk));
        fclose(urnd); return;
    }

    /* ── HKEX-RNL ─── */
    if (strcmp(algo, "hkex-rnl") == 0) {
        PemKey their;
        pem_key_load(&their, their_path);

        if (strcmp(their.label, PEM_HKEX_RNL_PUB) == 0) {
            /* ── Step 1: Bob responds to Alice's public key ── */
            kex_no_responder_key("hkex-rnl", our_path);
            if (their.n_items < 2) die("kex rnl: malformed their public key");
            const int n = rnl_key_n(&their, 2, "kex rnl: their public key");

            rnl_poly_t s_B, m_A, C_A, C_B;
            poly_unpack(C_A, their.vals[0], their.vlens[0], n, 2);
            poly_unpack(m_A, their.vals[1], their.vlens[1], n, 4);

            /* Extract Alice's contributory nonce n_A (field 3 of pub key) */
            uint8_t n_A[KEYBYTES];
            memset(n_A, 0, KEYBYTES);
            if (their.n_items >= 4 && their.vlens[3] <= KEYBYTES)
                memcpy(n_A + KEYBYTES - their.vlens[3], their.vals[3], their.vlens[3]);

            pem_key_free(&their);

            if (!rnl_validate_m_blind(m_A, n))
                die("kex hkex-rnl: peer m_blind failed entropy check — possible substitution attack");

            /* TODO #456: sample (s_B, C_B = round_p(m_A * s_B)) for THIS
               handshake.  A stored s_B would be recovered from the hint. */
            rnl_keygen_dim(s_B, C_B, m_A, urnd, n);

            /* Compute K_B and hint via Peikert reconciliation */
            BitArray K_B = BA_INIT;
            uint8_t hint[RNL_N / 8];
            if (!rnl_validate_pub(C_A, n))
                die("kex hkex-rnl: peer C failed entropy check (rejected: degenerate key)");
            rnl_agree_dim(&K_B, s_B, C_A, NULL, hint, n);

            /* Bob's contributory nonce n_B */
            uint8_t n_B[KEYBYTES];
            if (fread(n_B, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");

            /* Contributory KDF: final_key = HFSCX-256(K_B_big_endian || n_A || n_B) */
            uint8_t K_B_kdf[KEYBYTES];
            rnl_kraw_kdf(K_B_kdf, &K_B, n, n_A, n_B);
            explicit_bzero(n_A, KEYBYTES);

            /* Encode RESPONSE: K_B, C_B_packed, hint, n, hint_len, n_B */
            uint8_t C_B_buf[RNL_N * 2];
            const size_t cbl = (size_t)n * 2, hbl = (size_t)n / 8;
            poly_pack(C_B_buf, C_B, n, 2);

            /* K_B_kdf is already big-endian (HFSCX-256 output); encode directly.
             * hint is LSB-first (rnl_reconcile_bits) — reverse for Python compat. */

            /* Apply optional extra KDF if requested */
            if (kdf) {
                uint8_t kdf_out[KEYBYTES];
                hfscx_256(K_B_kdf, KEYBYTES, NULL, kdf_out);
                memcpy(K_B_kdf, kdf_out, KEYBYTES);
                explicit_bzero(kdf_out, sizeof(kdf_out));
            } else if (kdf_sp) {
                uint8_t hint_used[RNL_N / 2], kdf_out[KEYBYTES];
                rnl_hint_to_raw(hint_used, hint, n);
                rnl_sp800227_kdf(kdf_out, K_B_kdf, C_A, m_A, C_B, hint_used, n);
                memcpy(K_B_kdf, kdf_out, KEYBYTES);
                explicit_bzero(kdf_out, sizeof(kdf_out));
            }

            uint8_t hint_rev[RNL_N / 8];
            { size_t ri; for (ri = 0; ri < hbl; ri++) hint_rev[ri] = hint[hbl-1-ri]; }

            /* Minimum-width encoding for the session key */
            size_t kb_len = KEYBYTES;
            const uint8_t *kb_start = K_B_kdf;
            while (kb_len > 1 && *kb_start == 0) { kb_start++; kb_len--; }

            uint8_t ik[DER_INT_LEN(KEYBYTES)];
            size_t ic_sz = DER_INT_LEN(cbl);
            size_t inb_sz = DER_INT_LEN(KEYBYTES);
            uint8_t *ic_der = malloc(ic_sz), *inb_der = malloc(inb_sz);
            uint8_t ih[DER_INT_LEN(RNL_N / 8)], in1[8], in2[8];
            size_t lk, lc, lh, ln1, ln2, lnb;
            if (!ic_der || !inb_der) die("out of memory");
            der_int_enc(kb_start,          kb_len,          ik,      &lk);
            der_int_enc(C_B_buf,    cbl,             ic_der,  &lc);
            der_int_enc(hint_rev,   hbl,             ih,      &lh);
            der_i_rnl_n(n, in1, &ln1);
            der_i_rnl_hintlen(n, in2, &ln2);  /* len(hint_used) == n/2 */
            der_int_enc(n_B, KEYBYTES, inb_der, &lnb);
            const uint8_t *it[6] = {ik, ic_der, ih, in1, in2, inb_der};
            size_t il[6] = {lk, lc, lh, ln1, ln2, lnb};
            seq_and_write(it, il, 6, PEM_RNL_RESPONSE, out_path);
            explicit_bzero(n_B, KEYBYTES);
            /* TODO #456: s_B belongs to this handshake only. */
            explicit_bzero(s_B, sizeof(s_B));
            free(ic_der); free(inb_der);

        } else if (strcmp(their.label, PEM_RNL_RESPONSE) == 0) {
            /* ── Step 2: Alice completes the handshake ── */
            kex_require_our("hkex-rnl", our_path,
                            "the initiator's own HKEX-RNL private key");
            PemKey our; pem_key_load(&our, our_path);
            if (our.n_items < 2)   die("kex rnl: malformed our private key");
            if (their.n_items < 5) die("kex rnl: malformed RNL response");
            const int n = rnl_key_n(&our, 2, "kex rnl: our private key");
            /* n is field 3 of a response */
            rnl_same_ring(n, rnl_key_n(&their, 3, "kex rnl: RNL response"), "response");

            rnl_poly_t s_A, C_B, m_A;
            poly_unpack(s_A, our.vals[0],   our.vlens[0],   n, 4);
            poly_unpack(m_A, our.vals[1],   our.vlens[1],   n, 4);
            poly_unpack(C_B, their.vals[1], their.vlens[1], n, 2);

            /* Extract Alice's n_A from her private key (field 3) */
            uint8_t n_A[KEYBYTES];
            memset(n_A, 0, KEYBYTES);
            if (our.n_items >= 4 && our.vlens[3] <= KEYBYTES)
                memcpy(n_A + KEYBYTES - our.vlens[3], our.vals[3], our.vlens[3]);

            /* Extract Bob's n_B from RESPONSE (field 5) */
            uint8_t n_B[KEYBYTES];
            memset(n_B, 0, KEYBYTES);
            if (their.n_items >= 6 && their.vlens[5] <= KEYBYTES)
                memcpy(n_B + KEYBYTES - their.vlens[5], their.vals[5], their.vlens[5]);

            /* Unpack hint: DER is big-endian (Python: hint[n/8-1]=bits0-7 at LSB). */
            uint8_t hint[RNL_N / 8];
            rnl_hint_from_der(hint, their.vals[2], their.vlens[2], n);
            pem_key_free(&our); pem_key_free(&their);

            BitArray K_A = BA_INIT;
            if (!rnl_validate_pub(C_B, n))
                die("kex hkex-rnl: peer C failed entropy check (rejected: degenerate key)");
            rnl_agree_dim(&K_A, s_A, C_B, hint, NULL, n);

            /* Contributory KDF: final_key = HFSCX-256(K_A_raw || n_A || n_B) */
            uint8_t K_A_kdf[KEYBYTES];
            rnl_kraw_kdf(K_A_kdf, &K_A, n, n_A, n_B);
            explicit_bzero(n_A, KEYBYTES);
            explicit_bzero(n_B, KEYBYTES);

            /* Apply optional extra KDF if requested */
            if (kdf) {
                uint8_t kdf_out[KEYBYTES];
                hfscx_256(K_A_kdf, KEYBYTES, NULL, kdf_out);
                memcpy(K_A_kdf, kdf_out, KEYBYTES);
                explicit_bzero(kdf_out, sizeof(kdf_out));
            } else if (kdf_sp) {
                /* C_A is not in the response: re-derive it as Python does,
                   C_A = round_p(m_A * s_A). */
                rnl_poly_t C_A, ms;
                uint8_t hint_used[RNL_N / 2], kdf_out[KEYBYTES];
                rnl_poly_mul_dim(ms, m_A, s_A, n);
                rnl_round_dim(C_A, ms, RNL_Q, RNL_P, n);
                rnl_hint_to_raw(hint_used, hint, n);
                rnl_sp800227_kdf(kdf_out, K_A_kdf, C_A, m_A, C_B, hint_used, n);
                memcpy(K_A_kdf, kdf_out, KEYBYTES);
                explicit_bzero(kdf_out, sizeof(kdf_out));
                explicit_bzero(ms, sizeof ms);
            }

            /* Minimum-width big-endian for session key */
            size_t ka_len = KEYBYTES;
            const uint8_t *ka_start = K_A_kdf;
            while (ka_len > 1 && *ka_start == 0) { ka_start++; ka_len--; }
            uint8_t ik[DER_INT_LEN(KEYBYTES)], in[8]; size_t lk, ln;
            der_int_enc(ka_start, ka_len, ik, &lk);
            der_i_n256(in, &ln);
            const uint8_t *it[2] = {ik, in}; size_t il[2] = {lk, ln};
            seq_and_write(it, il, 2, PEM_SESSION_KEY, out_path);
            explicit_bzero(K_A_kdf, KEYBYTES);

        } else {
            pem_key_free(&their);
            dief("kex hkex-rnl: --their must be RNL PUBLIC KEY or RESPONSE PEM (got %s)",
                 their.label);
        }
        fclose(urnd); return;
    }

    /* ── hybrid-rnl-stern (TODO #167, port of TODO #162) ─── */
    if (strcmp(algo, "hybrid-rnl-stern") == 0) {
        PemKey their;
        pem_key_load(&their, their_path);

        if (strcmp(their.label, PEM_HKEX_RNL_PUB) == 0) {
            /* ── Step 1: Bob responds — encapsulator for both components ── */
            if (!their_kem)
                die("kex hybrid-rnl-stern: --their-kem required (Alice's HPKE-Stern-KEM public key)");
            kex_no_responder_key("hybrid-rnl-stern", our_path);
            if (their.n_items < 2) die("kex hybrid-rnl-stern: malformed their public key");
            /* TODO #383 stage 4 read the ring from our key; TODO #456 removed
             * that key, so the peer's public key is the only ring there is. */
            const int n = rnl_key_n(&their, 2, "kex hybrid-rnl-stern: their public key");

            rnl_poly_t s_B, m_A, C_A, C_B;
            poly_unpack(C_A, their.vals[0], their.vlens[0], n, 2);
            poly_unpack(m_A, their.vals[1], their.vlens[1], n, 4);

            uint8_t n_A[KEYBYTES];
            memset(n_A, 0, KEYBYTES);
            if (their.n_items >= 4 && their.vlens[3] <= KEYBYTES)
                memcpy(n_A + KEYBYTES - their.vlens[3], their.vals[3], their.vlens[3]);

            pem_key_free(&their);

            if (!rnl_validate_m_blind(m_A, n))
                die("kex hybrid-rnl-stern: peer m_blind failed entropy check — possible substitution attack");

            QcMdpcPub pub_kem;
            kem_pub_load(&pub_kem, their_kem);

            /* TODO #456: the RNL half's responder keypair, sampled per handshake. */
            rnl_keygen_dim(s_B, C_B, m_A, urnd, n);

            BitArray K1 = BA_INIT;
            uint8_t hint[RNL_N / 8];
            if (!rnl_validate_pub(C_A, n))
                die("kex hybrid-rnl-stern: peer C failed entropy check (rejected: degenerate key)");
            rnl_agree_dim(&K1, s_B, C_A, NULL, hint, n);

            uint8_t n_B[KEYBYTES];
            if (fread(n_B, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");

            uint8_t K1_kdf[KEYBYTES];
            rnl_kraw_kdf(K1_kdf, &K1, n, n_A, n_B);
            explicit_bzero(n_A, KEYBYTES);
            if (kdf) {
                uint8_t kdf_out[KEYBYTES];
                hfscx_256(K1_kdf, KEYBYTES, NULL, kdf_out);
                memcpy(K1_kdf, kdf_out, KEYBYTES);
                explicit_bzero(kdf_out, sizeof(kdf_out));
            }

            QcMdpcPrf prf;
            uint8_t seed_bytes[KEYBYTES];
            if (fread(seed_bytes, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");
            qcprf_init(&prf, seed_bytes);
            QcPoly syn;
            uint8_t c1[QCMDPC_MBYTES];
            BitArray K2 = BA_INIT;
            qcmdpc_encap(&syn, c1, &K2, &pub_kem, &prf);

            uint8_t hint_used[RNL_N / 2];
            rnl_hint_to_raw(hint_used, hint, n);

            uint8_t K[KEYBYTES];
            hybrid_rnl_stern_combine(K, K1_kdf, K2.b, C_A, m_A, C_B, hint_used,
                                      &pub_kem.h_pub, &syn, c1, n);
            explicit_bzero(K1_kdf, KEYBYTES);
            explicit_bzero(&K2, sizeof(K2));

            /* Encode RESPONSE: K, C_B, hint, n, hint_len, n_B, syn, c1, r */
            uint8_t C_B_buf[RNL_N * 2];
            const size_t cbl = (size_t)n * 2, hbl = (size_t)n / 8;
            poly_pack(C_B_buf, C_B, n, 2);
            uint8_t hint_rev[RNL_N / 8];
            { size_t rj; for (rj = 0; rj < hbl; rj++) hint_rev[rj] = hint[hbl-1-rj]; }
            uint8_t syn_buf[QCMDPC_RBYTES];
            qcpoly_to_natural_be(syn_buf, &syn);

            size_t k_len = KEYBYTES;
            const uint8_t *k_start = K;
            while (k_len > 1 && *k_start == 0) { k_start++; k_len--; }

            uint8_t ik[DER_INT_LEN(KEYBYTES)];
            size_t ic_sz = DER_INT_LEN(cbl);
            size_t inb_sz = DER_INT_LEN(KEYBYTES);
            uint8_t *ic_der = malloc(ic_sz), *inb_der = malloc(inb_sz);
            if (!ic_der || !inb_der) die("out of memory");
            uint8_t ih[DER_INT_LEN(RNL_N / 8)], in1[8], in2[8];
            uint8_t isyn[DER_INT_LEN(QCMDPC_RBYTES)], ic1[DER_INT_LEN(QCMDPC_MBYTES)], ir[8];
            size_t lk, lc, lh, ln1, ln2, lnb, lsyn, lc1, lr;
            der_int_enc(k_start,   k_len,          ik,      &lk);
            der_int_enc(C_B_buf,   cbl,            ic_der,  &lc);
            der_int_enc(hint_rev,  hbl,            ih,      &lh);
            der_i_rnl_n(n, in1, &ln1);   /* ring dimension, not the 256-bit key width */
            der_i_rnl_hintlen(n, in2, &ln2);
            der_int_enc(n_B, KEYBYTES, inb_der, &lnb);
            der_int_enc(syn_buf, QCMDPC_RBYTES, isyn, &lsyn);
            der_int_enc(c1, QCMDPC_MBYTES, ic1, &lc1);
            der_i_uint(QCMDPC_R, ir, &lr);
            const uint8_t *it[9] = {ik, ic_der, ih, in1, in2, inb_der, isyn, ic1, ir};
            size_t il[9] = {lk, lc, lh, ln1, ln2, lnb, lsyn, lc1, lr};
            seq_and_write(it, il, 9, PEM_HYBRID_RESPONSE, out_path);
            explicit_bzero(n_B, KEYBYTES);
            explicit_bzero(K, KEYBYTES);
            /* TODO #456: s_B belongs to this handshake only. */
            explicit_bzero(s_B, sizeof(s_B));
            free(ic_der); free(inb_der);

        } else if (strcmp(their.label, PEM_HYBRID_RESPONSE) == 0) {
            /* ── Step 2: Alice completes — decapsulator for the KEM component ── */
            if (!our_kem)
                die("kex hybrid-rnl-stern: --our-kem required (Alice's own HPKE-Stern-KEM private key)");
            kex_require_our("hybrid-rnl-stern", our_path,
                            "the initiator's own HKEX-RNL private key");
            PemKey our; pem_key_load(&our, our_path);
            if (our.n_items < 2)   die("kex hybrid-rnl-stern: malformed our private key");
            if (their.n_items < 9) die("kex hybrid-rnl-stern: malformed hybrid response");
            const int n = rnl_key_n(&our, 2, "kex hybrid-rnl-stern: our private key");
            rnl_same_ring(n, rnl_key_n(&their, 3, "kex hybrid-rnl-stern: hybrid response"),
                          "response");

            rnl_poly_t s_A, m_A, C_A, C_B, ms;
            poly_unpack(s_A, our.vals[0], our.vlens[0], n, 4);
            poly_unpack(m_A, our.vals[1], our.vlens[1], n, 4);
            poly_unpack(C_B, their.vals[1], their.vlens[1], n, 2);

            uint8_t n_A[KEYBYTES];
            memset(n_A, 0, KEYBYTES);
            if (our.n_items >= 4 && our.vlens[3] <= KEYBYTES)
                memcpy(n_A + KEYBYTES - our.vlens[3], our.vals[3], our.vlens[3]);

            uint8_t n_B[KEYBYTES];
            memset(n_B, 0, KEYBYTES);
            if (their.vlens[5] <= KEYBYTES)
                memcpy(n_B + KEYBYTES - their.vlens[5], their.vals[5], their.vlens[5]);

            uint8_t hint[RNL_N / 8];
            rnl_hint_from_der(hint, their.vals[2], their.vlens[2], n);

            QcPoly syn;
            { uint8_t synb[QCMDPC_RBYTES];
              der_right_align(synb, QCMDPC_RBYTES, their.vals[6], their.vlens[6]);
              qcpoly_from_natural_be(&syn, synb); }
            uint8_t c1[QCMDPC_MBYTES];
            der_right_align(c1, QCMDPC_MBYTES, their.vals[7], their.vlens[7]);

            pem_key_free(&our);

            QcMdpcPriv priv_kem;
            QcMdpcPub  pub_kem;
            kem_priv_load(&priv_kem, &pub_kem, our_kem);

            rnl_poly_mul_dim(ms, m_A, s_A, n);
            rnl_round_dim(C_A, ms, RNL_Q, RNL_P, n);

            BitArray K1 = BA_INIT;
            if (!rnl_validate_pub(C_B, n))
                die("kex hybrid-rnl-stern: peer C failed entropy check (rejected: degenerate key)");
            rnl_agree_dim(&K1, s_A, C_B, hint, NULL, n);

            uint8_t K1_kdf[KEYBYTES];
            rnl_kraw_kdf(K1_kdf, &K1, n, n_A, n_B);
            explicit_bzero(n_A, KEYBYTES);
            if (kdf) {
                uint8_t kdf_out[KEYBYTES];
                hfscx_256(K1_kdf, KEYBYTES, NULL, kdf_out);
                memcpy(K1_kdf, kdf_out, KEYBYTES);
                explicit_bzero(kdf_out, sizeof(kdf_out));
            }

            /* Implicit rejection (TODO #235): decapsulation always yields a
               key.  A DFR event or a corrupt ciphertext now shows up as a
               session key Bob disagrees with, never as an error here. */
            BitArray K2 = BA_INIT;
            qcmdpc_decap_bgf(&K2, &syn, c1, &priv_kem);
            explicit_bzero(&priv_kem, sizeof(priv_kem));

            uint8_t hint_used[RNL_N / 2];
            rnl_hint_to_raw(hint_used, hint, n);

            uint8_t K[KEYBYTES];
            hybrid_rnl_stern_combine(K, K1_kdf, K2.b, C_A, m_A, C_B, hint_used,
                                      &pub_kem.h_pub, &syn, c1, n);
            explicit_bzero(K1_kdf, KEYBYTES);
            explicit_bzero(&K2, sizeof(K2));
            pem_key_free(&their);

            size_t k_len = KEYBYTES;
            const uint8_t *k_start = K;
            while (k_len > 1 && *k_start == 0) { k_start++; k_len--; }
            uint8_t ik[DER_INT_LEN(KEYBYTES)], in[8]; size_t lk, ln;
            der_int_enc(k_start, k_len, ik, &lk);
            der_i_n256(in, &ln);
            const uint8_t *it[2] = {ik, in}; size_t il[2] = {lk, ln};
            seq_and_write(it, il, 2, PEM_SESSION_KEY, out_path);
            explicit_bzero(K, KEYBYTES);

        } else {
            pem_key_free(&their);
            dief("kex hybrid-rnl-stern: --their must be HKEX-RNL PUBLIC KEY or "
                 "HYBRID-RNL-STERN RESPONSE PEM (got %s)", their.label);
        }
        fclose(urnd); return;
    }

    fclose(urnd);
    dief("kex: unsupported algorithm: %s", algo);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Batch 5 helpers
 * ───────────────────────────────────────────────────────────────────────────── */

/* Write raw bytes to file or stdout. */
static void write_binary_file(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = (!path || strcmp(path, "-") == 0) ? stdout : hkx_fopen_out(path, "wb");
    if (!f) dief("cannot write: %s", path);
    fwrite(buf, 1, len, f);
    if (f != stdout) fclose(f);
}

/* Load session key (SESSION KEY or RNL RESPONSE, first field) into K.
 *
 * *nbits_out (may be NULL) receives the width the PEM DECLARES.  Reading it is
 * TODO #313's cause (2): this function used to drop the field entirely, so a
 * 128-bit session key minted by another CLI was zero-extended into a KEYBITS
 * BitArray and the whole construction silently ran at 256.  An RNL/HYBRID
 * RESPONSE carries a RING dimension rather than a key width in its later
 * fields, and since TODO #228 that session key is KEYBITS wide at every ring
 * size — which is what the other three CLIs' _rnl_session_bits() returns — so
 * those labels report KEYBITS here rather than a field that does not mean
 * what the caller is about to ask. */
/* A file holding a plain 0x... hex string is a key too (TODO #355; Python and
 * Go always read it).  Its width is set by its DIGIT COUNT, rounded up to a
 * multiple of 32 (at least 32), never by its value: 64 hex digits are a 256-bit
 * key even when the top digits are zero.  Returns 0 if the file is not one. */
static int load_hex_key(BitArray *K, const char *path, uint64_t *nbits_out)
{
    size_t len, i, s = 0, e, nd;
    uint8_t *raw = read_binary_file(path, &len);
    uint8_t v[KEYBYTES];
    uint64_t nbits;
    e = len;
    while (s < e && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) s++;
    while (e > s && (raw[e-1] == ' ' || raw[e-1] == '\t' || raw[e-1] == '\r' || raw[e-1] == '\n')) e--;
    if (e - s < 2 || raw[s] != '0' || (raw[s+1] != 'x' && raw[s+1] != 'X')) {
        free(raw);
        return 0;
    }
    s += 2;
    nd = e - s;
    if (nd == 0) dief("%s: invalid hex key (expected 0x followed by hex digits)", path);
    for (i = s; i < e; i++)
        if (!((raw[i] >= '0' && raw[i] <= '9') || (raw[i] >= 'a' && raw[i] <= 'f') ||
              (raw[i] >= 'A' && raw[i] <= 'F')))
            dief("%s: invalid hex key (expected 0x followed by hex digits)", path);
    nbits = ((4 * (uint64_t)nd + 31) / 32) * 32;
    if (nbits < 32) nbits = 32;
    if (nbits > (uint64_t)KEYBITS) {
        fprintf(stderr, "%s: hex key is %llu-bit; the maximum is %d\n", path,
                (unsigned long long)nbits, KEYBITS);
        exit(1);
    }
    memset(v, 0, sizeof v);
    for (i = 0; i < nd; i++) {   /* digit i from the right is nibble i */
        uint8_t c = raw[e - 1 - i];
        uint8_t d = (uint8_t)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        v[KEYBYTES - 1 - i / 2] |= (uint8_t)(d << (4 * (i % 2)));
    }
    free(raw);
    ba_from_ra(K, v, KEYBYTES);
    if (nbits_out) *nbits_out = nbits;
    return 1;
}

static void load_sym_key_n(BitArray *K, const char *path, uint64_t *nbits_out)
{
    PemKey sk;
    if (load_hex_key(K, path, nbits_out)) return;
    pem_key_load(&sk, path);
    if (sk.n_items < 1) die("key: malformed session key PEM");
    ba_from_ra(K, sk.vals[0], sk.vlens[0]);
    if (nbits_out) {
        uint64_t got = (uint64_t)KEYBITS;
        if (strcmp(sk.label, PEM_SESSION_KEY) == 0 && sk.n_items >= 2) {
            size_t i;
            got = 0;
            for (i = 0; i < sk.vlens[1] && i < 8; i++)
                got = (got << 8) | sk.vals[1][i];
        }
        *nbits_out = got;
    }
    pem_key_free(&sk);
}

/* TODO #356: hske, hske-nla2, hske-nla3, twk (both forms) and the duplexes agree across
 * the four CLIs at 256 bits only.  This CLI is compiled for one KEYBITS and
 * used to zero-extend a narrower key into it while Python and Go ran at the
 * key's width, so cells of the cross-CLI matrix decrypted to garbage with exit
 * 0.  Every one of them now refuses any other width, as #313 did for
 * hske-nla1 before #314.  MIGRATING.md §27. */
static void sym256_ok(uint64_t got, const char *what, const char *carrier)
{
    if (got != (uint64_t)KEYBITS) {
        fprintf(stderr, "%s: requires a %d-bit %s; got %llu-bit\n",
                what, KEYBITS, carrier, (unsigned long long)got);
        exit(1);
    }
}

/* For the algos fixed at KEYBITS: load, and refuse any other declared width. */
static void load_sym_key(BitArray *K, const char *path, const char *what)
{
    uint64_t nbits;
    load_sym_key_n(K, path, &nbits);
    sym256_ok(nbits, what, "key");
}

/* HSKE-NL-A1's plain mode ran at ANY width but 256 only by accident until TODO
 * #314: below 256 the four ports produced four different keystreams, so #313
 * refused every width but 256 in all four CLIs.  Pass 6 RELAXED that refusal —
 * C, Go, Python and Java now agree octet for octet at 32, 64, 128 and 256 —
 * and what is left is the width's own validity (BITARRAY.md §2) plus the rule
 * that a width is never coerced (§3).  The refusal is not merely deleted: a
 * width that is not a legal BitArray width was never representable, and a
 * ciphertext whose declared width disagrees with the key is a MIXED WIDTH,
 * which §3 makes an error rather than something to resolve by preferring one
 * of the two.  See MIGRATING.md §23. */
static void nla1_width_ok(uint64_t got, const char *what, const char *carrier)
{
    if (got < 16 || got > (uint64_t)BA_MAX_BITS || (got % 8) != 0) {
        fprintf(stderr, "%s: hske-nla1 %s width must be a multiple of 8 between "
                        "16 and %d; got %llu-bit (BITARRAY.md §2)\n",
                what, carrier, BA_MAX_BITS, (unsigned long long)got);
        exit(1);
    }
}

/* The ciphertext's declared width and the key's must MATCH (BITARRAY.md §3). */
static void nla1_same_width(uint64_t key_n, uint64_t ct_n, const char *what)
{
    if (key_n != ct_n) {
        fprintf(stderr, "%s: hske-nla1 ciphertext declares %llu-bit, key is "
                        "%llu-bit (BITARRAY.md §3: a mixed width is never "
                        "coerced)\n",
                what, (unsigned long long)ct_n, (unsigned long long)key_n);
        exit(1);
    }
}

/* The .hkx container of encfile/decfile is 256-BIT BY FORMAT and always was:
 * its nonce is 32 octets, its blocks are 32 octets, its tag is a 256-bit
 * HFSCX-256 MAC, and it carries no width field at all.  Python, Go and Java
 * have refused a narrow key here since long before TODO #313; C acquired the
 * check with #313 and KEEPS it at pass 6, because this refusal is about a
 * container that cannot express another width, not about ports that disagree. */
static void hkx_require_n(uint64_t got, const char *what)
{
    if (got != (uint64_t)KEYBITS) {
        fprintf(stderr, "%s: key must be %d-bit; got %llu-bit (the .hkx "
                        "container has no width field)\n",
                what, KEYBITS, (unsigned long long)got);
        exit(1);
    }
}

/* DER INTEGER for a 1-byte value (format tags 0, 1, rounds=32, etc.). */
static int der_i_byte(uint8_t v, uint8_t *out, size_t *olen)
{ return der_int_enc(&v, 1, out, olen); }

/* Build msg BitArray: first KEYBYTES of data, zero-padded on the right. */
/* TODO #378.  --aead means something only to hske-nla1, --ad only to
 * hske-duplex, hske-duplex3 and hske-nla1.  Every other algorithm has nowhere
 * to put associated data and no tag, so a flag given there was dropped without
 * a word: `enc --algo hske --ad X` wrote byte-for-byte the ciphertext of no
 * --ad.  Presence is what counts -- `--ad ''` is a flag given. */
static int ad_algo(const char *algo)
{
    return strcmp(algo, "hske-duplex") == 0 || strcmp(algo, "hske-duplex3") == 0 ||
           strcmp(algo, "hske-nla1") == 0 || strcmp(algo, "hske-nla3") == 0;
}

/* TODO #430: the --algo values --aead authenticates (format tag 2). */
static int aead_algo(const char *algo)
{
    return strcmp(algo, "hske-nla1") == 0 || strcmp(algo, "hske-nla3") == 0;
}

/* TODO #459: the format tags each symmetric --algo writes, and each tag's item
 * count.  A reader accepts only its own tags: before #459 an unknown tag read
 * as tag 0, and hske / hske-nla2 / hske-nla3 read tag 1 or 2 ignoring the nonce
 * and auth tag.  Tag 0 stays shared by hske, hske-nla2 and hske-nla3 (SPEC.md
 * 5.1).  Same rule and words as the other three CLIs.  Returns the tag. */
static int sym_ct_tag_ok(const char *algo, const PemKey *ct)
{
    static const char *const writers[3] = {
        "hske, hske-nla2 or hske-nla3", "hske-nla1",
        "hske-nla1 or hske-nla3 with --aead" };
    static const char *const elsewhere[3] = {
        "hske-duplex", "hske-duplex3", "hske-otp" };
    static const int items[3] = { 3, 4, 5 };
    size_t i = 0;
    int fmt, ok;
    if (ct->n_items < 1) die("dec: empty ciphertext");
    while (i < ct->vlens[0] && ct->vals[0][i] == 0) i++;
    if (ct->vlens[0] - i > 1) die("dec: unknown ciphertext format tag (above 255)");
    fmt = (i < ct->vlens[0]) ? ct->vals[0][i] : 0;
    if (fmt >= 3 && fmt <= 5)
        dievf("dec: this is an %s ciphertext (format tag %d); use --algo %s",
              elsewhere[fmt - 3], fmt, elsewhere[fmt - 3]);
    if (fmt > 2) dievf("dec: unknown ciphertext format tag %d", fmt);
    if (strcmp(algo, "hske-nla1") == 0)      ok = fmt == 1 || fmt == 2;
    else if (strcmp(algo, "hske-nla3") == 0) ok = fmt == 0 || fmt == 2;
    else                                     ok = fmt == 0;
    if (!ok)
        dievf("dec: --algo %s does not read format tag %d (written by %s)",
              algo, fmt, writers[fmt]);
    if (ct->n_items != items[fmt])
        dievf("dec: format tag %d has %d items, this ciphertext has %d",
              fmt, items[fmt], ct->n_items);
    return fmt;
}

/* TODO #414: say on stderr that this mode cannot detect a modified ciphertext
 * or a wrong key, from the generated HKX_ENC_INTEGRITY table. */
static void warn_no_integrity(const char *cmd, const char *algo, int authenticated)
{
    int i;
    for (i = 0; i < HKX_ENC_INTEGRITY_N; i++) {
        const HkxEncIntegrity *r = &HKX_ENC_INTEGRITY[i];
        if (strcmp(r->algo, algo) != 0) continue;
        if (strcmp(r->integrity, "none") == 0 ||
            (strcmp(r->integrity, "aead-flag") == 0 && !authenticated))
            fprintf(stderr, "%s: warning: %s\n", cmd, r->warning);
        return;
    }
}

static void aead_flags_ok(const char *cmd, const char *algo, const char *ad, int aead)
{
    char msg[160];
    if (aead && !aead_algo(algo)) {
        snprintf(msg, sizeof msg, "%s: --aead is only for --algo hske-nla1 or "
                 "hske-nla3, not '%s'", cmd, algo);
        die(msg);
    }
    if (ad && !ad_algo(algo)) {
        snprintf(msg, sizeof msg, "%s: --ad is only for --algo hske-duplex, "
                 "hske-duplex3, hske-nla1 or hske-nla3, not '%s'", cmd, algo);
        die(msg);
    }
}

/* TODO #378.  A single-block --algo encrypts exactly one block.  Longer input
 * used to be cut to its first block with exit 0, and `dec` handed back a prefix
 * of the message; now it is refused before anything is drawn or written. */
static void one_block_ok(const char *algo, size_t in_len, size_t nbytes)
{
    if (in_len > nbytes) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "enc: --algo %s encrypts one %zu-byte block; --in is %zu bytes (%s)",
                 algo, nbytes, in_len,
                 strncmp(algo, "hske", 4) == 0
                     ? "use encfile --algo hske-nla1 for longer input"
                     : "for longer input, encrypt a session key with it and the "
                       "message with encfile --algo hske-nla1");
        die(msg);
    }
}

static void make_msg_ba(BitArray *msg, const uint8_t *data, size_t len)
{
    memset(msg->b, 0, KEYBYTES);
    size_t cp = len < KEYBYTES ? len : KEYBYTES;
    memcpy(msg->b, data, cp);
}

/* ─── Stern signature pack / unpack ─── */

/* Blob sizes are a function of the signature's own round count, not of the
 * build's SDF_ROUNDS (TODO #236).  The round count is item[1] of the DER
 * SEQUENCE and has always been on the wire; deriving the sizes from the macro
 * instead made two builds with different SDF_ROUNDS unable to read each other. */
/* TODO #383 stage 2: and of the signature's own width N (nb = N/8 octets per
 * value), item[0]. */
#define STERN_COMMITS_BYTES_R(r, nb) ((size_t)3 * (size_t)(r) * (size_t)(nb))
#define STERN_CHAL_BYTES_R(r)        (((size_t)(r) + 3) / 4)
#define STERN_RESP_BYTES_R(r, nb)    ((size_t)2 * (size_t)(r) * (size_t)(nb))

/* Decode item[1] of a Stern PEM as a round count, rejecting anything outside
 * [1, SDF_MAX_ROUNDS].  Returns 0 on success.  A hostile PEM must not be able
 * to drive the allocations below with an unbounded value. */
static int stern_decode_rounds(const PemKey *pk, int *out)
{
    size_t i;
    unsigned long r = 0;
    if (pk->vlens[1] == 0 || pk->vlens[1] > 4) return -1;
    for (i = 0; i < pk->vlens[1]; i++) r = (r << 8) | pk->vals[1][i];
    if (r < 1 || r > (unsigned long)SDF_MAX_ROUNDS) return -1;
    *out = (int)r;
    return 0;
}

/* Item[i] as the 32-bit grinding counter (TODO #500).  Returns 0 on success. */
static int stern_decode_grind(const PemKey *pk, int i, uint32_t *out)
{
    if (pk->vlens[i] > 4) return -1;
    *out = (uint32_t)parse_be_uint(pk->vals[i], pk->vlens[i]);
    return 0;
}

/* The command and the artifact's name for stern_pre_grind_refuse. */
static void stern_refuse_if_pre_grind(const PemKey *pk, const char *label)
{
    if (pk->n_items != 5) return;
    if (strcmp(label, PEM_HCRED_CRED) == 0) stern_pre_grind_refuse("cred-verify", "HCRED credential");
    stern_pre_grind_refuse("verify", "hpks-stern signature");
}

/* Pack a SternSig into the six DER items and write them under `label`:
 * (n, rounds, grind, commitments, challenges, responses). */
static void stern_sig_pack_write_lbl(const SternSig *sig, const char *label,
                                     const char *out_path)
{
    int    rounds  = sig->rounds;
    int    sn      = sig->c0[0].nbits;          /* the signature's N */
    size_t nb      = (size_t)sn / 8;
    size_t cm_len  = STERN_COMMITS_BYTES_R(rounds, nb);
    size_t ch_len  = STERN_CHAL_BYTES_R(rounds);
    size_t rs_len  = STERN_RESP_BYTES_R(rounds, nb);
    uint8_t *commits = malloc(cm_len);
    uint8_t *chal    = malloc(ch_len);
    uint8_t *resp    = malloc(rs_len);
    if (!commits || !chal || !resp) die("out of memory");

    /* Commits: c0, c1, c2 per round (each nb bytes, big-endian). */
    { int i;
      for (i = 0; i < rounds; i++) {
          size_t off = (size_t)i * 3 * nb;
          memcpy(commits + off,          sig->c0[i].b, nb);
          memcpy(commits + off + nb,     sig->c1[i].b, nb);
          memcpy(commits + off + 2 * nb, sig->c2[i].b, nb);
      }
    }
    /* Challenges: 2 bits per round, packed LSB-first within each byte. */
    { int i;
      memset(chal, 0, ch_len);
      for (i = 0; i < rounds; i++)
          chal[i / 4] |= (uint8_t)((sig->b[i] & 3) << ((i % 4) * 2));
    }
    /* Responses: resp_a then resp_b per round (each nb). */
    { int i;
      for (i = 0; i < rounds; i++) {
          size_t off = (size_t)i * 2 * nb;
          memcpy(resp + off,      sig->resp_a[i].b, nb);
          memcpy(resp + off + nb, sig->resp_b[i].b, nb);
      }
    }

    /* DER-encode each blob.  Rounds goes through der_i_uint rather than
     * der_i_byte: at SDF_MAX_ROUNDS the count does not fit in a uint8_t, and
     * Python's der_int(rounds) already emits the minimal multi-byte form. */
    uint8_t in_der[8], ir_der[8], ig_der[8];
    size_t ln, lr, lg;
    size_t ic_sz  = DER_INT_LEN(cm_len);
    size_t ich_sz = DER_INT_LEN(ch_len);
    size_t irs_sz = DER_INT_LEN(rs_len);
    uint8_t *ic_der  = malloc(ic_sz);
    uint8_t *ich_der = malloc(ich_sz);
    uint8_t *irs_der = malloc(irs_sz);
    if (!ic_der || !ich_der || !irs_der) die("out of memory");
    size_t lc, lch, lrs;
    der_i_uint((uint64_t)sn, in_der, &ln);
    der_i_uint((uint64_t)rounds, ir_der, &lr);
    der_i_uint((uint64_t)sig->grind, ig_der, &lg);       /* TODO #500 */
    der_int_enc(commits, cm_len, ic_der,  &lc);
    der_int_enc(chal,    ch_len, ich_der, &lch);
    der_int_enc(resp,    rs_len, irs_der, &lrs);

    const uint8_t *it[6] = {in_der, ir_der, ig_der, ic_der, ich_der, irs_der};
    size_t         il[6] = {ln,     lr,     lg,     lc,     lch,     lrs};
    seq_and_write(it, il, 6, label, out_path);

    free(commits); free(chal); free(resp);
    free(ic_der); free(ich_der); free(irs_der);
}

static void stern_sig_pack_and_write(const SternSig *sig, const char *out_path)
{
    stern_sig_pack_write_lbl(sig, PEM_SIGNATURE, out_path);
}

/* Load a SternSig written under `label`.  On success *sig is allocated with
 * the round count read from the PEM and the caller must stern_sig_free() it.
 * want_n = 0 takes any Stern-F width (32/64/128/256, TODO #383 stage 2) and
 * the caller compares it with its key's (sig->c0[0].nbits); otherwise the
 * signature must declare exactly want_n (hcred stays 256 until stage 3). */
static int stern_sig_load_lbl(const char *path, const char *label, SternSig *sig,
                              int want_n)
{
    PemKey pk;
    int rounds;
    uint32_t grind;
    pem_key_load(&pk, path);
    if (strcmp(pk.label, label) == 0) stern_refuse_if_pre_grind(&pk, label);
    if (strcmp(pk.label, label) != 0 || pk.n_items != 6)
        { pem_key_free(&pk); return -1; }

    int sn;
    if (want_n) { stern_require_n(&pk, 0, "verify"); sn = want_n; }
    else {
        long got = der_small(pk.vals[0], pk.vlens[0]);
        if (!gf_width_ok(got)) gf_width_refuse(pk.label, got);
        sn = (int)got;
    }
    size_t nb = (size_t)sn / 8;
    if (stern_decode_rounds(&pk, &rounds) != 0 || stern_decode_grind(&pk, 2, &grind) != 0)
        { pem_key_free(&pk); return -1; }

    size_t cm_len = STERN_COMMITS_BYTES_R(rounds, nb);
    size_t ch_len = STERN_CHAL_BYTES_R(rounds);
    size_t rs_len = STERN_RESP_BYTES_R(rounds, nb);

    /* Each blob must fit the round count the same PEM declares; a longer one
     * means the two disagree, which is a malformed signature rather than a
     * value to silently truncate. */
    if (pk.vlens[3] > cm_len || pk.vlens[4] > ch_len || pk.vlens[5] > rs_len)
        { pem_key_free(&pk); return -1; }

    uint8_t *commits = malloc(cm_len);
    uint8_t *chal    = malloc(ch_len);
    uint8_t *resp    = malloc(rs_len);
    if (!commits || !chal || !resp) die("out of memory");

    /* Right-align each big-endian blob (DER strips leading zero bytes). */
#define RA_BUF(dst, dlen, vp, vl) do { \
    size_t _l = (vl) < (dlen) ? (vl) : (dlen); \
    memset(dst, 0, dlen); \
    memcpy((uint8_t *)(dst) + (dlen) - _l, vp, _l); \
} while (0)

    RA_BUF(commits, cm_len, pk.vals[3], pk.vlens[3]);
    RA_BUF(chal,    ch_len, pk.vals[4], pk.vlens[4]);
    RA_BUF(resp,    rs_len, pk.vals[5], pk.vlens[5]);
#undef RA_BUF

    stern_sig_alloc(sig, rounds);
    sig->grind = grind;

    /* Unpack commits. */
    { int i;
      for (i = 0; i < rounds; i++) {
          size_t off = (size_t)i * 3 * nb;
          ba_zero_w(&sig->c0[i], sn); ba_zero_w(&sig->c1[i], sn); ba_zero_w(&sig->c2[i], sn);
          memcpy(sig->c0[i].b, commits + off,          nb);
          memcpy(sig->c1[i].b, commits + off + nb,     nb);
          memcpy(sig->c2[i].b, commits + off + 2 * nb, nb);
      }
    }
    /* Unpack challenges. */
    { int i;
      for (i = 0; i < rounds; i++)
          sig->b[i] = (chal[i / 4] >> ((i % 4) * 2)) & 3;
    }
    /* Unpack responses. */
    { int i;
      for (i = 0; i < rounds; i++) {
          size_t off = (size_t)i * 2 * nb;
          ba_zero_w(&sig->resp_a[i], sn); ba_zero_w(&sig->resp_b[i], sn);
          memcpy(sig->resp_a[i].b, resp + off,      nb);
          memcpy(sig->resp_b[i].b, resp + off + nb, nb);
      }
    }

    free(commits); free(chal); free(resp);
    pem_key_free(&pk);
    return 0;
}

static int stern_sig_load(const char *path, SternSig *sig)
{
    return stern_sig_load_lbl(path, PEM_SIGNATURE, sig, 0);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HPKS-Ring signature CLI helpers (TODO #415)
 *
 * PEM "HERRADURA HPKS-RING-V2 SIGNATURE": SEQ(n, k, rounds, D, grind, blob) -- D the
 * 32-byte transcript digest, grind the 32-bit grinding counter (TODO #500; a
 * five-item signature predates it and is refused by name), blob the rest of herradura.h's signature (per
 * round the unopened commitment and the opening), minimal DER; its exact
 * length follows from the challenges D derives.  SPEC.md §11.2.  The v1 label
 * (the forgeable OR-composition) is named and refused.
 * ───────────────────────────────────────────────────────────────────────────── */

#define RING_MAX_K 1024
#define RING_V1_REFUSED "this is a version-1 HPKS-Ring signature (HERRADURA HPKS-RING " \
    "SIGNATURE), which is forgeable without any member's key (TODO #415) and is no " \
    "longer accepted; re-sign it with this release"

/* --ring: *seeds (k x n/8) and *syns (k x n/16, big-endian), heap-allocated for
 * the caller to free; returns k (1..RING_MAX_K). */
static int ring_load(const char *ring_arg, uint8_t **seeds, uint8_t **syns, int *n_out)
{
    int ring_n = 0, k = 0, count = 0, i;
    char *buf = strdup(ring_arg), *save = NULL, *tok;
    if (!buf) die("out of memory");
    for (i = 0; ring_arg[i]; i++)
        if ((i == 0 || ring_arg[i - 1] == ',') && ring_arg[i] != ',') count++;
    if (count == 0) die("hpks-ring: --ring needs at least one member public key");
    if (count > RING_MAX_K) {
        fprintf(stderr, "hpks-ring: --ring lists %d members, at most %d supported\n",
                count, RING_MAX_K);
        exit(1);
    }
    *seeds = (uint8_t *)calloc((size_t)count, STERN_L_MAXB);
    *syns  = (uint8_t *)calloc((size_t)count, STERN_L_MAXB);
    if (!*seeds || !*syns) die("out of memory");
    for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        PemKey pub;
        uint8_t full[STERN_L_MAXB];
        int mn, a;
        if (!*tok) continue;
        pem_key_load(&pub, tok);
        if (strcmp(pub.label, PEM_HPKS_STERN_PUB) != 0) {
            fprintf(stderr, "hpks-ring: ring member '%s' is %s, expected hpks-stern\n",
                    tok, pub.label);
            exit(1);
        }
        mn = stern_key_width(&pub);
        if (ring_n == 0) ring_n = mn;
        else if (mn != ring_n) die("hpks-ring: all ring members must share the same n");
        stern_l_field(*seeds + (size_t)k * (mn / 8), &pub, 1, mn);
        stern_l_field(full, &pub, 0, mn);
        memcpy(*syns + (size_t)k * (mn / 16), full + mn / 8 - mn / 16, (size_t)mn / 16);
        pem_key_free(&pub);
        for (a = 0; a < k; a++)
            if (!memcmp(*seeds + (size_t)a * (mn / 8), *seeds + (size_t)k * (mn / 8), (size_t)mn / 8) &&
                !memcmp(*syns + (size_t)a * (mn / 16), *syns + (size_t)k * (mn / 16), (size_t)mn / 16)) {
                fprintf(stderr, "hpks-ring: --ring lists the member '%s' twice\n", tok);
                exit(1);
            }
        k++;
    }
    free(buf);
    *n_out = ring_n;
    return k;
}

static void ring_sig_write(const uint8_t *sig, size_t siglen, int n, int k, int rounds,
                           const char *out_path)
{
    /* SEQ(n, k, rounds, D, grind, blob) (grind: TODO #500) */
    size_t bl = siglen - 36, off = 0, l[6];
    uint8_t in[8], ik[8], ir[8], ig[8], iD[DER_INT_LEN(32)], *ib;
    uint32_t g = ((uint32_t)sig[32] << 24) | ((uint32_t)sig[33] << 16) |
                 ((uint32_t)sig[34] << 8) | sig[35];
    while (off + 1 < bl && sig[36 + off] == 0) off++;      /* minimal DER */
    ib = (uint8_t *)malloc(DER_INT_LEN(bl));
    if (!ib) die("out of memory");
    der_i_uint((uint64_t)n, in, &l[0]);
    der_i_uint((uint64_t)k, ik, &l[1]);
    der_i_uint((uint64_t)rounds, ir, &l[2]);
    der_int_enc(sig, 32, iD, &l[3]);
    der_i_uint((uint64_t)g, ig, &l[4]);
    der_int_enc(sig + 36 + off, bl - off, ib, &l[5]);
    {
        const uint8_t *it[6] = { in, ik, ir, iD, ig, ib };
        seq_and_write(it, l, 6, PEM_HPKS_RING_SIG, out_path);
    }
    free(ib);
}

/* Load a ring signature: the malloc'd signature bytes (D || blob) and its
 * declared n, k and rounds, each bounded before it sizes anything. */
static uint8_t *ring_sig_load(const char *path, size_t *siglen, int *n_out, int *k_out,
                              int *rounds_out)
{
    PemKey pk;
    char peek[80] = {0};
    uint8_t *sig;
    uint64_t k_raw, r_raw;
    long sn;
    size_t len;
    zkp_pem_peek_label(path, peek);
    if (strcmp(peek, PEM_HPKS_RING_SIG_V1) == 0) {
        fprintf(stderr, "verify: %s\n", RING_V1_REFUSED);
        exit(1);
    }
    pem_key_load(&pk, path);
    if (strcmp(pk.label, PEM_HPKS_RING_SIG) == 0 && pk.n_items == 5)
        stern_pre_grind_refuse("verify", "HPKS-Ring signature");      /* TODO #500 */
    if (strcmp(pk.label, PEM_HPKS_RING_SIG) != 0 || pk.n_items != 6)
        dief("verify: expected HPKS-RING-V2 SIGNATURE PEM, got: %s", pk.label);
    sn = der_small(pk.vals[0], pk.vlens[0]);
    if (!stern_width_ok(sn)) gf_width_refuse(pk.label, sn);
    k_raw = parse_be_uint(pk.vals[1], pk.vlens[1]);
    r_raw = parse_be_uint(pk.vals[2], pk.vlens[2]);
    if (pk.vlens[1] == 0 || pk.vlens[1] > 4 || k_raw < 1 || k_raw > RING_MAX_K) {
        fprintf(stderr, "verify: ring member count is %llu (expected 1..%d)\n",
                (unsigned long long)k_raw, RING_MAX_K);
        exit(1);
    }
    if (pk.vlens[2] == 0 || pk.vlens[2] > 4 || r_raw < 1 || r_raw > SDF_MAX_ROUNDS) {
        fprintf(stderr, "verify: round count is %llu (expected 1..%d)\n",
                (unsigned long long)r_raw, SDF_MAX_ROUNDS);
        exit(1);
    }
    if (pk.vlens[4] > 4) {
        fprintf(stderr, "verify: grinding counter is %zu bytes (expected at most 4)\n",
                pk.vlens[4]);
        exit(1);
    }
    {
        uint8_t D[32];
        uint32_t g = (uint32_t)parse_be_uint(pk.vals[4], pk.vlens[4]);
        der_right_align(D, 32, pk.vals[3], pk.vlens[3]);
        len = stern_ring_sig_len(D, g, (int)k_raw, (int)sn, (int)r_raw);
        if (pk.vlens[5] > len - 36) {
            fprintf(stderr, "verify: signature body is %zu bytes (expected at most %zu)\n",
                    pk.vlens[5], len - 36);
            exit(1);
        }
        sig = (uint8_t *)malloc(len);
        if (!sig) die("out of memory");
        memcpy(sig, D, 32);
        sig[32] = (uint8_t)(g >> 24); sig[33] = (uint8_t)(g >> 16);
        sig[34] = (uint8_t)(g >> 8);  sig[35] = (uint8_t)g;
        der_right_align(sig + 36, len - 36, pk.vals[5], pk.vlens[5]);
    }
    pem_key_free(&pk);
    *siglen = len; *n_out = (int)sn; *k_out = (int)k_raw; *rounds_out = (int)r_raw;
    return sig;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Stern-F long form (N = 2304, TODO #382 stage 2): codecs.  The layouts are
 * the short form's with 32-byte commitments; values are N/8-byte strings.
 * ───────────────────────────────────────────────────────────────────────────── */

/* DER-encode the four variable items of a Stern signature or ring signature
 * and write the SEQUENCE: `lead` small integers first, then `nb` blobs. */
static void stern_l_write_seq(const uint64_t *lead, int nlead, const uint8_t *const *blob,
                              const size_t *blen, int nblob, const char *label,
                              const char *out_path)
{
    const uint8_t *it[8];
    size_t il[8];
    uint8_t small[4][8];
    uint8_t *enc[4];
    int i;
    for (i = 0; i < nlead; i++) { der_i_uint(lead[i], small[i], &il[i]); it[i] = small[i]; }
    for (i = 0; i < nblob; i++) {
        enc[i] = (uint8_t *)malloc(DER_INT_LEN(blen[i]));
        if (!enc[i]) die("out of memory");
        der_int_enc(blob[i], blen[i], enc[i], &il[nlead + i]);
        it[nlead + i] = enc[i];
    }
    seq_and_write(it, il, nlead + nblob, label, out_path);
    for (i = 0; i < nblob; i++) free(enc[i]);
}

static void stern_l_sig_write(const SternLSig *sig, const char *label, const char *out_path)
{
    size_t ch_len = STERN_CHAL_BYTES_R(sig->rounds);
    uint8_t *chal = (uint8_t *)calloc(ch_len, 1);
    int i;
    if (!chal) die("out of memory");
    for (i = 0; i < sig->rounds; i++)
        chal[i / 4] |= (uint8_t)((sig->b[i] & 3) << ((i % 4) * 2));
    {
        uint64_t lead[3] = { (uint64_t)sig->n, (uint64_t)sig->rounds, (uint64_t)sig->grind };
        const uint8_t *blob[3] = { sig->c, chal, sig->resp };
        size_t blen[3] = { 96 * (size_t)sig->rounds, ch_len,
                           2 * (size_t)sig->rounds * (size_t)(sig->n / 8) };
        stern_l_write_seq(lead, 3, blob, blen, 3, label, out_path);
    }
    free(chal);
}

/* The width item[0] of a Stern signature PEM declares, screened as a Stern-F
 * width; -1 if the PEM is not a six-item `label` (a five-item one predates the
 * grinding counter and is refused by name, TODO #500). */
static int stern_sig_peek_n(const char *path, const char *label)
{
    PemKey pk;
    long got;
    pem_key_load(&pk, path);
    if (strcmp(pk.label, label) == 0) stern_refuse_if_pre_grind(&pk, label);
    if (strcmp(pk.label, label) != 0 || pk.n_items != 6) { pem_key_free(&pk); return -1; }
    got = der_small(pk.vals[0], pk.vlens[0]);
    pem_key_free(&pk);
    if (!stern_width_ok(got)) gf_width_refuse(label, got);
    return (int)got;
}

/* Load a long-form signature; the caller frees it with stern_l_sig_free. */
static int stern_l_sig_load(const char *path, const char *label, SternLSig *sig)
{
    PemKey pk;
    int rounds, n, i;
    uint32_t grind;
    pem_key_load(&pk, path);
    if (strcmp(pk.label, label) != 0 || pk.n_items != 6) { pem_key_free(&pk); return -1; }
    n = (int)der_small(pk.vals[0], pk.vlens[0]);
    if (!stern_is_long(n) || !stern_width_ok(n) || stern_decode_rounds(&pk, &rounds) != 0 ||
        stern_decode_grind(&pk, 2, &grind) != 0)
        { pem_key_free(&pk); return -1; }
    size_t cm_len = 96 * (size_t)rounds, ch_len = STERN_CHAL_BYTES_R(rounds);
    size_t rs_len = 2 * (size_t)rounds * (size_t)(n / 8);
    if (pk.vlens[3] > cm_len || pk.vlens[4] > ch_len || pk.vlens[5] > rs_len)
        { pem_key_free(&pk); return -1; }
    uint8_t *chal = (uint8_t *)malloc(ch_len);
    if (!chal) die("out of memory");
    stern_l_sig_alloc(sig, n, rounds);
    sig->grind = grind;
    der_right_align(sig->c, cm_len, pk.vals[3], pk.vlens[3]);
    der_right_align(chal, ch_len, pk.vals[4], pk.vlens[4]);
    der_right_align(sig->resp, rs_len, pk.vals[5], pk.vlens[5]);
    for (i = 0; i < rounds; i++) sig->b[i] = (chal[i / 4] >> ((i % 4) * 2)) & 3;
    free(chal);
    pem_key_free(&pk);
    return 0;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * dgst
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_dgst(int argc, char **argv)
{
    const char *algo     = get_arg(argc, argv, "--algo");
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!algo) algo = "hfscx-256";
    if (!in_path) die("dgst: --in required");

    if (strcmp(algo, "hfscx-256") != 0 && strcmp(algo, "hfscx-256-ds") != 0)
        dief("dgst: unsupported algorithm: %s", algo);

    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);
    uint8_t digest[32];
    if (strcmp(algo, "hfscx-256-ds") == 0)
        hfscx_256_ds(0x01, in_buf, in_len, NULL, digest);
    else
        hfscx_256(in_buf, in_len, NULL, digest);
    free(in_buf);

    if (!out_path || strcmp(out_path, "-") == 0) {
        /* Hex to stdout. */
        size_t i;
        for (i = 0; i < 32; i++) printf("%02x", digest[i]);
        putchar('\n');
    } else {
        /* HERRADURA DIGEST PEM (SEQUENCE containing single 32-byte INTEGER). */
        uint8_t id[DER_INT_LEN(32)]; size_t ld;
        der_int_enc(digest, 32, id, &ld);
        const uint8_t *it[1] = {id}; size_t il[1] = {ld};
        seq_and_write(it, il, 1, PEM_DIGEST, out_path);
    }
}

/* ─────────────────────────────────────────────────────────────────────────────
 * rand — HDRBG deterministic byte generation (TODO #119)
 *
 * Deterministic DRBG (NOT an OS entropy source): identical seed +
 * personalization + byte count yield byte-identical output across the
 * Python, C, and Go CLIs.  State can be checkpointed to a
 * 'HERRADURA HDRBG STATE' PEM (state[32], blocks) and resumed.
 * ───────────────────────────────────────────────────────────────────────────── */

static void write_hdrbg_state(const HDrbg *d, const char *path)
{
    uint8_t is[DER_INT_LEN(KEYBYTES)], ib[DER_INT_LEN(8)];
    size_t ls, lb;
    der_int_enc(d->state.b, KEYBYTES, is, &ls);
    der_i_uint(d->blocks, ib, &lb);
    const uint8_t *it[2] = {is, ib}; size_t il[2] = {ls, lb};
    seq_and_write(it, il, 2, PEM_HDRBG_STATE, path);
}

static void load_hdrbg_state(HDrbg *d, const char *path)
{
    PemKey k;
    pem_key_load(&k, path);
    if (strcmp(k.label, PEM_HDRBG_STATE) != 0)
        dief("rand: expected HDRBG STATE PEM, got: %s", k.label);
    if (k.n_items < 2) die("rand: malformed HDRBG state");
    BitArray st = BA_INIT;
    ba_from_ra(&st, k.vals[0], k.vlens[0]);
    d->state = st;
    d->blocks = parse_be_uint(k.vals[1], k.vlens[1]);
    pem_key_free(&k);
}

static void cmd_rand(int argc, char **argv)
{
    const char *seed_path   = get_arg(argc, argv, "--seed");
    const char *state_path  = get_arg(argc, argv, "--state");
    const char *pers        = get_arg(argc, argv, "--personalization");
    const char *reseed_path = get_arg(argc, argv, "--reseed");
    const char *bytes_arg   = get_arg(argc, argv, "--bytes");
    const char *out_path    = get_arg(argc, argv, "--out");
    int hex = has_flag(argc, argv, "--hex");

    HDrbg d;
    if (seed_path) {
        size_t slen, plen = pers ? strlen(pers) : 0;
        uint8_t *sbuf = read_binary_file(seed_path, &slen);
        drbg_seed(&d, sbuf, slen, (const uint8_t *)(pers ? pers : ""), plen);
        free(sbuf);
    } else if (state_path) {
        load_hdrbg_state(&d, state_path);
    } else {
        die("rand: one of --seed or --state is required");
    }

    if (reseed_path) {
        size_t rlen;
        uint8_t *rbuf = read_binary_file(reseed_path, &rlen);
        drbg_reseed(&d, rbuf, rlen);
        free(rbuf);
    }

    if (bytes_arg) {
        /* At most one seed's worth of output (DRBG_MAX_BLOCKS blocks), the
         * most a single request can ever return (TODO #380). */
        long n = (long)dec_range_arg(bytes_arg, 0, DRBG_MAX_BLOCKS * KEYBYTES,
                                     "rand", "--bytes");
        uint8_t *out = (uint8_t *)malloc((size_t)n ? (size_t)n : 1);
        if (!out) die("rand: out of memory");
        if (!drbg_generate(&d, out, (size_t)n))
            die("rand: output limit reached — reseed required");
        if (!out_path || strcmp(out_path, "-") == 0) {
            if (hex) { long i; for (i = 0; i < n; i++) printf("%02x", out[i]); putchar('\n'); }
            else fwrite(out, 1, (size_t)n, stdout);
        } else if (hex) {
            char *hbuf = (char *)malloc((size_t)n * 2 + 2);
            long i; for (i = 0; i < n; i++) sprintf(hbuf + i * 2, "%02x", out[i]);
            hbuf[n * 2] = '\n';
            write_binary_file(out_path, (uint8_t *)hbuf, (size_t)n * 2 + 1);
            free(hbuf);
        } else {
            write_binary_file(out_path, out, (size_t)n);
        }
        free(out);
    } else if (!reseed_path) {
        die("rand: nothing to do (specify --bytes and/or --reseed)");
    }

    if (state_path) write_hdrbg_state(&d, state_path);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * enc
 * ───────────────────────────────────────────────────────────────────────────── */

/* TODO #413 (v20.0.0): `enc`/`dec --algo hpke-stern` are gone.  The demo
 * ciphertext carried the error vector e', and K = hash(seed, e') needs only the
 * PUBLIC seed, so anyone holding the ciphertext and the public key decrypted it. */
static void retired_hpke_stern(const char *sub, const char *algo)
{
    if (strcmp(algo, "hpke-stern") == 0)
        dief("%s: --algo hpke-stern was removed in v20.0.0 (TODO #413): its "
             "ciphertext carried the error vector, so anyone could decrypt it; "
             "use --algo hpke-stern-kem", sub);
}

static void cmd_enc(int argc, char **argv)
{
    const char *algo       = get_arg(argc, argv, "--algo");
    const char *key_path   = get_arg(argc, argv, "--key");
    const char *pubkey_path = get_arg(argc, argv, "--pubkey");
    const char *in_path    = get_arg(argc, argv, "--in");
    const char *out_path   = get_arg(argc, argv, "--out");
    if (!algo)    die("enc: --algo required");
    retired_hpke_stern("enc", algo);
    if (!in_path) die("enc: --in required");
    if (!out_path) die("enc: --out required");   /* TODO #381: was stdout */
    aead_flags_ok("enc", algo, get_arg(argc, argv, "--ad"),
                  has_flag(argc, argv, "--aead"));
    warn_no_integrity("enc", algo, has_flag(argc, argv, "--aead"));

    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);

    /* ── HSKE-NL-V2/V3-Duplex AEAD (arbitrary-length, single-pass) — TODO #118,
     * #255 ── */
    if (strcmp(algo, "hske-duplex") == 0 || strcmp(algo, "hske-duplex3") == 0) {
        const int dplex_v3 = (strcmp(algo, "hske-duplex3") == 0);
        if (!key_path) dief("enc: --key required for %s", algo);
        BitArray K = BA_INIT, N_nonce = BA_INIT;
        load_sym_key(&K, key_path, dplex_v3 ? "enc hske-duplex3" : "enc hske-duplex");
        const char *ad = get_arg(argc, argv, "--ad");
        FILE *urnd = hkx_urandom_open();
        if (!urnd) die("cannot open /dev/urandom");
        ba_rand(&N_nonce, urnd);
        fclose(urnd);

        uint8_t *ct_buf = malloc(in_len ? in_len : 1);
        if (!ct_buf) die("enc: out of memory");
        uint8_t tag[32];
        if (dplex_v3)
            hske_nl_v3_duplex_encrypt(&K, &N_nonce,
                                      (const uint8_t *)(ad ? ad : ""),
                                      ad ? strlen(ad) : 0,
                                      in_buf, in_len, ct_buf, tag);
        else
            hske_nl_v2_duplex_encrypt(&K, &N_nonce,
                                      (const uint8_t *)(ad ? ad : ""),
                                      ad ? strlen(ad) : 0,
                                      in_buf, in_len, ct_buf, tag);

        /* format tag 3 (v2) / 4 (v3): SEQ(t, nonce, ct_len, ct, tag, nbits) */
        uint8_t it0[8], itn[DER_INT_LEN(KEYBYTES)], itl[DER_INT_LEN(8)];
        uint8_t itt[DER_INT_LEN(KEYBYTES)], itnb[8];
        uint8_t *itE = malloc(DER_INT_LEN(in_len ? in_len : 1));
        if (!itE) die("enc: out of memory");
        size_t l0, ln, ll, lE, lt, lnb;
        der_i_byte(dplex_v3 ? 4 : 3, it0, &l0);
        der_i32(N_nonce.b, itn, &ln);
        der_i_uint((uint64_t)in_len, itl, &ll);
        if (in_len) der_int_enc(ct_buf, in_len, itE, &lE);
        else { static const uint8_t z = 0; der_int_enc(&z, 1, itE, &lE); }
        der_i32(tag, itt, &lt);
        der_i_n256(itnb, &lnb);
        const uint8_t *it[6] = {it0, itn, itl, itE, itt, itnb};
        size_t il[6] = {l0, ln, ll, lE, lt, lnb};
        seq_and_write(it, il, 6, PEM_CIPHERTEXT, out_path);
        free(itE); free(ct_buf); free(in_buf);
        return;
    }

    /* Plaintext BitArray: input left-aligned into big-endian block, zero-padded. */
    BitArray P = BA_INIT;
    make_msg_ba(&P, in_buf, in_len);
    free(in_buf);

    /* ── HSKE-OTP (TODO #444): format tag 5, SEQ(5, steps, E, nbits) ── */
    if (strcmp(algo, "hske-otp") == 0) {
        if (!key_path) die("enc: --key required for hske-otp");
        BitArray K = BA_INIT, E = BA_INIT;
        load_sym_key(&K, key_path, "enc hske-otp");
        one_block_ok(algo, in_len, (size_t)KEYBYTES);
        hske_otp_encrypt(&P, &K, &E);
        uint8_t it0[8], its[8], itE[DER_INT_LEN(KEYBYTES)], itn[8];
        size_t l0, ls, lE, ln;
        der_i_byte(5, it0, &l0); der_i_byte(HSKE_OTP_I(KEYBITS), its, &ls);
        der_i32(E.b, itE, &lE); der_i_n256(itn, &ln);
        const uint8_t *it[4] = {it0, its, itE, itn}; size_t il[4] = {l0, ls, lE, ln};
        seq_and_write(it, il, 4, PEM_CIPHERTEXT, out_path);
        return;
    }

    /* ── Symmetric algos ── */
    if (strcmp(algo, "hske") == 0 || strcmp(algo, "hske-nla1") == 0 ||
        strcmp(algo, "hske-nla2") == 0 || strcmp(algo, "hske-nla3") == 0) {
        if (!key_path) dief("enc: --key required for %s", algo);
        BitArray K = BA_INIT;
        uint64_t key_nbits;
        load_sym_key_n(&K, key_path, &key_nbits);
        if (strcmp(algo, "hske-nla1") != 0) {
            char what[32];
            snprintf(what, sizeof what, "enc %s", algo);
            sym256_ok(key_nbits, what, "key");
        }
        one_block_ok(algo, in_len,
                     strcmp(algo, "hske-nla1") == 0 && !has_flag(argc, argv, "--aead")
                         ? (size_t)(key_nbits / 8) : (size_t)KEYBYTES);

        if (strcmp(algo, "hske") == 0) {
            BitArray E = BA_INIT;
            ba_fscx_revolve(&E, &P, &K, I_VALUE);
            uint8_t it0[8], itE[DER_INT_LEN(KEYBYTES)], itn[8];
            size_t l0, lE, ln;
            der_i_byte(0, it0, &l0); der_i32(E.b, itE, &lE); der_i_n256(itn, &ln);
            const uint8_t *it[3] = {it0, itE, itn}; size_t il[3] = {l0, lE, ln};
            seq_and_write(it, il, 3, PEM_CIPHERTEXT, out_path);

        } else if (strcmp(algo, "hske-nla1") == 0) {
            int aead = has_flag(argc, argv, "--aead");
            const char *ad = get_arg(argc, argv, "--ad");
            if (ad && !aead) die("enc: --ad requires --aead");
            /* The nonce is drawn AT THE WIDTH IT WILL BE USED AT, which is
               why the width is validated before the draw: the AEAD branch is
               256-only and plain A1 is the key's own width since TODO #314
               pass 6.  Drawing 32 octets and keeping a prefix would make this
               CLI consume a different number of entropy bytes from the other
               three for the same operation (CLI_DRAW_COVERAGE's
               hske_nla1_nonce role). */
            if (!aead) nla1_width_ok(key_nbits, "enc", "key");
            BitArray N_nonce = BA_INIT;
            ba_zero_w(&N_nonce, aead ? KEYBITS : (int)key_nbits);
            {
                FILE *urnd = hkx_urandom_open();
                if (!urnd) die("cannot open /dev/urandom");
                ba_rand(&N_nonce, urnd);
                fclose(urnd);
            }

            if (aead) {
                /* AEAD format tag 2: SEQ(2, nonce, E, tag, nbits) — TODO #95 */
                uint8_t ct_buf[KEYBYTES], tag[32];
                hske_nl_aead_encrypt(&K, &N_nonce,
                                     (const uint8_t *)(ad ? ad : ""),
                                     ad ? strlen(ad) : 0,
                                     P.b, KEYBYTES, ct_buf, tag);
                uint8_t it0[8], itn[DER_INT_LEN(KEYBYTES)], itE[DER_INT_LEN(KEYBYTES)];
                uint8_t itt[DER_INT_LEN(KEYBYTES)], itnb[8];
                size_t l0, ln, lE, lt, lnb;
                der_i_byte(2, it0, &l0);
                der_i32(N_nonce.b, itn, &ln);
                der_i32(ct_buf, itE, &lE);
                der_i32(tag, itt, &lt);
                der_i_n256(itnb, &lnb);
                const uint8_t *it[5] = {it0, itn, itE, itt, itnb};
                size_t il[5] = {l0, ln, lE, lt, lnb};
                seq_and_write(it, il, 5, PEM_CIPHERTEXT, out_path);
                return;
            }

            /* Variable width since TODO #314 pass 6.  Everything below runs
               at the KEY's own declared width: the plaintext block is its
               first n/8 octets (as Python's in_bytes[:nbytes] has always
               been), the nonce is n bits, and the ciphertext's nbits field
               STATES that width instead of der_i_n256's fixed 256 -- the
               mislabelling MIGRATING.md §19 records as #313's third cause. */
            {
                int n = (int)key_nbits, nb = n / 8;
                BitArray Kn = BA_INIT, Pn = BA_INIT, E = BA_INIT;
                ba_zero_w(&Kn, n); ba_zero_w(&Pn, n);
                memcpy(Kn.b, K.b + KEYBYTES - nb, nb);   /* K was zero-extended */
                memcpy(Pn.b, P.b, nb);                   /* P is left-aligned   */
                hske_nla1_encrypt(&E, &Pn, &Kn, &N_nonce);
                {
                    uint8_t it0[8], itn[DER_INT_LEN(KEYBYTES)];
                    uint8_t itE[DER_INT_LEN(KEYBYTES)], itnb[8];
                    size_t l0, ln, lE, lnb;
                    der_i_byte(1, it0, &l0);
                    der_int_enc(N_nonce.b, (size_t)nb, itn, &ln);
                    der_int_enc(E.b,       (size_t)nb, itE, &lE);
                    der_i_uint(key_nbits, itnb, &lnb);
                    const uint8_t *it[4] = {it0, itn, itE, itnb};
                    size_t il[4] = {l0, ln, lE, lnb};
                    seq_and_write(it, il, 4, PEM_CIPHERTEXT, out_path);
                }
            }

        } else if (strcmp(algo, "hske-nla2") == 0) {
            BitArray E = BA_INIT;
            if (!nl_v2_key_is_valid(&K)) die("enc hske-nla2: " WEAK_V2_KEY_MSG);
            nl_fscx_revolve_v2_ba(&E, &P, &K, R_VALUE);
            uint8_t it0[8], itE[DER_INT_LEN(KEYBYTES)], itn[8];
            size_t l0, lE, ln;
            der_i_byte(0, it0, &l0); der_i32(E.b, itE, &lE); der_i_n256(itn, &ln);
            const uint8_t *it[3] = {it0, itE, itn}; size_t il[3] = {l0, lE, ln};
            seq_and_write(it, il, 3, PEM_CIPHERTEXT, out_path);

        } else { /* hske-nla3 — no key check: v3 has no weak class (TODO #255) */
            BitArray E = BA_INIT;
            const char *ad = get_arg(argc, argv, "--ad");
            if (has_flag(argc, argv, "--aead")) {
                /* HSKE-NL-A3-AEAD (TODO #430), format tag 2:
                   SEQ(2, nonce, E, tag, nbits).  sym256_ok above already
                   holds the key to 256 bits. */
                BitArray N_nonce = BA_INIT;
                uint8_t ct_buf[KEYBYTES], tag[32];
                FILE *urnd = hkx_urandom_open();
                if (!urnd) die("cannot open /dev/urandom");
                ba_rand(&N_nonce, urnd);
                fclose(urnd);
                hske_nla3_aead_encrypt(&K, &N_nonce,
                                       (const uint8_t *)(ad ? ad : ""),
                                       ad ? strlen(ad) : 0,
                                       P.b, KEYBYTES, ct_buf, tag);
                uint8_t it0[8], itn[DER_INT_LEN(KEYBYTES)], itE[DER_INT_LEN(KEYBYTES)];
                uint8_t itt[DER_INT_LEN(KEYBYTES)], itnb[8];
                size_t l0, ln, lE, lt, lnb;
                der_i_byte(2, it0, &l0);
                der_i32(N_nonce.b, itn, &ln);
                der_i32(ct_buf, itE, &lE);
                der_i32(tag, itt, &lt);
                der_i_n256(itnb, &lnb);
                const uint8_t *it[5] = {it0, itn, itE, itt, itnb};
                size_t il[5] = {l0, ln, lE, lt, lnb};
                seq_and_write(it, il, 5, PEM_CIPHERTEXT, out_path);
                return;
            }
            if (ad) die("enc: --ad requires --aead");
            nl_fscx_revolve_v3_ba(&E, &P, &K, R3_VALUE);
            uint8_t it0[8], itE[DER_INT_LEN(KEYBYTES)], itn[8];
            size_t l0, lE, ln;
            der_i_byte(0, it0, &l0); der_i32(E.b, itE, &lE); der_i_n256(itn, &ln);
            const uint8_t *it[3] = {it0, itE, itn}; size_t il[3] = {l0, lE, ln};
            seq_and_write(it, il, 3, PEM_CIPHERTEXT, out_path);
        }
        return;
    }

    /* ── Asymmetric algos ── */
    if (!pubkey_path) dief("enc: --pubkey required for %s", algo);
    PemKey pub_k;
    pem_key_load(&pub_k, pubkey_path);

    if (strcmp(algo, "hpke") == 0 || strcmp(algo, "hpke-nl") == 0 ||
        strcmp(algo, "hpke-nl3") == 0) {
        /* vals[0]=pub (32 bytes), vals[1]=n */
        if (pub_k.n_items < 1) die("enc: malformed public key");
        int gn = gf_key_width(&pub_k);   /* TODO #383: the key's width */
        one_block_ok(algo, in_len, (size_t)gn / 8);
        BitArray pub = BA_INIT, r = BA_INIT, R = BA_INIT, enc_key = BA_INIT, E = BA_INIT, g = BA_INIT;
        BitArray Pn = BA_INIT;
        ba_from_ra_n(&pub, pub_k.vals[0], pub_k.vlens[0], gn);
        make_msg_ba_n(&Pn, P.b, KEYBYTES, gn);
        ba_zero_w(&r, gn);
        gf_gen_w(&g, gn);
        pem_key_free(&pub_k);
        if (!gf_pub_is_valid(&pub))
            die("enc: public key is the GF(2^n)* identity/zero element "
                "(rejected: degenerate key)");

        FILE *urnd = hkx_urandom_open();
        if (!urnd) die("cannot open /dev/urandom");
        /* r is ours to choose, so for hpke-nl resample past the ~2^-96 short-arc
         * weak-key class (TODO #168, #354) rather than failing an honest encryption. */
        {
            int attempt;
            for (attempt = 0; attempt < 64; attempt++) {
                ba_rand(&r, urnd);
                gf_pow_ba(&R, &g, &r);
                gf_pow_ba(&enc_key, &pub, &r);
                /* hpke-nl3 has no affine-degenerate key class to sample past
                 * (SecurityProofs-8.md 11.34.4), so it takes the first draw. */
                if (strcmp(algo, "hpke-nl") != 0 || nl_v2_key_is_valid(&enc_key))
                    break;
            }
            if (attempt == 64)
                die("enc hpke-nl: could not sample a non-degenerate ephemeral key");
        }
        fclose(urnd);
        if (strcmp(algo, "hpke") == 0)
            ba_fscx_revolve(&E, &Pn, &enc_key, gn / 4);
        else if (strcmp(algo, "hpke-nl3") == 0)
            nl_fscx_revolve_v3_ba(&E, &Pn, &enc_key, 5 * gn / 8);
        else
            nl_fscx_revolve_v2_ba(&E, &Pn, &enc_key, gn / 4);
        uint8_t iR[DER_INT_LEN(KEYBYTES)], iE[DER_INT_LEN(KEYBYTES)], in[8];
        size_t lR, lE, ln;
        der_ba(&R, iR, &lR); der_ba(&E, iE, &lE); der_i_uint((uint64_t)gn, in, &ln);
        const uint8_t *it[3] = {iR, iE, in}; size_t il[3] = {lR, lE, ln};
        seq_and_write(it, il, 3, PEM_CIPHERTEXT, out_path);

    } else if (strcmp(algo, "hpke-stern-kem") == 0) {
        /* QC-MDPC Niederreiter KEM + BGF (TODO #126). Public key: SEQUENCE(h_pub[66], r). */
        if (pub_k.n_items < 2) die("enc: malformed HPKE-Stern-KEM public key");
        one_block_ok(algo, in_len, KEYBYTES);
        QcMdpcPub pub_kem;
        int i, k;
        {   uint8_t hpb[QCMDPC_RBYTES];
            der_right_align(hpb, QCMDPC_RBYTES, pub_k.vals[0], pub_k.vlens[0]);
            qcp_zero(&pub_kem.h_pub);
            for (i = 0; i < QCMDPC_RWORDS; i++)
                for (k = 0; k < 8 && i*8+k < QCMDPC_RBYTES; k++)
                    pub_kem.h_pub.w[i] |= (uint64_t)hpb[i*8+k] << (k*8);
        }
        pem_key_free(&pub_k);

        FILE *urnd = hkx_urandom_open();
        if (!urnd) die("cannot open /dev/urandom");
        uint8_t seed_bytes[KEYBYTES];
        if (fread(seed_bytes, 1, KEYBYTES, urnd) != KEYBYTES) die("urandom read failed");
        fclose(urnd);
        QcMdpcPrf prf;
        qcprf_init(&prf, seed_bytes);
        QcPoly syn;
        uint8_t c1[QCMDPC_MBYTES];
        BitArray K_ba = BA_INIT;
        qcmdpc_encap(&syn, c1, &K_ba, &pub_kem, &prf);

        /* E = fscx_revolve(P, K, R_VALUE) */
        BitArray E = BA_INIT;
        ba_fscx_revolve(&E, &P, &K_ba, I_VALUE);

        /* CT: SEQUENCE(syn[QCMDPC_RBYTES], E[32], c1[32], r) with label
           PEM_HPKE_STERN_KEM_CT; c1 since TODO #447 */
        uint8_t syn_b[QCMDPC_RBYTES];
        memset(syn_b, 0, sizeof(syn_b));
        for (i = 0; i < QCMDPC_RWORDS; i++)
            for (k = 0; k < 8 && i*8+k < QCMDPC_RBYTES; k++)
                syn_b[i*8+k] = (uint8_t)(syn.w[i] >> (k*8));
        uint8_t isyn[DER_INT_LEN(QCMDPC_RBYTES)], iE[DER_INT_LEN(KEYBYTES)],
                ic1[DER_INT_LEN(QCMDPC_MBYTES)], ir[8];
        size_t lsyn, lE, lc1, lr;
        der_int_enc(syn_b, QCMDPC_RBYTES, isyn, &lsyn);
        der_i32(E.b, iE, &lE);
        der_int_enc(c1, QCMDPC_MBYTES, ic1, &lc1);
        der_i_uint(QCMDPC_R, ir, &lr);
        const uint8_t *it2[4] = {isyn, iE, ic1, ir}; size_t il2[4] = {lsyn, lE, lc1, lr};
        seq_and_write(it2, il2, 4, PEM_CIPHERTEXT, out_path);

    } else if (strcmp(algo, "hpke-rnl-kem") == 0) {
        /* TODO #455.  Public key: SEQUENCE(seed_a[32], b[1280]). */
        if (pub_k.n_items != 2) die("enc: malformed HPKE-RNL-KEM public key");
        one_block_ok(algo, in_len, KEYBYTES);
        uint8_t pk[RNL_KEM_PKBYTES], ctb[RNL_KEM_CTBYTES], K[RNL_KEM_SSBYTES];
        der_right_align(pk, RNL_KEM_SEEDBYTES, pub_k.vals[0], pub_k.vlens[0]);
        der_right_align(pk + RNL_KEM_SEEDBYTES, RNL_KEM_UBYTES, pub_k.vals[1], pub_k.vlens[1]);
        pem_key_free(&pub_k);
        FILE *urnd = hkx_urandom_open();
        if (!urnd) die("cannot open /dev/urandom");
        rnl_kem_encap(ctb, K, pk, urnd);
        fclose(urnd);
        BitArray K_ba = BA_INIT, E = BA_INIT;
        ba_from_ra(&K_ba, K, sizeof K);
        ba_fscx_revolve(&E, &P, &K_ba, I_VALUE);
        /* CT: SEQUENCE(u[1280], v[96], E[32]) */
        uint8_t iu[DER_INT_LEN(RNL_KEM_UBYTES)], iv[DER_INT_LEN(RNL_KEM_CTBYTES - RNL_KEM_UBYTES)],
                iE[DER_INT_LEN(KEYBYTES)];
        size_t lu, lv, lE;
        der_int_enc(ctb, RNL_KEM_UBYTES, iu, &lu);
        der_int_enc(ctb + RNL_KEM_UBYTES, RNL_KEM_CTBYTES - RNL_KEM_UBYTES, iv, &lv);
        der_i32(E.b, iE, &lE);
        const uint8_t *it2[3] = {iu, iv, iE}; size_t il2[3] = {lu, lv, lE};
        seq_and_write(it2, il2, 3, PEM_HPKE_RNL_KEM_CT, out_path);
        explicit_bzero(K, sizeof K); explicit_bzero(&K_ba, sizeof K_ba);

    } else {
        pem_key_free(&pub_k);
        dief("enc: unsupported algorithm: %s", algo);
    }
}

/* ─────────────────────────────────────────────────────────────────────────────
 * dec
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_dec(int argc, char **argv)
{
    const char *algo     = get_arg(argc, argv, "--algo");
    const char *key_path = get_arg(argc, argv, "--key");
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!algo)    die("dec: --algo required");
    retired_hpke_stern("dec", algo);
    if (!in_path) die("dec: --in required");
    if (!out_path) die("dec: --out required");   /* TODO #381: was stdout */
    aead_flags_ok("dec", algo, get_arg(argc, argv, "--ad"), 0);
    /* hske-nla1/-nla3 integrity is the ciphertext's (format tag 2): warned below. */
    warn_no_integrity("dec", algo, aead_algo(algo));

    /* Load ciphertext PEM. */
    PemKey ct;
    pem_key_load(&ct, in_path);
    /* TODO #455: hpke-rnl-kem has a ciphertext label of its own. */
    {
        const char *want = strcmp(algo, "hpke-rnl-kem") == 0 ? PEM_HPKE_RNL_KEM_CT : PEM_CIPHERTEXT;
        if (strcmp(ct.label, want) != 0)
            dievf("dec: expected %s PEM, got: %s", want + strlen("HERRADURA "), ct.label);
    }

    /* ── HSKE-NL-V2/V3-Duplex AEAD (arbitrary-length, single-pass) — TODO #118,
     * #255 ── */
    if (strcmp(algo, "hske-duplex") == 0 || strcmp(algo, "hske-duplex3") == 0) {
        const int dplex_v3 = (strcmp(algo, "hske-duplex3") == 0);
        const uint8_t want_fmt = dplex_v3 ? 4 : 3;
        if (!key_path) dief("dec: --key required for %s", algo);
        BitArray K = BA_INIT, N_nonce = BA_INIT;
        load_sym_key(&K, key_path, dplex_v3 ? "dec hske-duplex3" : "dec hske-duplex");
        if (ct.n_items < 6 || ct.vlens[0] < 1 || ct.vals[0][0] != want_fmt)
            die(dplex_v3 ? "dec: not a V3-Duplex (format 4) ciphertext"
                         : "dec: not a V2-Duplex (format 3) ciphertext");
        const char *ad = get_arg(argc, argv, "--ad");
        ba_from_ra(&N_nonce, ct.vals[1], ct.vlens[1]);
        size_t ct_len = (size_t)parse_be_uint(ct.vals[2], ct.vlens[2]);
        /* The declared length sizes two allocations, so bound it before it is
         * used (TODO #239).  It cannot exceed the DER we actually read, and the
         * payload cannot be longer than the length claiming to describe it.
         * Shorter is legal — integer encoding may have dropped leading zero
         * bytes — and is right-aligned into the zero-padded buffer below.
         * Compare SIGNIFICANT bytes: an empty payload is the INTEGER 0, whose
         * one DER form is a single 00 byte, so its encoded length is 1 against
         * a declared 0 (refused here from TODO #239 until #370). */
        size_t vl = ct.vlens[3];
        const uint8_t *vp = ct.vals[3];
        while (vl > 0 && vp[0] == 0) { vp++; vl--; }
        if (ct.vlens[2] > 9 || ct_len > ct.der_len || vl > ct_len) {
            fprintf(stderr, "dec: V%d-Duplex ciphertext declares %zu bytes but "
                            "carries %zu\n", dplex_v3 ? 3 : 2, ct_len,
                    vl);
            exit(1);
        }
        uint8_t *ct_buf = calloc(ct_len ? ct_len : 1, 1);
        uint8_t *pt_buf = malloc(ct_len ? ct_len : 1);
        if (!ct_buf || !pt_buf) die("dec: out of memory");
        if (vl) memcpy(ct_buf + (ct_len - vl), vp, vl);
        uint8_t tag_buf[32];
        BitArray tag_ba = BA_INIT;
        ba_from_ra(&tag_ba, ct.vals[4], ct.vlens[4]);
        memcpy(tag_buf, tag_ba.b, 32);
        int ok = dplex_v3
            ? hske_nl_v3_duplex_decrypt(&K, &N_nonce,
                                        (const uint8_t *)(ad ? ad : ""),
                                        ad ? strlen(ad) : 0,
                                        ct_buf, ct_len, tag_buf, pt_buf)
            : hske_nl_v2_duplex_decrypt(&K, &N_nonce,
                                        (const uint8_t *)(ad ? ad : ""),
                                        ad ? strlen(ad) : 0,
                                        ct_buf, ct_len, tag_buf, pt_buf);
        pem_key_free(&ct);
        if (!ok) {
            free(ct_buf); free(pt_buf);
            die("dec: authentication tag mismatch — "
                "ciphertext corrupt, wrong key, or wrong --ad");
        }
        write_binary_file(out_path, pt_buf, ct_len);
        free(ct_buf); free(pt_buf);
        return;
    }

    /* ── HSKE-OTP (TODO #444): format tag 5, SEQ(5, steps, E, nbits) ── */
    {
        int is_otp_ct = ct.n_items >= 1 && ct.vlens[0] == 1 && ct.vals[0][0] == 5;
        if (strcmp(algo, "hske-otp") == 0) {
            BitArray K = BA_INIT, E = BA_INIT, D = BA_INIT;
            uint64_t ct_nbits = 0; size_t i;
            if (!key_path) die("dec: --key required for hske-otp");
            load_sym_key(&K, key_path, "dec hske-otp");
            if (!is_otp_ct || ct.n_items != 4)
                die("dec: not an hske-otp ciphertext (format tag 5); "
                    "use the --algo that produced it");
            for (i = 0; i < ct.vlens[3] && i < 8; i++)
                ct_nbits = (ct_nbits << 8) | ct.vals[3][i];
            sym256_ok(ct_nbits, "dec hske-otp", "ciphertext");
            ba_from_ra(&E, ct.vals[2], ct.vlens[2]);
            pem_key_free(&ct);
            hske_otp_decrypt(&E, &K, &D);
            write_binary_file(out_path, D.b, KEYBYTES);
            return;
        }
        if (is_otp_ct && ct.n_items == 4 &&
            (strcmp(algo, "hske") == 0 || strcmp(algo, "hske-nla1") == 0 ||
             strcmp(algo, "hske-nla2") == 0 || strcmp(algo, "hske-nla3") == 0))
            die("dec: this is an hske-otp ciphertext (format tag 5); use --algo hske-otp");
    }

    /* ── Symmetric algos ── */
    if (strcmp(algo, "hske") == 0 || strcmp(algo, "hske-nla1") == 0 ||
        strcmp(algo, "hske-nla2") == 0 || strcmp(algo, "hske-nla3") == 0) {
        if (!key_path) dief("dec: --key required for %s", algo);
        BitArray K = BA_INIT;
        uint64_t key_nbits;
        load_sym_key_n(&K, key_path, &key_nbits);
        if (strcmp(algo, "hske-nla1") != 0) {
            char what[32];
            snprintf(what, sizeof what, "dec %s", algo);
            sym256_ok(key_nbits, what, "key");
        }

        /* fmt_tag is vals[0][0]; E follows; for nla1 nonce is between them. */
        int fmt = sym_ct_tag_ok(algo, &ct);
        BitArray E = BA_INIT, D = BA_INIT;

        if (strcmp(algo, "hske-nla1") == 0) {
            if (fmt == 2) {
                /* AEAD format tag 2: SEQ(2, nonce, E, tag, nbits) — TODO #95 */
                const char *ad = get_arg(argc, argv, "--ad");
                BitArray N_nonce = BA_INIT, E_ba = BA_INIT, tag_ba = BA_INIT;
                if (ct.n_items < 5) die("dec: bad hske-nla1 AEAD ciphertext");
                ba_from_ra(&N_nonce, ct.vals[1], ct.vlens[1]);
                ba_from_ra(&E_ba,    ct.vals[2], ct.vlens[2]);
                ba_from_ra(&tag_ba,  ct.vals[3], ct.vlens[3]);
                pem_key_free(&ct);
                if (!hske_nl_aead_decrypt(&K, &N_nonce,
                                          (const uint8_t *)(ad ? ad : ""),
                                          ad ? strlen(ad) : 0,
                                          E_ba.b, KEYBYTES, tag_ba.b, D.b))
                    die("dec: authentication tag mismatch — "
                        "ciphertext corrupt, wrong key, or wrong --ad");
                write_binary_file(out_path, D.b, KEYBYTES);
                return;
            }
            if (fmt != 1 || ct.n_items < 4) die("dec: bad hske-nla1 ciphertext");
            /* TODO #378: format tag 1 has no tag to bind associated data to. */
            if (get_arg(argc, argv, "--ad"))
                die("dec: --ad given, but this hske-nla1 ciphertext is not an AEAD "
                    "one (it has no tag to bind it to)");
            warn_no_integrity("dec", algo, 0);
            nla1_width_ok(key_nbits, "dec", "key");
            {   /* The ciphertext's own declared width, item[3] of format tag 1.
                   Checked against the KEY's rather than against 256 since TODO
                   #314 pass 6: both are legal widths now, and disagreeing ones
                   are BITARRAY.md §3's mixed width, never a coercion. */
                uint64_t ct_nbits = 0; size_t i;
                int n, nb;
                BitArray Kn = BA_INIT, Nn = BA_INIT;
                for (i = 0; i < ct.vlens[3] && i < 8; i++)
                    ct_nbits = (ct_nbits << 8) | ct.vals[3][i];
                nla1_width_ok(ct_nbits, "dec", "ciphertext");
                nla1_same_width(key_nbits, ct_nbits, "dec");
                n = (int)key_nbits; nb = n / 8;
                ba_zero_w(&Kn, n);
                memcpy(Kn.b, K.b + KEYBYTES - nb, nb);
                ba_from_ra_n(&Nn, ct.vals[1], ct.vlens[1], n);
                ba_from_ra_n(&E,  ct.vals[2], ct.vlens[2], n);
                pem_key_free(&ct);
                hske_nla1_decrypt(&D, &E, &Kn, &Nn);
                write_binary_file(out_path, D.b, (size_t)nb);
                return;
            }
        } else if (strcmp(algo, "hske-nla3") == 0 && fmt == 2) {
            /* HSKE-NL-A3-AEAD (TODO #430), format tag 2:
               SEQ(2, nonce, E, tag, nbits); the key is 256-bit (sym256_ok). */
            const char *ad = get_arg(argc, argv, "--ad");
            BitArray N_nonce = BA_INIT, E_ba = BA_INIT, tag_ba = BA_INIT;
            uint64_t ct_nbits = 0; size_t i;
            if (ct.n_items < 5) die("dec: bad hske-nla3 AEAD ciphertext");
            for (i = 0; i < ct.vlens[4] && i < 8; i++)
                ct_nbits = (ct_nbits << 8) | ct.vals[4][i];
            sym256_ok(ct_nbits, "dec hske-nla3", "ciphertext");
            ba_from_ra(&N_nonce, ct.vals[1], ct.vlens[1]);
            ba_from_ra(&E_ba,    ct.vals[2], ct.vlens[2]);
            ba_from_ra(&tag_ba,  ct.vals[3], ct.vlens[3]);
            pem_key_free(&ct);
            if (!hske_nla3_aead_decrypt(&K, &N_nonce,
                                        (const uint8_t *)(ad ? ad : ""),
                                        ad ? strlen(ad) : 0,
                                        E_ba.b, KEYBYTES, tag_ba.b, D.b))
                die("dec: authentication tag mismatch — "
                    "ciphertext corrupt, wrong key, or wrong --ad");
            write_binary_file(out_path, D.b, KEYBYTES);
            return;
        } else {
            if (ct.n_items < 3) die("dec: bad symmetric ciphertext");
            /* TODO #378 / #430: a ciphertext without a tag has nothing to bind
               associated data to. */
            if (strcmp(algo, "hske-nla3") == 0 && get_arg(argc, argv, "--ad"))
                die("dec: --ad given, but this hske-nla3 ciphertext is not an AEAD "
                    "one (it has no tag to bind it to)");
            if (strcmp(algo, "hske-nla3") == 0) warn_no_integrity("dec", algo, 0);
            {   /* The ciphertext's declared width, item[2]: this path used to
                   ignore it and read any artifact at KEYBITS (TODO #356). */
                uint64_t ct_nbits = 0; size_t i;
                char what[32];
                for (i = 0; i < ct.vlens[2] && i < 8; i++)
                    ct_nbits = (ct_nbits << 8) | ct.vals[2][i];
                snprintf(what, sizeof what, "dec %s", algo);
                sym256_ok(ct_nbits, what, "ciphertext");
            }
            ba_from_ra(&E, ct.vals[1], ct.vlens[1]);
            pem_key_free(&ct);
            if (strcmp(algo, "hske") == 0)
                ba_fscx_revolve(&D, &E, &K, R_VALUE);
            else if (strcmp(algo, "hske-nla3") == 0)
                /* no key check: v3 has no weak class (TODO #255) */
                nl_fscx_revolve_v3_inv_ba(&D, &E, &K, R3_VALUE);
            else {
                if (!nl_v2_key_is_valid(&K)) die("dec hske-nla2: " WEAK_V2_KEY_MSG);
                nl_fscx_revolve_v2_inv_ba(&D, &E, &K, R_VALUE);
            }
        }
        write_binary_file(out_path, D.b, KEYBYTES);
        return;
    }

    /* ── Asymmetric algos ── */
    if (!key_path) dief("dec: --key required for %s", algo);
    PemKey priv_k;
    pem_key_load(&priv_k, key_path);

    if (strcmp(algo, "hpke") == 0 || strcmp(algo, "hpke-nl") == 0 ||
        strcmp(algo, "hpke-nl3") == 0) {
        /* CT: vals[0]=R, vals[1]=E, vals[2]=nbits (no format tag) */
        if (ct.n_items < 2) die("dec: malformed HPKE ciphertext");
        if (priv_k.n_items < 1) die("dec: malformed private key");
        /* TODO #371, #383: the key's width, and the ciphertext's must match it */
        int gn = gf_key_width(&priv_k);
        check_item_gf_width(&ct, 2, gn, "dec: ciphertext", "private key");
        BitArray priv = BA_INIT, R = BA_INIT, E = BA_INIT, dec_key = BA_INIT, D = BA_INIT;
        ba_from_ra_n(&priv, priv_k.vals[0], priv_k.vlens[0], gn);
        ba_from_ra_n(&R,    ct.vals[0],     ct.vlens[0],     gn);
        ba_from_ra_n(&E,    ct.vals[1],     ct.vlens[1],     gn);
        pem_key_free(&ct); pem_key_free(&priv_k);
        if (!gf_pub_is_valid(&R))
            die("dec: ciphertext R is the GF(2^n)* identity/zero element (rejected: degenerate key)");
        gf_pow_ba(&dec_key, &R, &priv);
        if (strcmp(algo, "hpke") == 0)
            ba_fscx_revolve(&D, &E, &dec_key, 3 * gn / 4);
        else if (strcmp(algo, "hpke-nl3") == 0)
            nl_fscx_revolve_v3_inv_ba(&D, &E, &dec_key, 5 * gn / 8);
        else {
            if (!nl_v2_key_is_valid(&dec_key)) die("dec hpke-nl: " WEAK_V2_KEY_MSG);
            nl_fscx_revolve_v2_inv_ba(&D, &E, &dec_key, gn / 4);
        }
        write_binary_file(out_path, D.b, (size_t)gn / 8);

    } else if (strcmp(algo, "hpke-stern-kem") == 0) {
        /* CT: SEQUENCE(syn, E[32], c1[32], r).  Priv: SEQUENCE(h0,h1,sup0,sup1,r,d). */
        if (ct.n_items != 4) die("dec: malformed HPKE-Stern-KEM ciphertext");
        check_item_width(&ct, 3, QCMDPC_R, "r");   /* TODO #371 */
        if (priv_k.n_items < 6) die("dec: malformed HPKE-Stern-KEM private key");
        int i, k;
        QcMdpcPriv priv;
        {   uint8_t h0b[QCMDPC_RBYTES], h1b[QCMDPC_RBYTES];
            der_right_align(h0b, QCMDPC_RBYTES, priv_k.vals[0], priv_k.vlens[0]);
            der_right_align(h1b, QCMDPC_RBYTES, priv_k.vals[1], priv_k.vlens[1]);
            qcp_zero(&priv.h0); qcp_zero(&priv.h1);
            for (i = 0; i < QCMDPC_RWORDS; i++)
                for (k = 0; k < 8 && i*8+k < QCMDPC_RBYTES; k++) {
                    priv.h0.w[i] |= (uint64_t)h0b[i*8+k] << (k*8);
                    priv.h1.w[i] |= (uint64_t)h1b[i*8+k] << (k*8);
                }
        }
        int d = qcmdpc_decode_d(priv_k.vals[5], priv_k.vlens[5], "dec");
        {   uint8_t s0b[QCMDPC_D*2], s1b[QCMDPC_D*2];
            der_right_align(s0b, (size_t)d*2, priv_k.vals[2], priv_k.vlens[2]);
            der_right_align(s1b, (size_t)d*2, priv_k.vals[3], priv_k.vlens[3]);
            for (k = 0; k < d && k < QCMDPC_D; k++) {
                priv.sup0[k] = (uint16_t)(((uint16_t)s0b[k*2]<<8)|s0b[k*2+1]);
                priv.sup1[k] = (uint16_t)(((uint16_t)s1b[k*2]<<8)|s1b[k*2+1]);
            }
        }
        QcPoly syn;
        {   uint8_t synb[QCMDPC_RBYTES];
            der_right_align(synb, QCMDPC_RBYTES, ct.vals[0], ct.vlens[0]);
            qcp_zero(&syn);
            for (i = 0; i < QCMDPC_RWORDS; i++)
                for (k = 0; k < 8 && i*8+k < QCMDPC_RBYTES; k++)
                    syn.w[i] |= (uint64_t)synb[i*8+k] << (k*8);
        }
        uint8_t c1[QCMDPC_MBYTES];
        der_right_align(c1, QCMDPC_MBYTES, ct.vals[2], ct.vlens[2]);
        BitArray E_ba = BA_INIT, K_dec = BA_INIT, D = BA_INIT;
        ba_from_ra(&E_ba, ct.vals[1], ct.vlens[1]);
        pem_key_free(&ct); pem_key_free(&priv_k);
        /* Implicit rejection (TODO #235): no failure path — a DFR event or a
           corrupt ciphertext decrypts to garbage rather than reporting. */
        qcmdpc_decap_bgf(&K_dec, &syn, c1, &priv);
        ba_fscx_revolve(&D, &E_ba, &K_dec, R_VALUE);
        write_binary_file(out_path, D.b, KEYBYTES);

    } else if (strcmp(algo, "hpke-rnl-kem") == 0) {
        /* TODO #455.  CT: SEQUENCE(u[1280], v[96], E[32]).  Priv: SEQUENCE(d, z). */
        if (ct.n_items != 3) die("dec: malformed HPKE-RNL-KEM ciphertext");
        uint8_t sk[RNL_KEM_SKBYTES], ctb[RNL_KEM_CTBYTES], K[RNL_KEM_SSBYTES];
        rkem_load_priv(sk, &priv_k, "dec");
        der_right_align(ctb, RNL_KEM_UBYTES, ct.vals[0], ct.vlens[0]);
        der_right_align(ctb + RNL_KEM_UBYTES, RNL_KEM_CTBYTES - RNL_KEM_UBYTES,
                        ct.vals[1], ct.vlens[1]);
        BitArray E_ba = BA_INIT, K_ba = BA_INIT, D = BA_INIT;
        ba_from_ra(&E_ba, ct.vals[2], ct.vlens[2]);
        pem_key_free(&ct); pem_key_free(&priv_k);
        /* Implicit rejection: a tampered ciphertext decrypts to garbage. */
        rnl_kem_decap(K, sk, ctb);
        ba_from_ra(&K_ba, K, sizeof K);
        ba_fscx_revolve(&D, &E_ba, &K_ba, R_VALUE);
        write_binary_file(out_path, D.b, KEYBYTES);
        explicit_bzero(sk, sizeof sk); explicit_bzero(K, sizeof K);
        explicit_bzero(&K_ba, sizeof K_ba);

    } else {
        pem_key_free(&ct); pem_key_free(&priv_k);
        dief("dec: unsupported algorithm: %s", algo);
    }
}

/* ─────────────────────────────────────────────────────────────────────────────
 * threshold signing phases — HPKS-T (TODO #106)
 * ───────────────────────────────────────────────────────────────────────────── */

/* Collect every occurrence of --flag in argv into paths[0..count-1], taking ALL
 * following non-"--" tokens as values rather than only the first.
 * Returns the count. paths must be large enough (caller provides max). */
/* Collect every value of a repeatable/multi-value flag.
 *
 * TODO #270 made this REFUSE past a fixed 64 rather than truncate silently --
 * it used to stop filling and return success, so a ceremony with more than 64
 * signers aggregated over the first 64 in C while Python, Go and Java used
 * every one: the same command line, a different signature, no diagnostic.
 *
 * TODO #272 removes the ceiling instead.  It was never a protocol constant --
 * the signer count does not appear anywhere in the HPKST wire format, so no
 * reader can even observe it -- it was one implementation's stack array, while
 * the other three had no limit at all.  `paths` is now caller-allocated to
 * exactly the count this function reports, so the only bound is memory. */
static int count_arg_multi(int argc, char **argv, const char *flag)
{
    int n = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], flag) != 0) continue;
        for (int j = i + 1; j < argc && strncmp(argv[j], "--", 2) != 0; j++) n++;
    }
    return n;
}

static int get_arg_multi(int argc, char **argv, const char *flag,
                         const char **paths, int max)
{
    int n = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], flag) != 0) continue;
        for (int j = i + 1; j < argc && strncmp(argv[j], "--", 2) != 0; j++) {
            if (n >= max) {
                /* Unreachable when the caller sized `paths` from
                   count_arg_multi, which is the only supported use.  Kept as an
                   assertion rather than a silent truncation. */
                fprintf(stderr, "%s: internal error, more values than allocated\n", flag);
                exit(1);
            }
            paths[n++] = argv[j];
        }
    }
    return n;
}

/* TODO #270: union the plural and singular spellings of a repeated path flag.
 * C and Go accepted only "--commit a --commit b" while Python and Java accepted
 * only "--commits a b", so one capability had two spellings and a documented
 * threshold command line did not port between CLIs.  All four now take both names
 * with both syntaxes.
 *
 * Mixing the two NAMES is refused rather than concatenated: the list order is
 * consensus-critical -- threshold-respond must see the order threshold-aggregate
 * did -- so there is no defensible interleaving, and silently choosing one would
 * produce a wrong signature rather than an error. */
static int get_arg_multi2(int argc, char **argv, const char *cmd,
                          const char *plural, const char *singular,
                          const char **paths, int max)
{
    int np = count_arg_multi(argc, argv, plural);
    int ns = count_arg_multi(argc, argv, singular);
    if (np > 0 && ns > 0) {
        fprintf(stderr, "%s: use %s or %s, not both (they name the same list, and "
                        "mixing them leaves its order undefined)\n",
                cmd, plural, singular);
        exit(1);
    }
    /* `max` is the caller's own allocation, taken from hkx_count_list_flag, so
     * this cannot truncate.  The old `if (n > max) n = max;` here was a SECOND
     * silent truncation TODO #270 did not reach -- unreachable in practice
     * because every caller passed 64 to match the buffers, but it would have
     * come back the moment a caller passed anything smaller (TODO #272). */
    int n = np > 0 ? np : ns;
    if (n > max) {
        fprintf(stderr, "%s: internal error, more values than allocated\n", cmd);
        exit(1);
    }
    return get_arg_multi(argc, argv, np > 0 ? plural : singular, paths, max);
}

/* How many entries a caller must allocate for get_arg_multi2. */
static int hkx_count_list_flag(int argc, char **argv,
                               const char *plural, const char *singular)
{
    int np = count_arg_multi(argc, argv, plural);
    int ns = count_arg_multi(argc, argv, singular);
    return np > 0 ? np : ns;
}

/* Load hpks or hpks-nl private key; fill priv, pub, return nbits. */
static int load_hpks_priv_for_threshold(const char *key_path,
                                         BitArray *priv_out, BitArray *pub_out)
{
    PemKey k;
    pem_key_load(&k, key_path);
    int is_hpks    = strcmp(k.label, PEM_HPKS_PRIV)    == 0;
    int is_hpks_nl = strcmp(k.label, PEM_HPKS_NL_PRIV) == 0;
    if (!is_hpks && !is_hpks_nl)
        dief("threshold: expected hpks or hpks-nl key; got label '%s'", k.label);
    if (k.n_items < 3) die("threshold: malformed private key (< 3 integers)");
    /* TODO #383: hpks keys now load at 32-256 bits, but HPKS-T (its MuSig2
     * coefficients and aggregation) is defined at 256 only; widening a
     * narrower key would sign under a different key and exit 0. */
    if (gf_key_width(&k) != KEYBITS) {
        char msg[128];
        snprintf(msg, sizeof msg, "threshold: the key is %d-bit; threshold signing "
                 "runs at %d bits only", gf_key_width(&k), KEYBITS);
        die(msg);
    }
    ba_from_ra(priv_out, k.vals[0], k.vlens[0]);
    ba_from_ra(pub_out,  k.vals[1], k.vlens[1]);
    int nbits = pem_key_get_n(&k, 2);
    pem_key_free(&k);
    return nbits;
}

/* TODO #461: a threshold nonce is used ONCE.  Two partials s = k - x*mu*e
 * under one k and two challenges give x = (s1 - s2) / (mu * (e2 - e1)), the
 * signer's private key.  threshold-respond overwrites the nonce file with this
 * marker before it computes s_j, so a second respond on the same file refuses.
 * The bytes are the same in all four CLIs. */
static const char HPKST_NONCE_CONSUMED[] = "HERRADURA HPKST NONCE CONSUMED\n";

/* The ONE reader of a threshold nonce file (TODO #461).  It fails CLOSED: the
 * file must be a regular file (not stdin, a link, a pipe or a device), since it
 * is overwritten when used, and must not hold the consumed marker.  The bytes
 * it parses are the ones it judged; nothing reopens the name. */
static void hpkst_nonce_load(PemKey *k, const char *path)
{
    if (!path || strcmp(path, "-") == 0)
        die("threshold-respond: --nonce must be a regular file (it is consumed "
            "when used); it cannot be stdin, a pipe or a device");
    const char *why = NULL;
    uint8_t *buf = NULL;
    size_t n = 0, cap = 0;
    struct stat st;
#ifndef _WIN32
#ifdef O_NOFOLLOW
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
#else
    int fd = open(path, O_RDONLY | O_NONBLOCK);
#endif
    if (fd < 0) {
        if (errno == ENOENT) why = "missing";
        else if (errno == ELOOP || errno == EMLINK) why = "not a regular file";  /* EMLINK: FreeBSD */
        else why = "unreadable";
    } else {
        if (fstat(fd, &st) != 0) why = "unreadable";
        else if (!S_ISREG(st.st_mode)) why = "not a regular file";
        else {
            ssize_t r;
            for (;;) {
                if (n == cap) {
                    cap = cap ? 2 * cap : 4096;
                    uint8_t *nb = (uint8_t *)realloc(buf, cap);
                    if (!nb) die("out of memory");
                    buf = nb;
                }
                r = read(fd, buf + n, cap - n);
                if (r <= 0) break;
                n += (size_t)r;
            }
            if (r < 0) why = "unreadable";
        }
        close(fd);
    }
#else
    /* TODO #486: the last component not followed; the opened handle judged. */
    (void)st;
    {
        FILE *f = hkx_win_open_regular(path, &why);
        if (f) {
            size_t r;
            for (;;) {
                if (n == cap) {
                    cap = cap ? 2 * cap : 4096;
                    uint8_t *nb = (uint8_t *)realloc(buf, cap);
                    if (!nb) die("out of memory");
                    buf = nb;
                }
                r = fread(buf + n, 1, cap - n, f);
                if (r == 0) break;
                n += r;
            }
            if (ferror(f)) why = "unreadable";
            fclose(f);
        }
    }
#endif
    if (why) dievf("threshold-respond: nonce file %s is %s", path, why);
    if (n == sizeof HPKST_NONCE_CONSUMED - 1 &&
        memcmp(buf, HPKST_NONCE_CONSUMED, n) == 0)
        dievf("threshold-respond: nonce file %s was already consumed by "
              "threshold-respond; run threshold-commit again (two responses under "
              "one nonce reveal the private key)", path);
    if (!buf) { buf = (uint8_t *)malloc(1); if (!buf) die("out of memory"); }
    pem_key_load_raw(k, buf, n, path);
}

/* Overwrite a threshold nonce file with the consumed marker, durably, or die
 * (TODO #461).  Runs BEFORE the partial signature exists; a failure after the
 * burn only wastes the nonce, which is the safe side. */
static void hpkst_nonce_burn(const char *path)
{
    FILE *f = hkx_fopen_out(path, "wb");
    int bad = !f;
    if (f) {
        bad = fwrite(HPKST_NONCE_CONSUMED, 1, sizeof HPKST_NONCE_CONSUMED - 1, f)
                  != sizeof HPKST_NONCE_CONSUMED - 1 || fflush(f) != 0;
#ifndef _WIN32
        if (!bad && fsync(fileno(f)) != 0) bad = 1;
#endif
        if (fclose(f) != 0) bad = 1;
    }
    if (bad)
        dievf("threshold-respond: cannot consume nonce file %s; no partial "
              "signature written", path);
}

/* Phase 1: commit — generate nonces k_j1, k_j2 (MuSig2, TODO #466), write
 * commitment + nonce PEMs. */
static void cmd_threshold_commit(int argc, char **argv)
{
    const char *key_path    = get_arg(argc, argv, "--key");
    const char *commit_out  = get_arg(argc, argv, "--commit-out");
    const char *nonce_out   = get_arg(argc, argv, "--nonce-out");
    if (!key_path)   die("threshold-commit: --key required");
    if (!commit_out) die("threshold-commit: --commit-out required");
    if (!nonce_out)  die("threshold-commit: --nonce-out required");

    BitArray priv = BA_INIT, pub = BA_INIT;
    load_hpks_priv_for_threshold(key_path, &priv, &pub);  /* nbits always 256 */

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");
    BitArray k_1 = BA_INIT, k_2 = BA_INIT, R_1 = BA_INIT, R_2 = BA_INIT;
    ba_rand(&k_1, urnd);
    ba_rand(&k_2, urnd);
    fclose(urnd);
    gf_pow_ba(&R_1, &GF_GEN_BA, &k_1);
    gf_pow_ba(&R_2, &GF_GEN_BA, &k_2);

    /* commitment: DER seq(R_j1, R_j2, C_j, n=256) */
    uint8_t iR1[DER_INT_LEN(KEYBYTES)], iR2[DER_INT_LEN(KEYBYTES)], iC[DER_INT_LEN(KEYBYTES)], in[8];
    size_t  lR1, lR2, lC, ln;
    der_i32(R_1.b, iR1, &lR1);
    der_i32(R_2.b, iR2, &lR2);
    der_i32(pub.b, iC, &lC);
    der_i_n256(in, &ln);
    { const uint8_t *it[4] = {iR1, iR2, iC, in}; size_t il[4] = {lR1, lR2, lC, ln};
      seq_and_write(it, il, 4, PEM_HPKST_COMMIT, commit_out); }

    /* nonce: DER seq(k_j1, k_j2, n=256) */
    uint8_t ik1[DER_INT_LEN(KEYBYTES)], ik2[DER_INT_LEN(KEYBYTES)]; size_t lk1, lk2;
    der_i32(k_1.b, ik1, &lk1);
    der_i32(k_2.b, ik2, &lk2);
    { const uint8_t *it[3] = {ik1, ik2, in}; size_t il[3] = {lk1, lk2, ln};
      seq_and_write(it, il, 3, PEM_HPKST_NONCE, nonce_out); }
}

/* Phase 2: aggregate — read all commitment PEMs + message, write aggregate PEM. */
/* The HPKS-T message block: --in, pre-hashed unless --digest none, else its
 * first 32 bytes zero-padded.  ONE helper for aggregate and respond, so a
 * signer recomputes e over exactly what the coordinator hashed (TODO #462). */
static void hpkst_msg_block(const char *in_path, const char *digest, BitArray *msg)
{
    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);
    uint8_t msg_bytes[KEYBYTES];
    if (digest && strcmp(digest, "hfscx-256") == 0) {
        hfscx_256(in_buf, in_len, NULL, msg_bytes);
    } else {
        memset(msg_bytes, 0, KEYBYTES);
        size_t cp = in_len < KEYBYTES ? in_len : KEYBYTES;
        memcpy(msg_bytes, in_buf, cp);
    }
    free(in_buf);
    *msg = (BitArray)BA_INIT; memcpy(msg->b, msg_bytes, KEYBYTES);
}

/* The HPKS-T session nonce (MuSig2, TODO #466): R1 = prod R_j1, R2 = prod R_j2,
 * b = hpkst_nonce_coeff(C_agg, R1, R2, msg), R = R1 * R2^b.  ONE helper for
 * aggregate and respond, so a signer recomputes R exactly as the coordinator did. */
static void hpkst_session_nonce(const BitArray *R1s, const BitArray *R2s, int n_signers,
                                const BitArray *C_agg, const BitArray *msg,
                                BitArray *b, BitArray *R)
{
    BitArray R1 = BA_INIT, R2 = BA_INIT, R2b = BA_INIT;
    R1.b[KEYBYTES-1] = 1; R2.b[KEYBYTES-1] = 1;
    for (int j = 0; j < n_signers; j++) {
        gf_mul_ba(&R1, &R1, &R1s[j]);
        gf_mul_ba(&R2, &R2, &R2s[j]);
    }
    hpkst_nonce_coeff(b, C_agg, &R1, &R2, msg);
    gf_pow_ba(&R2b, &R2, b);
    gf_mul_ba(R, &R1, &R2b);
}

/* Load the --commits list: each signer's two nonce commitments and public key. */
static void hpkst_load_commits(const char *subcmd, const char **paths, int n_signers,
                               BitArray *R1s, BitArray *R2s, BitArray *pubkeys)
{
    for (int j = 0; j < n_signers; j++) {
        PemKey ck; pem_key_load(&ck, paths[j]);
        if (strcmp(ck.label, PEM_HPKST_COMMIT) != 0 || ck.n_items < 3)
            dievf("%s: invalid commitment PEM: %s", subcmd, paths[j]);
        ba_from_ra(&R1s[j], ck.vals[0], ck.vlens[0]);
        ba_from_ra(&R2s[j], ck.vals[1], ck.vlens[1]);
        ba_from_ra(&pubkeys[j], ck.vals[2], ck.vlens[2]);
        pem_key_free(&ck);
    }
}

static void cmd_threshold_aggregate(int argc, char **argv)
{
    const char *in_path     = get_arg(argc, argv, "--in");
    const char *out_path    = get_arg(argc, argv, "--out");
    const char *digest      = get_arg(argc, argv, "--digest");
    digest = digest_value("threshold-aggregate", digest);
    if (!in_path)  die("threshold-aggregate: --in required");
    if (!out_path) die("threshold-aggregate: --out required");

    int n_signers_cap = hkx_count_list_flag(argc, argv, "--commits", "--commit");
    const char **commit_paths = (const char **)malloc((size_t)(n_signers_cap > 0 ? n_signers_cap : 1)
                                            * sizeof(*commit_paths));
    if (!commit_paths) die("out of memory");
    int n_signers = get_arg_multi2(argc, argv, "threshold-aggregate", "--commits", "--commit", commit_paths, n_signers_cap);
    if (n_signers < 1) die("threshold-aggregate: --commits (or --commit) is required");

    /* Load message */
    BitArray msg; hpkst_msg_block(in_path, digest, &msg);

    /* Load all commitment PEMs */
    BitArray *R1s     = (BitArray *)malloc((size_t)n_signers * sizeof(BitArray));
    BitArray *R2s     = (BitArray *)malloc((size_t)n_signers * sizeof(BitArray));
    BitArray *pubkeys = (BitArray *)malloc((size_t)n_signers * sizeof(BitArray));
    if (!R1s || !R2s || !pubkeys) die("threshold-aggregate: oom");
    hpkst_load_commits("threshold-aggregate", commit_paths, n_signers, R1s, R2s, pubkeys);
    free(commit_paths);   /* TODO #272: paths are not referenced past here */

    /* C_agg via _hpkst helpers */
    size_t llen;
    uint8_t *L_bytes = _hpkst_build_L(pubkeys, (size_t)n_signers, &llen);
    uint8_t (*mu)[KEYBYTES] = (uint8_t (*)[KEYBYTES])malloc((size_t)n_signers * KEYBYTES);
    if (!mu) die("threshold-aggregate: oom");
    BitArray C_agg = BA_INIT;
    _hpkst_aggregate(pubkeys, (size_t)n_signers, L_bytes, llen, mu, &C_agg);
    free(L_bytes); free(mu); free(pubkeys);

    /* R = R1 * R2^b (MuSig2, TODO #466) */
    BitArray b = BA_INIT, R = BA_INIT;
    hpkst_session_nonce(R1s, R2s, n_signers, &C_agg, &msg, &b, &R);
    free(R1s); free(R2s);

    /* e = HFSCX-256-DS(0x30, R || msg) (TODO #348; v1(R, msg, n/4) until v11.x) */
    BitArray e = BA_INIT; hpks_nl_challenge(&e, &R, &msg);

    /* Write aggregate PEM: seq(R, C_agg, e, n=256) */
    uint8_t iR[DER_INT_LEN(KEYBYTES)], iC[DER_INT_LEN(KEYBYTES)];
    uint8_t ie[DER_INT_LEN(KEYBYTES)], in[8];
    size_t  lR, lC, le, ln;
    der_i32(R.b,     iR, &lR);
    der_i32(C_agg.b, iC, &lC);
    der_i32(e.b,     ie, &le);
    der_i_n256(in, &ln);
    { const uint8_t *it[4] = {iR, iC, ie, in}; size_t il[4] = {lR, lC, le, ln};
      seq_and_write(it, il, 4, PEM_HPKST_AGGREGATE, out_path); }
}

/* Phase 3: respond — each signer computes s_j and writes partial PEM. */
static void cmd_threshold_respond(int argc, char **argv)
{
    const char *key_path  = get_arg(argc, argv, "--key");
    const char *agg_path  = get_arg(argc, argv, "--aggregate");
    const char *nonce_path = get_arg(argc, argv, "--nonce");
    const char *out_path  = get_arg(argc, argv, "--out");
    const char *in_path   = get_arg(argc, argv, "--in");
    const char *digest    = digest_value("threshold-respond", get_arg(argc, argv, "--digest"));
    if (!key_path)   die("threshold-respond: --key required");
    if (!agg_path)   die("threshold-respond: --aggregate required");
    if (!nonce_path) die("threshold-respond: --nonce required");
    if (!out_path)   die("threshold-respond: --out required");
    if (!in_path)    die("threshold-respond: --in required (the message being signed; TODO #462)");

    int n_signers_cap = hkx_count_list_flag(argc, argv, "--commits", "--commit");
    const char **commit_paths = (const char **)malloc((size_t)(n_signers_cap > 0 ? n_signers_cap : 1)
                                            * sizeof(*commit_paths));
    if (!commit_paths) die("out of memory");
    int n_signers = get_arg_multi2(argc, argv, "threshold-respond", "--commits", "--commit", commit_paths, n_signers_cap);
    if (n_signers < 1) die("threshold-respond: --commits (or --commit) is required");

    BitArray priv = BA_INIT, our_pub = BA_INIT;
    load_hpks_priv_for_threshold(key_path, &priv, &our_pub);

    /* Load aggregate PEM: R, C_agg, e, n */
    PemKey ak; pem_key_load(&ak, agg_path);
    if (strcmp(ak.label, PEM_HPKST_AGGREGATE) != 0 || ak.n_items < 3)
        die("threshold-respond: invalid aggregate PEM");
    BitArray R_agg = BA_INIT, C_agg = BA_INIT, e_agg = BA_INIT;
    ba_from_ra(&R_agg, ak.vals[0], ak.vlens[0]);
    ba_from_ra(&C_agg, ak.vals[1], ak.vlens[1]);
    ba_from_ra(&e_agg, ak.vals[2], ak.vlens[2]);
    pem_key_free(&ak);

    /* Load nonce PEM: k_j1, k_j2, n -- through its one strict reader (TODO #461) */
    PemKey nk; hpkst_nonce_load(&nk, nonce_path);
    if (strcmp(nk.label, PEM_HPKST_NONCE) != 0 || nk.n_items < 2)
        die("threshold-respond: invalid nonce PEM");
    BitArray k_1 = BA_INIT, k_2 = BA_INIT;
    ba_from_ra(&k_1, nk.vals[0], nk.vlens[0]);
    ba_from_ra(&k_2, nk.vals[1], nk.vlens[1]);
    pem_key_free(&nk);

    /* Load all commitments: R_j1, R_j2 and the member public keys */
    BitArray *pubkeys = (BitArray *)malloc((size_t)n_signers * sizeof(BitArray));
    BitArray *R1s     = (BitArray *)malloc((size_t)n_signers * sizeof(BitArray));
    BitArray *R2s     = (BitArray *)malloc((size_t)n_signers * sizeof(BitArray));
    if (!pubkeys || !R1s || !R2s) die("threshold-respond: oom");
    hpkst_load_commits("threshold-respond", commit_paths, n_signers, R1s, R2s, pubkeys);
    free(commit_paths);   /* TODO #272: paths are not referenced past here */

    /* Compute mu_j for our signer */
    size_t llen;
    uint8_t *L_bytes = _hpkst_build_L(pubkeys, (size_t)n_signers, &llen);
    /* Find our index */
    int our_idx = -1;
    for (int j = 0; j < n_signers; j++)
        if (memcmp(pubkeys[j].b, our_pub.b, KEYBYTES) == 0) { our_idx = j; break; }
    if (our_idx < 0) die("threshold-respond: our public key not in commit list");

    uint8_t mu_j[KEYBYTES];
    _hpkst_mu_coeff(L_bytes, llen, &our_pub, mu_j);

    /* TODO #462: the signer recomputes what it is asked to sign and refuses a
     * mismatch, in this order (each check assumes the ones before it):
     *   1. C_agg from the --commits members (the group this signature binds);
     *   2. our commitment's R_j1, R_j2 are g^k_j1, g^k_j2 for THIS nonce;
     *   3. R = R1 * R2^b over --commits, b binding C_agg and msg (TODO #466);
     *   4. e = H(R, msg) for --in under --digest.
     * Before #462 the coordinator's e was signed as given, so a co-signer could
     * not tell which message, R or group it authorised. */
    {
        uint8_t (*mu_all)[KEYBYTES] = (uint8_t (*)[KEYBYTES])malloc((size_t)n_signers * KEYBYTES);
        if (!mu_all) die("threshold-respond: oom");
        BitArray C_calc = BA_INIT;
        _hpkst_aggregate(pubkeys, (size_t)n_signers, L_bytes, llen, mu_all, &C_calc);
        free(mu_all);
        if (memcmp(C_calc.b, C_agg.b, KEYBYTES) != 0)
            die("threshold-respond: the aggregate's C_agg is not the key the --commits members aggregate to");
    }
    {
        BitArray R_m1 = BA_INIT, R_m2 = BA_INIT;
        gf_pow_ba(&R_m1, &GF_GEN_BA, &k_1);
        gf_pow_ba(&R_m2, &GF_GEN_BA, &k_2);
        if (memcmp(R_m1.b, R1s[our_idx].b, KEYBYTES) != 0 ||
            memcmp(R_m2.b, R2s[our_idx].b, KEYBYTES) != 0)
            die("threshold-respond: our commitment in --commits does not carry this nonce's "
                "R_j1 = g^k_j1 and R_j2 = g^k_j2");
    }
    BitArray b = BA_INIT;
    {
        BitArray R = BA_INIT;
        BitArray msg; hpkst_msg_block(in_path, digest, &msg);
        hpkst_session_nonce(R1s, R2s, n_signers, &C_agg, &msg, &b, &R);
        if (memcmp(R.b, R_agg.b, KEYBYTES) != 0)
            die("threshold-respond: the aggregate's R is not R1 * R2^b for the --commits "
                "nonces and the message (--in, --digest)");
        BitArray e = BA_INIT; hpks_nl_challenge(&e, &R, &msg);
        if (memcmp(e.b, e_agg.b, KEYBYTES) != 0)
            die("threshold-respond: the aggregate's challenge e is not H(R, message) for --in; "
                "it signs a different message (or --digest differs)");
    }
    free(L_bytes); free(pubkeys); free(R1s); free(R2s);

    /* TODO #461: every input has been read and checked; consume the nonce
     * before s_j exists, so this file can never answer a second challenge. */
    hpkst_nonce_burn(nonce_path);

    /* s_j = (k_j1 + b * k_j2 - priv * mu_j * e) mod ord (MuSig2, TODO #466) */
    BitArray mu_ba = BA_INIT, am = BA_INIT, ame = BA_INIT, s_j = BA_INIT;
    BitArray bk = BA_INIT, kk = BA_INIT;
    memcpy(mu_ba.b, mu_j, KEYBYTES);
    _ba_mod_mul_ord(&am,  &priv, &mu_ba);
    _ba_mod_mul_ord(&ame, &am,   &e_agg);
    _ba_mod_mul_ord(&bk,  &b,    &k_2);
    _ba_mod_add_ord(&kk,  &k_1,  &bk);
    _ba_mod_sub_ord(&s_j, &kk,   &ame);

    /* Write partial PEM: seq(s_j, n=256) */
    uint8_t is[DER_INT_LEN(KEYBYTES)], in[8]; size_t ls, ln;
    der_i32(s_j.b, is, &ls);
    der_i_n256(in, &ln);
    { const uint8_t *it[2] = {is, in}; size_t il[2] = {ls, ln};
      seq_and_write(it, il, 2, PEM_HPKST_PARTIAL, out_path); }
}

/* Phase 4: combine — sum all partial s_j, write final HPKST SIGNATURE PEM. */
static void cmd_threshold_combine(int argc, char **argv)
{
    const char *agg_path = get_arg(argc, argv, "--aggregate");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!agg_path) die("threshold-combine: --aggregate required");
    if (!out_path) die("threshold-combine: --out required");

    int n_parts_cap = hkx_count_list_flag(argc, argv, "--partials", "--partial");
    const char **partial_paths = (const char **)malloc((size_t)(n_parts_cap > 0 ? n_parts_cap : 1)
                                            * sizeof(*partial_paths));
    if (!partial_paths) die("out of memory");
    int n_parts = get_arg_multi2(argc, argv, "threshold-combine", "--partials", "--partial", partial_paths, n_parts_cap);
    if (n_parts < 1) die("threshold-combine: --partials (or --partial) is required");

    /* Load aggregate PEM for R and C_agg */
    PemKey ak; pem_key_load(&ak, agg_path);
    if (strcmp(ak.label, PEM_HPKST_AGGREGATE) != 0 || ak.n_items < 2)
        die("threshold-combine: invalid aggregate PEM");
    BitArray R_agg = BA_INIT, C_agg = BA_INIT;
    ba_from_ra(&R_agg, ak.vals[0], ak.vlens[0]);
    ba_from_ra(&C_agg, ak.vals[1], ak.vlens[1]);
    pem_key_free(&ak);

    /* s = Σ s_j mod ord */
    BitArray s_acc = BA_INIT; memset(s_acc.b, 0, KEYBYTES);
    for (int j = 0; j < n_parts; j++) {
        PemKey pk; pem_key_load(&pk, partial_paths[j]);
        if (strcmp(pk.label, PEM_HPKST_PARTIAL) != 0 || pk.n_items < 1)
            dief("threshold-combine: invalid partial PEM: %s", partial_paths[j]);
        BitArray s_j = BA_INIT; ba_from_ra(&s_j, pk.vals[0], pk.vlens[0]);
        pem_key_free(&pk);
        BitArray tmp = BA_INIT; _ba_mod_add_ord(&tmp, &s_acc, &s_j); s_acc = tmp;
    }
    free(partial_paths);  /* TODO #272: paths are not referenced past here */

    /* Write HPKST SIGNATURE: seq(C_agg, R, s, n=256) */
    uint8_t iC[DER_INT_LEN(KEYBYTES)], iR[DER_INT_LEN(KEYBYTES)];
    uint8_t is[DER_INT_LEN(KEYBYTES)], in[8];
    size_t  lC, lR, ls, ln;
    der_i32(C_agg.b, iC, &lC);
    der_i32(R_agg.b, iR, &lR);
    der_i32(s_acc.b, is, &ls);
    der_i_n256(in, &ln);
    { const uint8_t *it[4] = {iC, iR, is, in}; size_t il[4] = {lC, lR, ls, ln};
      seq_and_write(it, il, 4, PEM_HPKST_SIG, out_path); }
}

/* Verify HPKST signature — C_agg, R, s embedded in sig file. */
static void cmd_threshold_verify(int argc, char **argv)
{
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *sig_path = get_arg(argc, argv, "--sig");
    const char *digest   = get_arg(argc, argv, "--digest");
    digest = digest_value("threshold-verify", digest);
    if (!in_path)  die("threshold-verify: --in required");
    if (!sig_path) die("threshold-verify: --sig required");

    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);
    uint8_t msg_bytes[KEYBYTES];
    if (digest && strcmp(digest, "hfscx-256") == 0) {
        hfscx_256(in_buf, in_len, NULL, msg_bytes);
    } else {
        memset(msg_bytes, 0, KEYBYTES);
        size_t cp = in_len < KEYBYTES ? in_len : KEYBYTES;
        memcpy(msg_bytes, in_buf, cp);
    }
    free(in_buf);
    BitArray msg = BA_INIT; memcpy(msg.b, msg_bytes, KEYBYTES);

    PemKey sk; pem_key_load(&sk, sig_path);
    if (strcmp(sk.label, PEM_HPKST_SIG) != 0 || sk.n_items < 3)
        die("threshold-verify: invalid HPKST SIGNATURE PEM");
    BitArray C_agg = BA_INIT, R = BA_INIT, s = BA_INIT;
    ba_from_ra(&C_agg, sk.vals[0], sk.vlens[0]);
    ba_from_ra(&R,     sk.vals[1], sk.vlens[1]);
    ba_from_ra(&s,     sk.vals[2], sk.vlens[2]);
    pem_key_free(&sk);

    /* TODO #412: the signature carries its aggregate key, and checking it
     * against that key alone proves only that SOME group signed.  The group to
     * trust is --pubkey's: every member's public key, comma-separated (L is
     * built sorted, so their order does not matter).  The signature must carry
     * exactly the aggregate those keys give. */
    const char *pub_arg = get_arg(argc, argv, "--pubkey");
    if (!pub_arg || !*pub_arg)
        die("verify: hpks-t needs --pubkey: the signing group's public keys, comma-separated");
    size_t np = 1;
    for (const char *c = pub_arg; *c; c++) if (*c == ',') np++;
    BitArray *members = (BitArray *)calloc(np, sizeof *members);
    uint8_t (*mu)[KEYBYTES] = (uint8_t (*)[KEYBYTES])malloc(np * KEYBYTES);
    if (!members || !mu) die("verify: oom");
    size_t j = 0;
    for (const char *p = pub_arg; j < np; j++) {
        const char *c = strchr(p, ',');
        size_t len = c ? (size_t)(c - p) : strlen(p);
        char path[4096];
        while (len && (*p == ' ' || *p == '\t')) { p++; len--; }
        while (len && (p[len-1] == ' ' || p[len-1] == '\t')) len--;
        if (len >= sizeof path) die("verify: hpks-t --pubkey path too long");
        memcpy(path, p, len); path[len] = '\0';
        PemKey pk; pem_key_load(&pk, path);
        if (pk.n_items < 1) die("verify: malformed public key");
        int gn = gf_key_width(&pk);
        if (gn != KEYBITS) {
            fprintf(stderr, "verify: hpks-t public keys are %d-bit; %s is %d-bit\n",
                    KEYBITS, path, gn);
            exit(1);
        }
        members[j] = (BitArray)BA_INIT;
        ba_from_ra_n(&members[j], pk.vals[0], pk.vlens[0], gn);
        pem_key_free(&pk);
        if (!gf_pub_is_valid(&members[j]))
            die("verify: public key is the GF(2^n)* identity/zero element "
                "(rejected: degenerate key)");
        p = c ? c + 1 : p + len;
    }
    { size_t llen;
      uint8_t *L_bytes = _hpkst_build_L(members, np, &llen);
      BitArray expect = BA_INIT;
      _hpkst_aggregate(members, np, L_bytes, llen, mu, &expect);
      free(L_bytes); free(mu); free(members);
      if (memcmp(expect.b, C_agg.b, KEYBYTES) != 0) {
          fputs("verify: the signature's aggregate key is not the one --pubkey gives\n", stderr);
          puts("Verification FAILED");
          exit(1);
      } }

    int ok = hpkst_verify(&C_agg, &R, &s, &msg);
    if (ok) { puts("Signature OK");        exit(0); }
    else    { puts("Verification FAILED"); exit(1); }
}

/* ─────────────────────────────────────────────────────────────────────────────
 * sign
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_sign(int argc, char **argv)
{
    const char *algo     = get_arg(argc, argv, "--algo");
    const char *key_path = get_arg(argc, argv, "--key");
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    const char *digest   = get_arg(argc, argv, "--digest");
    digest = digest_value("sign", digest);
    if (!algo)     die("sign: --algo required");
    if (!key_path) die("sign: --key required");
    if (!in_path)  die("sign: --in required");
    if (!out_path) die("sign: --out required");   /* TODO #381: was stdout */

    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);
    uint8_t msg_bytes[KEYBYTES];

    /* HPKS-WOTS-F signs the full message (hashed internally), not a truncated
     * 256-bit block — handle it before the block-truncation logic below. */
    if (strcmp(algo, "hpks-wots") == 0) {
        ots_require_key_file("sign", key_path, "--key");   /* TODO #420 */
        PemKey wk;
        pem_key_load(&wk, key_path);
        if (strcmp(wk.label, PEM_HPKS_WOTS_PRIV) != 0)
            dief("sign: expected HPKS-WOTS private key, got: %s", wk.label);
        if (wots_is_used(key_path))
            die("sign: this HPKS-WOTS key was already used — WOTS keys are ONE-TIME. "
                "Generate a fresh key (genpkey --algo hpks-wots).");
        BitArray seed_ba = BA_INIT;
        ba_from_ra(&seed_ba, wk.vals[0], wk.vlens[0]);
        uint32_t leaf_idx = (wk.n_items >= 2)
            ? (uint32_t)parse_be_uint(wk.vals[1], wk.vlens[1]) : 0;
        pem_key_free(&wk);

        const uint8_t *wmsg; size_t wmlen; uint8_t wdig[KEYBYTES];
        if (digest && strcmp(digest, "hfscx-256") == 0) {
            hfscx_256(in_buf, in_len, NULL, wdig);
            wmsg = wdig; wmlen = KEYBYTES;
        } else {
            wmsg = in_buf; wmlen = in_len;
        }
        /* TODO #417: burn the key before the signature exists. */
        wots_write_idx(key_path, 1);
        BitArray sig[WOTS_L]; ba_init_array(sig, WOTS_L);
        hpks_wots_sign(sig, wmsg, wmlen, seed_ba.b, leaf_idx);
        free(in_buf);

        uint8_t blob[WOTS_L * KEYBYTES];
        wots_blob_pack(blob, sig);
        uint8_t *ib = (uint8_t *)malloc(DER_INT_LEN(sizeof blob));
        uint8_t iell[DER_INT_LEN(8)]; size_t lb, lell;
        if (!ib) die("out of memory");
        der_int_enc(blob, sizeof blob, ib, &lb);
        der_i_uint(WOTS_L, iell, &lell);
        const uint8_t *it[2] = {ib, iell}; size_t il[2] = {lb, lell};
        seq_and_write(it, il, 2, PEM_HPKS_WOTS_SIG, out_path);
        free(ib);
        fprintf(stderr, "HPKS-WOTS key burned (one-time use); do not sign again with it.\n");
        return;
    }

    /* HPKS-XMSS-F signs the full message (hashed internally) at the next unused
     * leaf, tracked in the `<key>.idx` sidecar. */
    if (strcmp(algo, "hpks-xmss") == 0) {
        ots_require_key_file("sign", key_path, "--key");   /* TODO #420 */
        PemKey xk;
        pem_key_load(&xk, key_path);
        if (strcmp(xk.label, PEM_HPKS_XMSS_PRIV) != 0)
            dief("sign: expected HPKS-XMSS private key, got: %s", xk.label);
        if (xk.n_items < 4) die("sign: malformed XMSS private key");
        uint8_t seed[KEYBYTES];
        xmss_blob_align(seed, KEYBYTES, xk.vals[0], xk.vlens[0]);
        int h_val = xmss_decode_h(xk.vals[1], xk.vlens[1], "sign", "height");
        size_t num_leaves = (size_t)1 << h_val;
        size_t blob_len = num_leaves * KEYBYTES;
        uint8_t *flat = (uint8_t *)malloc(blob_len);
        if (!flat) die("out of memory");
        xmss_blob_align(flat, blob_len, xk.vals[3], xk.vlens[3]);
        pem_key_free(&xk);

        uint32_t leaf_idx = xmss_read_idx(key_path, num_leaves);
        if (leaf_idx >= num_leaves) {
            free(flat);
            fprintf(stderr, "sign: XMSS key exhausted (%zu leaves used). "
                    "Generate a new key.\n", num_leaves);
            exit(1);
        }

        const uint8_t *wmsg; size_t wmlen; uint8_t wdig[KEYBYTES];
        if (digest && strcmp(digest, "hfscx-256") == 0) {
            hfscx_256(in_buf, in_len, NULL, wdig);
            wmsg = wdig; wmlen = KEYBYTES;
        } else {
            wmsg = in_buf; wmlen = in_len;
        }
        /* TODO #417: consume the leaf before its signature exists. */
        xmss_write_idx(key_path, (int)(leaf_idx + 1));
        HpksXmssSig sig;
        hpks_xmss_sign(&sig, wmsg, wmlen, seed, flat, num_leaves, leaf_idx);
        free(in_buf);
        free(flat);

        uint8_t sig_blob[WOTS_L * KEYBYTES];
        wots_blob_pack(sig_blob, sig.wots_sig);
        size_t path_len = (size_t)sig.depth * KEYBYTES;
        uint8_t ileaf[DER_INT_LEN(8)], ih[DER_INT_LEN(8)], in256[DER_INT_LEN(8)];
        uint8_t *isig  = (uint8_t *)malloc(DER_INT_LEN(sizeof sig_blob));
        uint8_t *ipath = (uint8_t *)malloc(DER_INT_LEN(path_len));
        if (!isig || !ipath) die("out of memory");
        size_t lleaf, lsig, lpath, lh, ln256;
        der_i_uint(leaf_idx, ileaf, &lleaf);
        der_int_enc(sig_blob, sizeof sig_blob, isig, &lsig);
        der_int_enc(sig.auth_path, path_len, ipath, &lpath);
        der_i_uint((uint64_t)sig.depth, ih, &lh);
        der_i_uint(KEYBITS, in256, &ln256);
        const uint8_t *it[5] = {ileaf, isig, ipath, ih, in256};
        size_t il[5] = {lleaf, lsig, lpath, lh, ln256};
        seq_and_write(it, il, 5, PEM_HPKS_XMSS_SIG, out_path);
        free(isig); free(ipath);
        hpks_xmss_sig_free(&sig);
        fprintf(stderr, "XMSS leaf %u used; %zu leaves remaining.\n",
                leaf_idx, num_leaves - leaf_idx - 1);
        return;
    }

    if (digest && strcmp(digest, "hfscx-256") == 0) {
        /* Pre-hash: sign the 32-byte digest. */
        hfscx_256(in_buf, in_len, NULL, msg_bytes);
        in_len = KEYBYTES;
    } else {
        memset(msg_bytes, 0, KEYBYTES);
        size_t cp = in_len < KEYBYTES ? in_len : KEYBYTES;
        memcpy(msg_bytes, in_buf, cp);
        in_len = KEYBYTES;
    }
    free(in_buf);

    BitArray msg = BA_INIT;
    memcpy(msg.b, msg_bytes, KEYBYTES);

    /* nl-zkboo uses raw binary PEM — handle before pem_key_load. */
    if (strcmp(algo, "nl-zkboo") == 0) {
        FILE *urnd2 = hkx_urandom_open();
        if (!urnd2) die("cannot open /dev/urandom");
        size_t kblen;
        uint8_t *kbody = zkp_raw_pem_read(key_path, PEM_ZKP_NL_PRIV, &kblen);
        if (kblen < 4) die("sign: malformed ZKP-NL private key");
        int nl_n = (int)(((uint32_t)kbody[0]<<24)|((uint32_t)kbody[1]<<16)|
                         ((uint32_t)kbody[2]<<8)|kbody[3]);
        if (nl_n <= 0 || nl_n > ZKP_NL_MAX_N)
            die("ZKP-NL: n out of range");
        int nb = (nl_n+7)/8;
        if ((int)kblen < 4+3*nb) die("sign: malformed ZKP-NL private key (short)");
        uint64_t zkA=0, zkB=0, zky=0; int ki;
        for (ki=0;ki<nb;ki++) zkA=(zkA<<8)|kbody[4+ki];
        for (ki=0;ki<nb;ki++) zkB=(zkB<<8)|kbody[4+nb+ki];
        for (ki=0;ki<nb;ki++) zky=(zky<<8)|kbody[4+2*nb+ki];
        free(kbody);
        /* --rounds was parsed by the other CLIs and ignored here (TODO #367);
         * with a verifier floor (TODO #364) the count has to be the one asked for. */
        int zk_rounds = rounds_arg(argc, argv, "--rounds", "sign", ZKP_NL_PROD_ROUNDS);
        ZkpNlRound *zk_proof = zkp_nl_prove(zkA, zkB, zky, nl_n, zk_rounds,
                                             msg_bytes, KEYBYTES, urnd2);
        fclose(urnd2);
        size_t pack_len;
        uint8_t *pack = zkp_nl_pack_proof(zk_proof, zk_rounds, nl_n, &pack_len);
        zkp_nl_proof_free(zk_proof, zk_rounds);
        if (pem_write_file(out_path ? out_path : "-", PEM_ZKP_NL_PROOF, pack, pack_len) != 0)
            die("cannot write ZKP-NL proof");
        free(pack);
        return;
    }

    /* nl-zkbpp: ZKB++ compact encoding of the same ZKP-NL statement */
    if (strcmp(algo, "nl-zkbpp") == 0) {
        FILE *urnd2 = hkx_urandom_open();
        if (!urnd2) die("cannot open /dev/urandom");
        size_t kblen;
        uint8_t *kbody = zkp_raw_pem_read(key_path, PEM_ZKP_NL_PRIV, &kblen);
        if (kblen < 4) die("sign: malformed ZKP-NL private key");
        int nl_n = (int)(((uint32_t)kbody[0]<<24)|((uint32_t)kbody[1]<<16)|
                         ((uint32_t)kbody[2]<<8)|kbody[3]);
        if (nl_n <= 0 || nl_n > ZKP_NL_MAX_N)
            die("ZKP-NL: n out of range");
        int nb = (nl_n+7)/8;
        if ((int)kblen < 4+3*nb) die("sign: malformed ZKP-NL private key (short)");
        uint64_t zkA=0, zkB=0, zky=0; int ki;
        for (ki=0;ki<nb;ki++) zkA=(zkA<<8)|kbody[4+ki];
        for (ki=0;ki<nb;ki++) zkB=(zkB<<8)|kbody[4+nb+ki];
        for (ki=0;ki<nb;ki++) zky=(zky<<8)|kbody[4+2*nb+ki];
        free(kbody);
        int pp_rounds = rounds_arg(argc, argv, "--rounds", "sign", ZKP_NL_PROD_ROUNDS);
        ZkpNlPpRound *pp_proof = zkp_nl_pp_prove(zkA, zkB, zky, nl_n, pp_rounds,
                                                  msg_bytes, KEYBYTES, urnd2);
        fclose(urnd2);
        size_t pack_len;
        uint8_t *pack = zkp_nl_pp_pack_proof(pp_proof, pp_rounds, nl_n, &pack_len);
        zkp_nl_pp_proof_free(pp_proof, pp_rounds);
        if (pem_write_file(out_path ? out_path : "-", PEM_ZKP_NL_PP_SIG, pack, pack_len) != 0)
            die("cannot write ZKP-NL-PP signature");
        free(pack);
        return;
    }

    PemKey priv_k;
    pem_key_load(&priv_k, key_path);

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    if (strcmp(algo, "hpks") == 0 || strcmp(algo, "hpks-nl") == 0) {
        if (priv_k.n_items < 1) die("sign: malformed private key");
        int gn = gf_key_width(&priv_k);   /* TODO #383: the key's width */
        BitArray priv = BA_INIT, R = BA_INIT, e = BA_INIT, s_ba = BA_INIT;
        ba_from_ra_n(&priv, priv_k.vals[0], priv_k.vlens[0], gn);
        make_msg_ba_n(&msg, msg_bytes, KEYBYTES, gn);
        pem_key_free(&priv_k);

        /* TODO #308: call the suite operation rather than transcribing it.
         * herradura.h's hpks_sign/hpks_nl_sign draw the Schnorr nonce
         * themselves, so the draw this CLI used to make lands in a function
         * KAT/classical_quartet.json already pins.  e is recomputed here
         * because it travels in the signature PEM and the suite operation
         * returns only (R, s) -- the shape the Java CLI has always used. */
        if (strcmp(algo, "hpks") == 0) {
            hpks_sign(&msg, &priv, &R, &s_ba, urnd);
            ba_fscx_revolve(&e, &R, &msg, gn / 4);
        } else {
            hpks_nl_sign(&msg, &priv, &R, &s_ba, urnd);
            hpks_nl_challenge(&e, &R, &msg);
        }

        uint8_t is[DER_INT_LEN(KEYBYTES)], iR[DER_INT_LEN(KEYBYTES)];
        uint8_t ie[DER_INT_LEN(KEYBYTES)], in[8];
        size_t ls, lR, le, ln;
        der_ba(&s_ba, is, &ls); der_ba(&R, iR, &lR);
        der_ba(&e,    ie, &le); der_i_uint((uint64_t)gn, in, &ln);
        const uint8_t *it[4] = {is, iR, ie, in}; size_t il[4] = {ls, lR, le, ln};
        seq_and_write(it, il, 4, PEM_SIGNATURE, out_path);

    } else if (strcmp(algo, "hpks-stern") == 0) {
        if (priv_k.n_items < 2) die("sign: malformed Stern private key");
        int sn = stern_key_width(&priv_k);   /* TODO #383 stage 2: the key's N */
        stern_demo_warning(sn);
        if (stern_is_long(sn)) {             /* TODO #382: the long form */
            uint8_t le[STERN_L_MAXB], lseed[STERN_L_MAXB];
            int lr = rounds_arg(argc, argv, "--rounds", "sign", SDF_PRODUCTION_ROUNDS);
            SternLSig lsig;
            stern_l_field(le, &priv_k, 0, sn);
            stern_l_field(lseed, &priv_k, 1, sn);
            pem_key_free(&priv_k);
            if (lr < SDF_PRODUCTION_ROUNDS)
                fprintf(stderr, "WARNING: signing at %d rounds; %d are needed for "
                                "128-bit Fiat-Shamir soundness ((2/3)^r), and a verifier "
                                "refuses fewer unless given --min-rounds.\n",
                        lr, SDF_PRODUCTION_ROUNDS);
            stern_l_sig_alloc(&lsig, sn, lr);
            hpks_stern_l_sign(&lsig, msg_bytes, le, lseed, urnd);
            stern_l_sig_write(&lsig, PEM_SIGNATURE, out_path);
            stern_l_sig_free(&lsig);
            fclose(urnd);
            return;
        }
        BitArray e_ba = BA_INIT, seed_ba = BA_INIT;
        ba_from_ra_n(&e_ba,    priv_k.vals[0], priv_k.vlens[0], sn);
        ba_from_ra_n(&seed_ba, priv_k.vals[1], priv_k.vlens[1], sn);
        pem_key_free(&priv_k);
        make_msg_ba_n(&msg, msg_bytes, KEYBYTES, sn);

        /* --rounds selects the Fiat-Shamir round count (TODO #236).  The CLI
         * default is the 128-bit count, not the suite's SDF_ROUNDS demo value,
         * because verifiers refuse fewer unless asked (TODO #364). */
        int sr_rounds = rounds_arg(argc, argv, "--rounds", "sign", SDF_PRODUCTION_ROUNDS);
        if (sr_rounds < SDF_PRODUCTION_ROUNDS)
            fprintf(stderr, "WARNING: signing at %d rounds; %d are needed for "
                            "128-bit Fiat-Shamir soundness ((2/3)^r), and a verifier "
                            "refuses fewer unless given --min-rounds.\n",
                    sr_rounds, SDF_PRODUCTION_ROUNDS);

        SternSig sig;
        stern_sig_alloc(&sig, sr_rounds);
        hpks_stern_f_sign(&sig, &msg, &e_ba, &seed_ba, urnd);
        stern_sig_pack_and_write(&sig, out_path);
        stern_sig_free(&sig);

    } else if (strcmp(algo, "hpks-ring") == 0) {
        const char *ring_arg = get_arg(argc, argv, "--ring");
        if (!ring_arg) die("hpks-ring sign: --ring (comma-separated member public keys) required");
        if (priv_k.n_items < 2) die("sign: malformed Stern private key");
        int sn = stern_key_width(&priv_k);
        stern_demo_warning(sn);
        uint8_t le[STERN_L_MAXB], lseed[STERN_L_MAXB], lsyn[STERN_L_MAXB], *seeds, *syns, *rsig;
        int ring_n = 0, k, j = -1, i;
        int rr = rounds_arg(argc, argv, "--rounds", "sign", SDF_PRODUCTION_ROUNDS);
        size_t siglen = 0;
        stern_l_field(le, &priv_k, 0, sn);
        stern_l_field(lseed, &priv_k, 1, sn);
        pem_key_free(&priv_k);
        if (stern_is_long(sn)) {
            stern_l_syndrome(lsyn, lseed, le, sn);          /* N/8 bytes, high half 0 */
            memmove(lsyn, lsyn + sn / 8 - sn / 16, (size_t)sn / 16);
        } else {
            BitArray se = BA_INIT, ss = BA_INIT;
            uint8_t sy[SDF_SYNBYTES];
            ba_zero_w(&se, sn); ba_zero_w(&ss, sn);
            memcpy(se.b, le, (size_t)sn / 8); memcpy(ss.b, lseed, (size_t)sn / 8);
            stern_syndrome(sy, &ss, &se);
            stern_syndr_be(lsyn, sy, sn);
        }
        k = ring_load(ring_arg, &seeds, &syns, &ring_n);
        if (ring_n != sn) {
            fprintf(stderr, "hpks-ring sign: signer n=%d != ring n=%d\n", sn, ring_n);
            exit(1);
        }
        /* The signer's own public key, matched by seed AND syndrome. */
        for (i = 0; i < k; i++)
            if (!memcmp(seeds + (size_t)i * (sn / 8), lseed, (size_t)sn / 8) &&
                !memcmp(syns + (size_t)i * (sn / 16), lsyn, (size_t)sn / 16)) { j = i; break; }
        if (j < 0)
            die("hpks-ring sign: signer's public key is not in --ring "
                "(run pkey --pubout on the signer key and include it)");
        rsig = stern_ring_sign(&siglen, msg_bytes, le, j, seeds, syns, k, sn, rr, urnd);
        memset(le, 0, sizeof le);
        if (!rsig) die("hpks-ring sign: the ring or the signer key was refused");
        ring_sig_write(rsig, siglen, sn, k, rr, out_path);
        free(rsig); free(seeds); free(syns);
        fprintf(stderr, "Ring signature created (k=%d); signer index is hidden.\n", k);

    } else if (strcmp(algo, "rnl-sigma") == 0) {
        /* ZKP-RNL: uses an hkex-rnl private key, at its own ring dimension
         * (TODO #383 stage 4; this was RNL_N only, refused as "n=256") */
        if (priv_k.n_items < 3) die("sign: malformed hkex-rnl private key");
        const int sig_n = rnl_key_n(&priv_k, 2, "sign: hkex-rnl private key");
        rnl_poly_t sig_s, sig_m, sig_ms, sig_Cp;
        poly_unpack(sig_s, priv_k.vals[0], priv_k.vlens[0], sig_n, 4);
        poly_unpack(sig_m, priv_k.vals[1], priv_k.vlens[1], sig_n, 4);
        pem_key_free(&priv_k);
        rnl_poly_mul_dim(sig_ms, sig_m, sig_s, sig_n);
        rnl_round_dim(sig_Cp, sig_ms, RNL_Q, RNL_P, sig_n);

        rnl_poly_t sig_w, sig_c, sig_z;
        int r = rnl_sigma_sign(sig_s, sig_m, sig_Cp, sig_n,
                               msg.b, KEYBYTES, urnd, sig_w, sig_c, sig_z);
        if (r != 0) die("sign: rnl-sigma rejection limit reached");

        /* Write raw binary proof: 4B n | n×4B w | n×4B c | n×4B z */
        const int N = sig_n;
        size_t proof_len = 4 + (size_t)N * 12;
        uint8_t *pbuf = (uint8_t *)malloc(proof_len);
        if (!pbuf) die("out of memory");
        pbuf[0]=(uint8_t)(N>>24); pbuf[1]=(uint8_t)(N>>16);
        pbuf[2]=(uint8_t)(N>>8);  pbuf[3]=(uint8_t)N;
        int pi;
        for (pi=0;pi<N;pi++) {
            uint32_t v;
            v=(uint32_t)sig_w[pi];
            pbuf[4+pi*4+0]=v>>24; pbuf[4+pi*4+1]=v>>16; pbuf[4+pi*4+2]=v>>8; pbuf[4+pi*4+3]=v;
            v=(uint32_t)sig_c[pi];
            pbuf[4+N*4+pi*4+0]=v>>24; pbuf[4+N*4+pi*4+1]=v>>16;
            pbuf[4+N*4+pi*4+2]=v>>8;  pbuf[4+N*4+pi*4+3]=v;
            v=(uint32_t)sig_z[pi];
            pbuf[4+N*8+pi*4+0]=v>>24; pbuf[4+N*8+pi*4+1]=v>>16;
            pbuf[4+N*8+pi*4+2]=v>>8;  pbuf[4+N*8+pi*4+3]=v;
        }
        if (pem_write_file(out_path ? out_path : "-", PEM_ZKP_RNL_PROOF, pbuf, proof_len) != 0)
            die("cannot write ZKP-RNL proof");
        free(pbuf);

    } else {
        pem_key_free(&priv_k);
        fclose(urnd);
        dief("sign: unsupported algorithm: %s", algo);
    }

    fclose(urnd);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * verify
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_verify(int argc, char **argv)
{
    const char *algo        = get_arg(argc, argv, "--algo");
    const char *pubkey_path = get_arg(argc, argv, "--pubkey");
    const char *in_path     = get_arg(argc, argv, "--in");
    const char *sig_path    = get_arg(argc, argv, "--sig");
    const char *digest      = get_arg(argc, argv, "--digest");
    digest = digest_value("verify", digest);
    const int   min_rounds  = rounds_arg(argc, argv, "--min-rounds", "verify",
                                         CLI_MIN_VERIFY_ROUNDS);
    /* the Stern artifacts grind, so their default floor is 206 (TODO #500) */
    const int   stern_floor = rounds_arg(argc, argv, "--min-rounds", "verify",
                                         CLI_MIN_STERN_ROUNDS);
    if (!algo)    die("verify: --algo required");
    if (!in_path) die("verify: --in required");
    if (!sig_path) die("verify: --sig required");
    if (!pubkey_path && strcmp(algo, "hpks-t") != 0 && strcmp(algo, "hpks-ring") != 0)
        die("verify: --pubkey required");

    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);
    uint8_t msg_bytes[KEYBYTES];

    /* HPKS-WOTS-F verifies against the full message (hashed internally). */
    if (strcmp(algo, "hpks-wots") == 0) {
        const uint8_t *wmsg; size_t wmlen; uint8_t wdig[KEYBYTES];
        if (digest && strcmp(digest, "hfscx-256") == 0) {
            hfscx_256(in_buf, in_len, NULL, wdig);
            wmsg = wdig; wmlen = KEYBYTES;
        } else {
            wmsg = in_buf; wmlen = in_len;
        }
        PemKey pubk; pem_key_load(&pubk, pubkey_path);
        if (strcmp(pubk.label, PEM_HPKS_WOTS_PUB) != 0)
            dief("verify: expected HPKS-WOTS public key, got: %s", pubk.label);
        BitArray pk[WOTS_L]; ba_init_array(pk, WOTS_L);
        wots_blob_unpack(pk, pubk.vals[0], pubk.vlens[0]);
        pem_key_free(&pubk);

        PemKey sigk; pem_key_load(&sigk, sig_path);
        if (strcmp(sigk.label, PEM_HPKS_WOTS_SIG) != 0)
            dief("verify: expected HPKS-WOTS signature, got: %s", sigk.label);
        BitArray sig[WOTS_L]; ba_init_array(sig, WOTS_L);
        wots_blob_unpack(sig, sigk.vals[0], sigk.vlens[0]);
        pem_key_free(&sigk);

        int ok = hpks_wots_verify(wmsg, wmlen, sig, pk);
        free(in_buf);
        if (ok) { puts("Signature OK");        exit(0); }
        else    { puts("Verification FAILED"); exit(1); }
    }

    /* HPKS-XMSS-F verifies against the full message (hashed internally); no
     * stored WOTS pk needed — it is recovered from (msg, sig) during verify. */
    if (strcmp(algo, "hpks-xmss") == 0) {
        const uint8_t *wmsg; size_t wmlen; uint8_t wdig[KEYBYTES];
        if (digest && strcmp(digest, "hfscx-256") == 0) {
            hfscx_256(in_buf, in_len, NULL, wdig);
            wmsg = wdig; wmlen = KEYBYTES;
        } else {
            wmsg = in_buf; wmlen = in_len;
        }
        PemKey pubk; pem_key_load(&pubk, pubkey_path);
        if (strcmp(pubk.label, PEM_HPKS_XMSS_PUB) != 0)
            dief("verify: expected HPKS-XMSS public key, got: %s", pubk.label);
        uint8_t root[KEYBYTES];
        xmss_blob_align(root, KEYBYTES, pubk.vals[0], pubk.vlens[0]);
        pem_key_free(&pubk);

        PemKey sigk; pem_key_load(&sigk, sig_path);
        if (strcmp(sigk.label, PEM_HPKS_XMSS_SIG) != 0)
            dief("verify: expected HPKS-XMSS signature, got: %s", sigk.label);
        if (sigk.n_items < 5) die("verify: malformed XMSS signature");
        uint32_t leaf_idx = (uint32_t)parse_be_uint(sigk.vals[0], sigk.vlens[0]);
        int depth = xmss_decode_h(sigk.vals[3], sigk.vlens[3],
                                  "verify", "signature depth");

        HpksXmssSig sig;
        sig.leaf_idx = leaf_idx;
        sig.depth    = depth;
        wots_blob_unpack(sig.wots_sig, sigk.vals[1], sigk.vlens[1]);
        size_t path_len = (size_t)depth * KEYBYTES;
        sig.auth_path = (uint8_t *)malloc(path_len);
        if (!sig.auth_path) die("out of memory");
        xmss_blob_align(sig.auth_path, path_len, sigk.vals[2], sigk.vlens[2]);
        pem_key_free(&sigk);

        int ok = hpks_xmss_verify(wmsg, wmlen, &sig, root);
        hpks_xmss_sig_free(&sig);
        free(in_buf);
        if (ok) { puts("Signature OK");        exit(0); }
        else    { puts("Verification FAILED"); exit(1); }
    }

    if (digest && strcmp(digest, "hfscx-256") == 0) {
        hfscx_256(in_buf, in_len, NULL, msg_bytes);
    } else {
        memset(msg_bytes, 0, KEYBYTES);
        size_t cp = in_len < KEYBYTES ? in_len : KEYBYTES;
        memcpy(msg_bytes, in_buf, cp);
    }
    free(in_buf);

    BitArray msg = BA_INIT;
    memcpy(msg.b, msg_bytes, KEYBYTES);

    /* hpks-t: checked against --pubkey's group (TODO #412), in cmd_threshold_verify. */
    if (strcmp(algo, "hpks-t") == 0) {
        cmd_threshold_verify(argc, argv);
        return;  /* cmd_threshold_verify exits via exit() — this is a safeguard */
    }

    /* hpks-ring: anonymous verification against --ring members (TODO #415). */
    if (strcmp(algo, "hpks-ring") == 0) {
        const char *ring_arg = get_arg(argc, argv, "--ring");
        if (!ring_arg) die("hpks-ring verify: --ring (comma-separated member public keys) required");
        uint8_t *seeds, *syns, *rsig;
        int ring_n = 0, sig_n = 0, sig_k = 0, rr = 0, ok;
        size_t siglen = 0;
        int k = ring_load(ring_arg, &seeds, &syns, &ring_n);
        rsig = ring_sig_load(sig_path, &siglen, &sig_n, &sig_k, &rr);
        require_rounds_full(rr, stern_floor, "hpks-ring signature", "verify",
                            CLI_MIN_STERN_ROUNDS);
        if (sig_n != ring_n) {
            fprintf(stderr, "hpks-ring verify: signature n=%d != ring n=%d\n", sig_n, ring_n);
            exit(1);
        }
        if (sig_k != k) {
            fprintf(stderr, "hpks-ring verify: signature ring size %d != %d "
                            "provided members\n", sig_k, k);
            exit(1);
        }
        ok = stern_ring_verify(rsig, siglen, msg_bytes, seeds, syns, k, ring_n, rr);
        free(rsig); free(seeds); free(syns);
        if (ok) { puts("Signature OK");        exit(0); }
        else    { puts("Verification FAILED"); exit(1); }
    }

    /* nl-zkboo uses raw binary PEM — handle before pem_key_load. */
    if (strcmp(algo, "nl-zkboo") == 0) {
        size_t pkblen;
        uint8_t *pkbody = zkp_raw_pem_read(pubkey_path, PEM_ZKP_NL_PUB, &pkblen);
        if (pkblen < 4) die("verify: malformed ZKP-NL public key");
        int nl_n = (int)(((uint32_t)pkbody[0]<<24)|((uint32_t)pkbody[1]<<16)|
                         ((uint32_t)pkbody[2]<<8)|pkbody[3]);
        if (nl_n <= 0 || nl_n > ZKP_NL_MAX_N)
            die("ZKP-NL: n out of range");
        int nb = (nl_n+7)/8;
        if ((int)pkblen < 4+2*nb) die("verify: malformed ZKP-NL public key (short)");
        uint64_t zkB=0, zky=0; int ki;
        for (ki=0;ki<nb;ki++) zkB=(zkB<<8)|pkbody[4+ki];
        for (ki=0;ki<nb;ki++) zky=(zky<<8)|pkbody[4+nb+ki];
        free(pkbody);
        size_t prflen;
        uint8_t *prfbuf = zkp_raw_pem_read(sig_path, PEM_ZKP_NL_PROOF, &prflen);
        int prf_n, prf_rounds;
        /* TODO #408: a proof over another n is not about this key, and its
         * fields are sized from its own n, so compare before reading them. */
        if (prflen >= 4) {
            long hn = (long)(((uint32_t)prfbuf[0]<<24)|((uint32_t)prfbuf[1]<<16)|
                             ((uint32_t)prfbuf[2]<<8)|prfbuf[3]);
            if (hn != nl_n)
                dievf("verify: proof n mismatch with pubkey n (%ld vs %d)", hn, nl_n);
        }
        ZkpNlRound *zk_proof = zkp_nl_unpack_proof(prfbuf, prflen, &prf_n, &prf_rounds);
        free(prfbuf);
        require_rounds(prf_rounds, min_rounds, "nl-zkboo proof", "verify");
        if (prf_n != nl_n) dievf("verify: proof n mismatch with pubkey n (%d vs %d)", prf_n, nl_n);
        int ok = zkp_nl_verify(zkB, zky, nl_n, prf_rounds, msg.b, KEYBYTES, zk_proof);
        zkp_nl_proof_free(zk_proof, prf_rounds);
        if (ok) { puts("Signature OK");         exit(0); }
        else    { puts("Verification FAILED");  exit(1); }
    }

    /* nl-zkbpp: ZKB++ compact encoding verify */
    if (strcmp(algo, "nl-zkbpp") == 0) {
        size_t pkblen;
        uint8_t *pkbody = zkp_raw_pem_read(pubkey_path, PEM_ZKP_NL_PUB, &pkblen);
        if (pkblen < 4) die("verify: malformed ZKP-NL public key");
        int nl_n = (int)(((uint32_t)pkbody[0]<<24)|((uint32_t)pkbody[1]<<16)|
                         ((uint32_t)pkbody[2]<<8)|pkbody[3]);
        if (nl_n <= 0 || nl_n > ZKP_NL_MAX_N)
            die("ZKP-NL: n out of range");
        int nb = (nl_n+7)/8;
        if ((int)pkblen < 4+2*nb) die("verify: malformed ZKP-NL public key (short)");
        uint64_t zkB=0, zky=0; int ki;
        for (ki=0;ki<nb;ki++) zkB=(zkB<<8)|pkbody[4+ki];
        for (ki=0;ki<nb;ki++) zky=(zky<<8)|pkbody[4+nb+ki];
        free(pkbody);
        size_t prflen;
        uint8_t *prfbuf = zkp_raw_pem_read(sig_path, PEM_ZKP_NL_PP_SIG, &prflen);
        int prf_n, prf_rounds;
        /* TODO #408: a proof over another n is not about this key, and its
         * fields are sized from its own n, so compare before reading them. */
        if (prflen >= 4) {
            long hn = (long)(((uint32_t)prfbuf[0]<<24)|((uint32_t)prfbuf[1]<<16)|
                             ((uint32_t)prfbuf[2]<<8)|prfbuf[3]);
            if (hn != nl_n)
                dievf("verify: proof n mismatch with pubkey n (%ld vs %d)", hn, nl_n);
        }
        ZkpNlPpRound *pp_proof = zkp_nl_pp_unpack_proof(prfbuf, prflen, &prf_n, &prf_rounds);
        free(prfbuf);
        require_rounds(prf_rounds, min_rounds, "nl-zkbpp proof", "verify");
        if (prf_n != nl_n) dievf("verify: proof n mismatch with pubkey n (%d vs %d)", prf_n, nl_n);
        int ok = zkp_nl_pp_verify(zkB, zky, nl_n, prf_rounds, msg.b, KEYBYTES, pp_proof);
        zkp_nl_pp_proof_free(pp_proof, prf_rounds);
        if (ok) { puts("Signature OK");         exit(0); }
        else    { puts("Verification FAILED");  exit(1); }
    }

    PemKey pub_k;
    pem_key_load(&pub_k, pubkey_path);

    if (strcmp(algo, "hpks") == 0 || strcmp(algo, "hpks-nl") == 0) {
        if (pub_k.n_items < 1) die("verify: malformed public key");
        int gn = gf_key_width(&pub_k);   /* TODO #383: the key's width */
        BitArray pub = BA_INIT;
        ba_from_ra_n(&pub, pub_k.vals[0], pub_k.vlens[0], gn);
        make_msg_ba_n(&msg, msg_bytes, KEYBYTES, gn);
        pem_key_free(&pub_k);
        if (!gf_pub_is_valid(&pub))
            die("verify: public key is the GF(2^n)* identity/zero element "
                "(rejected: degenerate key)");

        /* Load Schnorr sig: s, R, e, n */
        PemKey sig_k;
        pem_key_load(&sig_k, sig_path);
        if (strcmp(sig_k.label, PEM_SIGNATURE) != 0 || sig_k.n_items < 3)
            die("verify: invalid signature PEM");
        check_item_gf_width(&sig_k, 3, gn, "verify: signature", "public key");   /* TODO #371, #383 */
        BitArray s_ba = BA_INIT, R = BA_INIT, e_stored = BA_INIT;
        ba_from_ra_n(&s_ba,     sig_k.vals[0], sig_k.vlens[0], gn);
        ba_from_ra_n(&R,        sig_k.vals[1], sig_k.vlens[1], gn);
        ba_from_ra_n(&e_stored, sig_k.vals[2], sig_k.vlens[2], gn);
        pem_key_free(&sig_k);

        /* Recompute e_v: fscx_revolve for hpks, hpks_nl_challenge for hpks-nl */
        BitArray e_v = BA_INIT;
        if (strcmp(algo, "hpks") == 0)
            ba_fscx_revolve(&e_v, &R, &msg, gn / 4);
        else
            hpks_nl_challenge(&e_v, &R, &msg);
        /* lhs = g^s * pub^e_v; OK if lhs == R */
        BitArray lhs1 = BA_INIT, lhs2 = BA_INIT, lhs = BA_INIT, g = BA_INIT;
        gf_gen_w(&g, gn);
        gf_pow_ba(&lhs1, &g, &s_ba);
        gf_pow_ba(&lhs2, &pub,    &e_v);
        gf_mul_ba(&lhs, &lhs1, &lhs2);

        if (!ba_equal(&lhs, &R)) { puts("Verification FAILED");  exit(1); }
        /* TODO #372: the stored challenge is part of the signature's bytes, so
         * one that is not the recomputed e is a second encoding of the same
         * signature -- refused, as every CLI does.  Checked only once the
         * algebra holds: a wrong message or key changes e too, and stays an
         * ordinary "Verification FAILED". */
        if (!ba_equal(&e_v, &e_stored))
            die("verify: signature challenge e is not the recomputed one "
                "(rejected: non-canonical signature)");
        /* TODO #423: g^s depends on s mod ord(g), and g generates a proper
         * subgroup at n = 32 and 128, so s + ord(g) is a second encoding. */
        if (!hpks_s_below_order(&s_ba))
            die("verify: signature scalar s is not below the order of g "
                "(rejected: non-canonical signature)");
        puts("Signature OK");
        exit(0);

    } else if (strcmp(algo, "hpks-stern") == 0) {
        if (pub_k.n_items < 2) die("verify: malformed Stern public key");

        /* Extract the N/16-byte syndr from the N-bit syndrome integer.  The
         * public key stores syndr[k] at byte N/8-1-k so that syndrome bit i
         * occupies integer bit i (matching Python/Go convention). */
        int sn = stern_key_width(&pub_k);   /* TODO #383 stage 2: the key's N */
        stern_demo_warning(sn);
        if (stern_is_long(sn)) {            /* TODO #382: the long form */
            uint8_t lsyn[STERN_L_MAXB], lseed[STERN_L_MAXB];
            SternLSig lsig;
            int sig_n;
            stern_l_field(lsyn, &pub_k, 0, sn);
            stern_l_field(lseed, &pub_k, 1, sn);
            pem_key_free(&pub_k);
            sig_n = stern_sig_peek_n(sig_path, PEM_SIGNATURE);
            if (sig_n < 0) die("verify: cannot load Stern signature");
            if (sig_n != sn) {
                fprintf(stderr, "verify: signature n is %d, public key n is %d\n", sig_n, sn);
                exit(1);
            }
            if (stern_l_sig_load(sig_path, PEM_SIGNATURE, &lsig) != 0)
                die("verify: cannot load Stern signature");
            require_rounds_full(lsig.rounds, stern_floor, "hpks-stern signature", "verify",
                                CLI_MIN_STERN_ROUNDS);
            int ok = hpks_stern_l_verify(&lsig, msg_bytes, lseed, lsyn);
            stern_l_sig_free(&lsig);
            if (ok) { puts("Signature OK");        exit(0); }
            else    { puts("Verification FAILED"); exit(1); }
        }
        BitArray syn_ba = BA_INIT;
        uint8_t syndr[SDF_SYNBYTES]; int _sk;
        ba_from_ra_n(&syn_ba, pub_k.vals[0], pub_k.vlens[0], sn);
        for (_sk = 0; _sk < sn / 16; _sk++)
            syndr[_sk] = syn_ba.b[sn / 8 - 1 - _sk];

        BitArray seed_ba = BA_INIT;
        ba_from_ra_n(&seed_ba, pub_k.vals[1], pub_k.vlens[1], sn);
        pem_key_free(&pub_k);

        SternSig sig;
        if (stern_sig_load(sig_path, &sig) != 0)
            die("verify: cannot load Stern signature");
        require_rounds_full(sig.rounds, stern_floor, "hpks-stern signature", "verify",
                            CLI_MIN_STERN_ROUNDS);
        if (sig.c0[0].nbits != sn) {   /* stage 1's text for hpks */
            fprintf(stderr, "verify: signature n is %d, public key n is %d\n",
                    sig.c0[0].nbits, sn);
            stern_sig_free(&sig);
            exit(1);
        }
        make_msg_ba_n(&msg, msg_bytes, KEYBYTES, sn);

        int ok = hpks_stern_f_verify(&sig, &msg, &seed_ba, syndr);
        stern_sig_free(&sig);
        if (ok) { puts("Signature OK");        exit(0); }
        else    { puts("Verification FAILED"); exit(1); }

    } else if (strcmp(algo, "rnl-sigma") == 0) {
        /* ZKP-RNL verify: pubkey = hkex-rnl public key (C_p, m, n) */
        if (pub_k.n_items < 3) die("verify: malformed hkex-rnl public key");
        const int vfy_n = rnl_key_n(&pub_k, 2, "verify: hkex-rnl public key");
        rnl_poly_t vfy_Cp, vfy_m;
        poly_unpack(vfy_Cp, pub_k.vals[0], pub_k.vlens[0], vfy_n, 2);
        poly_unpack(vfy_m,  pub_k.vals[1], pub_k.vlens[1], vfy_n, 4);
        pem_key_free(&pub_k);

        /* Read proof.  Its n must be the key's: a proof over another ring is
         * not a proof about this key (Python's and Go's text, TODO #383). */
        size_t plen;
        uint8_t *pbuf = zkp_raw_pem_read(sig_path, PEM_ZKP_RNL_PROOF, &plen);
        if (plen < 4) die("verify: truncated ZKP-RNL proof");
        long pn = (long)(((uint32_t)pbuf[0]<<24)|((uint32_t)pbuf[1]<<16)|
                         ((uint32_t)pbuf[2]<<8)|pbuf[3]);
        if (pn != vfy_n)
            dievf("verify: ring size mismatch (pubkey n=%d, proof n=%ld)", vfy_n, pn);
        const int N = vfy_n;
        if (plen < 4 + (size_t)N*12) die("verify: truncated ZKP-RNL proof");
        rnl_poly_t vfy_w, vfy_c, vfy_z;
        int pi;
        for (pi=0;pi<N;pi++) {
            vfy_w[pi]=(int32_t)(((uint32_t)pbuf[4+pi*4]<<24)|((uint32_t)pbuf[4+pi*4+1]<<16)|
                                ((uint32_t)pbuf[4+pi*4+2]<<8)|pbuf[4+pi*4+3]);
            vfy_c[pi]=(int32_t)(((uint32_t)pbuf[4+N*4+pi*4]<<24)|
                                ((uint32_t)pbuf[4+N*4+pi*4+1]<<16)|
                                ((uint32_t)pbuf[4+N*4+pi*4+2]<<8)|
                                pbuf[4+N*4+pi*4+3]);
            vfy_z[pi]=(int32_t)(((uint32_t)pbuf[4+N*8+pi*4]<<24)|
                                ((uint32_t)pbuf[4+N*8+pi*4+1]<<16)|
                                ((uint32_t)pbuf[4+N*8+pi*4+2]<<8)|
                                pbuf[4+N*8+pi*4+3]);
        }
        free(pbuf);

        int ok = rnl_sigma_verify(vfy_m, vfy_Cp, N, msg.b, KEYBYTES,
                                   vfy_w, vfy_c, vfy_z);
        if (ok) { puts("Signature OK");         exit(0); }
        else    { puts("Verification FAILED");  exit(1); }

    } else {
        pem_key_free(&pub_k);
        dief("verify: unsupported algorithm: %s", algo);
    }
}

/* ─────────────────────────────────────────────────────────────────────────────
 * encfile / decfile  (HSKE-NL-A1 CTR-mode AEAD for arbitrary-size files)
 * .hkx format:  magic(4) | algo(1) | len_be8(8) | nonce(32) | ct(n*32) | tag(32)
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_encfile(int argc, char **argv)
{
    const char *algo     = get_arg(argc, argv, "--algo");
    const char *key_path = get_arg(argc, argv, "--key");
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!algo)     algo = "hske-nla1";
    if (!key_path) die("encfile: --key required");
    if (!in_path)  die("encfile: --in required");
    if (!out_path) die("encfile: --out required");
    if (strcmp(algo, "hske-nla1") != 0)
        dief("encfile: unsupported algorithm %s", algo);

    BitArray K = BA_INIT;
    uint64_t key_nbits;
    load_sym_key_n(&K, key_path, &key_nbits);
    hkx_require_n(key_nbits, "encfile");

    size_t plaintext_len;
    uint8_t *plaintext = read_binary_file(in_path, &plaintext_len);

    /* Generate nonce */
    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");
    uint8_t nonce_bytes[32];
    if (fread(nonce_bytes, 1, 32, urnd) != 32) die("urandom read failed");
    fclose(urnd);

    /* Derive base and seed */
    BitArray N_nonce = BA_INIT, base = BA_INIT, seed = BA_INIT;
    ba_from_ra(&N_nonce, nonce_bytes, 32);
    ba_xor(&base, &K, &N_nonce);
    ba_rnl_kdf_seed(&seed, &base);

    /* Encrypt: ks_i = hske_nla1_ks_block(seed, base, i); ct_i = pt_i XOR ks_i */
    size_t n_blocks = (plaintext_len + KEYBYTES - 1) / KEYBYTES;
    uint8_t *ct_buf = n_blocks > 0 ? (uint8_t *)malloc(n_blocks * KEYBYTES) : NULL;
    if (n_blocks > 0 && !ct_buf) die("out of memory");
    {
        size_t bi;
        for (bi = 0; bi < n_blocks; bi++) {
            uint8_t p_blk[32];
            size_t chunk = plaintext_len - bi * KEYBYTES;
            if (chunk > KEYBYTES) chunk = KEYBYTES;
            memcpy(p_blk, plaintext + bi * KEYBYTES, chunk);
            if (chunk < KEYBYTES) memset(p_blk + chunk, 0, KEYBYTES - chunk);
            BitArray ks = BA_INIT;
            hske_nla1_ks_block(&seed, &base, (uint32_t)bi, &ks);
            int j;
            for (j = 0; j < KEYBYTES; j++)
                ct_buf[bi * KEYBYTES + j] = p_blk[j] ^ ks.b[j];
        }
    }
    free(plaintext);

    /* MAC key: nl_fscx_revolve_v1(ROL(seed, n/4), base, I_VALUE) */
    BitArray mac_key_ba = BA_INIT;
    hske_nla1_mac_key(&seed, &base, &mac_key_ba);
    uint8_t mac_iv[32];
    { int j; for (j = 0; j < 32; j++) mac_iv[j] = mac_key_ba.b[j] ^ _HFSCX256_IV[j]; }

    /* Auth tag: HFSCX-256-MAC(mac_iv, nonce || len_be8 || ciphertext) */
    size_t mac_len = 32 + 8 + n_blocks * KEYBYTES;
    uint8_t *mac_data = (uint8_t *)malloc(mac_len);
    if (!mac_data) die("out of memory");
    memcpy(mac_data, nonce_bytes, 32);
    { int j; uint64_t pl = (uint64_t)plaintext_len;
      for (j = 0; j < 8; j++) mac_data[32+j] = (uint8_t)((pl >> (56 - 8*j)) & 0xFF); }
    if (n_blocks > 0) memcpy(mac_data + 40, ct_buf, n_blocks * KEYBYTES);
    uint8_t tag[32];
    hfscx_256(mac_data, mac_len, mac_iv, tag);
    free(mac_data);

    /* Write .hkx file */
    FILE *out = hkx_fopen_out(out_path, "wb");
    if (!out) dief("encfile: cannot open %s for writing", out_path);
    uint8_t hdr[45];
    hdr[0]='H'; hdr[1]='K'; hdr[2]='X'; hdr[3]='1'; hdr[4]=0x01;
    { int j; uint64_t pl = (uint64_t)plaintext_len;
      for (j = 0; j < 8; j++) hdr[5+j] = (uint8_t)((pl >> (56 - 8*j)) & 0xFF); }
    memcpy(hdr+13, nonce_bytes, 32);
    fwrite(hdr, 1, 45, out);
    if (n_blocks > 0) fwrite(ct_buf, 1, n_blocks * KEYBYTES, out);
    fwrite(tag, 1, 32, out);
    fclose(out);
    free(ct_buf);
}

static void cmd_decfile(int argc, char **argv)
{
    const char *algo     = get_arg(argc, argv, "--algo");
    const char *key_path = get_arg(argc, argv, "--key");
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!algo)     algo = "hske-nla1";
    if (!key_path) die("decfile: --key required");
    if (!in_path)  die("decfile: --in required");
    if (!out_path) die("decfile: --out required");
    if (strcmp(algo, "hske-nla1") != 0)
        dief("decfile: unsupported algorithm %s", algo);

    BitArray K = BA_INIT;
    uint64_t key_nbits;
    load_sym_key_n(&K, key_path, &key_nbits);
    hkx_require_n(key_nbits, "decfile");

    size_t raw_len;
    uint8_t *raw = read_binary_file(in_path, &raw_len);

    /* Parse header */
    if (raw_len < 77) die("decfile: file too short to be a valid .hkx container");
    if (raw[0]!='H'||raw[1]!='K'||raw[2]!='X'||raw[3]!='1')
        die("decfile: invalid magic (expected HKX1)");
    if (raw[4] != 0x01) { char _ab[48]; snprintf(_ab,sizeof _ab,"decfile: unsupported algo byte 0x%02x",raw[4]); die(_ab); }

    uint64_t plaintext_len = 0;
    { int j; for (j = 0; j < 8; j++) plaintext_len = (plaintext_len << 8) | raw[5+j]; }
    const uint8_t *nonce_bytes = raw + 13;
    /* Bound the wire length by the file BEFORE any arithmetic on it: a
     * plaintext_len near 2^64 wrapped n_blocks * KEYBYTES, so ct_end came out
     * small, the check below passed, and the block loop read past the buffer
     * (TODO #368). */
    if (plaintext_len > raw_len - 77)
        die("decfile: file truncated (ciphertext or auth tag missing)");
    size_t n_blocks = (size_t)((plaintext_len + KEYBYTES - 1) / KEYBYTES);
    size_t ct_end   = 45 + n_blocks * KEYBYTES;
    if (raw_len < ct_end + 32) die("decfile: file truncated (ciphertext or auth tag missing)");
    /* TODO #368: exactly one encoding per file -- nothing after the tag. */
    if (raw_len > ct_end + 32) {
        fprintf(stderr, "decfile: %zu bytes after the auth tag\n", raw_len - ct_end - 32);
        exit(1);
    }
    const uint8_t *ct_bytes   = raw + 45;
    const uint8_t *tag_stored = raw + ct_end;

    /* Derive base and seed */
    BitArray N_nonce = BA_INIT, base = BA_INIT, seed = BA_INIT;
    ba_from_ra(&N_nonce, nonce_bytes, 32);
    ba_xor(&base, &K, &N_nonce);
    ba_rnl_kdf_seed(&seed, &base);

    /* Compute MAC and compare (verify-then-decrypt) */
    BitArray mac_key_ba = BA_INIT;
    hske_nla1_mac_key(&seed, &base, &mac_key_ba);
    uint8_t mac_iv[32];
    { int j; for (j = 0; j < 32; j++) mac_iv[j] = mac_key_ba.b[j] ^ _HFSCX256_IV[j]; }

    size_t mac_len = 32 + 8 + n_blocks * KEYBYTES;
    uint8_t *mac_data = (uint8_t *)malloc(mac_len);
    if (!mac_data) die("out of memory");
    memcpy(mac_data, nonce_bytes, 32);
    { int j; for (j = 0; j < 8; j++) mac_data[32+j] = raw[5+j]; }
    if (n_blocks > 0) memcpy(mac_data + 40, ct_bytes, n_blocks * KEYBYTES);
    uint8_t tag_computed[32];
    hfscx_256(mac_data, mac_len, mac_iv, tag_computed);
    free(mac_data);

    /* Constant-time tag comparison */
    uint8_t diff = 0;
    { int j; for (j = 0; j < 32; j++) diff |= tag_stored[j] ^ tag_computed[j]; }
    if (diff != 0) { free(raw); die("decfile: authentication tag mismatch — file corrupt or wrong key"); }

    /* Decrypt and write plaintext */
    size_t pt_len = (size_t)plaintext_len;
    uint8_t *plaintext = pt_len > 0 ? (uint8_t *)malloc(pt_len) : NULL;
    if (pt_len > 0 && !plaintext) die("out of memory");
    {
        size_t bi;
        for (bi = 0; bi < n_blocks; bi++) {
            BitArray ks = BA_INIT;
            hske_nla1_ks_block(&seed, &base, (uint32_t)bi, &ks);
            size_t chunk = pt_len - bi * KEYBYTES;
            if (chunk > KEYBYTES) chunk = KEYBYTES;
            int j;
            for (j = 0; j < (int)chunk; j++)
                plaintext[bi * KEYBYTES + j] = ct_bytes[bi * KEYBYTES + j] ^ ks.b[j];
        }
    }
    free(raw);
    write_binary_file(out_path, plaintext ? plaintext : (const uint8_t *)"", pt_len);
    free(plaintext);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * fpe — retired name, refused (78.A is now `twk --context`; TODO #443)
 *   --encrypt | --decrypt  --key SK --context CTX --in FILE [--out FILE]
 *   Input/output: raw 32-byte block.  Key: HERRADURA SESSION KEY PEM or 0x hex, 256-bit.
 * ───────────────────────────────────────────────────────────────────────────── */

/* TODO #377: twk maps exactly one 32-byte block, in either tweak form.  Longer input used to be
 * cut to its first 32 bytes (exit 0, nothing round-tripped) and shorter input
 * zero-padded -- on the right here, in Python and Java, on the LEFT in Go -- so
 * any other length is refused rather than reshaped. */
static void block32_ok(const char *cmd, size_t in_len)
{
    if (in_len == KEYBYTES) return;
    char msg[160];
    snprintf(msg, sizeof msg, "%s: --in must be exactly %d bytes (one block), got %zu",
             cmd, KEYBYTES, in_len);
    die(msg);
}

/* TODO #443: `fpe` was never format-preserving encryption -- no radix, no
 * domain, 32 bytes to 32 raw bytes -- so it is renamed, not reimplemented.  The
 * construction and its tags (0x20, 0x22 under --v3) are unchanged and now live
 * under `twk --context`, so every ciphertext `fpe` ever wrote still decrypts.
 * Refused rather than silently aliased: a script still calling `fpe` would
 * otherwise never learn the name it should use.  Answered in main() before the
 * subcommand table, so it is a rename message and not "unknown command". */
static void fpe_renamed(void)
{
    die("fpe: renamed to `twk --context STR` in v22.0.0 (TODO #443): it was never "
        "format-preserving encryption in the SP 800-38G sense -- no radix, no domain, "
        "32 bytes in and 32 raw bytes out.  The construction is unchanged, so "
        "`twk --context STR` reproduces and decrypts every ciphertext `fpe` wrote "
        "(pass --v3 if the original did); `fpe` with no --context is `twk --context \"\"`.");
}

/* ─────────────────────────────────────────────────────────────────────────────
 * twk — tweakable wide-block cipher encrypt / decrypt (78.B)
 *   --encrypt | --decrypt  --key SK --sector N --bidx N --in FILE [--out FILE]
 *   Input/output: raw 32-byte block.  Key: HERRADURA SESSION KEY PEM or 0x hex, 256-bit.
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_twk(int argc, char **argv)
{
    const char *key_path    = get_arg(argc, argv, "--key");
    const char *ctx_str     = get_arg(argc, argv, "--context");
    const char *sector_str  = get_arg(argc, argv, "--sector");
    const char *bidx_str    = get_arg(argc, argv, "--bidx");
    const char *in_path     = get_arg(argc, argv, "--in");
    const char *out_path    = get_arg(argc, argv, "--out");
    int do_enc = has_flag(argc, argv, "--encrypt");
    int do_dec = has_flag(argc, argv, "--decrypt");
    /* TODO #377: both mode flags used to encrypt; Python and Java refused. */
    if (do_enc == do_dec) die("twk: exactly one of --encrypt or --decrypt required");
    if (!key_path)   die("twk: --key required");
    if (!in_path)    die("twk: --in required");
    /* TODO #443: --context is the former `fpe` tweak.  Its own tag (0x20, 0x22
     * under --v3) and its own derivation, so it is a DIFFERENT permutation from
     * the (sector, bidx) tweak -- which is why the two forms are refused
     * together rather than merged. */
    if (ctx_str && (sector_str || bidx_str))
        die("twk: --context takes neither --sector nor --bidx (TODO #443): they are "
            "separate tweak forms under separate tags, so no one value of the tweak "
            "could serve both");
    /* TODO #375: the tweak is sector_be64 || bidx_be32.  strtoull/strtoul with
     * no end check read "abc" as 0 and a cast wrapped --bidx mod 2^32, so two
     * command lines naming different blocks encrypted under one tweak. */
    uint64_t sector = sector_str ? dec_range_arg(sector_str, 0, UINT64_MAX, "twk", "--sector") : 0;
    uint32_t bidx   = bidx_str   ? (uint32_t)dec_range_arg(bidx_str, 0, UINT32_MAX, "twk", "--bidx") : 0;

    BitArray K = BA_INIT;
    load_sym_key(&K, key_path, "twk");

    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);
    block32_ok("twk", in_len);
    BitArray P = BA_INIT;
    make_msg_ba(&P, in_buf, in_len);
    free(in_buf);

    const int v3 = has_flag(argc, argv, "--v3");
    BitArray R = BA_INIT;
    if (ctx_str) {
        if (do_enc)
            (v3 ? fpe_v3_encrypt : fpe_encrypt)(
                &P, K.b, KEYBYTES, (const uint8_t *)ctx_str, strlen(ctx_str), &R);
        else
            (v3 ? fpe_v3_decrypt : fpe_decrypt)(
                &P, K.b, KEYBYTES, (const uint8_t *)ctx_str, strlen(ctx_str), &R);
    } else if (do_enc)
        (v3 ? twk_v3_encrypt : twk_encrypt)(&P, K.b, KEYBYTES, sector, bidx, &R);
    else
        (v3 ? twk_v3_decrypt : twk_decrypt)(&P, K.b, KEYBYTES, sector, bidx, &R);

    write_binary_file(out_path, R.b, KEYBYTES);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * oprf-blind / oprf-eval / oprf-unblind  (TODO #80)
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_oprf_blind(int argc, char **argv)
{
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    /* TODO #385: --bits is the GF(2^n) width, and must be the server key's n */
    const int n = (int)num_arg(argc, argv, "--bits", "oprf-blind", 1, 1 << 16, KEYBITS);
    if (!in_path) die("oprf-blind: --in required");
    if (!gf_width_ok(n))
        dievf("oprf-blind: --bits must be 32, 64, 128 or 256, got %d", n);

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    size_t in_len;
    uint8_t *in_buf = read_binary_file(in_path, &in_len);

    BitArray r = BA_INIT, alpha = BA_INIT;
    ba_zero_w(&r, n);
    oprf_blind(in_buf, in_len, &r, &alpha, urnd);
    free(in_buf);
    fclose(urnd);

    /* CLIENT STATE: SEQUENCE(INTEGER(r), INTEGER(alpha), INTEGER(n)) */
    uint8_t ir[DER_INT_LEN(KEYBYTES)], ialpha[DER_INT_LEN(KEYBYTES)], in[8];
    size_t lr, lalpha, ln;
    der_ba(&r, ir, &lr);
    der_ba(&alpha, ialpha, &lalpha);
    der_i_uint((uint64_t)n, in, &ln);
    const uint8_t *it[3] = {ir, ialpha, in};
    size_t il[3] = {lr, lalpha, ln};
    seq_and_write(it, il, 3, PEM_OPRF_STATE, out_path);

    explicit_bzero(&r, sizeof(r));
}

/* An OPRF artifact's value item at its width n (the last item), which
 * pem_key_load has already checked is 32, 64, 128 or 256 (TODO #385). */
static int oprf_item(BitArray *dst, const PemKey *k, int idx)
{
    int n = gf_key_width(k);
    ba_from_ra_n(dst, k->vals[idx], k->vlens[idx], n);
    return n;
}

static void cmd_oprf_eval(int argc, char **argv)
{
    const char *key_path = get_arg(argc, argv, "--key");
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!key_path) die("oprf-eval: --key required");
    if (!in_path)  die("oprf-eval: --in required");

    /* Load server key: SEQUENCE(INTEGER(k), INTEGER(n)) */
    PemKey kpem; pem_key_load(&kpem, key_path);
    if (strcmp(kpem.label, PEM_OPRF_PRIV) != 0)
        dief("oprf-eval: expected OPRF PRIVATE KEY PEM, got '%s'", kpem.label);
    if (kpem.n_items < 2) die("oprf-eval: malformed OPRF private key");
    BitArray k = BA_INIT;
    int n = oprf_item(&k, &kpem, 0);
    pem_key_free(&kpem);

    /* Load CLIENT STATE: SEQUENCE(INTEGER(r), INTEGER(alpha), INTEGER(n)) */
    PemKey spem; pem_key_load(&spem, in_path);
    if (strcmp(spem.label, PEM_OPRF_STATE) != 0)
        dief("oprf-eval: expected OPRF CLIENT STATE PEM, got '%s'", spem.label);
    if (spem.n_items < 3) die("oprf-eval: malformed CLIENT STATE PEM");
    check_item_gf_width(&spem, 2, n, "oprf-eval: client state", "key");
    BitArray alpha = BA_INIT;
    oprf_item(&alpha, &spem, 1);
    pem_key_free(&spem);

    BitArray beta = BA_INIT;
    oprf_eval(&beta, &alpha, &k);
    explicit_bzero(&k, sizeof(k));

    /* EVALUATION: SEQUENCE(INTEGER(beta), INTEGER(n)) */
    uint8_t ibeta[DER_INT_LEN(KEYBYTES)], in[8];
    size_t lbeta, ln;
    der_ba(&beta, ibeta, &lbeta);
    der_i_uint((uint64_t)n, in, &ln);
    const uint8_t *it[2] = {ibeta, in};
    size_t il[2] = {lbeta, ln};
    seq_and_write(it, il, 2, PEM_OPRF_EVAL, out_path);
}

static void cmd_oprf_unblind(int argc, char **argv)
{
    const char *state_path = get_arg(argc, argv, "--state");
    const char *eval_path  = get_arg(argc, argv, "--eval");
    const char *out_path   = get_arg(argc, argv, "--out");
    if (!state_path) die("oprf-unblind: --state required");
    if (!eval_path)  die("oprf-unblind: --eval required");

    /* Load CLIENT STATE: SEQUENCE(INTEGER(r), INTEGER(alpha), INTEGER(n)) */
    PemKey spem; pem_key_load(&spem, state_path);
    if (strcmp(spem.label, PEM_OPRF_STATE) != 0)
        dief("oprf-unblind: expected OPRF CLIENT STATE PEM, got '%s'", spem.label);
    if (spem.n_items < 3) die("oprf-unblind: malformed CLIENT STATE PEM");
    BitArray r = BA_INIT;
    int n = oprf_item(&r, &spem, 0);
    pem_key_free(&spem);

    /* Load EVALUATION: SEQUENCE(INTEGER(beta), INTEGER(n)) */
    PemKey epem; pem_key_load(&epem, eval_path);
    if (strcmp(epem.label, PEM_OPRF_EVAL) != 0)
        dief("oprf-unblind: expected OPRF EVALUATION PEM, got '%s'", epem.label);
    if (epem.n_items < 2) die("oprf-unblind: malformed EVALUATION PEM");
    check_item_gf_width(&epem, 1, n, "oprf-unblind: evaluation", "client state");
    BitArray beta = BA_INIT;
    oprf_item(&beta, &epem, 0);
    pem_key_free(&epem);

    BitArray F = BA_INIT;
    oprf_unblind(&F, &beta, &r);
    explicit_bzero(&r, sizeof(r));

    /* Output: hex string of the n/8 bytes (+ newline) */
    int i, nb = n / 8;
    char hex[KEYBYTES * 2 + 2];
    for (i = 0; i < nb; i++) sprintf(hex + 2*i, "%02x", F.b[i]);
    hex[nb * 2] = '\n';
    hex[nb * 2 + 1] = '\0';
    write_binary_file(out_path, (const uint8_t*)hex, strlen(hex));
}

/* ─────────────────────────────────────────────────────────────────────────────
 * pake-register / pake-demo  (TODO #80 Batch 4-C)
 * ───────────────────────────────────────────────────────────────────────────── */

static uint32_t _pake_der_uint32(const uint8_t *val, size_t vlen)
{
    if (vlen > 0 && val[0] == 0x00) { val++; vlen--; }
    uint32_t v = 0;
    for (size_t i = 0; i < vlen && i < 4; i++)
        v = (v << 8) | val[i];
    return v;
}

static void cmd_pake_register(int argc, char **argv)
{
    const char *key_path = get_arg(argc, argv, "--key");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!key_path) die("pake-register: --key required");
    const char *pw_arg   = secret_arg("pake-register", "--password",
                                      get_arg(argc, argv, "--password"),
                                      get_arg(argc, argv, "--password-file"),
                                      strcmp(key_path, "-") == 0, 1);
    /* TODO #376: a record is never written under a password nobody chose.
     * Before #376 an omitted --password registered "demo-password", and ''
     * registered the empty password. */
    /* TODO #467/#468: omitted, it is asked for on a terminal, twice, as in
     * the Python CLI; off a terminal it is still required. */
    if (!pw_arg) {
        if (!hkx_stdin_is_terminal()) {
            fprintf(stderr, HS_MSG_SECRET_REQUIRED "\n", "pake-register", "--password");
            exit(1);
        }
        pw_arg = prompt_secret("pake-register", "--password", 1);
    }
    if (!*pw_arg) die("pake-register: --password must not be empty");
    const char *pw = pw_arg;

    PemKey kpem; pem_key_load(&kpem, key_path);
    if (strcmp(kpem.label, PEM_OPRF_PRIV) != 0)
        dief("pake-register: expected OPRF PRIVATE KEY PEM, got '%s'", kpem.label);
    if (kpem.n_items < 2) die("pake-register: malformed OPRF private key");
    BitArray oprf_k = BA_INIT;
    oprf_item(&oprf_k, &kpem, 0);   /* TODO #385: at the key's width */
    pem_key_free(&kpem);

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    HpakeRecord rec;
    hpake_register(&rec, (const uint8_t *)pw, strlen(pw), &oprf_k, urnd);
    fclose(urnd);
    explicit_bzero(&oprf_k, sizeof(oprf_k));

    /* Encode: SEQUENCE(INTEGER(salt,32), INTEGER(B,4), INTEGER(y,4)) */
    uint8_t isalt[DER_INT_LEN(32)], ib[DER_INT_LEN(4)], iy[DER_INT_LEN(4)];
    size_t  lsalt, lb, ly;
    der_int_enc(rec.salt, 32, isalt, &lsalt);
    uint8_t b_bytes[4] = {(uint8_t)(rec.B>>24),(uint8_t)(rec.B>>16),(uint8_t)(rec.B>>8),(uint8_t)rec.B};
    uint8_t y_bytes[4] = {(uint8_t)(rec.y>>24),(uint8_t)(rec.y>>16),(uint8_t)(rec.y>>8),(uint8_t)rec.y};
    der_int_enc(b_bytes, 4, ib, &lb);
    der_int_enc(y_bytes, 4, iy, &ly);
    const uint8_t *it[3] = {isalt, ib, iy};
    size_t il[3] = {lsalt, lb, ly};
    seq_and_write(it, il, 3, PEM_PAKE_RECORD, out_path);
}

static void cmd_pake_demo(int argc, char **argv)
{
    const char *key_path = get_arg(argc, argv, "--key");
    if (!key_path) die("pake-demo: --key required");
    const char *pw_arg   = secret_arg("pake-demo", "--password",
                                      get_arg(argc, argv, "--password"),
                                      get_arg(argc, argv, "--password-file"),
                                      strcmp(key_path, "-") == 0, 0);
    /* TODO #376: omitted, the demo uses "demo-password"; given, it must be one. */
    if (pw_arg && !*pw_arg) die("pake-demo: --password must not be empty");

    PemKey kpem; pem_key_load(&kpem, key_path);
    if (strcmp(kpem.label, PEM_OPRF_PRIV) != 0)
        dief("pake-demo: expected OPRF PRIVATE KEY PEM, got '%s'", kpem.label);
    if (kpem.n_items < 2) die("pake-demo: malformed OPRF private key");
    BitArray oprf_k = BA_INIT;
    oprf_item(&oprf_k, &kpem, 0);   /* TODO #385: at the key's width */
    pem_key_free(&kpem);

    const char *pw = pw_arg ? pw_arg : "demo-password";
    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    HpakeRecord rec;
    hpake_register(&rec, (const uint8_t *)pw, strlen(pw), &oprf_k, urnd);

    uint8_t sk[KEYBYTES];
    if (hpake_login_demo(sk, &rec, (const uint8_t *)pw, strlen(pw), &oprf_k, urnd)) {
        int i;
        printf("- aPAKE login succeeded; session key: ");
        for (i = 0; i < KEYBYTES; i++) printf("%02x", sk[i]);
        putchar('\n');
    } else {
        puts("+ aPAKE login failed!");
        explicit_bzero(&oprf_k, sizeof(oprf_k));
        fclose(urnd);
        exit(1);
    }

    uint8_t sk2[KEYBYTES];
    if (!hpake_login_demo(sk2, &rec, (const uint8_t *)"wrong-password", 14, &oprf_k, urnd))
        puts("- aPAKE correctly rejects wrong password");
    else
        puts("+ aPAKE accepted wrong password! (security failure)");

    explicit_bzero(&oprf_k, sizeof(oprf_k));
    explicit_bzero(sk,  sizeof(sk));
    explicit_bzero(sk2, sizeof(sk2));
    fclose(urnd);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * HCRED helpers: raw-PEM key parsing
 * ───────────────────────────────────────────────────────────────────────────── */

/* Parse HCRED private-key raw bytes into polys and key material, at the width
 * its header declares (32, 64, 128 or 256 since TODO #383 stage 3): seed_H_ba
 * comes back at that width, so every hcred function reads n from it.
 * Returns 0 on success, -1 on bad size/n. */
static int hcred_body_n(const uint8_t *body, size_t blen)
{
    int n;
    if (!body || blen < 4) return -1;
    n = (int)(((uint32_t)body[0]<<24)|((uint32_t)body[1]<<16)|
              ((uint32_t)body[2]<<8)|body[3]);
    return hcred_n_ok(n) ? n : -1;
}

static void hcred_read_tail(const uint8_t *body, size_t off, int n,
                            BitArray *seed_H_ba, uint8_t syndr[SDF_SYNBYTES])
{
    ba_zero_w(seed_H_ba, n);
    memcpy(seed_H_ba->b, body + off, (size_t)n / 8); off += (size_t)n / 8;
    memset(syndr, 0, SDF_SYNBYTES);
    memcpy(syndr, body + off, (size_t)n / 16);
}

static int hcred_parse_privkey(const uint8_t *body, size_t blen,
                                int32_t s_poly[HCRED_N], int32_t C_poly[HCRED_N],
                                int32_t m_poly[HCRED_N],
                                BitArray *seed_H_ba, uint8_t syndr[SDF_SYNBYTES])
{
    int k, n = hcred_body_n(body, blen);
    if (n < 0) return -1;
    size_t expected = 4 + (size_t)3*n + (size_t)2*n + (size_t)3*n
                        + (size_t)n/8 + (size_t)n/16;
    if (blen < expected) return -1;
    size_t off = 4;
    for (k = 0; k < n; k++) {
        s_poly[k] = (int32_t)(((uint32_t)body[off]<<16)|((uint32_t)body[off+1]<<8)|body[off+2]);
        off += 3;
    }
    for (k = 0; k < n; k++) {
        C_poly[k] = (int32_t)(((uint32_t)body[off]<<8)|body[off+1]);
        off += 2;
    }
    for (k = 0; k < n; k++) {
        m_poly[k] = (int32_t)(((uint32_t)body[off]<<16)|((uint32_t)body[off+1]<<8)|body[off+2]);
        off += 3;
    }
    hcred_read_tail(body, off, n, seed_H_ba, syndr);
    return 0;
}

/* Parse HCRED public-key raw bytes. Returns 0 on success, -1 on error. */
static int hcred_parse_pubkey(const uint8_t *body, size_t blen,
                               int32_t C_poly[HCRED_N], int32_t m_poly[HCRED_N],
                               BitArray *seed_H_ba, uint8_t syndr[SDF_SYNBYTES])
{
    int k, n = hcred_body_n(body, blen);
    if (n < 0) return -1;
    size_t expected = 4 + (size_t)2*n + (size_t)3*n + (size_t)n/8 + (size_t)n/16;
    if (blen < expected) return -1;
    size_t off = 4;
    for (k = 0; k < n; k++) {
        C_poly[k] = (int32_t)(((uint32_t)body[off]<<8)|body[off+1]);
        off += 2;
    }
    for (k = 0; k < n; k++) {
        m_poly[k] = (int32_t)(((uint32_t)body[off]<<16)|((uint32_t)body[off+1]<<8)|body[off+2]);
        off += 3;
    }
    hcred_read_tail(body, off, n, seed_H_ba, syndr);
    return 0;
}

/* TODO #408: an HCRED proof as its writer writes it -- every Z_q value below q
 * and each has_aux 0 or 1 -- walked in wire order over a body
 * hcred_proof_deserialize has already accepted, so every field is present. */
static void hcred_proof_vals_or_die(const uint8_t *b, size_t len, int n, int rounds)
{
    const int nb = hcred_nb(n), nd = hcred_nd(n), rows = n / 2;
    size_t off = 12;
    int r, j;
    for (r = 0; r < rounds; r++) {
        off += 3 * KEYBYTES;                                   /* commitments */
        for (j = 0; j < 3; j++) {                              /* output shares */
            hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, n, 3);
            hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, nb, 3);
            hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, nd, 3);
            hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, 1, 3);
            hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, rows, 3);
            hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, rows, 3);
            hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, n, 3);
        }
        off += 2 * KEYBYTES;                                   /* seeds */
        hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, 2 * n + nb + nd, 3);   /* a1 b1 g1 h1 */
        if (off >= len) return;
        if (b[off] > 1) {
            fprintf(stderr, "malformed PEM '%s': round %d has_aux is %d, expected 0 or 1\n",
                    PEM_HCRED_PROOF, r, b[off]);
            exit(1);
        }
        if (b[off++]) hcred_vals_or_die(PEM_HCRED_PROOF, b, len, &off, n + nb + nd, 3);
    }
}

/* Load HCRED public info from either a PRIV or PUB PEM file.
 * Fills C_poly, m_poly, seed_H_ba (at the key's width), syndr.  Returns 0 on success. */
static int hcred_load_pubinfo(const char *path,
                               int32_t C_poly[HCRED_N], int32_t m_poly[HCRED_N],
                               BitArray *seed_H_ba, uint8_t syndr[SDF_SYNBYTES])
{
    size_t blen;
    /* Try PUB label first */
    uint8_t *body = NULL;
    { char lbl[80] = {0};
      zkp_pem_peek_label(path, lbl);
      if (strcmp(lbl, PEM_HCRED_PUB) == 0) {
          body = zkp_raw_pem_read(path, PEM_HCRED_PUB, &blen);
          if (hcred_parse_pubkey(body, blen, C_poly, m_poly, seed_H_ba, syndr) != 0) {
              free(body); return -1;
          }
          free(body); return 0;
      }
    }
    /* Fall back to PRIV label */
    int32_t s_poly[HCRED_N];
    body = zkp_raw_pem_read(path, PEM_HCRED_PRIV, &blen);
    if (hcred_parse_privkey(body, blen, s_poly, C_poly, m_poly, seed_H_ba, syndr) != 0) {
        free(body); return -1;
    }
    free(body);
    return 0;
}

/* HCRED credentials are Stern signatures under a different PEM label, so both
 * of these are the label-generic codec above with the label bound (TODO #236).
 * They used to be verbatim copies, which is why the fixed-round-count defect
 * had to be fixed in two places -- and why cred-issue could only ever talk to a
 * C consumer built with the issuer's SDF_ROUNDS. */
static void stern_sig_write_label(const SternSig *sig, const char *label,
                                   const char *out_path)
{
    stern_sig_pack_write_lbl(sig, label, out_path);
}

/* Load a SternSig from a PEM file with an expected label, at the width it
 * declares (any Stern width since TODO #383 stage 3; the caller compares it with
 * the issuer key's).  Returns 0 on success.
 * On success *sig is allocated; the caller must stern_sig_free() it. */
static int stern_sig_load_label(const char *path, const char *label, SternSig *sig)
{
    return stern_sig_load_lbl(path, label, sig, 0);
}

/* ─────────────────────────────────────────────────────────────────────────────
 * cred-issue / cred-prove / cred-verify  (TODO #128 Batch 5)
 * ───────────────────────────────────────────────────────────────────────────── */

static void cmd_cred_issue(int argc, char **argv)
{
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *our_path = get_arg(argc, argv, "--our");
    const char *out_path = get_arg(argc, argv, "--out");
    if (!in_path)  die("cred-issue: --in (HCRED public/private key) required");
    if (!our_path) die("cred-issue: --our (hpks-stern private key) required");

    /* Load HCRED public info from --in */
    int32_t C_poly[HCRED_N], m_poly[HCRED_N];
    BitArray seed_H_ba = BA_INIT;
    uint8_t syndr[SDF_SYNBYTES];
    if (hcred_load_pubinfo(in_path, C_poly, m_poly, &seed_H_ba, syndr) != 0)
        die("cred-issue: cannot parse HCRED key from --in");

    /* Load issuer hpks-stern private key from --our */
    PemKey issuer_k;
    pem_key_load(&issuer_k, our_path);
    if (strcmp(issuer_k.label, PEM_HPKS_STERN_PRIV) != 0 &&
        strcmp(issuer_k.label, PEM_HPKE_STERN_PRIV) != 0)
        die("cred-issue: --our must be an hpks-stern or hpke-stern private key");
    if (issuer_k.n_items < 2) die("cred-issue: malformed Stern private key");
    /* Any Stern width since TODO #383 stage 3, as in Python and Go: the
     * credential is signed at the issuer key's own n, independent of the
     * HCRED key's. */
    const int issuer_n = stern_key_width(&issuer_k);
    stern_demo_warning(issuer_n);
    if (stern_is_long(issuer_n)) {      /* a long-form issuer key (TODO #382) */
        uint8_t le[STERN_L_MAXB], lseed[STERN_L_MAXB];
        SternLSig lsig;
        stern_l_field(le, &issuer_k, 0, issuer_n);
        stern_l_field(lseed, &issuer_k, 1, issuer_n);
        pem_key_free(&issuer_k);
        FILE *urnd = hkx_urandom_open();
        if (!urnd) die("cannot open /dev/urandom");
        stern_l_sig_alloc(&lsig, issuer_n,
                          rounds_arg(argc, argv, "--rounds", "cred-issue", SDF_PRODUCTION_ROUNDS));
        hcred_issue_l(&lsig, m_poly, C_poly, &seed_H_ba, syndr, le, lseed, urnd);
        fclose(urnd);
        stern_l_sig_write(&lsig, PEM_HCRED_CRED, out_path);
        stern_l_sig_free(&lsig);
        return;
    }
    BitArray issuer_e_ba = BA_INIT, issuer_seed_ba = BA_INIT;
    ba_from_ra_n(&issuer_e_ba,   issuer_k.vals[0], issuer_k.vlens[0], issuer_n);
    ba_from_ra_n(&issuer_seed_ba, issuer_k.vals[1], issuer_k.vlens[1], issuer_n);
    pem_key_free(&issuer_k);

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    /* --rounds selects the credential signature's Fiat-Shamir round count,
     * matching the Go and Python CLIs (TODO #236).  Before that item a C
     * issuer was locked to its build's SDF_ROUNDS, and CI compensated by
     * asking the Python and Go issuers for --rounds 32. */
    /* Default: the 128-bit count, as in the other three CLIs (TODO #364). */
    int ci_rounds = rounds_arg(argc, argv, "--rounds", "cred-issue", SDF_PRODUCTION_ROUNDS);

    SternSig sig;
    stern_sig_alloc(&sig, ci_rounds);
    hcred_issue(&sig, m_poly, C_poly, &seed_H_ba, syndr,
                &issuer_e_ba, &issuer_seed_ba, urnd);
    fclose(urnd);

    stern_sig_write_label(&sig, PEM_HCRED_CRED, out_path);
    stern_sig_free(&sig);
}

static void cmd_cred_prove(int argc, char **argv)
{
    const char *in_path  = get_arg(argc, argv, "--in");
    const char *out_path = get_arg(argc, argv, "--out");
    const char *msg_arg  = get_arg(argc, argv, "--msg");
    if (!in_path) die("cred-prove: --in (HCRED private key) required");

    /* Default: 219, as in the other three CLIs; it was HCRED_DEMO_ROUNDS (4),
     * which the verifier floor now refuses (TODO #364). */
    int rounds = rounds_arg(argc, argv, "--rounds", "cred-prove", ZKP_NL_PROD_ROUNDS);

    size_t blen;
    uint8_t *body = zkp_raw_pem_read(in_path, PEM_HCRED_PRIV, &blen);

    int32_t s_poly[HCRED_N], C_poly[HCRED_N], m_poly[HCRED_N];
    BitArray seed_H_ba = BA_INIT;
    uint8_t syndr[SDF_SYNBYTES];
    if (hcred_parse_privkey(body, blen, s_poly, C_poly, m_poly, &seed_H_ba, syndr) != 0) {
        free(body);
        die("cred-prove: cannot parse HCRED private key");
    }
    free(body);

    const uint8_t *msg     = msg_arg ? (const uint8_t *)msg_arg : (const uint8_t *)"";
    size_t          msg_len = msg_arg ? strlen(msg_arg) : 0;

    FILE *urnd = hkx_urandom_open();
    if (!urnd) die("cannot open /dev/urandom");

    HcredProof proof;
    memset(&proof, 0, sizeof(proof));
    int r = hcred_prove(&proof, s_poly, m_poly, C_poly, &seed_H_ba, syndr,
                         rounds, msg, msg_len, urnd);
    fclose(urnd);

    if (r == -1) die("cred-prove: hcred_prove failed (memory)");
    if (r == -2) die("cred-prove: hcred_prove failed (witness check: bad key or syndrome)");
    if (r != 0)  die("cred-prove: hcred_prove failed");

    size_t plen;
    uint8_t *pbuf = hcred_proof_serialize(&proof, &plen);
    hcred_proof_free(&proof);
    if (!pbuf) die("cred-prove: proof serialization failed (out of memory)");

    if (pem_write_file(out_path ? out_path : "-", PEM_HCRED_PROOF, pbuf, plen) != 0)
        die("cred-prove: cannot write proof");
    free(pbuf);
}

static void cmd_cred_verify(int argc, char **argv)
{
    const char *proof_path  = get_arg(argc, argv, "--proof");
    const char *pubkey_path = get_arg(argc, argv, "--pubkey");
    const char *cred_path   = get_arg(argc, argv, "--cred");
    const char *issuer_path = get_arg(argc, argv, "--issuer");
    const char *msg_arg     = get_arg(argc, argv, "--msg");
    const char *rnd_arg     = get_arg(argc, argv, "--rounds");
    const int   min_rounds  = rounds_arg(argc, argv, "--min-rounds", "cred-verify",
                                         CLI_MIN_VERIFY_ROUNDS);
    const int   stern_floor = rounds_arg(argc, argv, "--min-rounds", "cred-verify",
                                         CLI_MIN_STERN_ROUNDS);     /* TODO #500 */
    if (!proof_path)  die("cred-verify: --proof required");
    if (!pubkey_path) die("cred-verify: --pubkey required");

    /* Load proof */
    size_t plen;
    uint8_t *pbuf = zkp_raw_pem_read(proof_path, PEM_HCRED_PROOF, &plen);
    /* TODO #407: W indexes the statement; bound it as Go, Python and Java do,
     * with their text, before the body is read. */
    if (plen >= 8) {
        uint32_t W = ((uint32_t)pbuf[4]<<24)|((uint32_t)pbuf[5]<<16)|((uint32_t)pbuf[6]<<8)|pbuf[7];
        if (W == 0 || W > HCRED_N) {
            fprintf(stderr, "HCRED proof: W out of range (%u)\n", (unsigned)W);
            exit(1);
        }
    }
    HcredProof proof;
    memset(&proof, 0, sizeof(proof));
    size_t used = 0;
    if (hcred_proof_deserialize(&proof, pbuf, plen, &used) != 0) {
        free(pbuf);
        die("cred-verify: cannot deserialize proof");
    }
    if (used != plen) die_raw_trailing(PEM_HCRED_PROOF, plen - used);   /* TODO #372 */
    hcred_proof_vals_or_die(pbuf, plen, proof.n, proof.rounds);         /* TODO #408 */
    free(pbuf);

    /* hcred_verify refuses a count other than the proof's own; --rounds only
     * asserts it (parsed strictly, TODO #380). */
    int rounds = rnd_arg ? (int)dec_range_arg(rnd_arg, 1, SDF_MAX_ROUNDS, "cred-verify", "--rounds")
                         : proof.rounds;
    require_rounds(proof.rounds, min_rounds, "HCRED proof", "cred-verify");

    /* Load public key */
    int32_t C_poly[HCRED_N], m_poly[HCRED_N];
    BitArray seed_H_ba = BA_INIT;
    uint8_t syndr[SDF_SYNBYTES];
    if (hcred_load_pubinfo(pubkey_path, C_poly, m_poly, &seed_H_ba, syndr) != 0) {
        hcred_proof_free(&proof);
        die("cred-verify: cannot parse public key from --pubkey");
    }
    if (proof.n != seed_H_ba.nbits) {   /* TODO #383 stage 3; same text in all CLIs */
        fprintf(stderr, "cred-verify: proof n is %d, public key n is %d\n",
                proof.n, seed_H_ba.nbits);
        hcred_proof_free(&proof);
        exit(1);
    }

    const uint8_t *msg     = msg_arg ? (const uint8_t *)msg_arg : (const uint8_t *)"";
    size_t          msg_len = msg_arg ? strlen(msg_arg) : 0;

    int ok_proof = hcred_verify(m_poly, C_poly, &seed_H_ba, syndr,
                                &proof, rounds, msg, msg_len);
    hcred_proof_free(&proof);

    if (!ok_proof) {
        puts("Verification FAILED (proof)");
        exit(1);
    }

    /* Optional issuer credential check */
    if (cred_path) {
        if (!issuer_path) die("cred-verify: --cred requires --issuer (hpks-stern public key)");

        int cred_n = stern_sig_peek_n(cred_path, PEM_HCRED_CRED);
        if (stern_is_long(cred_n)) {    /* a long-form credential (TODO #382) */
            SternLSig lsig;
            if (stern_l_sig_load(cred_path, PEM_HCRED_CRED, &lsig) != 0)
                die("cred-verify: cannot load credential from --cred");
            require_rounds_full(lsig.rounds, stern_floor, "HCRED credential", "cred-verify",
                                CLI_MIN_STERN_ROUNDS);
            PemKey lk;
            pem_key_load(&lk, issuer_path);
            if (strcmp(lk.label, PEM_HPKS_STERN_PUB) != 0 &&
                strcmp(lk.label, PEM_HPKE_STERN_PUB) != 0)
                die("cred-verify: --issuer must be an hpks-stern or hpke-stern public key");
            if (lk.n_items < 2) die("cred-verify: malformed issuer public key");
            const int lsn = stern_key_width(&lk);
            if (lsn != cred_n) {
                fprintf(stderr, "cred-verify: credential n is %d, issuer key n is %d\n",
                        cred_n, lsn);
                exit(1);
            }
            uint8_t lsyn[STERN_L_MAXB], lseed[STERN_L_MAXB];
            stern_l_field(lsyn, &lk, 0, lsn);
            stern_l_field(lseed, &lk, 1, lsn);
            pem_key_free(&lk);
            int ok_l = hcred_cred_verify_l(m_poly, C_poly, &seed_H_ba, syndr, &lsig, lseed, lsyn);
            stern_l_sig_free(&lsig);
            if (!ok_l) { puts("Verification FAILED (credential)"); exit(1); }
            puts("Credential OK");
            puts("Proof OK");
            exit(0);
        }

        SternSig cred_sig;
        if (stern_sig_load_label(cred_path, PEM_HCRED_CRED, &cred_sig) != 0)
            die("cred-verify: cannot load credential from --cred");
        require_rounds_full(cred_sig.rounds, stern_floor, "HCRED credential", "cred-verify",
                            CLI_MIN_STERN_ROUNDS);

        /* Load issuer hpks-stern public key: DER SEQ(syndr_int, seed, n) */
        PemKey iss_k;
        pem_key_load(&iss_k, issuer_path);
        if (strcmp(iss_k.label, PEM_HPKS_STERN_PUB) != 0 &&
            strcmp(iss_k.label, PEM_HPKE_STERN_PUB) != 0)
            die("cred-verify: --issuer must be an hpks-stern or hpke-stern public key");
        if (iss_k.n_items < 2) die("cred-verify: malformed issuer public key");
        /* Any Stern width since TODO #383 stage 3; the credential must be at
         * the issuer key's (as verify, stage 2). */
        const int sn = gf_key_width(&iss_k);
        if (cred_sig.c0[0].nbits != sn) {
            fprintf(stderr, "cred-verify: credential n is %d, issuer key n is %d\n",
                    cred_sig.c0[0].nbits, sn);
            stern_sig_free(&cred_sig);
            exit(1);
        }

        /* Unpack syndrome (an n-bit DER int, low byte first in syndr) */
        BitArray iss_syn_ba = BA_INIT;
        uint8_t issuer_syndr[SDF_SYNBYTES]; int _sk;
        ba_from_ra_n(&iss_syn_ba, iss_k.vals[0], iss_k.vlens[0], sn);
        memset(issuer_syndr, 0, SDF_SYNBYTES);
        for (_sk = 0; _sk < sn / 16; _sk++)
            issuer_syndr[_sk] = iss_syn_ba.b[sn / 8 - 1 - _sk];

        BitArray issuer_seed_ba = BA_INIT;
        ba_from_ra_n(&issuer_seed_ba, iss_k.vals[1], iss_k.vlens[1], sn);
        pem_key_free(&iss_k);

        int ok_cred = hcred_cred_verify(m_poly, C_poly, &seed_H_ba, syndr,
                                         &cred_sig, &issuer_seed_ba, issuer_syndr);
        stern_sig_free(&cred_sig);
        if (!ok_cred) {
            puts("Verification FAILED (credential)");
            exit(1);
        }
        puts("Credential OK");
    }

    puts("Proof OK");
}

/* ─────────────────────────────────────────────────────────────────────────────
 * Usage
 * ───────────────────────────────────────────────────────────────────────────── */

/* The synopsis -- every subcommand, the flags its handler reads, and its --algo
 * tags -- is HKX_HELP_SYNOPSIS, generated into cli_flag_table.h from this file's
 * own dispatch by spec/generate_spec.py.  Only the notes below are hand-written,
 * so the list cannot drift from dispatch again (TODO #339). */
static void usage_to(FILE *out, int code)
{
    /* No version here: a hand-kept number went stale (v1.9.44 at 14.0.4, TODO #363);
     * the release is the README title, which check_docs_consistency.py holds. */
    /* One header form in the C, Go and Java CLIs, naming the program (TODO #472). */
    fputs("Usage: herradura_c <command> [options]\n"
          "       herradura_c shell   (or no arguments, on a terminal: the interactive shell)\n"
          "\n", out);
    fputs(HKX_HELP_SYNOPSIS, out);
    fputs(
"\n"
"Notes:\n"
"  genpkey: --algo is required.  hpks-xmss: --xmss-height H (default 10) selects\n"
"    the 2^H-leaf tree height.\n"
"\n"
"  pkey --in FILE (--pubout | --text)\n"
"    Extract public key (--pubout) or print fields in hex (--text).\n"
"\n"
"  kex --algo ALGO --our PRIV --their PUB\n"
"    HKEX-RNL is 2-round: Bob runs step 1 (--their=alice_pub.pem),\n"
"    Alice runs step 2 (--their=bob_resp.pem).\n"
"    --kdf hfscx-256: post-hash the raw shared secret with HFSCX-256.\n"
"    --kdf none (default): use the raw shared secret.\n"
"    --kdf sp800227 (hkex-rnl only): bind the session key to the whole public\n"
"      transcript (both public polynomials and the hint), per SP 800-227.\n"
"    Both sides must use the same --kdf flag to derive the same final key.\n"
"\n"
"  enc --algo ALGO (--key SK | --pubkey PUB) --in FILE\n"
"    Symmetric algorithms take --key (a SESSION KEY PEM, or a file holding 0x and\n"
"    hex digits, whose DIGIT COUNT sets the width), asymmetric ones --pubkey.\n"
"    hske, hske-nla2, hske-nla3 and hske-duplex(3) need a 256-bit key, as do fpe\n"
"    and twk; hske-nla1 takes any multiple of 8 from 16 to 256 (TODO #356).\n"
"    --aead (hske-nla1 only): HSKE-NL-AEAD authenticated encryption; --ad binds\n"
"    optional associated data into the tag (must match at dec).\n"
"    hske-duplex: arbitrary-length single-pass AEAD (256-bit key; --ad supported).\n"
"    The -nla3 / -duplex3 / -nl3 variants run the NL-FSCX v3 round (TODO #255)\n"
"    at R3_VALUE=160 instead of v2; they are separate algorithms, not a mode of\n"
"    the v2 ones, and their artifacts do not interoperate with them.\n"
"\n"
"  dec --algo ALGO --key KEY --in CT_FILE\n"
"    Symmetric: key=SESSION KEY PEM or 0x hex.  Asymmetric: key=PRIVATE KEY PEM.\n"
"    AEAD ciphertexts (format tag 2) are verified before decryption.\n"
"\n"
"  encfile / decfile --algo hske-nla1 --key SK --in FILE --out FILE\n"
"    Stream-encrypt an arbitrary-size file (HSKE-NL-A1 CTR-AEAD) to FILE.hkx;\n"
"    decfile verifies before decrypting and exits non-zero on auth failure.\n"
"\n"
"  sign --algo ALGO --key PRIV --in FILE --out SIG\n"
"    rnl-sigma: key = hkex-rnl private key;          produces ZKP-RNL PROOF PEM.\n"
"    nl-zkboo:  key = hpks-zkp-nl private key;      produces ZKP-NL PROOF PEM.\n"
"    nl-zkbpp:  key = hpks-zkp-nl private key;      produces ZKP-NL-PP SIGNATURE PEM (ZKB++).\n"
"    hpks-wots: ONE-TIME signature — a WOTS key may sign exactly once (reuse refused).\n"
"    hpks-xmss: MANY-TIME signature — 2^h leaves (see genpkey --xmss-height); each\n"
"               leaf signs once, tracked in a <key>.idx sidecar (key exhausts at 2^h uses).\n"
"    hpks-ring: anonymous ring signature; key = an hpks-stern key in --ring (member pubkeys).\n"
"    --digest hfscx-256: pre-hash input before signing.\n"
"\n"
"  verify --algo ALGO (--pubkey PUB | --ring P0,P1,...) --in FILE --sig SIG\n"
"    Exits 0 on OK, 1 on failure.\n"
"    rnl-sigma: pubkey = hkex-rnl public key; sig = ZKP-RNL PROOF PEM.\n"
"    nl-zkboo:  pubkey = hpks-zkp-nl public key; sig = ZKP-NL PROOF PEM.\n"
"    nl-zkbpp:  pubkey = hpks-zkp-nl public key; sig = ZKP-NL-PP SIGNATURE PEM (ZKB++).\n"
"    hpks-ring: --ring = member public keys; verifies anonymously (no signer revealed).\n"
"    hpks-t:    --pubkey = the signing group's public keys, comma-separated\n"
"               (any order); the signature must be that group's (TODO #412).\n"
"\n"
"  threshold-commit / -aggregate / -respond / -combine  (HPKS-T, four phases)\n"
"    1 commit: each signer writes a nonce and a commitment PEM.\n"
"    2 aggregate (coordinator): --commit is repeatable; computes the challenge.\n"
"    3 respond: each signer produces a partial signature scalar.\n"
"    4 combine (coordinator): --partial is repeatable; writes HPKST SIGNATURE PEM.\n"
"    Verify with: verify --algo hpks-t --pubkey P0,P1,... --in FILE --sig SIG.pem\n"
"\n"
"  dgst --in FILE\n"
"    Compute HFSCX-256 digest.  Without --out: hex to stdout.\n"
"    With --out FILE: HERRADURA DIGEST PEM.\n"
"\n"
"  rand (--seed FILE | --state FILE)\n"
"    HDRBG deterministic byte generation (NOT an OS entropy source).\n"
"    --seed instantiates; --state resumes/checkpoints a HERRADURA HDRBG STATE PEM.\n"
"    Same seed+personalization+N is byte-identical across the Python/C/Go CLIs.\n"
"\n"
"  twk (--encrypt|--decrypt) --key SK (--context CTX | [--sector N] [--bidx N]) --in FILE\n"
"    Tweakable wide-block cipher over one 32-byte block, in TWO tweak forms:\n"
"      --context CTX        arbitrary-length context tweak (78.A, tag 0x20).\n"
"                           This was the `fpe` subcommand until v22.0.0\n"
"                           (TODO #443); `fpe` is now refused by name.  The\n"
"                           construction did not change, so this reproduces and\n"
"                           decrypts every ciphertext `fpe` wrote.  It is NOT\n"
"                           format-preserving in the FF1/FF3-1 sense: no radix,\n"
"                           no domain -- 32 bytes in, 32 raw bytes out, which is\n"
"                           why the old name retired.  See SECURITY.md.\n"
"      --sector N --bidx N  per-(sector, block-index) tweak (78.B, tag 0x21).\n"
"                           Decimal 0..2^64-1 and 0..2^32-1 (default 0 each);\n"
"                           any other value is refused, never wrapped.\n"
"    The two forms are DIFFERENT permutations under different tags, so passing\n"
"    --context with --sector or --bidx is refused.\n"
"    Key: HERRADURA SESSION KEY PEM.\n"
"    --v3: use the NL-FSCX v3 round (TODO #255), either form.  Separate subkey\n"
"    domain, so v3 output is not v2 output; decrypt with --v3 too.\n"
"\n"
"  oprf-blind -> oprf-eval -> oprf-unblind\n"
"    Client blinds its input (OPRF CLIENT STATE PEM); the server evaluates it\n"
"    with an OPRF PRIVATE KEY PEM (oprf-eval --key); the client unblinds with\n"
"    --state and --eval and prints F(k,x) as 64-char hex.\n"
"\n"
"PEM output goes to stdout when --out is '-', or is omitted where it is optional.\n"
"All keys are 256-bit.\n"
"\n", out);
    exit(code);
}

static void usage(void) { usage_to(stdout, 0); }

#include "herradura_shell.h"     /* TODO #468: the interactive shell */

/* ─────────────────────────────────────────────────────────────────────────────
 * main
 * ───────────────────────────────────────────────────────────────────────────── */

/* One CLI invocation: the whole one-shot path.  The interactive shell runs
 * each of its actions through this in a child process (TODO #468), so a shell
 * action and the one-shot command are the same code. */
static int hkx_oneshot(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)
        usage();

    const char *cmd = argv[1];
    argv = split_eq_args(cmd, &argc, argv);   /* TODO #381 */
    argv = mark_secret_prompts(cmd, &argc, argv);   /* TODO #467/#468 */
    check_unknown_flags(cmd, argc, argv);
    check_arg_shape(cmd, argc, argv);         /* TODO #381 */
    check_key_labels(cmd, argc, argv);   /* TODO #366 */
    if (strcmp(cmd, "genpkey") == 0) { cmd_genpkey(argc, argv); return 0; }
    if (strcmp(cmd, "pkey")    == 0) { cmd_pkey(argc, argv);    return 0; }
    if (strcmp(cmd, "kex")     == 0) { cmd_kex(argc, argv);     return 0; }
    if (strcmp(cmd, "enc")     == 0) { cmd_enc(argc, argv);     return 0; }
    if (strcmp(cmd, "dec")     == 0) { cmd_dec(argc, argv);     return 0; }
    if (strcmp(cmd, "sign")    == 0) { cmd_sign(argc, argv);    return 0; }
    if (strcmp(cmd, "verify")  == 0) { cmd_verify(argc, argv);  return 0; }
    if (strcmp(cmd, "dgst")    == 0) { cmd_dgst(argc, argv);    return 0; }
    if (strcmp(cmd, "rand")    == 0) { cmd_rand(argc, argv);    return 0; }
    if (strcmp(cmd, "encfile") == 0) { cmd_encfile(argc, argv); return 0; }
    if (strcmp(cmd, "decfile") == 0) { cmd_decfile(argc, argv); return 0; }
    if (strcmp(cmd, "fpe")          == 0) { fpe_renamed();                return 0; }
    if (strcmp(cmd, "twk")          == 0) { cmd_twk(argc, argv);          return 0; }
    if (strcmp(cmd, "oprf-blind")    == 0) { cmd_oprf_blind(argc, argv);    return 0; }
    if (strcmp(cmd, "oprf-eval")     == 0) { cmd_oprf_eval(argc, argv);     return 0; }
    if (strcmp(cmd, "oprf-unblind")  == 0) { cmd_oprf_unblind(argc, argv);  return 0; }
    if (strcmp(cmd, "pake-register") == 0) { cmd_pake_register(argc, argv); return 0; }
    if (strcmp(cmd, "pake-demo")     == 0) { cmd_pake_demo(argc, argv);     return 0; }
    if (strcmp(cmd, "threshold-commit")    == 0) { cmd_threshold_commit(argc, argv);    return 0; }
    if (strcmp(cmd, "threshold-aggregate") == 0) { cmd_threshold_aggregate(argc, argv); return 0; }
    if (strcmp(cmd, "threshold-respond")   == 0) { cmd_threshold_respond(argc, argv);   return 0; }
    if (strcmp(cmd, "threshold-combine")   == 0) { cmd_threshold_combine(argc, argv);   return 0; }
    if (strcmp(cmd, "cred-issue")  == 0) { cmd_cred_issue(argc, argv);  return 0; }
    if (strcmp(cmd, "cred-prove")  == 0) { cmd_cred_prove(argc, argv);  return 0; }
    if (strcmp(cmd, "cred-verify") == 0) { cmd_cred_verify(argc, argv); return 0; }
    if (strcmp(cmd, "shell")       == 0) { cmd_shell(argc, argv);       return 0; }

    dief("unknown command: %s", cmd);
    return 1;
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    /* TODO #484: stdin and stdout carry binary artifacts (`--in -`, `--out -`);
     * in the C runtime's default text mode they would turn \n into \r\n. */
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    /* TODO #468: a bare call starts the shell only when stdin AND stdout are
     * terminals.  Otherwise it prints the usage on stderr and exits 2, as the
     * Python CLI does (it printed on stdout and exited 0 before v24.1.0).
     * `-i` / `--interactive` alone asks for the shell. */
    if (argc < 2) {
        if (isatty(0) && isatty(1)) return hkx_shell_run();
        usage_to(stderr, 2);
    }
    if (argc == 2 && (strcmp(argv[1], "-i") == 0 || strcmp(argv[1], "--interactive") == 0))
        return hkx_shell_run();
    return hkx_oneshot(argc, argv);
}
