/* herradura_shell.h -- the C CLI's interactive shell (TODO #468, #471).
 *
 * `herradura_c shell`, `-i`, or a bare `herradura_c` with stdin and stdout
 * both terminals.  The shell is a layer ON TOP of the one-shot CLI: every
 * action is one hkx_oneshot(argc, argv) call -- the function a one-shot
 * invocation runs -- so exits, refusals, files and formats are the CLI's own.
 * The shell only decides WHICH argv to run:
 *
 *   - a plain line is a subcommand, as on the command line;
 *   - the session context (/algo, /use) fills --algo and key flags the line
 *     left out, only where the generated key-label table (HKX_KEY_SITES)
 *     accepts the key;
 *   - a required flag still missing is asked for (guided mode);
 *   - whenever the argv differs from what was typed, the equivalent one-shot
 *     command is printed.
 *
 * TODO #471: one design for the four CLIs.  Every string this shell prints and
 * every table it reads is GENERATED into herradura_shell_table.h from
 * SHELL_SPEC (spec/generate_spec.py), the rows the Python, Go and Java shells
 * read too; the line editor is the same raw-mode editor and keymap as theirs.
 *
 * Why C forks where the others run in-process: the one-shot path keeps secrets
 * and state in static buffers (prompt_secret, secret_arg, g_enc_passphrase)
 * and exits on every refusal, so each action runs in a forked child -- a copy
 * of this process, no exec, no new program, no argv for `ps` to show -- whose
 * memory, secrets included, is gone when it exits.  The parent wipes its own
 * copy of every line and token.
 *
 * Secrets: the shell never asks for a secret itself -- a passphrase flag given
 * without a value is prompted for by the CLI (prompt_secret, echo off).  A line
 * carrying a secret VALUE is kept out of history, the history file is written
 * 0600 through the one output writer, and the echo shows `--FLAG-file -`.
 *
 * Included by herradura_cli.c after everything it uses; POSIX only.  No
 * dependency: a small raw-mode line editor stands in for readline. */
#ifndef HERRADURA_SHELL_H
#define HERRADURA_SHELL_H

static int hkx_oneshot(int argc, char **argv);

#ifdef _WIN32
static int hkx_shell_run(void)
{
    fputs(HS_MSG_UNSUPPORTED "\n", stderr);
    return 1;
}
#else

#include <ctype.h>
#include <dirent.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>

/* Held to the current release by spec/check_docs_consistency.py A5 (TODO #363). */
#define HS_VERSION_BANNER "Herradura Suite CLI v25.3.0"
/* The bare number, sliced off the banner so there is one string to keep current. */
#define HS_VERSION (HS_VERSION_BANNER + sizeof "Herradura Suite CLI v" - 1)
#define HS_TARGET "c"
#define HS_PROG "herradura_c"
#define HS_LINE_MAX 4096
#define HS_TOK_MAX 256

/* Wipe a buffer that may have held a secret: explicit_bzero, which the
 * compiler may not drop as a dead store. */
static void hs_wipe(void *p, size_t n) { if (p && n) explicit_bzero(p, n); }

static void hs_free_str(char *s)
{
    if (s) { hs_wipe(s, strlen(s)); free(s); }
}

/* ── Theme: blue-favouring, three tiers (TODO #467 "Look") ───────────────── */

enum { HS_NONE = 0, HS_16, HS_256, HS_TRUE };

static int hs_tier;

static int hs_color_tier(void)
{
    const char *nc = getenv("NO_COLOR"), *term = getenv("TERM"), *ct = getenv("COLORTERM");
    if (!isatty(1) || (nc && *nc) || (term && strcmp(term, "dumb") == 0)) return HS_NONE;
    if (ct && (strcasecmp(ct, "truecolor") == 0 || strcasecmp(ct, "24bit") == 0)) return HS_TRUE;
    if (term && strstr(term, "256")) return HS_256;
    return HS_16;
}

static void hs_rgb(const char *hex, int c[3])
{
    unsigned v = (unsigned)strtoul(hex, NULL, 16);
    c[0] = (int)((v >> 16) & 0xFF); c[1] = (int)((v >> 8) & 0xFF); c[2] = (int)(v & 0xFF);
}

static void hs_sgr(int role, char *out, size_t cap)
{
    const HsRole *r = &HS_ROLES[role];
    if (hs_tier == HS_TRUE) {
        int c[3];
        hs_rgb(r->hex, c);
        snprintf(out, cap, "\033[38;2;%d;%d;%dm", c[0], c[1], c[2]);
    } else if (hs_tier == HS_256) {
        snprintf(out, cap, "\033[38;5;%dm", r->c256);
    } else {
        snprintf(out, cap, "\033[%sm", r->c16);
    }
}

/* Text in a role's colour (plain when colour is off). */
static void hs_fpaint(FILE *f, int role, const char *text)
{
    if (!hs_tier || role < 0 || !*text) { fputs(text, f); return; }
    char sgr[32];
    hs_sgr(role, sgr, sizeof sgr);
    fprintf(f, "%s%s\033[0m", sgr, text);
}

static void hs_spaint(char *out, size_t cap, int role, const char *text)
{
    if (!hs_tier || role < 0 || !*text) { snprintf(out, cap, "%s", text); return; }
    char sgr[32];
    hs_sgr(role, sgr, sizeof sgr);
    snprintf(out, cap, "%s%s\033[0m", sgr, text);
}

static void hs_say(int role, const char *fmt, ...)
{
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    hs_fpaint(stdout, role, buf);
    fputc('\n', stdout);
    fflush(stdout);
}

static void hs_err(const char *fmt, ...)
{
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    hs_fpaint(stderr, HSR_ERROR, buf);
    fputc('\n', stderr);
    fflush(stderr);
}

/* Gradient stop i of n: the computation every shell makes, rounding half up. */
static void hs_stop(int i, int n, const char *text)
{
    if (!hs_tier) { fputs(text, stdout); return; }
    char sgr[32];
    int den = n > 1 ? n - 1 : 1;
    if (hs_tier == HS_TRUE) {
        double x = (double)i * (HS_GRADIENT_N - 1) / den;
        int seg = (int)x;
        if (seg > HS_GRADIENT_N - 2) seg = HS_GRADIENT_N - 2;
        double u = x - seg;
        int a[3], b[3], c[3];
        hs_rgb(HS_GRADIENT[seg], a);
        hs_rgb(HS_GRADIENT[seg + 1], b);
        for (int k = 0; k < 3; k++) c[k] = (int)(a[k] + (b[k] - a[k]) * u + 0.5);
        snprintf(sgr, sizeof sgr, "\033[38;2;%d;%d;%dm", c[0], c[1], c[2]);
    } else {
        int k = (int)((double)i * (HS_GRADIENT_16_N - 1) / den + 0.5);
        if (hs_tier == HS_256) snprintf(sgr, sizeof sgr, "\033[38;5;%dm", HS_GRADIENT_256[k]);
        else snprintf(sgr, sizeof sgr, "\033[%sm", HS_GRADIENT_16[k]);
    }
    printf("%s%s\033[0m", sgr, text);
}

static int hs_cols(void)
{
    struct winsize w;
    if (ioctl(1, TIOCGWINSZ, &w) == 0 && w.ws_col > 0) return w.ws_col;
    return 80;
}

static void hs_banner(void)
{
    if (!hs_tier || hs_cols() < HS_LOGO_WIDTH) {
        hs_say(-1, HS_MSG_BANNER_LINE, HS_VERSION, HS_TARGET);
        return;
    }
    int n = 9 + 1;
    for (int row = 0; row < HS_LOGO_MARK_N; row++) {
        fputs("  ", stdout);
        hs_stop(0, n, HS_LOGO_MARK[row]);
        if (row < 2) {
            fputs("   ", stdout);
            for (int i = 0; i < 9; i++) {
                if (i) fputc(' ', stdout);
                hs_stop(i + 1, n, HS_LOGO_LETTERS[row][i]);
            }
        }
        fputc('\n', stdout);
    }
    char tail[128], painted[192];
    snprintf(tail, sizeof tail, HS_MSG_BANNER_TAIL, HS_VERSION, HS_TARGET);
    hs_spaint(painted, sizeof painted, HSR_HINT, tail);
    hs_say(-1, "          %s", painted);
}

/* ── Tokens: shlex-style split and join ──────────────────────────────────── */

typedef struct { char *v[HS_TOK_MAX]; int n; } HsToks;

static void hs_toks_free(HsToks *t)
{
    for (int i = 0; i < t->n; i++) hs_free_str(t->v[i]);
    t->n = 0;
}

static void hs_toks_push(HsToks *t, const char *s)
{
    if (t->n < HS_TOK_MAX - 1) {
        t->v[t->n] = strdup(s);
        if (!t->v[t->n]) die("out of memory");
        t->n++;
    }
}

/* Split a line as POSIX shell quoting does ('...', "...", backslash).
 * Returns 0, or -1 with *err set on an unclosed quote. */
static int hs_split(const char *line, HsToks *t, const char **err)
{
    char cur[HS_LINE_MAX];
    size_t k = 0;
    int in_tok = 0, rc = 0;
    t->n = 0;
    for (const char *p = line; ; p++) {
        char c = *p;
        if (c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            if (in_tok) { cur[k] = '\0'; hs_toks_push(t, cur); k = 0; in_tok = 0; }
            if (c == '\0') break;
            continue;
        }
        in_tok = 1;
        if (c == '\'') {
            const char *q = strchr(p + 1, '\'');
            if (!q) { *err = "No closing quotation"; hs_toks_free(t); rc = -1; break; }
            for (p++; p < q && k < sizeof cur - 1; p++) cur[k++] = *p;
        } else if (c == '"') {
            for (p++; *p && *p != '"'; p++) {
                if (*p == '\\' && (p[1] == '"' || p[1] == '\\' || p[1] == '$' || p[1] == '`')) p++;
                if (k < sizeof cur - 1) cur[k++] = *p;
            }
            if (*p != '"') { *err = "No closing quotation"; hs_toks_free(t); rc = -1; break; }
        } else if (c == '\\' && p[1]) {
            p++;
            if (k < sizeof cur - 1) cur[k++] = *p;
        } else if (k < sizeof cur - 1) {
            cur[k++] = c;
        }
    }
    hs_wipe(cur, sizeof cur);
    return rc;
}

/* shlex.quote: safe ASCII tokens bare, anything else in single quotes. */
static void hs_quote(const char *s, char *out, size_t cap)
{
    int safe = *s != '\0';
    for (const char *p = s; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (!(ch < 128 && (isalnum(ch) || strchr("@%+=:,./-_", ch)))) { safe = 0; break; }
    }
    if (safe) { snprintf(out, cap, "%s", s); return; }
    size_t k = 0;
    if (k < cap - 1) out[k++] = '\'';
    for (const char *p = s; *p && k + 6 < cap; p++) {
        if (*p == '\'') { memcpy(out + k, "'\"'\"'", 5); k += 5; }
        else out[k++] = *p;
    }
    if (k < cap - 1) out[k++] = '\'';
    out[k] = '\0';
}

/* ── The CLI, as the generated table describes it ───────────────────────── */

static const HkxShellCmd *hs_cmd(const char *cmd)
{
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
        if (strcmp(HKX_SHELL_CMDS[i].cmd, cmd) == 0) return &HKX_SHELL_CMDS[i];
    return NULL;
}

static int hs_in(const char *const *list, int n, const char *s)
{
    for (int i = 0; i < n; i++) if (list[i] && strcmp(list[i], s) == 0) return 1;
    return 0;
}

static int hs_has_flag(const char *cmd, const char *flag)
{
    const HkxShellCmd *c = hs_cmd(cmd);
    return c && hs_in(c->flags, c->nflags, flag);
}

static int hs_takes_value(const char *cmd, const char *flag)
{
    const HkxShellCmd *c = hs_cmd(cmd);
    return c && hs_in(c->valued, c->nvalued, flag);
}

static int hs_algo_ok(const HkxShellCmd *c, const char *algo)
{
    return c && algo && hs_in(c->algos, c->nalgos, algo);
}

/* Every --algo tag any subcommand of this CLI takes. */
static int hs_any_algo(const char *algo)
{
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
        if (hs_algo_ok(&HKX_SHELL_CMDS[i], algo)) return 1;
    return 0;
}

/* True when the key-label table accepts PATH's PEM in SLOT. */
static int hs_accepts_key(const char *cmd, const char *algo, const char *slot, const char *path)
{
    char label[128];
    pem_file_label(path, label, sizeof label);
    if (!*label) return 0;
    for (int i = 0; i < HKX_KEY_SITES_N; i++) {
        const HkxKeySite *r = &HKX_KEY_SITES[i];
        if (strcmp(r->cmd, cmd) != 0 || strcmp(r->algo, algo ? algo : "") != 0 ||
            strcmp(r->flag, slot) != 0)
            continue;
        for (int k = 0; k < 6 && r->labels[k]; k++)
            if (strcmp(r->labels[k], label) == 0) return 1;
        return 0;
    }
    return 0;
}

static const char *hs_value(const HsToks *t, const char *flag)
{
    size_t fl = strlen(flag);
    for (int i = 1; i < t->n; i++) {
        if (strcmp(t->v[i], flag) == 0 && i + 1 < t->n && strncmp(t->v[i + 1], "--", 2) != 0)
            return t->v[i + 1];
        if (strncmp(t->v[i], flag, fl) == 0 && t->v[i][fl] == '=') return t->v[i] + fl + 1;
    }
    return NULL;
}

static int hs_present(const HsToks *t, const char *flag)
{
    size_t fl = strlen(flag);
    for (int i = 1; i < t->n; i++)
        if (strncmp(t->v[i], flag, fl) == 0 && (t->v[i][fl] == '\0' || t->v[i][fl] == '='))
            return 1;
    return 0;
}

/* A secret given WITH a value: `--FLAG=v`, or `--FLAG v` where v is not a
 * flag the subcommand has -- the rule every shell applies. */
static int hs_secret_at(const HsToks *t, int i)
{
    const char *a = t->v[i];
    for (int k = 0; k < HS_SECRET_FLAGS_N; k++) {
        size_t fl = strlen(HS_SECRET_FLAGS[k]);
        if (strncmp(a, HS_SECRET_FLAGS[k], fl) == 0 && a[fl] == '=') return 1;
    }
    return hs_in(HS_SECRET_FLAGS, HS_SECRET_FLAGS_N, a) && i + 1 < t->n &&
           !hs_has_flag(t->v[0], t->v[i + 1]);
}

static int hs_carries_secret(const HsToks *t)
{
    for (int i = 1; i < t->n; i++) if (hs_secret_at(t, i)) return 1;
    return 0;
}

/* The echo of the argv that runs, with any typed secret as `--FLAG-file -`. */
static void hs_echo(const HsToks *t)
{
    char line[HS_LINE_MAX] = HS_PROG, q[1024];
    size_t k = strlen(line);
    for (int i = 0; i < t->n && k < sizeof line; i++) {
        const char *tok = t->v[i];
        if (i > 0 && hs_secret_at(t, i)) {
            const char *eq = strchr(tok, '=');
            int fl = eq ? (int)(eq - tok) : (int)strlen(tok);
            k += (size_t)snprintf(line + k, sizeof line - k, " %.*s-file -", fl, tok);
            if (!eq) i++;
            continue;
        }
        hs_quote(tok, q, sizeof q);
        k += (size_t)snprintf(line + k, sizeof line - k, " %s", q);
    }
    hs_say(HSR_HINT, HS_MSG_ECHO, line);
}

/* ── Session ─────────────────────────────────────────────────────────────── */

typedef struct {
    char algo[64], key[1024], pubkey[1024];
    char *hist[HS_HISTORY_MAX];
    int nhist;
    char hist_path[1024];
    struct termios cooked;
} HsSession;

static HsSession hs;

static void hs_hist_add(const char *line)
{
    if (!*line) return;
    if (hs.nhist == HS_HISTORY_MAX) {
        free(hs.hist[0]);
        memmove(hs.hist, hs.hist + 1, sizeof(char *) * (HS_HISTORY_MAX - 1));
        hs.nhist--;
    }
    hs.hist[hs.nhist] = strdup(line);
    if (hs.hist[hs.nhist]) hs.nhist++;
}

/* TODO #481, the same rule in all four shells: no history FILE with HOME unset
 * (unless HERRADURA_HISTORY names one); a history file that is a symbolic link
 * is neither read, narrowed nor saved, and that is said once at start; an
 * existing file wider than 0600 is narrowed BEFORE anything is written to it,
 * on the file that was opened (fchmod), never on a link's target. */
static int hs_hist_link = 0;

static void hs_hist_load(void)
{
    const char *env = getenv(HS_HISTORY_ENV), *home = getenv("HOME");
    int n;
    hs.hist_path[0] = '\0';
    if (env && *env) n = snprintf(hs.hist_path, sizeof hs.hist_path, "%s", env);
    else if (home && *home) n = snprintf(hs.hist_path, sizeof hs.hist_path, "%s/%s", home, HS_HISTORY_FILE);
    else return;
    if (n < 0 || (size_t)n >= sizeof hs.hist_path) { hs.hist_path[0] = '\0'; return; }
    struct stat st;
    if (lstat(hs.hist_path, &st) == 0 && S_ISLNK(st.st_mode)) { hs_hist_link = 1; return; }
#ifdef O_NOFOLLOW
    int fd = open(hs.hist_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
#else
    int fd = open(hs.hist_path, O_RDONLY | O_NONBLOCK);
#endif
    if (fd < 0) {
        if (errno == ELOOP || errno == EMLINK) hs_hist_link = 1;   /* swapped for a link */
        return;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return; }
    if (st.st_mode & 077) fchmod(fd, 0600);
    FILE *f = fdopen(fd, "r");
    if (!f) { close(fd); return; }
    char line[HS_LINE_MAX];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (strncmp(line, "_HiStOrY_V2_", 12) == 0) continue;   /* libedit's header */
        hs_hist_add(line);
    }
    fclose(f);
}

static void hs_hist_save(void)
{
    if (!hs.hist_path[0] || hs_hist_link) return;
    FILE *f = hkx_fopen_out(hs.hist_path, "w");      /* the one output writer */
    if (!f) return;
    for (int i = 0; i < hs.nhist; i++) fprintf(f, "%s\n", hs.hist[i]);
    fclose(f);
}

/* Record a line, unless it carries a secret value (or cannot be split). */
static void hs_remember(const char *line)
{
    HsToks t;
    const char *err = NULL;
    if (hs_split(line, &t, &err) != 0) return;
    int secret = t.n && hs_carries_secret(&t);
    hs_toks_free(&t);
    if (!secret) hs_hist_add(line);
}

/* ── Line editor: raw mode, Tab completion, history ─────────────────────── */

typedef struct { char *v[512]; int n; } HsCands;

static void hs_cand_add(HsCands *c, const char *s)
{
    for (int i = 0; i < c->n; i++) if (strcmp(c->v[i], s) == 0) return;
    if (c->n < 512) { c->v[c->n] = strdup(s); if (c->v[c->n]) c->n++; }
}

static void hs_cand_pool(HsCands *c, const char *const *pool, int n, const char *text)
{
    size_t tl = strlen(text);
    for (int i = 0; i < n; i++) if (!strncmp(pool[i], text, tl)) hs_cand_add(c, pool[i]);
}

static void hs_cands_free(HsCands *c)
{
    for (int i = 0; i < c->n; i++) free(c->v[i]);
    c->n = 0;
}

static int hs_cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* TODO #479: a file name as the shell prints it.  Each byte of a control
 * character (C0, DEL, C1) or of an undecodable byte becomes `\xNN`, so a name
 * another user chose cannot drive the terminal.  The same rule in all four
 * shells; truncated, never overrun, at cap. */
static void hs_shown(const char *in, char *out, size_t cap)
{
    const unsigned char *s = (const unsigned char *)in;
    size_t k = 0;
    if (!cap) return;
    while (*s) {
        unsigned c = s[0], cp = c;
        size_t len = 1;
        int bad = 0;
        if (c >= 0x80) {
            if (c >= 0xC2 && c <= 0xDF) { len = 2; cp = c & 0x1F; }
            else if (c >= 0xE0 && c <= 0xEF) { len = 3; cp = c & 0x0F; }
            else if (c >= 0xF0 && c <= 0xF4) { len = 4; cp = c & 0x07; }
            else bad = 1;
            for (size_t j = 1; !bad && j < len; j++) {
                if ((s[j] & 0xC0) != 0x80) bad = 1;
                else cp = (cp << 6) | (s[j] & 0x3F);
            }
            if (!bad && ((len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF))
                         || (cp >= 0xD800 && cp <= 0xDFFF)))
                bad = 1;
            if (bad) len = 1;
        }
        int esc = bad || cp < 0x20 || (cp >= 0x7F && cp <= 0x9F);
        if (k + (esc ? 4 * len : len) >= cap) break;
        for (size_t j = 0; j < len; j++) {
            if (esc) {  /* written directly: the bound above covers all 4 bytes */
                static const char hex[] = "0123456789abcdef";
                out[k++] = '\\';
                out[k++] = 'x';
                out[k++] = hex[s[j] >> 4];
                out[k++] = hex[s[j] & 0xF];
            } else out[k++] = (char)s[j];
        }
        s += len;
    }
    out[k] = '\0';
}

static int hs_needs_escape(const char *name)
{
    char buf[2048];
    hs_shown(name, buf, sizeof buf);
    return strcmp(buf, name) != 0;
}

static void hs_files(HsCands *c, const char *text, int only_dirs)
{
    char dir[1024] = ".", base[512];
    const char *slash = strrchr(text, '/');
    if (slash) {
        snprintf(dir, sizeof dir, "%.*s", (int)(slash - text) ? (int)(slash - text) : 1, text);
        snprintf(base, sizeof base, "%s", slash + 1);
    } else {
        snprintf(base, sizeof base, "%s", text);
    }
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.' && base[0] != '.') continue;
        if (strncmp(e->d_name, base, strlen(base)) != 0) continue;
        if (hs_needs_escape(e->d_name)) continue;      /* TODO #479: never typed in */
        char full[2048], disp[2048];
        snprintf(full, sizeof full, "%s/%s", dir, e->d_name);
        struct stat st;
        int is_dir = stat(full, &st) == 0 && S_ISDIR(st.st_mode);
        if (only_dirs && !is_dir) continue;
        snprintf(disp, sizeof disp, "%.*s%s%s", slash ? (int)(slash - text + 1) : 0, text,
                 e->d_name, is_dir ? "/" : "");
        hs_cand_add(c, disp);
    }
    closedir(d);
}

static void hs_cand_cmds(HsCands *c, const char *text)
{
    size_t tl = strlen(text);
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
        if (!strncmp(HKX_SHELL_CMDS[i].cmd, text, tl)) hs_cand_add(c, HKX_SHELL_CMDS[i].cmd);
}

static void hs_cand_algos(HsCands *c, const char *text)
{
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
        hs_cand_pool(c, HKX_SHELL_CMDS[i].algos, HKX_SHELL_CMDS[i].nalgos, text);
}

static void hs_candidates(const char *before, const char *text, HsCands *c)
{
    HsToks w;
    const char *err = NULL;
    if (hs_split(before, &w, &err) != 0) w.n = 0;
    size_t tl = strlen(text);
    if (w.n == 0) {
        hs_cand_cmds(c, text);
        for (int i = 0; i < HS_SLASH_N; i++)
            if (!strncmp(HS_SLASH[i][0], text, tl)) hs_cand_add(c, HS_SLASH[i][0]);
        if (!strncmp("/quit", text, tl)) hs_cand_add(c, "/quit");
    } else if (w.v[0][0] == '/') {
        const char *head = w.v[0];
        if (!strcmp(head, "/algo")) hs_cand_algos(c, text);
        else if (!strcmp(head, "/use")) {
            if (w.n == 1) {
                static const char *const which[] = {"key", "pubkey"};
                hs_cand_pool(c, which, 2, text);
            } else {
                hs_files(c, text, 0);
            }
        } else if (!strcmp(head, "/help")) hs_cand_cmds(c, text);
        else if (!strcmp(head, "/explain")) { hs_cand_cmds(c, text); hs_cand_algos(c, text); }
        else if (!strcmp(head, "/cd")) hs_files(c, text, 1);
    } else {
        const HkxShellCmd *sc = hs_cmd(w.v[0]);
        const char *prev = w.v[w.n - 1];
        if (sc) {
            if (!strcmp(prev, "--algo")) hs_cand_pool(c, sc->algos, sc->nalgos, text);
            else if (text[0] == '-') hs_cand_pool(c, sc->flags, sc->nflags, text);
            else if (!strncmp(prev, "--", 2) && hs_in(sc->valued, sc->nvalued, prev)) hs_files(c, text, 0);
            else {
                hs_cand_pool(c, sc->flags, sc->nflags, text);
                if (!c->n) hs_files(c, text, 0);
            }
        }
    }
    hs_toks_free(&w);
    qsort(c->v, (size_t)c->n, sizeof c->v[0], hs_cmp_str);
}

static void hs_redraw(const char *prompt, const char *buf)
{
    printf("\r%s%s\033[K", prompt, buf);
    fflush(stdout);
}

static void hs_complete(const char *prompt, char *buf, size_t cap, int *listed)
{
    size_t len = strlen(buf);
    size_t ws = len;
    while (ws > 0 && buf[ws - 1] != ' ' && buf[ws - 1] != '\t' && buf[ws - 1] != '=') ws--;
    char before[HS_LINE_MAX], text[HS_LINE_MAX];
    snprintf(before, sizeof before, "%.*s", (int)ws, buf);
    snprintf(text, sizeof text, "%s", buf + ws);
    HsCands c = {{0}, 0};
    hs_candidates(before, text, &c);
    if (c.n == 1) {
        const char *s = c.v[0];
        size_t sl = strlen(s);
        int dir = sl && s[sl - 1] == '/';
        snprintf(buf + ws, cap - ws, "%s%s", s, dir ? "" : " ");
    } else if (c.n > 1) {
        size_t common = strlen(c.v[0]);
        for (int i = 1; i < c.n; i++) {
            size_t k = 0;
            while (k < common && c.v[i][k] == c.v[0][k]) k++;
            common = k;
        }
        if (common > strlen(text)) {
            snprintf(buf + ws, cap - ws, "%.*s", (int)common, c.v[0]);
        } else if (!*listed) {
            fputs("\r\n", stdout);
            for (int i = 0; i < c.n; i++) printf("%s%s", i ? "  " : "", c.v[i]);
            fputs("\r\n", stdout);
            *listed = 1;
        }
    } else {
        fputc('\a', stdout);
    }
    hs_cands_free(&c);
    hs_wipe(before, sizeof before);
    hs_wipe(text, sizeof text);
    hs_redraw(prompt, buf);
}

/* One line.  Returns 1, 0 at EOF (Ctrl-D on an empty line), -1 on Ctrl-C.
 * use_hist: Up/Down walk the history. */
static int hs_readline(const char *prompt, char *buf, size_t cap, int use_hist)
{
    struct termios raw = hs.cooked;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO | ISIG | IEXTEN);
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    hkx_tty_trap(&hs.cooked, 0);        /* TODO #480: a kill restores it too */
    tcsetattr(0, TCSADRAIN, &raw);
    buf[0] = '\0';
    size_t len = 0;
    int hi = hs.nhist, listed = 0, rc = 1;
    char saved[HS_LINE_MAX] = "";
    fputs(prompt, stdout);
    fflush(stdout);
    for (;;) {
        unsigned char ch;
        ssize_t r = read(0, &ch, 1);
        if (r <= 0) { fputs("\r\n", stdout); rc = 0; break; }
        if (ch != '\t') listed = 0;
        if (ch == '\r' || ch == '\n') { fputs("\r\n", stdout); break; }
        if (ch == 3) { fputs("^C\r\n", stdout); rc = -1; break; }
        if (ch == 4) { if (len == 0) { fputs("\r\n", stdout); rc = 0; break; } continue; }
        if (ch == 127 || ch == 8) {
            while (len > 0) {
                unsigned char b = (unsigned char)buf[--len];
                if ((b & 0xC0) != 0x80) break;
            }
            buf[len] = '\0';
            hs_redraw(prompt, buf);
            continue;
        }
        if (ch == 21) { len = 0; buf[0] = '\0'; hs_redraw(prompt, buf); continue; }
        if (ch == 23) {
            while (len > 0 && buf[len - 1] == ' ') len--;
            while (len > 0 && buf[len - 1] != ' ') len--;
            buf[len] = '\0';
            hs_redraw(prompt, buf);
            continue;
        }
        if (ch == '\t') { hs_complete(prompt, buf, cap, &listed); len = strlen(buf); continue; }
        if (ch == 27) {
            unsigned char seq[2];
            if (read(0, &seq[0], 1) != 1) continue;
            if (seq[0] != '[' && seq[0] != 'O') continue;
            if (read(0, &seq[1], 1) != 1) continue;
            while (seq[1] >= '0' && seq[1] <= '9') {      /* e.g. ESC [ 2 0 0 ~ */
                if (read(0, &seq[1], 1) != 1) break;
            }
            if (!use_hist || (seq[1] != 'A' && seq[1] != 'B')) continue;
            if (seq[1] == 'A' && hi > 0) {
                if (hi == hs.nhist) snprintf(saved, sizeof saved, "%s", buf);
                hi--;
                snprintf(buf, cap, "%s", hs.hist[hi]);
            } else if (seq[1] == 'B' && hi < hs.nhist) {
                hi++;
                snprintf(buf, cap, "%s", hi == hs.nhist ? saved : hs.hist[hi]);
            }
            len = strlen(buf);
            hs_redraw(prompt, buf);
            continue;
        }
        if (ch < 32) continue;
        if (len + 1 < cap) {
            buf[len++] = (char)ch;
            buf[len] = '\0';
            fputc(ch, stdout);
            fflush(stdout);
        }
    }
    hs_wipe(saved, sizeof saved);
    tcsetattr(0, TCSADRAIN, &hs.cooked);
    hkx_tty_untrap();
    fflush(stdout);
    if (rc != 1) buf[0] = '\0';
    return rc;
}

/* A guided answer: never kept in history. */
static int hs_ask(const char *prompt, char *buf, size_t cap)
{
    if (hs_readline(prompt, buf, cap, 0) != 1) return 0;
    size_t n = strlen(buf);
    while (n && buf[n - 1] == ' ') buf[--n] = '\0';
    char *p = buf;
    while (*p == ' ') p++;
    if (p != buf) memmove(buf, p, strlen(p) + 1);
    return 1;
}

/* The question on its own line, then a short prompt (TODO #467). */
static int hs_confirm(const char *text)
{
    char ans[16];
    hs_say(HSR_WARN, "%s", text);
    if (!hs_ask(HS_MSG_CONFIRM_PROMPT, ans, sizeof ans)) return 0;
    return !strcasecmp(ans, "y") || !strcasecmp(ans, "yes");
}

/* ── Banner, status, prompt ──────────────────────────────────────────────── */

static void hs_status(void)
{
    char cwd[1024];
    if (!getcwd(cwd, sizeof cwd)) snprintf(cwd, sizeof cwd, "?");
    const char *home = getenv("HOME");
    char shown[1100];
    size_t hl = home ? strlen(home) : 0;
    if (hl && strncmp(cwd, home, hl) == 0 && (cwd[hl] == '\0' || cwd[hl] == '/'))
        snprintf(shown, sizeof shown, "~%s", cwd + hl);
    else
        snprintf(shown, sizeof shown, "%s", cwd);
    hs_say(HSR_HINT, HS_MSG_STATUS, shown,
           *hs.algo ? hs.algo : "-", *hs.key ? hs.key : "-", *hs.pubkey ? hs.pubkey : "-");
}

static void hs_prompt(char *out, size_t cap)
{
    char ctx[96] = "", p[160];
    if (*hs.algo) snprintf(ctx, sizeof ctx, HS_MSG_PROMPT_CTX, hs.algo);
    snprintf(p, sizeof p, HS_MSG_PROMPT, ctx);
    hs_spaint(out, cap, HSR_PROMPT, p);
}

/* ── Slash commands ──────────────────────────────────────────────────────── */

static void hs_join(char *out, size_t cap, const char *const *v, int n)
{
    out[0] = '\0';
    for (int k = 0; k < n; k++) {
        if (k) strncat(out, " ", cap - strlen(out) - 1);
        strncat(out, v[k], cap - strlen(out) - 1);
    }
}

static void hs_help(const HsToks *t)
{
    char line[2048];
    if (t->n > 1) {
        const HkxShellCmd *c = hs_cmd(t->v[1]);
        if (!c) { hs_err(HS_MSG_HELP_UNKNOWN, t->v[1]); return; }
        hs_say(HSR_HEADING, HS_MSG_HELP_TITLE, c->cmd, c->help);
        hs_join(line, sizeof line, c->flags, c->nflags);
        hs_say(-1, HS_MSG_HELP_FLAGS, line);
        if (c->nreq) {
            const char *req[32];
            int n = c->nreq < 32 ? c->nreq : 32;
            for (int k = 0; k < n; k++) req[k] = c->req[k].flag;
            hs_join(line, sizeof line, req, n);
            hs_say(-1, HS_MSG_HELP_REQUIRED, line);
        }
        if (c->nalgos) {
            hs_join(line, sizeof line, c->algos, c->nalgos);
            hs_say(-1, HS_MSG_HELP_ALGOS, line);
        }
        return;
    }
    hs_say(HSR_HINT, HS_MSG_HELP_INTRO);
    hs_say(HSR_HEADING, HS_MSG_HELP_SUBCOMMANDS);
    int w = 0;
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++) {
        int l = (int)strlen(HKX_SHELL_CMDS[i].cmd);
        if (l > w) w = l;
    }
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
        hs_say(-1, "  %-*s  %s", w, HKX_SHELL_CMDS[i].cmd, HKX_SHELL_CMDS[i].help);
    hs_say(HSR_HEADING, HS_MSG_HELP_SHELL);
    for (int i = 0; i < HS_SLASH_N; i++)
        hs_say(-1, "  %-9s %s", HS_SLASH[i][0], HS_SLASH[i][1]);
}

static int hs_word_in(const char *list, const char *w)
{
    size_t wl = strlen(w);
    if (!wl) return 0;
    for (const char *p = list; (p = strstr(p, w)) != NULL; p += wl)
        if ((p == list || p[-1] == ' ') && (p[wl] == '\0' || p[wl] == ' ')) return 1;
    return 0;
}

/* textwrap.wrap's rule: break at the last space that fits, a word longer
 * than the width split hard. */
static void hs_wrap(const char *text, int width)
{
    const char *p = text;
    while (*p == ' ') p++;
    while (*p) {
        int n = (int)strlen(p);
        if (n <= width) { hs_say(-1, "  %s", p); return; }
        int cut = width;
        while (cut > 0 && p[cut] != ' ') cut--;
        if (cut == 0) cut = width;
        int end = cut;
        while (end > 0 && p[end - 1] == ' ') end--;
        hs_say(-1, "  %.*s", end, p);
        p += cut;
        while (*p == ' ') p++;
    }
}

static void hs_explain(const HsToks *t)
{
    if (t->n < 2) { hs_err(HS_MSG_EXPLAIN_USAGE); return; }
    const char *what = t->v[1];
    int hits = 0, width = hs_cols();
    if (width > 100) width = 100;
    width -= 4;
    for (int i = 0; i < HKX_PROTOCOLS_N; i++) {
        const HkxProtocol *p = &HKX_PROTOCOLS[i];
        if (strcmp(p->id, what) && strcmp(p->algo_tag, what) && !hs_word_in(p->subcommands, what))
            continue;
        hits++;
        hs_say(HSR_HEADING, "%s", p->name);
        char st[128], line[512];
        hs_spaint(st, sizeof st, strcmp(p->status, "production") ? HSR_WARN : HSR_OK, p->status);
        int k = snprintf(line, sizeof line, HS_MSG_EXPLAIN_STATUS, st, p->quantum_resistant);
        if (*p->classical_bits && k >= 0 && (size_t)k < sizeof line)
            snprintf(line + k, sizeof line - (size_t)k, HS_MSG_EXPLAIN_CLASSICAL, p->classical_bits);
        hs_say(-1, "%s", line);
        hs_wrap(p->notes, width);
    }
    if (!hits) hs_err(HS_MSG_EXPLAIN_NONE, what);
}

/* A visible regular file ending in one of the artifact suffixes. */
static int hs_is_artifact(const char *n)
{
    size_t l = strlen(n);
    if (n[0] == '.') return 0;
    struct stat st;
    if (stat(n, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
    for (int i = 0; i < HS_ARTIFACT_SUFFIXES_N; i++) {
        size_t sl = strlen(HS_ARTIFACT_SUFFIXES[i]);
        if (l >= sl && strcmp(n + l - sl, HS_ARTIFACT_SUFFIXES[i]) == 0) return 1;
    }
    return 0;
}

/* The artifact names here, sorted; returns how many (each to be freed). */
static int hs_artifacts(char **names, int cap)
{
    DIR *d = opendir(".");
    if (!d) return 0;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL && n < cap)
        if (hs_is_artifact(e->d_name) && (names[n] = strdup(e->d_name)) != NULL) n++;
    closedir(d);
    qsort(names, (size_t)n, sizeof names[0], hs_cmp_str);
    return n;
}

static int hs_same(const char *a, const char *b)
{
    char ra[4096], rb[4096];
    if (!*a) return 0;
    if (!realpath(a, ra) || !realpath(b, rb)) return 0;
    return strcmp(ra, rb) == 0;
}

static void hs_keys(void)
{
    char *names[512];
    int n = hs_artifacts(names, 512), w = 0;
    if (!n) { hs_say(HSR_HINT, HS_MSG_KEYS_NONE); return; }
    char shown[2048];
    for (int i = 0; i < n; i++) {
        hs_shown(names[i], shown, sizeof shown);
        int l = (int)strlen(shown);
        if (l > w) w = l;
    }
    for (int i = 0; i < n; i++) {
        char label[128], mark[64] = "";
        hs_shown(names[i], shown, sizeof shown);
        pem_file_label(names[i], label, sizeof label);
        if (hs_same(hs.key, names[i])) hs_spaint(mark, sizeof mark, HSR_PROMPT, HS_MSG_KEYS_MARK_KEY);
        else if (hs_same(hs.pubkey, names[i]))
            hs_spaint(mark, sizeof mark, HSR_PROMPT, HS_MSG_KEYS_MARK_PUBKEY);
        hs_say(-1, "  %-*s  %s%s", w, shown, *label ? label : HS_MSG_KEYS_NOT_PEM, mark);
        free(names[i]);
    }
}

/* Returns 0 to end the session. */
static int hs_slash(const HsToks *t)
{
    const char *c = t->v[0];
    if (!strcmp(c, "/exit") || !strcmp(c, "/quit")) return 0;
    if (!strcmp(c, "/help")) hs_help(t);
    else if (!strcmp(c, "/algo")) {
        if (t->n < 2) hs_say(-1, HS_MSG_ALGO_SHOW, *hs.algo ? hs.algo : "-");
        else if (!strcmp(t->v[1], "-")) hs.algo[0] = '\0';
        else if (hs_any_algo(t->v[1])) snprintf(hs.algo, sizeof hs.algo, "%s", t->v[1]);
        else hs_err(HS_MSG_ALGO_UNKNOWN, t->v[1]);
    } else if (!strcmp(c, "/use")) {
        struct stat st;
        if (t->n != 3 || (strcmp(t->v[1], "key") && strcmp(t->v[1], "pubkey")))
            hs_err(HS_MSG_USE_USAGE);
        else if (strcmp(t->v[2], "-") && (stat(t->v[2], &st) != 0 || !S_ISREG(st.st_mode)))
            hs_err(HS_MSG_USE_MISSING, t->v[2]);
        else {
            char *dst = strcmp(t->v[1], "key") ? hs.pubkey : hs.key;
            snprintf(dst, sizeof hs.key, "%s", strcmp(t->v[2], "-") ? t->v[2] : "");
            hs_status();
        }
    } else if (!strcmp(c, "/keys")) hs_keys();
    else if (!strcmp(c, "/explain")) hs_explain(t);
    else if (!strcmp(c, "/cd")) {
        const char *home = getenv("HOME");
        const char *dir = t->n > 1 ? t->v[1] : (home ? home : ".");
        if (chdir(dir) != 0) hs_err(HS_MSG_CD_ERROR, dir);
        else hs_status();
    } else if (!strcmp(c, "/history")) {
        for (int i = hs.nhist > 20 ? hs.nhist - 20 : 0; i < hs.nhist; i++)
            hs_say(-1, "  %s", hs.hist[i]);
    } else if (!strcmp(c, "/clear")) {
        fputs("\033[2J\033[H", stdout);
        hs_status();
    } else {
        hs_err(HS_MSG_SLASH_UNKNOWN, c);
    }
    return 1;
}

/* ── Preparing and running a subcommand ──────────────────────────────────── */

static int hs_cancelled(void) { hs_say(HSR_HINT, HS_MSG_CANCELLED); return 0; }

/* Ask for one missing required flag.  Returns 0 to cancel. */
static int hs_guide(const char *cmd, const HkxShellReq *rq, const char *algo, char *ans, size_t cap)
{
    const HkxShellCmd *sc = hs_cmd(cmd);
    char hint[512] = "", head[1536], prompt[160];
    if (*rq->hint) snprintf(hint, sizeof hint, HS_MSG_GUIDE_HINT, rq->hint);
    if (!strcmp(rq->flag, "--algo") && sc && sc->nalgos) {
        snprintf(head, sizeof head, "--algo%s", hint);
        hs_say(HSR_HEADING, HS_MSG_GUIDE_HEADING, head);
        int w = 0;
        for (int k = 0; k < sc->nalgos; k++) {
            int l = (int)strlen(sc->algos[k]);
            if (l > w) w = l;
        }
        w += 6;
        int per = (hs_cols() - 2) / w;
        if (per < 1) per = 1;
        for (int k = 0; k < sc->nalgos; k += per) {
            char row[2048] = "  ";
            for (int j = k; j < k + per && j < sc->nalgos; j++) {
                char num[16], name[128], cell[192];
                snprintf(num, sizeof num, "%d", j + 1);
                snprintf(name, sizeof name, "%-*s", w - 5, sc->algos[j]);
                snprintf(cell, sizeof cell, HS_MSG_GUIDE_CHOICE, num, name);
                strncat(row, cell, sizeof row - strlen(row) - 1);
            }
            size_t rl = strlen(row);
            while (rl && row[rl - 1] == ' ') row[--rl] = '\0';
            hs_say(-1, "%s", row);
        }
        if (!hs_ask(HS_MSG_GUIDE_ALGO_PROMPT, ans, cap) || !*ans) return 0;
        char *end;
        long n = strtol(ans, &end, 10);
        if (*end == '\0' && ans[0] >= '0' && ans[0] <= '9' && n >= 1 && n <= sc->nalgos) {
            snprintf(ans, cap, "%s", sc->algos[n - 1]);
            return 1;
        }
        if (!hs_algo_ok(sc, ans)) { hs_err(HS_MSG_GUIDE_BAD_CHOICE, ans); return 0; }
        return 1;
    }
    char fits[1024] = "", *names[512];
    int n = hs_artifacts(names, 512), nf = 0;
    for (int i = 0; i < n; i++) {
        if (nf < HS_FITS_MAX && hs_accepts_key(cmd, algo, rq->flag, names[i])) {
            char shown[2048];
            hs_shown(names[i], shown, sizeof shown);
            if (nf) strncat(fits, ", ", sizeof fits - strlen(fits) - 1);
            strncat(fits, shown, sizeof fits - strlen(fits) - 1);
            nf++;
        }
        free(names[i]);
    }
    int k = snprintf(head, sizeof head, "%s%s", rq->flag, hint);
    if (nf && k >= 0 && (size_t)k < sizeof head)
        snprintf(head + k, sizeof head - (size_t)k, HS_MSG_GUIDE_FITS, fits);
    hs_say(HSR_HEADING, HS_MSG_GUIDE_HEADING, head);
    snprintf(prompt, sizeof prompt, HS_MSG_GUIDE_PROMPT, rq->flag);
    return hs_ask(prompt, ans, cap) && *ans;
}

/* The argv to run: context filled, missing required flags asked for, one-time
 * state and overwrites confirmed.  Returns 0 to cancel. */
static int hs_prepare(HsToks *t)
{
    const char *cmd = t->v[0];
    const HkxShellCmd *sc = hs_cmd(cmd);
    if (!sc) return 1;
    if (!hs_present(t, "--algo") && *hs.algo && hs_algo_ok(sc, hs.algo)) {
        hs_toks_push(t, "--algo");
        hs_toks_push(t, hs.algo);
    }
    const char *algo = hs_value(t, "--algo");
    const char *ctx[2] = {hs.key, hs.pubkey};
    const char *const *slots[2] = {HS_PRIVATE_SLOTS, HS_PUBLIC_SLOTS};
    const int nslots[2] = {HS_PRIVATE_SLOTS_N, HS_PUBLIC_SLOTS_N};
    for (int c = 0; c < 2; c++) {
        if (!*ctx[c]) continue;
        for (int s = 0; s < nslots[c]; s++) {
            const char *slot = slots[c][s];
            if (hs_present(t, slot) || !hs_has_flag(cmd, slot)) continue;
            if (hs_accepts_key(cmd, algo, slot, ctx[c])) {
                hs_toks_push(t, slot);
                hs_toks_push(t, ctx[c]);
                break;
            }
        }
    }
    for (int i = 1; i < t->n; i++)
        if (!strcmp(t->v[i], "--help") || !strcmp(t->v[i], "-h")) return 1;
    /* A flag the subcommand does not have goes straight to the CLI, whose
     * refusal names it. */
    for (int i = 1; i < t->n; i++) {
        const char *a = t->v[i];
        if (strncmp(a, "--", 2) != 0) continue;
        char name[128];
        snprintf(name, sizeof name, "%.*s", (int)strcspn(a, "="), a);
        if (!hs_in(sc->flags, sc->nflags, name) && !hs_takes_value(cmd, t->v[i - 1])) return 1;
    }
    /* Guided mode, in the table's order: --algo first (it decides which keys fit). */
    for (int k = 0; k < sc->nreq; k++) {
        const HkxShellReq *rq = &sc->req[k];
        if (hs_present(t, rq->flag)) continue;
        char ans[1024];
        if (!hs_guide(cmd, rq, hs_value(t, "--algo"), ans, sizeof ans)) return hs_cancelled();
        hs_toks_push(t, rq->flag);
        hs_toks_push(t, ans);
        hs_wipe(ans, sizeof ans);
    }
    /* A private key is not printed to the terminal unless `--out -` is asked for. */
    int secret_out = !strcmp(cmd, "genpkey") ||
                     (!strcmp(cmd, "pkey") && !hs_present(t, "--pubout") && !hs_present(t, "--text"));
    if (secret_out && hs_has_flag(cmd, "--out") && !hs_present(t, "--out")) {
        char ans[1024];
        hs_say(HSR_HEADING, HS_MSG_OUT_HEADING);
        if (!hs_ask(HS_MSG_OUT_PROMPT, ans, sizeof ans) || !*ans) return hs_cancelled();
        hs_toks_push(t, "--out");
        hs_toks_push(t, ans);
    }
    char q[2048];
    if (!strcmp(cmd, "threshold-respond")) {
        const char *nonce = hs_value(t, "--nonce");
        if (nonce) {
            snprintf(q, sizeof q, HS_MSG_CONFIRM_NONCE, nonce);
            if (!hs_confirm(q)) return hs_cancelled();
        }
    }
    const char *alg = hs_value(t, "--algo");
    if (!strcmp(cmd, "sign") && alg && hs_in(HS_ONE_TIME_ALGOS, HS_ONE_TIME_ALGOS_N, alg)) {
        const char *key = hs_value(t, "--key");
        snprintf(q, sizeof q, HS_MSG_CONFIRM_ONE_TIME, key ? key : "?", key ? key : "?");
        if (!hs_confirm(q)) return hs_cancelled();
    }
    for (int k = 0; k < sc->nvalued; k++) {
        const char *flag = sc->valued[k];
        size_t fl = strlen(flag);
        if (fl < 3 || strcmp(flag + fl - 3, "out") != 0) continue;
        const char *path = hs_value(t, flag);
        struct stat st;
        if (path && strcmp(path, "-") && stat(path, &st) == 0) {
            snprintf(q, sizeof q, HS_MSG_CONFIRM_OVERWRITE, flag, path);
            if (!hs_confirm(q)) return hs_cancelled();
        }
    }
    return 1;
}

static double hs_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

/* A complete short ASCII line keeps its text and takes a colour when it is a
 * verdict: the one rule every shell applies to an action's output. */
static int hs_verdict_role(const char *line, size_t n)
{
    if (n == 0 || n > 120) return -1;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)line[i] < 32 || (unsigned char)line[i] > 126) return -1;
    if (n >= 3 && memcmp(line + n - 3, " OK", 3) == 0 && line[0] >= 'A' && line[0] <= 'Z') {
        int ok = 1;
        for (size_t i = 0; i + 3 < n; i++)
            if (!(isalnum((unsigned char)line[i]) || line[i] == ' ' || line[i] == '-' || line[i] == '_'))
                ok = 0;
        if (ok) return HSR_OK;
    }
    for (size_t i = 0; i + 6 <= n; i++) if (memcmp(line + i, "FAILED", 6) == 0) return HSR_ERROR;
    if (n >= 7 && memcmp(line, "WARNING", 7) == 0) return HSR_WARN;
    return -1;
}

/* The action's output, a line at a time: a partial line is held until its
 * newline, the end, or a pause (a prompt waiting for input), as the other
 * shells do. */
typedef struct { char part[8192]; size_t n; } HsRelay;

static void hs_relay_line(const char *s, size_t n, int nl)
{
    int role = hs_tier ? hs_verdict_role(s, n) : -1;
    char sgr[32] = "";
    if (role >= 0) { hs_sgr(role, sgr, sizeof sgr); fputs(sgr, stdout); }
    fwrite(s, 1, n, stdout);
    if (role >= 0) fputs("\033[0m", stdout);
    if (nl) fputc('\n', stdout);
}

static void hs_relay(HsRelay *r, const char *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (buf[i] == '\n') {
            hs_relay_line(r->part, r->n, 1);
            r->n = 0;
        } else if (r->n == sizeof r->part) {
            fwrite(r->part, 1, r->n, stdout);       /* an overlong line goes through as is */
            r->n = 0;
            r->part[r->n++] = buf[i];
        } else {
            r->part[r->n++] = buf[i];
        }
    }
    fflush(stdout);
}

/* Run one action: a forked child runs the one-shot path on this argv, its
 * output relayed through a pipe so the spinner can stand aside and verdicts
 * take their colour.  stdin stays the terminal, for the CLI's own prompts. */
static int hs_run(HsToks *t, int changed)
{
    if (changed) hs_echo(t);
    char *argv[HS_TOK_MAX + 1];
    argv[0] = HS_PROG;
    for (int i = 0; i < t->n; i++) argv[i + 1] = t->v[i];
    argv[t->n + 1] = NULL;
    int p[2];
    if (pipe(p) != 0) { hs_err(HS_MSG_EXIT_STATUS, strerror(errno)); return 1; }
    fflush(stdout);
    fflush(stderr);
    double t0 = hs_now();
    pid_t pid = fork();
    if (pid < 0) {
        hs_err(HS_MSG_EXIT_STATUS, strerror(errno));
        close(p[0]);
        close(p[1]);
        return 1;
    }
    if (pid == 0) {
        signal(SIGINT, SIG_DFL);
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        setvbuf(stdout, NULL, _IOLBF, 0);
        int rc = hkx_oneshot(t->n + 1, argv);
        fflush(stdout);
        _exit(rc);
    }
    close(p[1]);
    void (*old_int)(int) = signal(SIGINT, SIG_IGN);
    /* TODO #480: the child may hold an echo-off prompt; a signal that ends
     * the shell ends the child first, then restores the terminal. */
    hkx_tty_trap(&hs.cooked, 0);
    hkx_tty_child = pid;
    int stopped = 0, drawn = 0, frame = 0;
    char buf[8192];
    static HsRelay relay;
    relay.n = 0;
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(p[0], &rf);
        struct timeval tv = {0, 100000};
        int r = select(p[0] + 1, &rf, NULL, NULL, &tv);
        if (r < 0 && errno == EINTR) continue;
        if (r > 0) {
            ssize_t n = read(p[0], buf, sizeof buf);
            if (n <= 0) break;
            if (!stopped) {
                if (drawn) { fputs("\r\033[K", stderr); fflush(stderr); }
                stopped = 1;
            }
            hs_relay(&relay, buf, (size_t)n);
        } else if (relay.n) {
            /* Nothing more for a while: a partial line is a prompt waiting on
             * the terminal (prompt_secret), so it goes out as it is. */
            hs_relay_line(relay.part, relay.n, 0);
            relay.n = 0;
            fflush(stdout);
        } else if (!stopped && isatty(2) && (hs_now() - t0) * 1000 > HS_SPINNER_DELAY_MS) {
            char lbl[256], el[32];
            snprintf(el, sizeof el, "%4.1fs", hs_now() - t0);
            snprintf(lbl, sizeof lbl, " %s ", t->v[0]);
            fputs("\r", stderr);
            hs_fpaint(stderr, HSR_PROMPT, HS_FRAMES[frame++ % HS_FRAMES_N]);
            fputs(lbl, stderr);
            hs_fpaint(stderr, HSR_HINT, el);
            fputs("\033[K", stderr);
            fflush(stderr);
            drawn = 1;
        }
    }
    close(p[0]);
    if (relay.n) { hs_relay_line(relay.part, relay.n, 0); relay.n = 0; fflush(stdout); }
    hs_wipe(buf, sizeof buf);
    hs_wipe(relay.part, sizeof relay.part);
    if (!stopped && drawn) { fputs("\r\033[K", stderr); fflush(stderr); }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    hkx_tty_untrap();
    signal(SIGINT, old_int);
    double el = hs_now() - t0;
    char num[32];
    if (WIFSIGNALED(st)) {
        if (WTERMSIG(st) == SIGINT) { hs_err(HS_MSG_INTERRUPTED); return 130; }
        snprintf(num, sizeof num, "signal %d", WTERMSIG(st));
        hs_err(HS_MSG_EXIT_STATUS, num);
        return 1;
    }
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    snprintf(num, sizeof num, "%d", code);
    if (code) hs_err(HS_MSG_EXIT_STATUS, num);
    else if (el >= 1.0) { snprintf(num, sizeof num, "%.1f", el); hs_say(HSR_OK, HS_MSG_ELAPSED, num); }
    return code;
}

/* One line.  Returns 0 to end the session. */
static int hs_handle(const char *line)
{
    HsToks t;
    const char *err = NULL;
    if (hs_split(line, &t, &err) != 0) { hs_err(HS_MSG_PARSE_ERROR, err); return 1; }
    if (t.n && (!strcmp(t.v[0], HS_PROG) || !strcmp(t.v[0], "herradura"))) {
        hs_free_str(t.v[0]);
        memmove(t.v, t.v + 1, sizeof(char *) * (size_t)(--t.n));
    }
    int keep = 1;
    if (t.n == 0) keep = 1;
    else if (t.v[0][0] == '/') keep = hs_slash(&t);
    else if (!strcmp(t.v[0], "exit") || !strcmp(t.v[0], "quit")) keep = 0;
    else if (!strcmp(t.v[0], "shell")) hs_err(HS_MSG_ALREADY_IN_SHELL);
    else if (!hs_cmd(t.v[0])) hs_err(HS_MSG_NOT_SUBCOMMAND, t.v[0]);
    else {
        int typed = t.n;
        if (hs_prepare(&t)) hs_run(&t, t.n != typed);
    }
    hs_toks_free(&t);
    return keep;
}

static int hs_in_shell;

static int hkx_shell_run(void)
{
    if (!isatty(0) || !isatty(1)) { fputs(HS_MSG_NEEDS_TERMINAL "\n", stderr); return 1; }
    if (hs_in_shell) { fputs(HS_MSG_ALREADY_IN_SHELL "\n", stderr); return 1; }
    if (tcgetattr(0, &hs.cooked) != 0) { fputs(HS_MSG_NEEDS_TERMINAL "\n", stderr); return 1; }
    hs_in_shell = 1;
    hs_tier = hs_color_tier();
    hs_hist_load();
    hs_banner();
    hs_status();
    if (hs_hist_link) {
        char shown[2048];
        hs_shown(hs.hist_path, shown, sizeof shown);   /* TODO #479: escaped */
        hs_say(HSR_HINT, HS_MSG_HISTORY_LINK, shown);
    }
    char line[HS_LINE_MAX], prompt[256];
    for (;;) {
        hs_prompt(prompt, sizeof prompt);
        int r = hs_readline(prompt, line, sizeof line, 1);
        if (r == 0) break;
        if (r < 0) continue;
        hs_remember(line);
        int keep = hs_handle(line);
        hs_wipe(line, sizeof line);
        if (!keep) break;
    }
    hs_hist_save();
    for (int i = 0; i < hs.nhist; i++) free(hs.hist[i]);
    hs.nhist = 0;
    hs_in_shell = 0;
    return 0;
}
#endif /* _WIN32 */

/* `herradura_c shell` (TODO #468). */
static void cmd_shell(int argc, char **argv)
{
    (void)argc; (void)argv;
    exit(hkx_shell_run());
}

#endif /* HERRADURA_SHELL_H */
