/* herradura_shell.h -- the C CLI's interactive shell (TODO #468; the Python
 * CLI's is HerraduraCli/herradura_shell.py, TODO #467).
 *
 * `herradura_cli shell`, `-i`, or a bare `herradura_cli` with stdin and stdout
 * both terminals.  The shell is a layer ON TOP of the one-shot CLI: every
 * action is one hkx_oneshot(argc, argv) call -- the function a one-shot
 * invocation runs -- in a child process, so exits, refusals, files and formats
 * are the CLI's own.  The shell only decides WHICH argv to run:
 *
 *   - a plain line is a subcommand, as on the command line;
 *   - the session context (/algo, /use) fills --algo and key flags the line
 *     left out, only where the generated key-label table (HKX_KEY_SITES)
 *     accepts the key;
 *   - a required flag still missing is asked for (guided mode), from the
 *     generated shell table (HKX_SHELL_CMDS, read from the reference parser by
 *     spec/generate_spec.py), never from a list of its own;
 *   - whenever the argv differs from what was typed, the equivalent one-shot
 *     command is printed.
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
    fputs("shell: not available on this platform\n", stderr);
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
#define HS_VERSION_BANNER "Herradura Suite CLI v24.1.0"
/* The bare number, sliced off the banner so there is one string to keep current. */
#define HS_VERSION (HS_VERSION_BANNER + sizeof "Herradura Suite CLI v" - 1)
#define HS_TARGET "c"
#define HS_LINE_MAX 4096
#define HS_TOK_MAX 256
#define HS_HIST_MAX 1000

/* ── Theme: blue-favouring, three tiers (TODO #467 "Look") ───────────────── */

enum { HS_NONE = 0, HS_16, HS_256, HS_TRUE };
enum { HSR_PROMPT, HSR_HEADING, HSR_HINT, HSR_OK, HSR_WARN, HSR_ERROR };

/* role -> (truecolor RGB, 256-colour index, 16-colour SGR); the Python shell's
 * ROLES table, value for value. */
static const struct { int r, g, b, c256; const char *c16; } HS_ROLES[] = {
    {0x3B, 0x82, 0xF6, 33,  "94"},   /* prompt  */
    {0x60, 0xA5, 0xFA, 75,  "94"},   /* heading */
    {0x64, 0x74, 0x8B, 67,  "2"},    /* hint    */
    {0x22, 0xD3, 0xEE, 51,  "96"},   /* ok      */
    {0xFB, 0xBF, 0x24, 214, "33"},   /* warn    */
    {0xF8, 0x71, 0x71, 203, "31"},   /* error   */
};
static const int HS_GRAD[3][3] = {{0x1E, 0x3A, 0x8A}, {0x25, 0x63, 0xEB}, {0x38, 0xBD, 0xF8}};
static const int HS_GRAD_256[9] = {18, 19, 20, 26, 27, 33, 32, 38, 39};
static const char *const HS_GRAD_16[9] = {"34", "34", "34", "94", "94", "94", "36", "96", "96"};

/* The block-letter wordmark (chosen 2026-12-21): the horseshoe mark, then
 * HERRADURA, one gradient stop per letter. */
static const char *const HS_MARK[3] = {"▄▀▀▀▄", "█   █", "▀   ▀"};
static const char *const HS_LETTERS[2][9] = {
    {"█ █", "█▀▀", "█▀█", "█▀█", "▄▀█", "█▀▄", "█ █", "█▀█", "▄▀█"},
    {"█▀█", "██▄", "█▀▄", "█▀▄", "█▀█", "█▄▀", "█▄█", "█▀▄", "█▀█"},
};
#define HS_LOGO_WIDTH 45

static int hs_tier;

static int hs_color_tier(void)
{
    const char *nc = getenv("NO_COLOR"), *term = getenv("TERM"), *ct = getenv("COLORTERM");
    if (!isatty(1) || (nc && *nc) || (term && strcmp(term, "dumb") == 0)) return HS_NONE;
    if (ct && (strcasecmp(ct, "truecolor") == 0 || strcasecmp(ct, "24bit") == 0)) return HS_TRUE;
    if (term && strstr(term, "256")) return HS_256;
    return HS_16;
}

static void hs_sgr_rgb(char *out, size_t cap, int r, int g, int b, int c256, const char *c16)
{
    if (hs_tier == HS_TRUE) snprintf(out, cap, "\033[38;2;%d;%d;%dm", r, g, b);
    else if (hs_tier == HS_256) snprintf(out, cap, "\033[38;5;%dm", c256);
    else snprintf(out, cap, "\033[%sm", c16);
}

static void hs_sgr(int role, char *out, size_t cap)
{
    hs_sgr_rgb(out, cap, HS_ROLES[role].r, HS_ROLES[role].g, HS_ROLES[role].b,
               HS_ROLES[role].c256, HS_ROLES[role].c16);
}

/* Write text in a role's colour (plain when colour is off). */
static void hs_fpaint(FILE *f, int role, const char *text)
{
    if (!hs_tier || !*text) { fputs(text, f); return; }
    char sgr[32];
    hs_sgr(role, sgr, sizeof sgr);
    fprintf(f, "%s%s\033[0m", sgr, text);
}

static void hs_say(int role, const char *fmt, ...)
{
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (role < 0) fputs(buf, stdout); else hs_fpaint(stdout, role, buf);
    fputc('\n', stdout);
    fflush(stdout);
}

static void hs_err(const char *fmt, ...)
{
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    hs_fpaint(stderr, HSR_ERROR, buf);
    fputc('\n', stderr);
    fflush(stderr);
}

/* Gradient stop i of n, as the Python shell's Theme.stop computes it. */
static void hs_stop(int i, int n, const char *text)
{
    if (!hs_tier) { fputs(text, stdout); return; }
    char sgr[32];
    if (hs_tier == HS_TRUE) {
        double t = (double)i / (n > 1 ? n - 1 : 1), x = t * 2;
        int seg = (int)x;
        if (seg > 1) seg = 1;
        double u = x - seg;
        int c[3];
        for (int k = 0; k < 3; k++)
            c[k] = (int)(HS_GRAD[seg][k] + (HS_GRAD[seg + 1][k] - HS_GRAD[seg][k]) * u + 0.5);
        snprintf(sgr, sizeof sgr, "\033[38;2;%d;%d;%dm", c[0], c[1], c[2]);
    } else {
        int k = (int)((double)i * 8 / (n > 1 ? n - 1 : 1) + 0.5);
        if (hs_tier == HS_256) snprintf(sgr, sizeof sgr, "\033[38;5;%dm", HS_GRAD_256[k]);
        else snprintf(sgr, sizeof sgr, "\033[%sm", HS_GRAD_16[k]);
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
        printf("Herradura v%s · %s · /help for commands\n", HS_VERSION, HS_TARGET);
        return;
    }
    for (int row = 0; row < 3; row++) {
        fputs("  ", stdout);
        hs_stop(0, 10, HS_MARK[row]);
        if (row < 2) {
            fputs("   ", stdout);
            for (int i = 0; i < 9; i++) {
                if (i) fputc(' ', stdout);
                hs_stop(i + 1, 10, HS_LETTERS[row][i]);
            }
        }
        fputc('\n', stdout);
    }
    char tail[96];
    snprintf(tail, sizeof tail, "v%s · %s · /help for commands", HS_VERSION, HS_TARGET);
    fputs("          ", stdout);
    hs_fpaint(stdout, HSR_HINT, tail);
    fputc('\n', stdout);
}

/* ── Tokens: shlex-style split and join ──────────────────────────────────── */

typedef struct { char *v[HS_TOK_MAX]; int n; } HsToks;

static void hs_toks_free(HsToks *t)
{
    for (int i = 0; i < t->n; i++) free(t->v[i]);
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
    int in_tok = 0;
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
            if (!q) { *err = "No closing quotation"; hs_toks_free(t); return -1; }
            for (p++; p < q && k < sizeof cur - 1; p++) cur[k++] = *p;
        } else if (c == '"') {
            for (p++; *p && *p != '"'; p++) {
                if (*p == '\\' && (p[1] == '"' || p[1] == '\\' || p[1] == '$' || p[1] == '`')) p++;
                if (k < sizeof cur - 1) cur[k++] = *p;
            }
            if (*p != '"') { *err = "No closing quotation"; hs_toks_free(t); return -1; }
        } else if (c == '\\' && p[1]) {
            p++;
            if (k < sizeof cur - 1) cur[k++] = *p;
        } else if (k < sizeof cur - 1) {
            cur[k++] = c;
        }
    }
    return 0;
}

/* shlex.quote: safe tokens bare, anything else in single quotes. */
static void hs_quote(const char *s, char *out, size_t cap)
{
    int safe = *s != '\0';
    for (const char *p = s; *p; p++)
        if (!(isalnum((unsigned char)*p) || strchr("@%+=:,./-_", *p))) { safe = 0; break; }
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

/* ── The CLI, as its generated tables describe it ───────────────────────── */

static const HkxFlagSet *hs_flagset(const char *cmd)
{
    for (int i = 0; i < HKX_FLAG_SETS_N; i++)
        if (strcmp(HKX_FLAG_SETS[i].cmd, cmd) == 0) return &HKX_FLAG_SETS[i];
    return NULL;
}

static const HkxShellCmd *hs_cmd(const char *cmd)
{
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
        if (strcmp(HKX_SHELL_CMDS[i].cmd, cmd) == 0) return &HKX_SHELL_CMDS[i];
    return NULL;
}

static int hs_has_flag(const char *cmd, const char *flag)
{
    const HkxFlagSet *s = hs_flagset(cmd);
    return s && hkx_set_has(s->flags, s->n, flag);
}

static int hs_takes_value(const char *cmd, const char *flag)
{
    const HkxFlagSet *s = hs_flagset(cmd);
    return s && hkx_set_has(s->valued, s->nv, flag);
}

static int hs_algo_ok(const HkxShellCmd *c, const char *algo)
{
    if (!c || !algo) return 0;
    for (int i = 0; i < c->nalgos; i++) if (strcmp(c->algos[i], algo) == 0) return 1;
    return 0;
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

static int hs_is_secret_flag(const char *a)
{
    return strcmp(a, "--passphrase") == 0 || strcmp(a, "--password") == 0;
}

/* A secret given WITH a value, by this CLI's rule for a value: the next token,
 * unless it is a flag the subcommand knows (mark_secret_prompts's test). */
static int hs_secret_at(const HsToks *t, int i)
{
    const char *a = t->v[i];
    if (!strncmp(a, "--passphrase=", 13) || !strncmp(a, "--password=", 11)) return 1;
    return hs_is_secret_flag(a) && i + 1 < t->n && !hs_has_flag(t->v[0], t->v[i + 1]);
}

static int hs_carries_secret(const HsToks *t)
{
    for (int i = 1; i < t->n; i++) if (hs_secret_at(t, i)) return 1;
    return 0;
}

/* The echo of the argv that runs, with any typed secret as `--FLAG-file -`. */
static void hs_echo(const HsToks *t)
{
    char line[HS_LINE_MAX] = "  ↳ herradura_cli", q[1024];
    size_t k = strlen(line);
    for (int i = 0; i < t->n; i++) {
        const char *tok = t->v[i];
        char red[32];
        if (i > 0 && hs_secret_at(t, i)) {
            const char *eq = strchr(tok, '=');
            size_t fl = eq ? (size_t)(eq - tok) : strlen(tok);
            snprintf(red, sizeof red, "%.*s-file", (int)fl, tok);
            k += (size_t)snprintf(line + k, sizeof line - k, " %s -", red);
            if (!eq) i++;
            continue;
        }
        hs_quote(tok, q, sizeof q);
        k += (size_t)snprintf(line + k, sizeof line - k, " %s", q);
        if (k >= sizeof line) break;
    }
    hs_say(HSR_HINT, "%s", line);
}

/* ── Session ─────────────────────────────────────────────────────────────── */

typedef struct {
    char algo[64], key[1024], pubkey[1024];
    char *hist[HS_HIST_MAX];
    int nhist;
    char hist_path[1024];
    struct termios cooked;
} HsSession;

static HsSession hs;

static void hs_hist_add(const char *line)
{
    if (!*line) return;
    if (hs.nhist == HS_HIST_MAX) {
        free(hs.hist[0]);
        memmove(hs.hist, hs.hist + 1, sizeof(char *) * (HS_HIST_MAX - 1));
        hs.nhist--;
    }
    hs.hist[hs.nhist] = strdup(line);
    if (hs.hist[hs.nhist]) hs.nhist++;
}

/* The history file is created 0600, and an existing one narrowed to it. */
static void hs_hist_secure(void)
{
    struct stat st;
    if (stat(hs.hist_path, &st) == 0 && (st.st_mode & 077)) chmod(hs.hist_path, 0600);
}

static void hs_hist_load(void)
{
    const char *env = getenv("HERRADURA_HISTORY"), *home = getenv("HOME");
    if (env && *env) snprintf(hs.hist_path, sizeof hs.hist_path, "%s", env);
    else snprintf(hs.hist_path, sizeof hs.hist_path, "%s/.herradura_history", home ? home : ".");
    hs_hist_secure();
    FILE *f = fopen(hs.hist_path, "r");
    if (!f) return;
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
    FILE *f = hkx_fopen_out(hs.hist_path, "w");      /* the one output writer */
    if (!f) return;
    for (int i = 0; i < hs.nhist; i++) fprintf(f, "%s\n", hs.hist[i]);
    fclose(f);
    hs_hist_secure();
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

static void hs_cands_free(HsCands *c)
{
    for (int i = 0; i < c->n; i++) free(c->v[i]);
    c->n = 0;
}

static int hs_cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static const char *const HS_SLASH[] = {"/help", "/algo", "/use", "/keys", "/explain",
                                       "/cd", "/history", "/clear", "/exit", "/quit"};
#define HS_NSLASH ((int)(sizeof HS_SLASH / sizeof HS_SLASH[0]))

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

static void hs_candidates(const char *before, const char *text, HsCands *c)
{
    HsToks w;
    const char *err = NULL;
    if (hs_split(before, &w, &err) != 0) w.n = 0;
    size_t tl = strlen(text);
    if (w.n == 0) {
        for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
            if (!strncmp(HKX_SHELL_CMDS[i].cmd, text, tl)) hs_cand_add(c, HKX_SHELL_CMDS[i].cmd);
        for (int i = 0; i < HS_NSLASH; i++)
            if (!strncmp(HS_SLASH[i], text, tl)) hs_cand_add(c, HS_SLASH[i]);
    } else {
        const char *head = w.v[0], *prev = w.v[w.n - 1];
        if (head[0] == '/') {
            if (!strcmp(head, "/algo")) {
                for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
                    for (int k = 0; k < HKX_SHELL_CMDS[i].nalgos; k++)
                        if (!strncmp(HKX_SHELL_CMDS[i].algos[k], text, tl))
                            hs_cand_add(c, HKX_SHELL_CMDS[i].algos[k]);
            } else if (!strcmp(head, "/use")) {
                if (w.n == 1) {
                    if (!strncmp("key", text, tl)) hs_cand_add(c, "key");
                    if (!strncmp("pubkey", text, tl)) hs_cand_add(c, "pubkey");
                } else {
                    hs_files(c, text, 0);
                }
            } else if (!strcmp(head, "/help") || !strcmp(head, "/explain")) {
                for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
                    if (!strncmp(HKX_SHELL_CMDS[i].cmd, text, tl)) hs_cand_add(c, HKX_SHELL_CMDS[i].cmd);
                if (!strcmp(head, "/explain"))
                    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
                        for (int k = 0; k < HKX_SHELL_CMDS[i].nalgos; k++)
                            if (!strncmp(HKX_SHELL_CMDS[i].algos[k], text, tl))
                                hs_cand_add(c, HKX_SHELL_CMDS[i].algos[k]);
            } else if (!strcmp(head, "/cd")) {
                hs_files(c, text, 1);
            }
        } else {
            const HkxShellCmd *sc = hs_cmd(head);
            const HkxFlagSet *fs = hs_flagset(head);
            if (!strcmp(prev, "--algo") && sc) {
                for (int k = 0; k < sc->nalgos; k++)
                    if (!strncmp(sc->algos[k], text, tl)) hs_cand_add(c, sc->algos[k]);
            } else if (text[0] == '-' && fs) {
                for (int k = 0; k < fs->n; k++)
                    if (!strncmp(fs->flags[k], text, tl)) hs_cand_add(c, fs->flags[k]);
            } else if (!strncmp(prev, "--", 2) && hs_takes_value(head, prev)) {
                hs_files(c, text, 0);
            } else if (fs) {
                for (int k = 0; k < fs->n; k++)
                    if (!strncmp(fs->flags[k], text, tl)) hs_cand_add(c, fs->flags[k]);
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
        *listed = 0;
    } else if (c.n > 1) {
        size_t common = strlen(c.v[0]);
        for (int i = 1; i < c.n; i++) {
            size_t k = 0;
            while (k < common && c.v[i][k] == c.v[0][k]) k++;
            common = k;
        }
        if (common > strlen(text)) {
            snprintf(buf + ws, cap - ws, "%.*s", (int)common, c.v[0]);
            *listed = 0;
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
    hs_redraw(prompt, buf);
}

/* One line.  Returns 1, 0 at EOF (Ctrl-D on an empty line), -1 on Ctrl-C.
 * use_hist: Up/Down walk the history; completion: Tab completes. */
static int hs_readline(const char *prompt, char *buf, size_t cap, int use_hist, int completion)
{
    struct termios raw = hs.cooked;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO | ISIG | IEXTEN);
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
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
        if (r <= 0) { rc = 0; break; }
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
        if (ch == '\t') {
            if (completion) { hs_complete(prompt, buf, cap, &listed); len = strlen(buf); }
            continue;
        }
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
    tcsetattr(0, TCSADRAIN, &hs.cooked);
    fflush(stdout);
    return rc;
}

/* A guided answer: never kept in history, no completion of commands. */
static int hs_ask(const char *prompt, char *buf, size_t cap)
{
    int r = hs_readline(prompt, buf, cap, 0, 1);
    if (r != 1) { buf[0] = '\0'; return 0; }
    size_t n = strlen(buf);
    while (n && buf[n - 1] == ' ') buf[--n] = '\0';
    char *p = buf;
    while (*p == ' ') p++;
    if (p != buf) memmove(buf, p, strlen(p) + 1);
    return 1;
}

/* The question on its own line, then a short prompt (TODO #467: readline
 * scrolls a wide prompt sideways when TERM is unset). */
static int hs_confirm(const char *text)
{
    char ans[16];
    hs_say(HSR_WARN, "%s", text);
    if (!hs_ask("  Continue? [y/N] ", ans, sizeof ans)) return 0;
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
    hs_say(HSR_HINT, "  cwd %s · algo %s · key %s · pubkey %s", shown,
           *hs.algo ? hs.algo : "-", *hs.key ? hs.key : "-", *hs.pubkey ? hs.pubkey : "-");
}

static void hs_prompt(char *out, size_t cap)
{
    char ctx[96] = "";
    if (*hs.algo) snprintf(ctx, sizeof ctx, "[%s] ", hs.algo);
    if (!hs_tier) { snprintf(out, cap, "herradura %s› ", ctx); return; }
    char sgr[32];
    hs_sgr(HSR_PROMPT, sgr, sizeof sgr);
    snprintf(out, cap, "%sherradura %s› \033[0m", sgr, ctx);
}

/* ── Slash commands ──────────────────────────────────────────────────────── */

static const char *const HS_SLASH_HELP[][2] = {
    {"/help",    "[subcommand]   commands, or one subcommand's flags"},
    {"/algo",    "[tag | -]      set (or clear) the default --algo"},
    {"/use",     "key|pubkey FILE | -   set (or clear) the default key"},
    {"/keys",    "               PEM files here, with their labels"},
    {"/explain", "TAG|SUBCOMMAND the algorithm's status and security notes"},
    {"/cd",      "DIR            change directory"},
    {"/history", "               recent lines"},
    {"/clear",   "               clear the screen"},
    {"/exit",    "               leave the shell (also /quit, Ctrl-D)"},
};

static void hs_help(const HsToks *t)
{
    if (t->n > 1) {
        const HkxShellCmd *c = hs_cmd(t->v[1]);
        const HkxFlagSet *fs = hs_flagset(t->v[1]);
        if (!c || !fs) { hs_err("/help: no subcommand '%s'", t->v[1]); return; }
        hs_say(HSR_HEADING, "%s — %s", c->cmd, c->help);
        char line[1024] = "  flags:";
        for (int k = 0; k < fs->n; k++) {
            strncat(line, " ", sizeof line - strlen(line) - 1);
            strncat(line, fs->flags[k], sizeof line - strlen(line) - 1);
        }
        hs_say(-1, "%s", line);
        if (c->nreq) {
            snprintf(line, sizeof line, "  required:");
            for (int k = 0; k < c->nreq; k++) {
                strncat(line, " ", sizeof line - strlen(line) - 1);
                strncat(line, c->req[k].flag, sizeof line - strlen(line) - 1);
            }
            hs_say(-1, "%s", line);
        }
        if (c->nalgos) {
            snprintf(line, sizeof line, "  --algo:");
            for (int k = 0; k < c->nalgos; k++) {
                strncat(line, " ", sizeof line - strlen(line) - 1);
                strncat(line, c->algos[k], sizeof line - strlen(line) - 1);
            }
            hs_say(-1, "%s", line);
        }
        return;
    }
    hs_say(HSR_HINT, "Type a subcommand as on the command line; a required flag left out is asked for.");
    hs_say(HSR_HEADING, "Subcommands");
    int w = 0;
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++) {
        int l = (int)strlen(HKX_SHELL_CMDS[i].cmd);
        if (l > w) w = l;
    }
    for (int i = 0; i < HKX_SHELL_CMDS_N; i++)
        hs_say(-1, "  %-*s  %s", w, HKX_SHELL_CMDS[i].cmd, HKX_SHELL_CMDS[i].help);
    hs_say(HSR_HEADING, "Shell commands");
    for (size_t i = 0; i < sizeof HS_SLASH_HELP / sizeof HS_SLASH_HELP[0]; i++)
        hs_say(-1, "  %-9s %s", HS_SLASH_HELP[i][0], HS_SLASH_HELP[i][1]);
}

static int hs_word_in(const char *list, const char *w)
{
    size_t wl = strlen(w);
    for (const char *p = list; (p = strstr(p, w)) != NULL; p += wl)
        if ((p == list || p[-1] == ' ') && (p[wl] == '\0' || p[wl] == ' ')) return 1;
    return 0;
}

static void hs_wrap(const char *text, int width)
{
    const char *p = text;
    while (*p) {
        int n = (int)strlen(p);
        if (n <= width) { hs_say(-1, "  %s", p); return; }
        int cut = width;
        while (cut > 0 && p[cut] != ' ') cut--;
        if (cut == 0) cut = width;
        hs_say(-1, "  %.*s", cut, p);
        p += cut;
        while (*p == ' ') p++;
    }
}

static void hs_explain(const HsToks *t)
{
    if (t->n < 2) { hs_err("/explain: give an --algo tag or a subcommand"); return; }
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
        printf("  status: ");
        hs_fpaint(stdout, strcmp(p->status, "production") ? HSR_WARN : HSR_OK, p->status);
        printf(" · quantum-resistant: %s", p->quantum_resistant);
        if (*p->classical_bits) printf(" · classical: %s", p->classical_bits);
        fputc('\n', stdout);
        hs_wrap(p->notes, width);
    }
    if (!hits) hs_err("/explain: no protocol entry for '%s'", what);
}

static int hs_is_artifact_name(const char *n)
{
    size_t l = strlen(n);
    const char *ext[] = {".pem", ".pub", ".key", ".sig"};
    for (int i = 0; i < 4; i++)
        if (l > 4 && strcmp(n + l - 4, ext[i]) == 0) return 1;
    return 0;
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
    DIR *d = opendir(".");
    if (!d) return;
    char *names[512];
    int n = 0, w = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL && n < 512) {
        struct stat st;
        if (!hs_is_artifact_name(e->d_name) || stat(e->d_name, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        names[n] = strdup(e->d_name);
        if (names[n]) { int l = (int)strlen(names[n]); if (l > w) w = l; n++; }
    }
    closedir(d);
    if (!n) { hs_say(HSR_HINT, "  no .pem / .pub / .key / .sig files here"); return; }
    qsort(names, (size_t)n, sizeof names[0], hs_cmp_str);
    for (int i = 0; i < n; i++) {
        char label[128];
        pem_file_label(names[i], label, sizeof label);
        printf("  %-*s  %s", w, names[i], *label ? label : "(not a PEM)");
        if (hs_same(hs.key, names[i])) hs_fpaint(stdout, HSR_PROMPT, "  ← key");
        else if (hs_same(hs.pubkey, names[i])) hs_fpaint(stdout, HSR_PROMPT, "  ← pubkey");
        fputc('\n', stdout);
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
        if (t->n < 2) hs_say(-1, "algo: %s", *hs.algo ? hs.algo : "-");
        else if (!strcmp(t->v[1], "-")) hs.algo[0] = '\0';
        else if (hs_any_algo(t->v[1])) snprintf(hs.algo, sizeof hs.algo, "%s", t->v[1]);
        else hs_err("/algo: unknown tag '%s'; tab completes the tags", t->v[1]);
    } else if (!strcmp(c, "/use")) {
        if (t->n != 3 || (strcmp(t->v[1], "key") && strcmp(t->v[1], "pubkey"))) {
            hs_err("/use: give `key FILE`, `pubkey FILE`, or FILE '-' to clear");
            return 1;
        }
        struct stat st;
        if (strcmp(t->v[2], "-") && (stat(t->v[2], &st) != 0 || !S_ISREG(st.st_mode))) {
            hs_err("/use: %s: no such file", t->v[2]);
            return 1;
        }
        char *dst = strcmp(t->v[1], "key") ? hs.pubkey : hs.key;
        snprintf(dst, sizeof hs.key, "%s", strcmp(t->v[2], "-") ? t->v[2] : "");
        hs_status();
    } else if (!strcmp(c, "/keys")) hs_keys();
    else if (!strcmp(c, "/explain")) hs_explain(t);
    else if (!strcmp(c, "/cd")) {
        const char *dir = t->n > 1 ? t->v[1] : getenv("HOME");
        if (!dir || chdir(dir) != 0) hs_err("/cd: %s", strerror(errno));
        else hs_status();
    } else if (!strcmp(c, "/history")) {
        for (int i = hs.nhist > 20 ? hs.nhist - 20 : 0; i < hs.nhist; i++)
            hs_say(-1, "  %s", hs.hist[i]);
    } else if (!strcmp(c, "/clear")) {
        fputs("\033[2J\033[H", stdout);
        hs_status();
    } else {
        hs_err("%s: unknown command; /help lists them", c);
    }
    return 1;
}

/* ── Preparing and running a subcommand ──────────────────────────────────── */

static const char *const HS_PRIVATE_SLOTS[] = {"--key", "--our"};
static const char *const HS_PUBLIC_SLOTS[] = {"--pubkey", "--their"};

static void hs_cancelled(void) { hs_say(HSR_HINT, "  cancelled; nothing ran"); }

/* Ask for one missing required flag.  Returns 0 to cancel. */
static int hs_guide(const char *cmd, const HkxShellReq *rq, const char *algo, char *ans, size_t cap)
{
    const HkxShellCmd *sc = hs_cmd(cmd);
    char prompt[128];
    if (!strcmp(rq->flag, "--algo") && sc && sc->nalgos) {
        hs_say(HSR_HEADING, "  --algo%s%s", *rq->hint ? " — " : "", rq->hint);
        int w = 0;
        for (int k = 0; k < sc->nalgos; k++) {
            int l = (int)strlen(sc->algos[k]);
            if (l > w) w = l;
        }
        w += 6;
        int per = (hs_cols() - 2) / w;
        if (per < 1) per = 1;
        for (int k = 0; k < sc->nalgos; k += per) {
            fputs("  ", stdout);
            for (int j = k; j < k + per && j < sc->nalgos; j++)
                printf("%3d) %-*s", j + 1, w - 5, sc->algos[j]);
            fputc('\n', stdout);
        }
        snprintf(prompt, sizeof prompt, "  --algo (number or name, empty cancels): ");
        if (!hs_ask(prompt, ans, cap) || !*ans) return 0;
        char *end;
        long n = strtol(ans, &end, 10);
        if (*end == '\0' && n >= 1 && n <= sc->nalgos) { snprintf(ans, cap, "%s", sc->algos[n - 1]); return 1; }
        if (!hs_algo_ok(sc, ans)) { hs_err("  '%s' is not one of the choices", ans); return 0; }
        return 1;
    }
    char fits[512] = "";
    int nf = 0;
    DIR *d = opendir(".");
    if (d) {
        struct dirent *e;
        char *names[256];
        int n = 0;
        while ((e = readdir(d)) != NULL && n < 256)
            if (hs_is_artifact_name(e->d_name)) names[n++] = strdup(e->d_name);
        closedir(d);
        qsort(names, (size_t)n, sizeof names[0], hs_cmp_str);
        for (int i = 0; i < n; i++) {
            if (names[i] && hs_accepts_key(cmd, algo, rq->flag, names[i]) && nf < 6) {
                strncat(fits, nf ? ", " : "", sizeof fits - strlen(fits) - 1);
                strncat(fits, names[i], sizeof fits - strlen(fits) - 1);
                nf++;
            }
            free(names[i]);
        }
    }
    hs_say(HSR_HEADING, "  %s%s%s%s%s%s", rq->flag, *rq->hint ? " — " : "", rq->hint,
           nf ? " (fits: " : "", fits, nf ? ")" : "");
    snprintf(prompt, sizeof prompt, "  %s (empty cancels): ", rq->flag);
    return hs_ask(prompt, ans, cap) && *ans;
}

/* The argv to run: context filled, missing required flags asked for, one-time
 * state and overwrites confirmed.  Returns 0 to cancel. */
static int hs_prepare(HsToks *t)
{
    const char *cmd = t->v[0];
    const HkxShellCmd *sc = hs_cmd(cmd);
    const HkxFlagSet *fs = hs_flagset(cmd);
    if (!fs) return 1;
    if (!hs_present(t, "--algo") && *hs.algo && hs_algo_ok(sc, hs.algo)) {
        hs_toks_push(t, "--algo");
        hs_toks_push(t, hs.algo);
    }
    const char *algo = hs_value(t, "--algo");
    const char *ctx[2] = {hs.key, hs.pubkey};
    const char *const *slots[2] = {HS_PRIVATE_SLOTS, HS_PUBLIC_SLOTS};
    for (int c = 0; c < 2; c++) {
        if (!*ctx[c]) continue;
        for (int s = 0; s < 2; s++) {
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
        if (!hkx_set_has(fs->flags, fs->n, name)) {
            if (i > 1 && hs_takes_value(cmd, t->v[i - 1])) continue;   /* a value */
            return 1;
        }
    }
    /* Guided mode: --algo first (it decides which keys fit), then the rest. */
    if (sc) {
        for (int pass = 0; pass < 2; pass++)
            for (int k = 0; k < sc->nreq; k++) {
                const HkxShellReq *rq = &sc->req[k];
                if ((pass == 0) != (strcmp(rq->flag, "--algo") == 0) || hs_present(t, rq->flag))
                    continue;
                char ans[1024];
                if (!hs_guide(cmd, rq, hs_value(t, "--algo"), ans, sizeof ans)) {
                    hs_cancelled();
                    return 0;
                }
                hs_toks_push(t, rq->flag);
                hs_toks_push(t, ans);
            }
    }
    /* A private key is not printed to the terminal unless `--out -` is asked for. */
    int secret_out = !strcmp(cmd, "genpkey") ||
                     (!strcmp(cmd, "pkey") && !hs_present(t, "--pubout") && !hs_present(t, "--text"));
    if (secret_out && hs_has_flag(cmd, "--out") && !hs_present(t, "--out")) {
        char ans[1024];
        hs_say(HSR_HEADING, "  --out — this writes a private key; give a file, or - to print it here");
        if (!hs_ask("  --out (empty cancels): ", ans, sizeof ans) || !*ans) { hs_cancelled(); return 0; }
        hs_toks_push(t, "--out");
        hs_toks_push(t, ans);
    }
    char q[2048];
    if (!strcmp(cmd, "threshold-respond")) {
        const char *nonce = hs_value(t, "--nonce");
        if (nonce) {
            snprintf(q, sizeof q, "  threshold-respond consumes %s: it answers this one session "
                     "and can never be used again.", nonce);
            if (!hs_confirm(q)) { hs_cancelled(); return 0; }
        }
    }
    const char *alg = hs_value(t, "--algo");
    if (!strcmp(cmd, "sign") && alg && (!strcmp(alg, "hpks-wots") || !strcmp(alg, "hpks-xmss"))) {
        const char *key = hs_value(t, "--key");
        snprintf(q, sizeof q, "  this uses one-time signing state for %s (%s.idx); a used leaf "
                 "is never reused.", key ? key : "?", key ? key : "?");
        if (!hs_confirm(q)) { hs_cancelled(); return 0; }
    }
    for (int k = 0; k < fs->nv; k++) {
        const char *flag = fs->valued[k];
        size_t fl = strlen(flag);
        if (fl < 3 || strcmp(flag + fl - 3, "out") != 0) continue;
        const char *path = hs_value(t, flag);
        struct stat st;
        if (path && strcmp(path, "-") && stat(path, &st) == 0) {
            snprintf(q, sizeof q, "  %s %s exists and will be overwritten.", flag, path);
            if (!hs_confirm(q)) { hs_cancelled(); return 0; }
        }
    }
    return 1;
}

static const char *const HS_FRAMES[] = {"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"};

static double hs_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

/* A verdict line keeps its text and takes the success or error colour. */
static int hs_verdict_role(const char *line, size_t n)
{
    if (n == 0 || n > 120) return -1;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)line[i] < 32 || (unsigned char)line[i] > 126) return -1;
    if (n >= 3 && memcmp(line + n - 3, " OK", 3) == 0 && line[0] >= 'A' && line[0] <= 'Z') {
        for (size_t i = 0; i + 3 < n; i++)
            if (!(isalnum((unsigned char)line[i]) || line[i] == ' ' || line[i] == '-' || line[i] == '_'))
                return -1;
        return HSR_OK;
    }
    for (size_t i = 0; i + 6 <= n; i++) if (memcmp(line + i, "FAILED", 6) == 0) return HSR_ERROR;
    if (n >= 7 && memcmp(line, "WARNING", 7) == 0) return HSR_WARN;
    return -1;
}

static void hs_relay(const char *buf, size_t n)
{
    size_t start = 0;
    for (size_t i = 0; i < n; i++) {
        if (buf[i] != '\n') continue;
        int role = hs_tier ? hs_verdict_role(buf + start, i - start) : -1;
        if (role >= 0) {
            char sgr[32];
            hs_sgr(role, sgr, sizeof sgr);
            fputs(sgr, stdout);
            fwrite(buf + start, 1, i - start, stdout);
            fputs("\033[0m\n", stdout);
        } else {
            fwrite(buf + start, 1, i - start + 1, stdout);
        }
        start = i + 1;
    }
    if (start < n) fwrite(buf + start, 1, n - start, stdout);
    fflush(stdout);
}

/* Run one action: a child runs the one-shot path on this argv, its output
 * relayed through a pipe so the spinner can stand aside and verdicts take
 * their colour.  stdin stays the terminal, for the CLI's own secret prompts. */
static int hs_run(HsToks *t, int changed)
{
    if (changed) hs_echo(t);
    char *argv[HS_TOK_MAX + 1];
    argv[0] = "herradura_cli";
    for (int i = 0; i < t->n; i++) argv[i + 1] = t->v[i];
    argv[t->n + 1] = NULL;
    int p[2];
    if (pipe(p) != 0) { hs_err("cannot run: %s", strerror(errno)); return 1; }
    fflush(stdout);
    fflush(stderr);
    double t0 = hs_now();
    pid_t pid = fork();
    if (pid < 0) { hs_err("cannot run: %s", strerror(errno)); close(p[0]); close(p[1]); return 1; }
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
    int stopped = 0, drawn = 0, frame = 0;
    char buf[8192];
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
            hs_relay(buf, (size_t)n);
        } else if (!stopped && isatty(2) && hs_now() - t0 > 0.4) {
            char lbl[256];
            snprintf(lbl, sizeof lbl, " %s %4.1fs", t->v[0], hs_now() - t0);
            fputs("\r", stderr);
            hs_fpaint(stderr, HSR_PROMPT, HS_FRAMES[frame++ % 10]);
            hs_fpaint(stderr, HSR_HINT, lbl);
            fputs("\033[K", stderr);
            fflush(stderr);
            drawn = 1;
        }
    }
    close(p[0]);
    if (!stopped && drawn) { fputs("\r\033[K", stderr); fflush(stderr); }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    signal(SIGINT, old_int);
    double el = hs_now() - t0;
    if (WIFSIGNALED(st)) {
        if (WTERMSIG(st) == SIGINT) hs_err("interrupted");
        else hs_err("✗ killed by signal %d", WTERMSIG(st));
        return 1;
    }
    int code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    if (code) hs_err("✗ exit %d", code);
    else if (el >= 1.0) hs_say(HSR_OK, "✓ %.1fs", el);
    return code;
}

/* One line.  Returns 0 to end the session. */
static int hs_handle(const char *line)
{
    HsToks t;
    const char *err = NULL;
    if (hs_split(line, &t, &err) != 0) { hs_err("cannot parse the line: %s", err); return 1; }
    if (t.n == 0) return 1;
    if (t.v[0][0] != '/' && (!strcmp(t.v[0], "herradura_cli") || !strcmp(t.v[0], "herradura"))) {
        free(t.v[0]);
        memmove(t.v, t.v + 1, sizeof(char *) * (size_t)(--t.n));
        if (t.n == 0) return 1;
    }
    int keep = 1;
    if (t.v[0][0] == '/') keep = hs_slash(&t);
    else if (!strcmp(t.v[0], "exit") || !strcmp(t.v[0], "quit")) keep = 0;
    else if (!strcmp(t.v[0], "shell")) hs_err("already in the shell");
    else if (!hs_flagset(t.v[0])) hs_err("%s: not a subcommand; /help lists them", t.v[0]);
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
    if (!isatty(0) || !isatty(1)) {
        fputs("shell: stdin and stdout must both be terminals; for scripts, "
              "run the subcommands directly\n", stderr);
        return 1;
    }
    if (hs_in_shell) { fputs("shell: already in the shell\n", stderr); return 1; }
    hs_in_shell = 1;
    if (tcgetattr(0, &hs.cooked) != 0) { fputs("shell: cannot read the terminal\n", stderr); return 1; }
    hs_tier = hs_color_tier();
    hs_hist_load();
    hs_banner();
    hs_status();
    char line[HS_LINE_MAX], prompt[256];
    for (;;) {
        hs_prompt(prompt, sizeof prompt);
        int r = hs_readline(prompt, line, sizeof line, 1, 1);
        if (r == 0) break;
        if (r < 0) continue;
        hs_remember(line);
        if (!hs_handle(line)) break;
    }
    hs_hist_save();
    for (int i = 0; i < hs.nhist; i++) free(hs.hist[i]);
    return 0;
}
#endif /* _WIN32 */

/* `herradura_cli shell` (TODO #468). */
static void cmd_shell(int argc, char **argv)
{
    (void)argc; (void)argv;
    exit(hkx_shell_run());
}

#endif /* HERRADURA_SHELL_H */
