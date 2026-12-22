"""Interactive shell for the Herradura Python CLI (TODO #467).

`herradura shell`, `herradura -i`, or a bare `herradura` with stdin and stdout
both terminals.  The shell is a layer ON TOP of the one-shot CLI, never beside
it: every action is exactly one call of herradura.main(argv), the same function
a one-shot invocation runs, so files, formats, refusals and exit statuses are
the CLI's own.  The shell only decides WHICH argv to run:

  - a plain line is a subcommand, as on the command line;
  - the session context (/algo, /use) fills --algo and key flags the line left
    out, only where the generated key-label table (_KEY_SITES) accepts the key;
  - a required flag still missing is asked for (guided mode), with choices
    taken from the live argparse parser, never from a hand-kept list;
  - whenever the argv differs from what was typed, the equivalent one-shot
    command is printed, so the shell teaches the scriptable form.

Secrets: the shell never asks for a secret itself -- a passphrase flag given
without a value is prompted for by the CLI (echo off, herradura._prompt_secret).
A line carrying a secret VALUE is kept out of history, the history file is
created mode 0600, and the equivalent command shows `--FLAG-file -` in place of
a typed secret.  A command that would print a private key or plaintext to the
terminal by default is asked for an --out file first ('-' still prints).

No third-party dependency: readline is used when the standard library has it
(it does not on Windows) and plain input() otherwise.
"""

import argparse
import glob
import json
import os
import re
import shlex
import shutil
import sys
import textwrap
import threading
import time
import traceback

# Held to the current release by spec/check_docs_consistency.py A5 (TODO #363).
VERSION_BANNER = "Herradura Suite CLI v24.1.0"
VERSION = VERSION_BANNER.rsplit(" v", 1)[1]

# ---------------------------------------------------------------------------
# Theme: blue-favouring, three tiers (TODO #467 "Look")
# ---------------------------------------------------------------------------

# role -> (truecolor hex, 256-colour index, 16-colour SGR)
ROLES = {
    "prompt":  ("3B82F6", 33,  "94"),
    "heading": ("60A5FA", 75,  "94"),
    "hint":    ("64748B", 67,  "2"),
    "ok":      ("22D3EE", 51,  "96"),
    "warn":    ("FBBF24", 214, "33"),
    "error":   ("F87171", 203, "31"),
}
# The logo's gradient: navy to sky, one stop per letter (the mark takes stop 0).
GRADIENT_STOPS = ("1E3A8A", "2563EB", "38BDF8")
GRADIENT_256 = (18, 19, 20, 26, 27, 33, 32, 38, 39)
GRADIENT_16 = ("34", "34", "34", "94", "94", "94", "36", "96", "96")

# The block-letter wordmark (chosen 2026-12-21).  Columns 0-4 are the
# horseshoe mark; letter i occupies columns 8+4i .. 10+4i.
LOGO = (
    "▄▀▀▀▄   █ █ █▀▀ █▀█ █▀█ ▄▀█ █▀▄ █ █ █▀█ ▄▀█",
    "█   █   █▀█ ██▄ █▀▄ █▀▄ █▀█ █▄▀ █▄█ █▀▄ █▀█",
    "▀   ▀",
)
LOGO_INDENT = 2
LOGO_WIDTH = LOGO_INDENT + max(len(r) for r in LOGO) + 1    # 45 columns


def color_tier(env, is_tty):
    """None (no colour), '16', '256' or 'true', from the terminal.

    NO_COLOR (any non-empty value, no-color.org), TERM=dumb, or a stream that
    is not a terminal turns colour off."""
    if not is_tty or env.get("NO_COLOR") or env.get("TERM", "") == "dumb":
        return None
    if env.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return "true"
    if "256" in env.get("TERM", ""):
        return "256"
    return "16"


def _hex_rgb(h):
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _gradient_hex(t):
    """The truecolor gradient at t in [0, 1], through GRADIENT_STOPS."""
    stops = [_hex_rgb(h) for h in GRADIENT_STOPS]
    seg = min(int(t * (len(stops) - 1)), len(stops) - 2)
    u = t * (len(stops) - 1) - seg
    a, b = stops[seg], stops[seg + 1]
    return tuple(round(a[k] + (b[k] - a[k]) * u) for k in range(3))


class Theme:
    RESET = "\033[0m"

    def __init__(self, tier):
        self.tier = tier

    def _sgr(self, hexv, c256, c16):
        if self.tier == "true":
            r, g, b = _hex_rgb(hexv)
            return f"\033[38;2;{r};{g};{b}m"
        if self.tier == "256":
            return f"\033[38;5;{c256}m"
        return f"\033[{c16}m"

    def paint(self, role, text):
        if not self.tier or not text:
            return text
        return self._sgr(*ROLES[role]) + text + self.RESET

    def stop(self, i, n, text):
        """Paint *text* with gradient stop i of n."""
        if not self.tier or not text.strip():
            return text
        if self.tier == "true":
            r, g, b = _gradient_hex(i / max(n - 1, 1))
            return f"\033[38;2;{r};{g};{b}m{text}{self.RESET}"
        k = round(i * (len(GRADIENT_256) - 1) / max(n - 1, 1))
        if self.tier == "256":
            return f"\033[38;5;{GRADIENT_256[k]}m{text}{self.RESET}"
        return f"\033[{GRADIENT_16[k]}m{text}{self.RESET}"


def render_logo(theme, target="python"):
    """The banner's lines: the wordmark when there is colour and room for it,
    otherwise the one-line banner."""
    cols = shutil.get_terminal_size((80, 24)).columns
    tail = f"v{VERSION} · {target} · /help for commands"
    if not theme.tier or cols < LOGO_WIDTH:
        return [f"Herradura v{VERSION} · {target} · /help for commands"]
    n_letters = 9
    out = []
    for row in LOGO:
        parts = [theme.stop(0, n_letters + 1, row[0:5]), row[5:8]]
        for i in range(n_letters):
            seg = row[8 + 4 * i: 8 + 4 * i + 3]
            if not seg:
                break
            parts.append(theme.stop(i + 1, n_letters + 1, seg))
            parts.append(row[8 + 4 * i + 3: 8 + 4 * i + 4])
        out.append(" " * LOGO_INDENT + "".join(parts).rstrip())
    out.append(" " * (LOGO_INDENT + 8) + theme.paint("hint", tail))
    return out


# ---------------------------------------------------------------------------
# The CLI, as its argparse parser describes it
# ---------------------------------------------------------------------------

SECRET_FLAGS = ("--passphrase", "--password")
PRIVATE_SLOTS = ("--key", "--our")
PUBLIC_SLOTS = ("--pubkey", "--their")
ONE_TIME_ALGOS = ("hpks-wots", "hpks-xmss")


class CliModel:
    """Subcommands, flags and --algo choices, read from herradura.build_parser()
    -- the same parser a one-shot run uses, so it cannot drift from it."""

    def __init__(self, H):
        self.H = H
        parser = H.build_parser()
        sp = next(a for a in parser._actions
                  if isinstance(a, argparse._SubParsersAction))
        self.parsers = dict(sp.choices)
        self.helps = {a.dest: (a.help or "") for a in sp._choices_actions}
        self.subcommands = sorted(n for n in self.parsers if n != "shell")

    def actions(self, cmd):
        p = self.parsers.get(cmd)
        if p is None:
            return []
        return [a for a in p._actions if a.option_strings and "-h" not in a.option_strings]

    def action(self, cmd, flag):
        for a in self.actions(cmd):
            if flag in a.option_strings:
                return a
        return None

    def flags(self, cmd):
        return [s for a in self.actions(cmd) for s in a.option_strings if s.startswith("--")]

    def algos(self, cmd):
        a = self.action(cmd, "--algo")
        return list(a.choices) if a is not None and a.choices else []

    def all_algos(self):
        tags = set()
        for c in self.subcommands:
            tags.update(self.algos(c))
        return sorted(tags)

    def takes_value(self, cmd, flag):
        a = self.action(cmd, flag)
        return a is not None and a.nargs != 0

    def accepts_key(self, cmd, algo, slot, path):
        """True when the key-label table accepts *path*'s PEM in *slot*."""
        row = self.H._KEY_SITES.get((cmd, algo or "", slot))
        if row is None:
            return False
        label = self.H._pem_file_label(path)
        return label in row[1]


def present_flags(tokens):
    return {t.split("=", 1)[0] for t in tokens if t.startswith("--")}


def flag_value(tokens, flag):
    for i, t in enumerate(tokens):
        if t == flag and i + 1 < len(tokens) and not tokens[i + 1].startswith("--"):
            return tokens[i + 1]
        if t.startswith(flag + "="):
            return t.split("=", 1)[1]
    return None


_NEGATIVE_NUMBER = re.compile(r"^-\d+$|^-\d*\.\d+$")


def _is_value(tok):
    """Whether argparse takes *tok* as the value of the flag before it: any
    token not starting with '-', and also '-' itself and a negative number
    (argparse's own rule, since no flag here looks like one)."""
    return not tok.startswith("-") or tok == "-" or bool(_NEGATIVE_NUMBER.match(tok))


def carries_secret(tokens):
    """True when a secret flag is given WITH a value on the line.  An
    abbreviation needs no case: every prefix of --passphrase / --password is
    also one of --passphrase-file / --password-file, which argparse refuses
    as ambiguous."""
    for i, t in enumerate(tokens):
        for f in SECRET_FLAGS:
            if t.startswith(f + "="):
                return True
            if t == f and i + 1 < len(tokens) and _is_value(tokens[i + 1]):
                return True
    return False


def redact_argv(tokens):
    """The equivalent command never shows a typed secret: `--FLAG value`
    becomes `--FLAG-file -`, the scriptable way to pass it."""
    out, i = [], 0
    while i < len(tokens):
        t = tokens[i]
        hit = None
        for f in SECRET_FLAGS:
            if t.startswith(f + "="):
                hit = (f, 1)
            elif t == f and i + 1 < len(tokens) and _is_value(tokens[i + 1]):
                hit = (f, 2)
        if hit:
            out += [hit[0] + "-file", "-"]
            i += hit[1]
        else:
            out.append(t)
            i += 1
    return out


def _parse_line(line):
    try:
        toks = shlex.split(line)
    except ValueError as e:
        return None, str(e)
    if toks and toks[0] in ("herradura", "herradura.py"):
        toks = toks[1:]
    return toks, None


_PEM_GLOBS = ("*.pem", "*.pub", "*.key", "*.sig")


def _pem_files(cwd="."):
    """Candidate key/artifact files here: the usual PEM suffixes."""
    found = set()
    for g in _PEM_GLOBS:
        found.update(p for p in glob.glob(os.path.join(cwd, g)) if os.path.isfile(p))
    return sorted(found)


# ---------------------------------------------------------------------------
# Live feedback: a spinner that gets out of the way of any output
# ---------------------------------------------------------------------------

FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


class Spinner:
    """Elapsed-time spinner on stderr, shown only once an operation has run for
    DELAY seconds with no output.  The first byte the command writes (or a
    secret prompt) stops it for good, so it never interleaves with output."""
    DELAY = 0.4

    def __init__(self, theme, label, stream):
        self.theme, self.label, self.stream = theme, label, stream
        self.lock = threading.Lock()
        self.done = threading.Event()
        self.drawn = False
        self.t0 = time.monotonic()
        self.thread = None

    def start(self):
        if not self.stream.isatty():
            return
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        if self.done.wait(self.DELAY):
            return
        i = 0
        while not self.done.is_set():
            with self.lock:
                if self.done.is_set():
                    break
                el = time.monotonic() - self.t0
                frame = self.theme.paint("prompt", FRAMES[i % len(FRAMES)])
                self.stream.write(f"\r{frame} {self.label} "
                                  + self.theme.paint("hint", f"{el:4.1f}s") + "\033[K")
                self.stream.flush()
                self.drawn = True
            i += 1
            self.done.wait(0.1)

    def stop(self):
        with self.lock:
            if self.done.is_set():
                return
            self.done.set()
            if self.drawn:
                self.stream.write("\r\033[K")
                self.stream.flush()


class _Stream:
    """sys.stdout / sys.stderr while a command runs: stops the spinner on the
    first write and colours the CLI's own verdict lines, text unchanged."""

    def __init__(self, real, on_write, theme, kind):
        self._real, self._on_write, self._theme, self._kind = real, on_write, theme, kind
        self.buffer = _Buffer(real.buffer, on_write) if hasattr(real, "buffer") else None

    def write(self, s):
        self._on_write()
        if s and "\n" not in s and self._theme.tier:
            s = _paint_verdict(self._theme, s, self._kind)
        return self._real.write(s)

    def __getattr__(self, name):
        return getattr(self._real, name)


class _Buffer:
    def __init__(self, real, on_write):
        self._real, self._on_write = real, on_write

    def write(self, b):
        self._on_write()
        return self._real.write(b)

    def __getattr__(self, name):
        return getattr(self._real, name)


_OK_RE = re.compile(r"^[A-Z][\w -]* OK$")


def _paint_verdict(theme, s, kind):
    if _OK_RE.match(s):
        return theme.paint("ok", s)
    if "FAILED" in s:
        return theme.paint("error", s)
    if kind == "err" and s.startswith("WARNING"):
        return theme.paint("warn", s)
    return s


# ---------------------------------------------------------------------------
# The shell
# ---------------------------------------------------------------------------

SLASH = {
    "/help":    "[subcommand]   commands, or one subcommand's flags",
    "/algo":    "[tag | -]      set (or clear) the default --algo",
    "/use":     "key|pubkey FILE | -   set (or clear) the default key",
    "/keys":    "               PEM files here, with their labels",
    "/explain": "TAG|SUBCOMMAND the algorithm's status and security notes",
    "/cd":      "DIR            change directory",
    "/history": "               recent lines",
    "/clear":   "               clear the screen",
    "/exit":    "               leave the shell (also /quit, Ctrl-D)",
}


class Shell:
    def __init__(self, H, stdin=None, stdout=None, stderr=None, env=None):
        self.H = H
        self.model = CliModel(H)
        self.stdin = stdin or sys.stdin
        self.out = stdout or sys.stdout
        self.err = stderr or sys.stderr
        self.env = os.environ if env is None else env
        self.theme = Theme(color_tier(self.env, self.out.isatty()))
        self.algo = None
        self.key = None
        self.pubkey = None
        self.history = []           # fallback when readline is absent
        self.rl = None
        self.hist_path = self.env.get("HERRADURA_HISTORY") or \
            os.path.join(os.path.expanduser("~"), ".herradura_history")

    # ── output helpers ─────────────────────────────────────────────────
    def say(self, text="", role=None):
        print(self.theme.paint(role, text) if role else text, file=self.out)

    def warn(self, text):
        print(self.theme.paint("warn", text), file=self.err)

    def error(self, text):
        print(self.theme.paint("error", text), file=self.err)

    # ── readline and history ───────────────────────────────────────────
    def _setup_readline(self):
        try:
            import readline
        except ImportError:
            return
        self.rl = readline
        readline.set_completer_delims(" \t\n=")
        readline.set_completer(self._complete)
        if "libedit" in (readline.__doc__ or ""):
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")
        readline.set_history_length(1000)
        try:
            self._secure_history_file()
            readline.read_history_file(self.hist_path)
        except OSError:
            pass

    def _secure_history_file(self):
        """Create the history file 0600, and narrow an existing one to it."""
        fd = os.open(self.hist_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
        st = os.stat(self.hist_path)
        if st.st_mode & 0o077:
            os.chmod(self.hist_path, 0o600)

    def _forget_last(self):
        if self.rl is not None:
            n = self.rl.get_current_history_length()
            if n:
                self.rl.remove_history_item(n - 1)

    def _remember(self, line):
        """Record a line, unless it carries a secret value (TODO #467)."""
        toks, _ = _parse_line(line)
        secret = toks is None or carries_secret(toks)
        if self.rl is not None:
            if secret:
                self._forget_last()
            return
        if not secret:
            self.history.append(line)

    def _save_history(self):
        if self.rl is None:
            return
        try:
            self._secure_history_file()
            self.rl.write_history_file(self.hist_path)
        except OSError:
            pass

    def ask(self, prompt):
        """One answer to a guided question; never kept in history."""
        try:
            ans = input(prompt)
        except EOFError:
            print(file=self.out)
            return None
        if self.rl is not None and ans:
            self._forget_last()
        return ans.strip()

    def confirm(self, text):
        """The question on its own line, then a short prompt: readline
        scrolls a prompt wider than the terminal sideways, hiding its start
        (TERM unset or dumb)."""
        self.say(text, "warn")
        ans = self.ask("  Continue? [y/N] ")
        return ans is not None and ans.lower() in ("y", "yes")

    # ── completion ─────────────────────────────────────────────────────
    def _complete(self, text, state):
        """Python's readline appends nothing after a completed word, so a
        finished word gets its space here; a directory keeps its slash."""
        try:
            cands = [c if c.endswith("/") else c + " " for c in self._candidates(text)]
        except Exception:
            cands = []
        return cands[state] if state < len(cands) else None

    def _files(self, text, only_dirs=False):
        out = []
        for p in sorted(glob.glob(os.path.expanduser(text) + "*")):
            if os.path.isdir(p):
                out.append(p + "/")
            elif not only_dirs:
                out.append(p)
        return out

    def _candidates(self, text):
        buf = self.rl.get_line_buffer()[: self.rl.get_begidx()]
        words = buf.split()
        if not words:
            return [c for c in self.model.subcommands + list(SLASH) + ["/quit"]
                    if c.startswith(text)]
        head, prev = words[0], words[-1]
        if head.startswith("/"):
            if head == "/algo":
                pool = self.model.all_algos()
            elif head == "/use":
                pool = ["key", "pubkey"] if len(words) == 1 else self._files(text)
            elif head == "/help":
                pool = self.model.subcommands
            elif head == "/explain":
                pool = self.model.all_algos() + self.model.subcommands
            elif head == "/cd":
                pool = self._files(text, only_dirs=True)
            else:
                pool = []
            return [c for c in pool if c.startswith(text)]
        if head in ("herradura", "herradura.py") and len(words) == 1:
            return [c for c in self.model.subcommands if c.startswith(text)]
        cmd = words[1] if head in ("herradura", "herradura.py") else head
        if prev == "--algo":
            return [c for c in self.model.algos(cmd) if c.startswith(text)]
        if text.startswith("-"):
            return [f for f in self.model.flags(cmd) if f.startswith(text)]
        if prev.startswith("--") and self.model.takes_value(cmd, prev):
            a = self.model.action(cmd, prev)
            if a is not None and a.choices:
                return [c for c in a.choices if c.startswith(text)]
            return self._files(text)
        return [f for f in self.model.flags(cmd) if f.startswith(text)] or self._files(text)

    # ── banner and prompt ──────────────────────────────────────────────
    def banner(self):
        for line in render_logo(self.theme):
            print(line, file=self.out)
        self.status()

    def status(self):
        cwd = os.getcwd()
        home = os.path.expanduser("~")
        if cwd == home or cwd.startswith(home + os.sep):
            cwd = "~" + cwd[len(home):]
        parts = [f"cwd {cwd}", f"algo {self.algo or '-'}",
                 f"key {self.key or '-'}", f"pubkey {self.pubkey or '-'}"]
        self.say("  " + " · ".join(parts), "hint")

    def prompt(self):
        ctx = f"[{self.algo}] " if self.algo else ""
        p = "herradura " + ctx + "› "
        if not self.theme.tier:
            return p
        # \001 / \002 tell readline the escape codes take no columns.
        start, end = ("\001", "\002") if self.rl is not None else ("", "")
        sgr = self.theme._sgr(*ROLES["prompt"])
        return f"{start}{sgr}{end}{p}{start}{Theme.RESET}{end}"

    # ── slash commands ─────────────────────────────────────────────────
    def slash(self, toks):
        cmd, rest = toks[0], toks[1:]
        if cmd in ("/exit", "/quit"):
            return False
        if cmd == "/help":
            self.help(rest)
        elif cmd == "/algo":
            if not rest:
                self.say(f"algo: {self.algo or '-'}")
            elif rest[0] == "-":
                self.algo = None
            elif rest[0] in self.model.all_algos():
                self.algo = rest[0]
            else:
                self.error(f"/algo: unknown tag {rest[0]!r}; tab completes the tags")
        elif cmd == "/use":
            self.use(rest)
        elif cmd == "/keys":
            self.keys()
        elif cmd == "/explain":
            self.explain(rest)
        elif cmd == "/cd":
            try:
                os.chdir(os.path.expanduser(rest[0] if rest else "~"))
                self.status()
            except OSError as e:
                self.error(f"/cd: {e.strerror}")
        elif cmd == "/history":
            items = self.history
            if self.rl is not None:
                n = self.rl.get_current_history_length()
                items = [self.rl.get_history_item(i) for i in range(1, n + 1)]
            for line in items[-20:]:
                self.say("  " + line)
        elif cmd == "/clear":
            if self.out.isatty():
                self.out.write("\033[2J\033[H")
            self.status()
        else:
            self.error(f"{cmd}: unknown command; /help lists them")
        return True

    def help(self, rest):
        if rest and rest[0] in self.model.parsers:
            self.out.write(self.model.parsers[rest[0]].format_help())
            return
        if rest:
            self.error(f"/help: no subcommand {rest[0]!r}")
            return
        self.say("Type a subcommand as on the command line; a required flag left out is asked for.", "hint")
        self.say("Subcommands", "heading")
        w = max(len(c) for c in self.model.subcommands)
        for c in self.model.subcommands:
            self.say(f"  {c:<{w}}  {self.model.helps.get(c, '')}")
        self.say("Shell commands", "heading")
        for c, h in SLASH.items():
            self.say(f"  {c:<9} {h}")

    def use(self, rest):
        if len(rest) != 2 or rest[0] not in ("key", "pubkey"):
            self.error("/use: give `key FILE`, `pubkey FILE`, or FILE '-' to clear")
            return
        which, path = rest
        if path != "-" and not os.path.isfile(path):
            self.error(f"/use: {path}: no such file")
            return
        setattr(self, which, None if path == "-" else path)
        self.status()

    def keys(self):
        files = _pem_files()
        if not files:
            self.say("  no .pem / .pub / .key / .sig files here", "hint")
            return
        w = max(len(os.path.basename(p)) for p in files)
        same = lambda a, b: bool(a) and os.path.abspath(a) == os.path.abspath(b)
        for p in files:
            name = os.path.basename(p)
            label = self.H._pem_file_label(p) or "(not a PEM)"
            mark = ("  ← key" if same(self.key, p) else
                    "  ← pubkey" if same(self.pubkey, p) else "")
            self.say(f"  {name:<{w}}  {label}" + self.theme.paint("prompt", mark))

    def explain(self, rest):
        if not rest:
            self.error("/explain: give an --algo tag or a subcommand")
            return
        what = rest[0]
        path = os.path.join(os.path.dirname(os.path.abspath(self.H.__file__)), "..",
                            "spec", "herradura-protocol-spec.json")
        try:
            with open(path, encoding="utf-8") as f:
                protocols = json.load(f)["protocols"]
        except (OSError, ValueError, KeyError):
            self.error("/explain: spec/herradura-protocol-spec.json is not beside this CLI")
            return
        hits = [p for p in protocols
                if p["id"] == what or p.get("cli_binding", {}).get("algo_tag") == what
                or what in p.get("cli_binding", {}).get("subcommands", [])
                and p.get("cli_binding", {}).get("kind") == "subcommand"]
        if not hits:
            self.error(f"/explain: no protocol entry for {what!r}")
            return
        cols = min(shutil.get_terminal_size((80, 24)).columns, 100) - 4
        for p in hits:
            sec = p.get("security", {})
            status = sec.get("status", "?")
            role = "ok" if status == "production" else "warn"
            self.say(p["name"], "heading")
            self.say(f"  status: " + self.theme.paint(role, status)
                     + f" · quantum-resistant: {sec.get('quantum_resistant', '?')}"
                     + (f" · classical: {sec['classical_security_bits']}"
                        if sec.get("classical_security_bits") else ""))
            for line in textwrap.wrap(sec.get("notes", ""), cols):
                self.say("  " + line)

    # ── running a subcommand ───────────────────────────────────────────
    def prepare(self, toks):
        """The argv to run: context filled, missing required flags asked for,
        one-time state and overwrites confirmed.  None cancels."""
        cmd = toks[0]
        argv = list(toks)
        have = present_flags(argv)
        algos = self.model.algos(cmd)
        if "--algo" not in have and self.algo in algos:
            argv += ["--algo", self.algo]
        algo = flag_value(argv, "--algo")
        for ctx_path, slots in ((self.key, PRIVATE_SLOTS), (self.pubkey, PUBLIC_SLOTS)):
            if not ctx_path:
                continue
            for slot in slots:
                if slot in present_flags(argv) or self.model.action(cmd, slot) is None:
                    continue
                if self.model.accepts_key(cmd, algo, slot, ctx_path):
                    argv += [slot, ctx_path]
                    break
        if "-h" in argv or "--help" in argv:
            return argv
        # A flag the subcommand does not have goes straight to argparse, whose
        # refusal names it; guiding first would ask questions about a line
        # that cannot run.
        known = set(self.model.flags(cmd))
        if any(f not in known for f in present_flags(argv)):
            return argv
        # Guided mode: --algo first (it decides which keys fit), then the rest.
        missing = [a for a in self.model.actions(cmd)
                   if a.required and not (set(a.option_strings) & present_flags(argv))]
        missing.sort(key=lambda a: "--algo" not in a.option_strings)
        for a in missing:
            flag = next(s for s in a.option_strings if s.startswith("--"))
            ans = self.guide(cmd, flag, a, flag_value(argv, "--algo"))
            if not ans:
                self.say("  cancelled; nothing ran", "hint")
                return None
            argv += [flag, ans]
        argv = self._ask_out(cmd, argv)
        if argv is None:
            return None
        if not self._confirm_state(cmd, argv):
            self.say("  cancelled; nothing ran", "hint")
            return None
        return argv

    def guide(self, cmd, flag, action, algo):
        help_ = (action.help or "").split(".")[0]
        if action.choices:
            choices = list(action.choices)
            self.say(f"  {flag}" + (f" — {help_}" if help_ else ""), "heading")
            w = max(len(c) for c in choices) + 6
            per = max(1, (shutil.get_terminal_size((80, 24)).columns - 2) // w)
            for i in range(0, len(choices), per):
                self.say("  " + "".join(f"{j + 1:>3}) {c:<{w - 5}}"
                                        for j, c in enumerate(choices[i:i + per], i)))
            ans = self.ask(f"  {flag} (number or name, empty cancels): ")
            if ans and ans.isdigit() and 1 <= int(ans) <= len(choices):
                return choices[int(ans) - 1]
            if ans and ans not in choices:
                self.error(f"  {ans!r} is not one of the choices")
                return None
            return ans
        fits = [os.path.basename(p) for p in _pem_files()
                if self.model.accepts_key(cmd, algo, flag, p)]
        hint = f" — {help_}" if help_ else ""
        if fits:
            hint += f" (fits: {', '.join(fits[:6])}{', …' if len(fits) > 6 else ''})"
        self.say(f"  {flag}{hint}", "heading")
        return self.ask(f"  {flag} (empty cancels): ")

    def _ask_out(self, cmd, argv):
        """A private key or plaintext is not printed to the terminal unless
        `--out -` was asked for (TODO #467)."""
        if "--out" in present_flags(argv) or self.model.action(cmd, "--out") is None:
            return argv
        secret = cmd == "genpkey" or (cmd == "pkey" and "--pubout" not in argv
                                      and "--text" not in argv)
        if not secret:
            return argv
        self.say("  --out — this writes a private key; give a file, or - to print it here",
                 "heading")
        ans = self.ask("  --out (empty cancels): ")
        if not ans:
            self.say("  cancelled; nothing ran", "hint")
            return None
        return argv + ["--out", ans]

    def _confirm_state(self, cmd, argv):
        if cmd == "threshold-respond":
            nonce = flag_value(argv, "--nonce")
            if nonce and not self.confirm(
                    f"  threshold-respond consumes {nonce}: it answers this one session "
                    "and can never be used again."):
                return False
        if cmd == "sign" and flag_value(argv, "--algo") in ONE_TIME_ALGOS:
            key = flag_value(argv, "--key")
            if not self.confirm(f"  this uses one-time signing state for {key} "
                                f"({key}.idx); a used leaf is never reused."):
                return False
        for a in self.model.actions(cmd):
            flag = next((s for s in a.option_strings if s.startswith("--")), "")
            if a.nargs == 0 or not flag.endswith("out"):
                continue
            path = flag_value(argv, flag)
            if path and path != "-" and os.path.exists(path):
                if not self.confirm(f"  {flag} {path} exists and will be overwritten."):
                    return False
        return True

    def run(self, argv, typed):
        if argv != typed:
            self.say("  ↳ herradura " + shlex.join(redact_argv(argv)), "hint")
        real_out, real_err = sys.stdout, sys.stderr
        spinner = Spinner(self.theme, argv[0], real_err)
        sys.stdout = _Stream(real_out, spinner.stop, self.theme, "out")
        sys.stderr = _Stream(real_err, spinner.stop, self.theme, "err")
        self.H._BEFORE_PROMPT = spinner.stop
        t0 = time.monotonic()
        code = 0
        spinner.start()
        try:
            self.H.main(argv)
        except SystemExit as e:
            code = e.code
        except KeyboardInterrupt:
            code = "interrupted"
        except Exception:
            spinner.stop()
            traceback.print_exc()
            code = 1
        finally:
            spinner.stop()
            self.H._BEFORE_PROMPT = None
            sys.stdout, sys.stderr = real_out, real_err
            sys.stdout.flush()
        el = time.monotonic() - t0
        if isinstance(code, str):
            self.error(code)
            code = 1
        code = code or 0
        if code:
            self.error(f"✗ exit {code}")
        elif el >= 1.0:
            self.say(f"✓ {el:.1f}s", "ok")
        return code

    def handle(self, line):
        """One line.  False ends the session."""
        toks, err = _parse_line(line)
        if toks is None:
            self.error(f"cannot parse the line: {err}")
            return True
        if not toks:
            return True
        if toks[0].startswith("/"):
            return self.slash(toks)
        if toks[0] in ("exit", "quit"):
            return False
        if toks[0] == "shell":
            self.error("already in the shell")
            return True
        if toks[0] not in self.model.parsers:
            self.error(f"{toks[0]}: not a subcommand; /help lists them")
            return True
        argv = self.prepare(toks)
        if argv is not None:
            self.run(argv, toks)
        return True

    def loop(self):
        self._setup_readline()
        self.banner()
        try:
            while True:
                try:
                    line = input(self.prompt())
                except EOFError:
                    print(file=self.out)
                    break
                except KeyboardInterrupt:
                    print(file=self.out)
                    continue
                self._remember(line)
                try:
                    if not self.handle(line):
                        break
                except KeyboardInterrupt:
                    print(file=self.out)
                    self.say("  cancelled", "hint")
        finally:
            self._save_history()
        return 0


def run(H):
    """Entry point from herradura.main (TODO #467)."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("shell: stdin and stdout must both be terminals; for scripts, "
                 "run the subcommands directly")
    if getattr(H, "_IN_SHELL", False):
        sys.exit("shell: already in the shell")
    H._IN_SHELL = True
    try:
        return Shell(H).loop()
    finally:
        H._IN_SHELL = False
