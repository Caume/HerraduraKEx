#!/usr/bin/env bash
# test_shell.sh [python|c|go|java] -- the interactive shell and one-shot secret
# prompts (TODO #467, #471: one design in all four CLIs), driven under a pseudo-terminal (Python's
# stdlib pty).  With no argument it runs every check against each CLI that has
# the shell; a CLI that is not built fails the run (lib_build.sh, TODO #370).
#
# What it holds:
#   - Equivalence: what the shell writes is what the one-shot command writes
#     (pkey --pubout and dgst are deterministic, so byte-for-byte), and a
#     signature made in the shell from session defaults verifies one-shot.
#   - Guided mode and completion offer only what the parser and the key-label
#     table allow.
#   - Secrets: a prompted passphrase is never echoed; a typed one is kept out of
#     history and masked in the equivalent command; the history file is 0600.
#     Control: a non-secret line typed in the same session IS in the history.
#   - Bare launch: a shell on a terminal only; from a pipe or a redirect, usage
#     on stderr and exit 2 with nothing on stdout.
#   - Look: each colour tier emits only its own escape forms; NO_COLOR emits no
#     colour at all; the logo falls back to one line on a narrow terminal.
#   - One-time state and overwrites: declining leaves the file untouched;
#     accepting runs the command (the control that the prompt is the gate).
#   - One-shot prompts: --passphrase without a value prompts twice when setting,
#     a mismatch is refused, and off a terminal it is refused by name.
set -uo pipefail

SCRIPT_DIR="$(dirname "$0")"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PY="$ROOT/src/python/herradura_cli.py"

if [ $# -eq 0 ]; then
    . "$SCRIPT_DIR/lib_build.sh"
    hkx_require_built c go java
    rc=0
    HKX_SHELL_TRANSCRIPTS=$(mktemp -d); export HKX_SHELL_TRANSCRIPTS
    for t in python c go java; do
        echo "=== $t ==="
        bash "$0" "$t" || rc=1
    done
    # TODO #471: one design, so one transcript.  The same scripted session,
    # with the CLI's name and target word normalised, must read the same in
    # every CLI: banner, status, help, /explain, /keys, guided prompts, the
    # echoed one-shot command, verdict lines and the exit line.
    echo "=== conformance ==="
    for t in c go java; do
        if cmp -s "$HKX_SHELL_TRANSCRIPTS/python.txt" "$HKX_SHELL_TRANSCRIPTS/$t.txt"; then
            echo "[PASS] the $t shell's transcript is identical to the Python shell's"
        else
            echo "[FAIL] the $t shell's transcript differs from the Python shell's:"
            diff "$HKX_SHELL_TRANSCRIPTS/python.txt" "$HKX_SHELL_TRANSCRIPTS/$t.txt" | head -20
            rc=1
        fi
    done
    rm -rf "$HKX_SHELL_TRANSCRIPTS"
    exit $rc
fi

# The CLI under test, its name in the echoed one-shot command, the first line
# of its usage text, and how it reports a missing input file.
# SLOW: --kdf-iterations for a genpkey that runs about a second (Python's
# PBKDF2 is ~100x slower than the compiled CLIs').
SLOW=40000
case "$1" in
    python) CLI=(python3 "$PY"); NAME=herradura_py; USAGE_RE='^usage: herradura_py'
            MISSING='c1: No such file'; SLOW=1500 ;;
    c)      CLI=("${HKX_C_CLI:-$ROOT/bin/herradura_c}"); NAME=herradura_c
            USAGE_RE='^Usage: herradura_c '; MISSING='cannot open: ag' ;;
    go)     CLI=("${HKX_GO_CLI:-$ROOT/bin/herradura_go}"); NAME=herradura_go
            USAGE_RE='^Usage: herradura_go'; MISSING='open ag: no such file' ;;
    java)   CLI=(java -cp "$ROOT/bin/java" herradurakex.HerraduraCli); NAME=herradura_java
            USAGE_RE='^Usage: herradura_java '; MISSING=': c1' ;;
    *)      echo "usage: $0 [python|c|go|java]" >&2; exit 2 ;;
esac
CLI_JSON=$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${CLI[@]}")
export CLI_JSON

TMP=$(mktemp -d)
[ -n "${HKX_KEEP_TMP:-}" ] && echo "keeping $TMP" || trap 'rm -rf "$TMP"' EXIT

PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
check() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2"; fi; }

if ! python3 -c 'import pty' 2>/dev/null; then
    echo "n/a: no pty module on this platform; nothing ran"
    exit 2
fi

# ── the pty driver ─────────────────────────────────────────────────────────
cat > "$TMP/drive.py" <<'EOF'
"""drive.py SPEC.json OUT -- run argv under a pty, answer each awaited text
with its reply once output has gone quiet, and write the raw transcript to OUT.
Exit status: the child's, or 125 if a step never came."""
import fcntl, json, os, pty, re, select, struct, sys, termios, time
spec = json.load(open(sys.argv[1]))
env = dict(os.environ)
env.pop("NO_COLOR", None); env.pop("COLORTERM", None)
env.update(spec.get("env", {}))
for k in [k for k, v in env.items() if v is None]:      # JSON null: unset it
    env.pop(k)
cols = spec.get("cols", 100)
pid, fd = pty.fork()
if pid == 0:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 40, cols, 0, 0))
    os.chdir(spec["cwd"])
    os.execvpe(spec["argv"][0], spec["argv"], env)
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|[\x01\x02]")
out, mark, i, t0 = b"", 0, 0, time.time()
steps = spec["steps"]
watch, hits = spec.get("watch", "").encode(), set()
def scan():
    # Every process's argv, looking for the watched text (a typed secret).
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                if watch in open(f"/proc/{p}/cmdline", "rb").read():
                    hits.add(p)
            except OSError:
                pass
while time.time() - t0 < spec.get("timeout", 120):
    if watch:
        scan()
    r, _, _ = select.select([fd], [], [], 0.15)
    if r:
        try:
            d = os.read(fd, 65536)
        except OSError:
            break
        if not d:
            break
        out += d
    elif i < len(steps):
        want, send = steps[i]
        if send.startswith("@mode "):
            # TODO #481: not typed; the file's mode NOW, while the shell runs.
            if ANSI.sub(b"", out[mark:]).rstrip(b" ").endswith(want.rstrip(" ").encode()):
                try:
                    m = "%o" % (os.lstat(send[6:]).st_mode & 0o777)
                except OSError:
                    m = "missing"
                open(sys.argv[2] + ".modes", "a").write(m + "\n")
                i += 1
            continue
        if ANSI.sub(b"", out[mark:]).rstrip(b" ").endswith(want.rstrip(" ").encode()):
            os.write(fd, send.encode("utf-8").decode("unicode_escape").encode("latin-1"))
            i += 1
            time.sleep(0.05)
            mark = len(out)
    else:
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                break
        except ChildProcessError:
            break
open(sys.argv[2], "wb").write(out)
if watch:
    open(sys.argv[2] + ".hits", "w").write("".join(h + "\n" for h in sorted(hits)))
try:
    _, st = os.waitpid(pid, 0) if i == len(steps) else (os.kill(pid, 9) or os.waitpid(pid, 0))
except ChildProcessError:
    sys.exit(0)
code = os.waitstatus_to_exitcode(st)
sys.exit(125 if i < len(steps) else code)
EOF

# session NAME CWD ENVJSON COLS STEP...   (STEP is "await|reply"; \n, \t, \x04 escapes)
session() {
    local name=$1 cwd=$2 envj=$3 cols=$4; shift 4
    python3 - "$TMP/$name.json" "$cwd" "$envj" "$cols" "$@" <<'EOF'
import json, sys
path, cwd, envj, cols = sys.argv[1:5]
steps = [s.split("|", 1) for s in sys.argv[5:]]
import os
argv = json.loads(os.environ["CLI_JSON"]) + (json.loads(envj).pop("_args", []))
env = json.loads(envj); env.pop("_args", None)
watch = env.pop("_watch", "")
json.dump({"argv": argv, "cwd": cwd, "env": env, "cols": int(cols), "steps": steps,
           "watch": watch}, open(path, "w"))
EOF
    local rc=0
    python3 "$TMP/drive.py" "$TMP/$name.json" "$TMP/$name.out" || rc=$?
    echo "$rc" > "$TMP/$name.rc"
}
plain() { python3 -c 'import re,sys; sys.stdout.write(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|[\x01\x02\r]", "", open(sys.argv[1], encoding="utf-8", errors="replace").read()))' "$1"; }
has()   { grep -qF -- "$2" < <(plain "$TMP/$1.out"); }
P='herradura'          # every prompt starts with it and ends with "› "

W="$TMP/w"; mkdir -p "$W"
HIST="$W/hist"
printf 'hello shell\n' > "$W/m.txt"
printf 'pw-file-secret\n' > "$W/pw"

# ── 1. accept controls: the one-shot CLI, outside any shell ────────────────
"${CLI[@]}" genpkey --algo hpks --out "$W/a.pem" 2>/dev/null
"${CLI[@]}" pkey --in "$W/a.pem" --pubout --out "$W/one.pub"
"${CLI[@]}" dgst --in "$W/m.txt" --out "$W/one.dg"
[ -s "$W/one.pub" ] && [ -s "$W/one.dg" ]; check $? "one-shot pkey --pubout and dgst write their outputs (the controls)"

# ── 2. a working session: defaults, guided --out, equivalence ──────────────
: > "$HIST"; chmod 644 "$HIST"
session main "$W" "{\"HERRADURA_HISTORY\": \"$HIST\", \"TERM\": \"xterm-256color\", \"COLORTERM\": \"truecolor\", \"_args\": [\"shell\"]}" 100 \
    "› |pkey --in a.pem --pubout --out sh.pub\n" \
    "› |dgst --in m.txt --out sh.dg\n" \
    "› |/algo hpks\n" \
    "› |/use key a.pem\n" \
    "› |/use pubkey one.pub\n" \
    "› |sign --in m.txt\n" \
    "(empty cancels): |sh.sig\n" \
    "› |verify --in m.txt --sig sh.sig\n" \
    "› |verify --in one.pub --sig sh.sig\n" \
    "› |dgst --in InlineMarker.txt --out nothing.dg\n" \
    "› |genpkey --passphrase InlineSecret2 --kdf-iterations 7 --out f.pem\n" \
    "› |genpkey --passphrase -4242 --kdf-iterations 7 --out g.pem\n" \
    "› |genpkey --passphrase --kdf-iterations 7 --out e.pem\n" \
    "passphrase: |PromptSecret3\n" \
    "(again): |PromptSecret3\n" \
    "› |/exit\n"
[ "$(cat "$TMP/main.rc")" = 0 ]; check $? "shell session ran every step and exited 0"
cmp -s "$W/one.pub" "$W/sh.pub"; check $? "equivalence: shell pkey --pubout is byte-identical to one-shot"
cmp -s "$W/one.dg" "$W/sh.dg"; check $? "equivalence: shell dgst is byte-identical to one-shot"
"${CLI[@]}" verify --algo hpks --pubkey "$W/one.pub" --in "$W/m.txt" --sig "$W/sh.sig" >/dev/null 2>&1
check $? "a signature made in the shell from /use and /algo defaults verifies one-shot"
has main "↳ $NAME sign --in m.txt --algo hpks --key a.pem --out sh.sig"
check $? "the filled-in sign line is echoed as its one-shot command"
has main "Signature OK"; check $? "verify from session defaults prints Signature OK"
has main "✗ exit 1"; check $? "a failing verify reports its exit status and returns to the prompt"
[ -s "$W/e.pem" ] && [ -s "$W/f.pem" ]; check $? "prompted and typed passphrases both produce encrypted keys"
"${CLI[@]}" pkey --decrypt --passphrase-file <(printf 'InlineSecret2\n') --in "$W/f.pem" --out "$W/f.plain" 2>/dev/null
check $? "the typed passphrase reaches the action intact"
"${CLI[@]}" pkey --decrypt --passphrase-file <(printf 'PromptSecret3\n') --in "$W/e.pem" --out "$W/e.plain" 2>/dev/null
check $? "the prompted passphrase is the one the key was encrypted under"
! has main "PromptSecret3"; check $? "a prompted passphrase is never echoed to the terminal"
grep -q 'genpkey --passphrase-file - --kdf-iterations 7 --out f.pem --algo hpks' < <(grep '↳' <(plain "$TMP/main.out"))
check $? "the equivalent command shows --passphrase-file - in place of a typed secret"
! grep -q InlineSecret2 < <(grep '↳' <(plain "$TMP/main.out"))
check $? "the equivalent command never shows the typed secret"
grep -q InlineMarker "$HIST"; check $? "control: a non-secret line from the same session is in the history"
! grep -q -e InlineSecret2 -e PromptSecret3 -e 4242 "$HIST"
check $? "no secret reaches the history file"
[ -s "$W/g.pem" ] && grep -q 'genpkey --passphrase-file - --kdf-iterations 7 --out g.pem' < <(grep '↳' <(plain "$TMP/main.out")) \
    && ! grep -q 4242 < <(grep '↳' <(plain "$TMP/main.out"))
check $? "a secret argparse takes although it starts with '-' (-4242) is masked too"
[ "$(stat -c %a "$HIST")" = 600 ]; check $? "the history file is narrowed to 0600"

# ── 3. guided mode and completion ──────────────────────────────────────────
session guide "$W" "{\"HERRADURA_HISTORY\": \"$TMP/h2\", \"TERM\": \"xterm\", \"_args\": [\"shell\"]}" 100 \
    "› |/algo hpks\n" \
    "› |sign --in m.txt\n" \
    "--key (empty cancels): |\n" \
    "› |genpk\t" \
    "genpkey |--algo hpks-w\t" \
    "hpks-wots |\x15\n" \
    "› |/al\t" \
    "/algo |-\n" \
    "› |genpkey\n" \
    "(number or name, empty cancels): |\n" \
    "› |\x04"
[ "$(cat "$TMP/guide.rc")" = 0 ]; check $? "guided session ran, Ctrl-D exits 0"
grep -q "fits: a.pem" < <(plain "$TMP/guide.out" | grep -F -- "--key")
check $? "guided --key offers the private key that fits"
! grep -q "one.pub" < <(plain "$TMP/guide.out" | grep -F -- "fits:")
check $? "guided --key does not offer a public key"
has guide "cancelled; nothing ran"; check $? "an empty guided answer cancels without running"
has guide "genpkey --algo hpks-wots"; check $? "Tab completes the subcommand and its --algo tag"
has guide "/algo -"; check $? "Tab completes a slash command"
grep -qE '[0-9]+\) hpks ' < <(plain "$TMP/guide.out"); check $? "guided --algo lists the parser's choices, numbered"

# ── 4. one-time state and overwrites ───────────────────────────────────────
printf 'nonce-bytes\n' > "$W/n.pem"; printf 'old\n' > "$W/old.dg"
cp "$W/n.pem" "$W/n.orig"; cp "$W/old.dg" "$W/old.orig"
session state "$W" "{\"HERRADURA_HISTORY\": \"$TMP/h3\", \"_args\": [\"shell\"]}" 100 \
    "› |threshold-respond --key a.pem --commits c1 --aggregate ag --nonce n.pem --in m.txt --out p.pem\n" \
    "[y/N] |n\n" \
    "› |dgst --in m.txt --out old.dg\n" \
    "[y/N] |\n" \
    "› |threshold-respond --key a.pem --commits c1 --aggregate ag --nonce n.pem --in m.txt --out p.pem\n" \
    "[y/N] |y\n" \
    "› |dgst --in m.txt --out old.dg\n" \
    "[y/N] |y\n" \
    "› |/exit\n"
[ "$(cat "$TMP/state.rc")" = 0 ]; check $? "state session ran every step"
has state "consumes n.pem"; check $? "threshold-respond asks before consuming the nonce"
cmp -s "$W/n.pem" "$W/n.orig"; check $? "declining (and the failing accepted run) leaves the nonce file untouched"
has state "$MISSING"; check $? "control: accepting runs threshold-respond (here it fails on the missing inputs)"
has state "old.dg exists and will be overwritten"; check $? "an existing --out asks before overwriting"
cmp -s "$W/old.dg" "$W/one.dg"; check $? "accepting the overwrite writes the digest; declining had not"

# ── 5. look: colour tiers, NO_COLOR, logo width ────────────────────────────
for t in true 256 16 none narrow; do
    case $t in
        true)   e="{\"COLORTERM\": \"truecolor\", \"TERM\": \"xterm-256color\"" ; c=100 ;;
        256)    e="{\"TERM\": \"xterm-256color\"" ; c=100 ;;
        16)     e="{\"TERM\": \"xterm\"" ; c=100 ;;
        none)   e="{\"NO_COLOR\": \"1\", \"COLORTERM\": \"truecolor\", \"TERM\": \"xterm-256color\"" ; c=100 ;;
        narrow) e="{\"TERM\": \"xterm-256color\"" ; c=40 ;;
    esac
    session "look_$t" "$W" "$e, \"HERRADURA_HISTORY\": \"$TMP/h4\", \"_args\": [\"shell\"]}" "$c" \
        "› |verify --algo hpks --pubkey one.pub --in m.txt --sig sh.sig\n" "› |/exit\n"
done
o() { cat "$TMP/look_$1.out"; }
grep -q $'\e\[38;2;' < <(o true) && ! grep -q $'\e\[38;5;' < <(o true)
check $? "truecolor tier: 38;2 colours only"
grep -q $'\e\[38;5;' < <(o 256) && ! grep -q $'\e\[38;2;' < <(o 256)
check $? "256 tier: 38;5 colours only"
grep -qE $'\e\[(3[0-7]|9[0-7])m' < <(o 16) && ! grep -qE $'\e\[38;[25];' < <(o 16)
check $? "16 tier: basic colours only"
! grep -qE $'\e\[[0-9;]*m' < <(o none); check $? "NO_COLOR: no colour escape at all"
has look_true "█▀█ ▄▀█"; check $? "logo: the wordmark on a wide colour terminal"
has look_none "Herradura v" && ! grep -qF "█" < <(o none); check $? "logo: one-line banner under NO_COLOR"
has look_narrow "Herradura v" && ! grep -qF "█" < <(o narrow); check $? "logo: one-line banner below 45 columns"
grep -q $'\e\[38;2;34;211;238mSignature OK' < <(o true); check $? "the verdict keeps its text and takes the success colour"

# ── 6. bare launch and refusals ────────────────────────────────────────────
session bare "$W" "{\"HERRADURA_HISTORY\": \"$TMP/h5\"}" 100 "› |/exit\n"
[ "$(cat "$TMP/bare.rc")" = 0 ] && has bare "/help for commands"
check $? "bare herradura on a terminal starts the shell"
rc=0; "${CLI[@]}" < /dev/null > "$TMP/bare.stdout" 2> "$TMP/bare.stderr" || rc=$?
[ "$rc" = 2 ] && [ ! -s "$TMP/bare.stdout" ] && grep -qE "$USAGE_RE" "$TMP/bare.stderr"
check $? "bare herradura from a pipe: usage on stderr, exit 2, nothing on stdout"
# stdin a terminal, stdout a file: still no shell.
rc=0; python3 - "$TMP/redir.stdout" <<'EOF2' || rc=$?
import json, os, pty, sys
argv = json.loads(os.environ["CLI_JSON"])
pid, fd = pty.fork()
if pid == 0:
    out = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(out, 1)
    os.execvp(argv[0], argv)
while True:
    try:
        if not os.read(fd, 4096):
            break
    except OSError:
        break
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
EOF2
[ "$rc" = 2 ] && [ ! -s "$TMP/redir.stdout" ]
check $? "bare herradura with stdout redirected: exit 2, no shell"
rc=0; "${CLI[@]}" shell < /dev/null > /dev/null 2> "$TMP/sh.err" || rc=$?
[ "$rc" != 0 ] && grep -q "must both be terminals" "$TMP/sh.err"
check $? "herradura shell off a terminal is refused by name"

# ── 7. one-shot secret prompts, no shell ───────────────────────────────────
session os_set "$W" "{\"_args\": [\"genpkey\", \"--algo\", \"hpks\", \"--passphrase\", \"--kdf-iterations\", \"7\", \"--out\", \"os.pem\"]}" 100 \
    "passphrase: |Os1\n" "(again): |Os1\n"
[ "$(cat "$TMP/os_set.rc")" = 0 ] && [ -s "$W/os.pem" ] && ! has os_set "Os1"
check $? "one-shot genpkey --passphrase prompts twice, echo off"
session os_bad "$W" "{\"_args\": [\"genpkey\", \"--algo\", \"hpks\", \"--passphrase\", \"--out\", \"bad.pem\"]}" 100 \
    "passphrase: |One\n" "(again): |Two\n"
[ "$(cat "$TMP/os_bad.rc")" = 1 ] && [ ! -e "$W/bad.pem" ] && has os_bad "the two --passphrase entries differ"
check $? "two entries that differ are refused and no key is written"
session os_use "$W" "{\"_args\": [\"pkey\", \"--decrypt\", \"--passphrase\", \"--in\", \"os.pem\", \"--out\", \"os.plain\"]}" 100 \
    "passphrase: |Os1\n"
[ "$(cat "$TMP/os_use.rc")" = 0 ] && grep -q 'BEGIN HERRADURA HPKS PRIVATE KEY' "$W/os.plain"
check $? "one-shot pkey --decrypt --passphrase prompts once and decrypts"
rc=0; printf 'Os1\n' | "${CLI[@]}" pkey --decrypt --passphrase-file - --in "$W/os.pem" --out "$W/os.p2" 2>/dev/null || rc=$?
[ "$rc" = 0 ]; check $? "control: --passphrase-file - reads the secret from a pipe"
rc=0; printf 'Os1\n' | "${CLI[@]}" pkey --decrypt --passphrase --in "$W/os.pem" --out "$W/os.p3" 2> "$TMP/os.err" || rc=$?
[ "$rc" = 1 ] && [ ! -e "$W/os.p3" ] && grep -q "given without a value and stdin is not a terminal" "$TMP/os.err"
check $? "--passphrase without a value off a terminal is refused by name, never read from the pipe"

# ── 8. isolation: one action never leaks into the next (TODO #471) ─────────
# Python, Go and Java run every action in the shell's own process, C in a
# fork; an exit, a refusal or a parse error inside one action must end THAT
# action only.  Each failure kind first, then two actions whose outputs must
# be byte-identical to the one-shot controls of section 1.
session iso "$W" "{\"HERRADURA_HISTORY\": \"$TMP/h8\", \"TERM\": \"xterm\", \"_args\": [\"shell\"]}" 100 \
    "› |verify --algo hpks --pubkey one.pub --in one.pub --sig sh.sig\n" \
    "› |dgst --in m.txt --bogus-flag x --out bogus.dg\n" \
    "› |pkey --in no-such.pem --out x.pem\n" \
    "› |dgst --in m.txt --digest\n" \
    "› |pkey --in a.pem --pubout --out iso.pub\n" \
    "› |dgst --in m.txt --out iso.dg\n" \
    "› |/exit\n"
[ "$(cat "$TMP/iso.rc")" = 0 ]; check $? "a session survives a failed verify, an unknown flag, a missing file and a parse error"
[ "$(plain "$TMP/iso.out" | grep -c '✗ exit')" = 4 ]; check $? "each of the four failures reports its own exit status"
cmp -s "$W/one.pub" "$W/iso.pub" && cmp -s "$W/one.dg" "$W/iso.dg"
check $? "after them, two actions write exactly what the one-shot commands write"

# ── 9. no process carries a typed secret (TODO #471) ───────────────────────
# A typed secret is an in-memory argument: no process the shell starts may
# have it in its argv, where any local user can read it.  The driver scans
# every process's /proc/PID/cmdline while the session runs, through a genpkey
# slow enough to be seen.  Control first: the same secret in a ONE-SHOT argv
# is seen, so the scan fires.
if [ -r /proc/self/cmdline ]; then
    session ps_ctl "$W" "{\"_watch\": \"WatchedSecret7\", \"_args\": [\"genpkey\", \"--algo\", \"hpks\", \"--passphrase\", \"WatchedSecret7\", \"--kdf-iterations\", \"$SLOW\", \"--out\", \"ps1.pem\"]}" 100
    [ -s "$TMP/ps_ctl.out.hits" ]; check $? "control: the process scan sees a secret given in a one-shot argv"
    session ps "$W" "{\"HERRADURA_HISTORY\": \"$TMP/h9\", \"TERM\": \"xterm\", \"_watch\": \"WatchedSecret8\", \"_args\": [\"shell\"]}" 100 \
        "› |genpkey --algo hpks --passphrase WatchedSecret8 --kdf-iterations $SLOW --out ps2.pem\n" \
        "› |/exit\n"
    [ "$(cat "$TMP/ps.rc")" = 0 ] && [ -s "$W/ps2.pem" ] && [ ! -s "$TMP/ps.out.hits" ]
    check $? "a secret typed on a shell line is in no process's argv while its action runs"
else
    echo "n/a: no /proc on this platform; the process scan did not run"
fi

# ── 9b. a name or label another user chose cannot drive the terminal ───────
# TODO #479: /keys printed every artifact's file name and PEM label raw, so a
# peer's public key labelled `ESC]0;... BEL ESC[2J ...` retitled the terminal
# and cleared it.  A label holding a byte outside 0x20-0x7E is now no label
# ("(not a PEM)"), a file name's control bytes are shown as \xNN, and Tab
# completion never offers such a name.  The genuine key beside them is the
# accept-control: its label must still be listed.
W2="$TMP/w2"; mkdir -p "$W2"
cp "$W/one.pub" "$W2/good.pub"
python3 - "$W/one.pub" "$W2/evil.pub" <<'PY'
import re, sys
t = open(sys.argv[1]).read()
open(sys.argv[2], "w").write(re.sub(r"-----(BEGIN|END) [^-]+-----",
    lambda m: "-----%s \x1b]0;pwnedLabel\x07\x1b[2J HERRADURA HPKS PUBLIC KEY-----" % m.group(1), t))
PY
cp "$W/one.pub" "$W2/$(printf 'n\033]0;pwnedName\007.pem')"
session esc "$W2" "{\"HERRADURA_HISTORY\": \"$TMP/h9b\", \"NO_COLOR\": \"1\", \"_args\": [\"shell\"]}" 100 \
    "› |/keys\n" \
    "› |/use key n\t\x03" \
    "› |/exit\n"
[ "$(cat "$TMP/esc.rc")" = 0 ]; check $? "the session with crafted names and labels ran every step"
! grep -qa $'\033]0;pwned' "$TMP/esc.out"
check $? "no crafted OSC sequence (label or file name) reaches the terminal"
grep -qF 'n\x1b]0;pwnedName\x07.pem' < <(plain "$TMP/esc.out")
check $? "/keys shows a file name's control bytes as \\xNN"
grep -qF '(not a PEM)' < <(plain "$TMP/esc.out" | grep -E '^  evil\.pub ')
check $? "/keys lists a label holding control bytes as (not a PEM)"
grep -qF 'HERRADURA HPKS PUBLIC KEY' < <(plain "$TMP/esc.out" | grep -E '^  good\.pub ')
check $? "accept-control: /keys still lists a genuine key's label"

# ── 9c. the history file: narrowed first, never through a link, no HOME ───
# TODO #481, one rule in all four shells.  Each check fails on the code before
# #481 in at least one shell (Python narrowed only after saving; all four
# narrowed a link's target and read it; all four wrote ./.herradura_history
# with HOME unset).
HW="$TMP/h_wide"; printf 'OldWideLine\n' > "$HW"; chmod 644 "$HW"
session hwide "$W" "{\"HERRADURA_HISTORY\": \"$HW\", \"NO_COLOR\": \"1\", \"_args\": [\"shell\"]}" 100 \
    "› |@mode $HW" \
    "› |/history\n" \
    "› |/algo hpks\n" \
    "› |/exit\n"
[ "$(cat "$TMP/hwide.rc")" = 0 ]; check $? "the wide-history session ran every step"
[ "$(head -n 1 "$TMP/hwide.out.modes" 2>/dev/null)" = 600 ]
check $? "a 0644 history file is 0600 while the shell runs, before its first save"
grep -qF OldWideLine < <(plain "$TMP/hwide.out")
check $? "accept-control: the narrowed history file was read"
grep -qF '/algo hpks' "$HW" && [ "$(stat -c %a "$HW")" = 600 ]
check $? "accept-control: the session's lines are saved to it, still 0600"

HT="$TMP/h_target"; printf 'TargetLine\n' > "$HT"; chmod 644 "$HT"
ln -s "$HT" "$TMP/h_link"
session hlink "$W" "{\"HERRADURA_HISTORY\": \"$TMP/h_link\", \"NO_COLOR\": \"1\", \"_args\": [\"shell\"]}" 100 \
    "› |/algo hpks\n" \
    "› |/history\n" \
    "› |/exit\n"
[ "$(cat "$TMP/hlink.rc")" = 0 ]; check $? "the linked-history session ran every step"
[ "$(stat -c %a "$HT")" = 644 ]
check $? "a symlinked history file leaves its target's mode alone"
[ "$(cat "$HT")" = TargetLine ]
check $? "a symlinked history file's target is not written"
! grep -qF TargetLine < <(plain "$TMP/hlink.out")
check $? "a symlinked history file is not read"
grep -qF "h_link is a symbolic link: history is kept for this session only" < <(plain "$TMP/hlink.out")
check $? "a symlinked history file is reported once at start"
[ "$(plain "$TMP/hlink.out" | grep -cF 'is a symbolic link')" = 1 ]
check $? "the symlink notice is said once, not per line"

NH="$TMP/nohome"; mkdir -p "$NH"
session nohome "$NH" "{\"HOME\": null, \"HERRADURA_HISTORY\": null, \"NO_COLOR\": \"1\", \"_args\": [\"shell\"]}" 100 \
    "› |/algo hpks\n" \
    "› |/history\n" \
    "› |/exit\n"
[ "$(cat "$TMP/nohome.rc")" = 0 ]; check $? "the HOME-unset session ran every step"
[ -z "$(ls -A "$NH")" ]
check $? "with HOME unset no history file is created in the working directory"
grep -qE '^  \/algo hpks$' < <(plain "$TMP/nohome.out")
check $? "accept-control: with HOME unset the session's own history still works"

# ── 10. the transcript every shell must print the same (TODO #471) ─────────
session conf "$W" "{\"HERRADURA_HISTORY\": \"$TMP/h10\", \"NO_COLOR\": \"1\", \"HOME\": \"$W\", \"_args\": [\"shell\"]}" 100 \
    "› |/help\n" \
    "› |/help sign\n" \
    "› |/explain hpks\n" \
    "› |/algo hpks\n" \
    "› |/use pubkey one.pub\n" \
    "› |/keys\n" \
    "› |sign --in m.txt\n" \
    "(empty cancels): |\n" \
    "› |dgst --in m.txt --out old.dg\n" \
    "[y/N] |n\n" \
    "› |verify --in m.txt --sig sh.sig\n" \
    "› |/nonsense\n" \
    "› |frobnicate\n" \
    "› |/exit\n"
[ "$(cat "$TMP/conf.rc")" = 0 ]; check $? "the conformance session ran every step"
if [ -n "${HKX_SHELL_TRANSCRIPTS:-}" ]; then
    # Timing is not part of the design: a spinner frame (drawn once an action
    # passes the spinner delay, then wiped with \r ESC[K) and the elapsed-time
    # line (once it passes a second) come and go with the machine's load, so
    # both are dropped from the RAW output before the transcripts are compared.
    python3 - "$TMP/conf.out" <<'PY' | sed -e "s/↳ $NAME /↳ PROG /g" -e "s/· $1 ·/· TARGET ·/g" \
        -e "s/ $1 · / TARGET · /g" > "$HKX_SHELL_TRANSCRIPTS/$1.txt"
import re, sys
t = open(sys.argv[1], "rb").read().decode("utf-8", "replace")   # bytes: keep each lone \r
t = re.sub(r"\r(?:\x1b\[[0-9;]*m)*[\u2800-\u28ff](?:\x1b\[[0-9;]*m)* [^\r\n]*?\x1b\[K", "", t)
t = re.sub(r"\r\x1b\[K", "", t)
t = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|[\x01\x02\r]", "", t)
t = re.sub(r"(?m)^✓ [0-9.]+s\n", "", t)
sys.stdout.write(t)
PY
fi

echo
echo "Results ($1): $PASS PASS / $FAIL FAIL"
[ "$FAIL" = 0 ]
