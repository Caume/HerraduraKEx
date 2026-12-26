#!/usr/bin/env bash
# test_signal_restore.sh [python|c|go|java] -- a shell or secret prompt killed by
# a signal gives the terminal back (TODO #480).
#
# Each case runs the CLI on a pseudo-terminal (Python's stdlib pty; no new
# dependency), waits until the CLI has changed the terminal (the shell's line
# editor turns ICANON and ECHO off; a --passphrase prompt turns ECHO off),
# sends the signal, and then asserts, on the terminal itself:
#   - ECHO and ICANON are back on, exactly as they were before the CLI ran;
#   - the CLI died OF the signal (or, for the JVM, exited 128+N after its
#     shutdown hooks): the signal is re-raised, not swallowed.
# Cases: SIGTERM, SIGHUP and SIGQUIT at the shell's prompt; SIGTERM at a
# one-shot --passphrase prompt; SIGTERM at a --passphrase prompt that a command
# typed IN the shell raised.
#
# Control: before any CLI runs, the same driver kills a stand-in program that
# leaves the terminal raw and does not restore it, and the checks must FAIL on
# it, so a harness that cannot see a broken terminal cannot pass.
set -uo pipefail

SCRIPT_DIR="$(dirname "$0")"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PY="$ROOT/src/python/herradura_cli.py"

if [ $# -eq 0 ]; then
    . "$SCRIPT_DIR/lib_build.sh"
    hkx_require_built c go java
    rc=0
    for t in python c go java; do
        echo "=== $t ==="
        bash "$0" "$t" || rc=1
    done
    exit $rc
fi

case "$1" in
    python) CLI=(python3 "$PY") ;;
    c)      CLI=("${HKX_C_CLI:-$ROOT/bin/herradura_c}") ;;
    go)     CLI=("${HKX_GO_CLI:-$ROOT/bin/herradura_go}") ;;
    java)   CLI=(java -cp "$ROOT/bin/java" herradurakex.HerraduraCli) ;;
    *)      echo "usage: $0 [python|c|go|java]" >&2; exit 2 ;;
esac
CLI_NAME=$1

if ! python3 -c 'import pty, termios' 2>/dev/null; then
    echo "n/a: no pty/termios module on this platform; nothing ran"
    exit 2
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# Never touch the user's own history file.
export HOME="$TMP" HERRADURA_HISTORY="$TMP/history"

cat > "$TMP/drive.py" <<'PYEOF'
"""drive.py SIG MODE TYPED -- ARGV...

Runs ARGV on a fresh pty, waits until the terminal's lflags show MODE (raw:
ICANON and ECHO off; noecho: ECHO off), typing TYPED first if given (once the
terminal is raw), sends SIG, and prints one line:
    status=<signaled:N|exited:N|timeout> echo=<0|1> icanon=<0|1> same=<0|1>
same=1 when every termios field is what it was before the program started."""
import fcntl, os, select, signal, sys, termios, time

sig = getattr(signal, sys.argv[1])
mode, typed, argv = sys.argv[2], sys.argv[3], sys.argv[5:]
master, slave = os.openpty()
before = termios.tcgetattr(slave)
pid = os.fork()
if pid == 0:
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    for fd in (0, 1, 2):
        os.dup2(slave, fd)
    os.close(master)
    os.execvp(argv[0], argv)

def lflag():
    return termios.tcgetattr(slave)[3]

def drain(t):
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                os.read(master, 65536)
            except OSError:
                return

def wait_for(pred, limit=60.0):
    end = time.time() + limit
    while time.time() < end:
        drain(0.05)
        if pred():
            return True
    return False

raw = lambda: not (lflag() & termios.ICANON) and not (lflag() & termios.ECHO)
noecho = lambda: not (lflag() & termios.ECHO) and bool(lflag() & termios.ICANON)
if typed:                       # a command typed at the shell's prompt
    ok = wait_for(raw)
    if ok:
        os.write(master, typed.encode())
        ok = wait_for(noecho)
else:
    ok = wait_for(raw if mode == "raw" else noecho)
if not ok:
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    print("status=timeout echo=- icanon=- same=-")
    sys.exit(0)
drain(0.3)          # let the program settle in its read
os.kill(pid, sig)
end, st = time.time() + 30, None
while time.time() < end:
    drain(0.05)
    p, s = os.waitpid(pid, os.WNOHANG)
    if p:
        st = s
        break
if st is None:
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    status = "timeout"
elif os.WIFSIGNALED(st):
    status = "signaled:%d" % os.WTERMSIG(st)
else:
    status = "exited:%d" % os.WEXITSTATUS(st)
after = termios.tcgetattr(slave)
print("status=%s echo=%d icanon=%d same=%d" % (
    status, bool(after[3] & termios.ECHO), bool(after[3] & termios.ICANON),
    int(after == before)))
PYEOF

# A stand-in that does what the bug does: raw mode, then wait, never restore.
cat > "$TMP/broken.py" <<'PYEOF'
import sys, termios, time
fd = 0
t = termios.tcgetattr(fd)
t[3] &= ~(termios.ICANON | termios.ECHO)
termios.tcsetattr(fd, termios.TCSANOW, t)
time.sleep(60)
PYEOF

PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }

# verdict SIGNAME LINE -> 0 when the terminal is restored and the CLI died of
# SIGNAME.  Go re-raises SIGQUIT into its runtime's own SIGQUIT exit (a stack
# dump, status 2), which is that signal's default there; nothing else passes.
verdict() {
    local n; n=$(python3 -c "import signal,sys; print(int(getattr(signal, sys.argv[1])))" "$1")
    case "$2" in
        *"echo=1 icanon=1 same=1"*) ;;
        *) return 1 ;;
    esac
    case "$2" in
        *"status=signaled:$n "*|*"status=exited:$((128 + n)) "*) return 0 ;;
    esac
    if [ "$CLI_NAME" = go ] && [ "$1" = SIGQUIT ]; then
        case "$2" in *"status=exited:2 "*) return 0 ;; esac
    fi
    return 1
}

drive() { python3 "$TMP/drive.py" "$@"; }

# ── control: the checks must fire on a program that leaves the terminal raw ──
out=$(drive SIGTERM raw "" -- python3 "$TMP/broken.py")
if verdict SIGTERM "$out"; then
    fail "control: a program that leaves the terminal raw is caught ($out)"
else
    pass "control: a program that leaves the terminal raw is caught"
fi

# ── the shell's line editor ────────────────────────────────────────────────
for s in SIGTERM SIGHUP SIGQUIT; do
    if [ "$CLI_NAME" = java ] && [ "$s" = SIGQUIT ]; then
        # The JVM answers SIGQUIT with a thread dump and keeps running, so
        # nothing ends and there is nothing to restore.  Not scored.
        echo "n/a: SIGQUIT at the java shell prompt (the JVM's thread-dump signal; it does not exit)"
        continue
    fi
    out=$(drive "$s" raw "" -- "${CLI[@]}")
    if verdict "$s" "$out"; then
        pass "$s at the shell prompt restores the terminal and is re-raised"
    else
        fail "$s at the shell prompt restores the terminal and is re-raised ($out)"
    fi
done

# ── a one-shot --passphrase prompt (echo off) ──────────────────────────────
out=$(drive SIGTERM noecho "" -- "${CLI[@]}" genpkey --algo hpks --out "$TMP/k1.pem" --passphrase)
if verdict SIGTERM "$out"; then
    pass "SIGTERM at a one-shot --passphrase prompt restores the terminal and is re-raised"
else
    fail "SIGTERM at a one-shot --passphrase prompt restores the terminal and is re-raised ($out)"
fi

# ── a --passphrase prompt raised by a command typed in the shell ───────────
out=$(drive SIGTERM noecho "genpkey --algo hpks --out $TMP/k2.pem --passphrase"$'\r' -- "${CLI[@]}")
if verdict SIGTERM "$out"; then
    pass "SIGTERM at a --passphrase prompt inside the shell restores the terminal and is re-raised"
else
    fail "SIGTERM at a --passphrase prompt inside the shell restores the terminal and is re-raised ($out)"
fi

echo "Results ($1): $PASS PASS / $FAIL FAIL"
[ "$FAIL" -eq 0 ]
