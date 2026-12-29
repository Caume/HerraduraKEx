#!/usr/bin/env bash
# tests/build/test_windows_acl.sh -- TODO #486: on a REAL Windows host (wine
# does not enforce ACLs), all four CLIs keep the two Linux file rules:
#   - owner-only: a new key gets exactly one ACL entry, full access for the
#     user running the CLI, none inherited (icacls); an existing file keeps
#     the ACL it had, as an existing file keeps its mode on Linux;
#   - no write through a link: a symbolic link (to a file, or dangling) or a
#     junction in an output's place is refused with the Linux message, and
#     its target is untouched (a dangling link's target is not created);
#   - the strict readers: a one-time-signature state file (<key>.idx) or a
#     threshold nonce behind a symbolic link is refused as "not a regular
#     file", and the link's target is untouched.
# Accept-controls come first: a plain path writes, signs and responds.
#
# It runs under Git Bash on a windows-latest CI runner (job windows-native),
# against the executables `make windows` cross-built on Linux (the build stays
# Linux-only, TODO #484), the Python sources it bundles, and its jar.
#   HKX_WIN_BIN   the bin/windows directory (default: bin/windows)
# Run as an account that may create symbolic links (an administrator, as on
# the CI runner, or with Developer Mode on).  Not a Linux test: elsewhere it
# exits 2 (n/a), and so does a run where no CLI could be found.
set -uo pipefail

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) ;;
    *) echo "n/a: not Windows (this test needs NTFS ACLs and links); nothing was tested"; exit 2 ;;
esac
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
B="$(cd "${HKX_WIN_BIN:-$ROOT/bin/windows}" 2>/dev/null && pwd)" || {
    echo "n/a: no ${HKX_WIN_BIN:-bin/windows} (run make windows on Linux and copy it here)"; exit 2; }
BW=$(cygpath -m "$B")             # D:/... for python and java, which take it as an argument
# win CMD ARGS: run a Windows tool with its /switches passed as written (Git
# Bash would otherwise turn /c into C:\).  Every path given to it is relative.
win() { MSYS2_ARG_CONV_EXCL='*' "$@"; }

PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }

declare -A CLI
[ -f "$B/herradura_c.exe" ] && CLI[c]="$B/herradura_c.exe"
[ -f "$B/herradura_go.exe" ] && CLI[go]="$B/herradura_go.exe"
PYTHON=$(command -v python || command -v python3 || true)
[ -n "$PYTHON" ] && [ -f "$B/python/herradura_cli.py" ] && CLI[py]="$PYTHON $BW/python/herradura_cli.py"
command -v java > /dev/null 2>&1 && [ -f "$B/herradurakex.jar" ] && CLI[java]="java -jar $BW/herradurakex.jar"
for l in c go py java; do [ -n "${CLI[$l]:-}" ] || echo "n/a: the $l CLI (not in $B)"; done
[ "${#CLI[@]}" -gt 0 ] || { echo "n/a: no CLI found in $B; nothing was tested"; exit 2; }
if [ "${HKX_REQUIRE_ALL:-0}" = 1 ] && [ "${#CLI[@]}" -ne 4 ]; then
    fail "HKX_REQUIRE_ALL: all four CLIs must be present (found: ${!CLI[*]})"
fi

TMP=$(mktemp -d)
trap 'cd /; rm -rf "$TMP"' EXIT
# domain\user, as icacls prints it: Windows' own whoami.exe, by its full path
# (Git Bash's whoami, first on PATH even inside cmd, prints no domain).
WHOAMI="$(cygpath -u "${SYSTEMROOT:-C:\\Windows}")/System32/whoami.exe"
ME=$("$WHOAMI" 2>/dev/null | tr -d '\r' | tr 'A-Z' 'a-z')
[ -n "$ME" ] || { echo "n/a: cannot name the current user (cmd /c whoami)"; exit 2; }

# aces FILE: the ACL entries icacls lists for FILE, one per line: the first
# line starts with the name, the rest are indented, a blank line ends them.
# An account name may hold spaces (NT AUTHORITY\SYSTEM).
aces() { win icacls "$1" 2>/dev/null | tr -d '\r' | awk -v f="$1" '
    NR == 1 && index($0, f " ") == 1 { $0 = substr($0, length(f) + 2) }
    /^$/ { exit }
    { sub(/^ +/, ""); print }'; }
# mklink KIND LINK TARGET: KIND is file or junction.
mklink() {
    if [ "$1" = junction ]; then win cmd /c mklink /J "$2" "$3" > /dev/null 2>&1
    else win cmd /c mklink "$2" "$3" > /dev/null 2>&1; fi
}
# is_reparse NAME: NAME in the current directory is a reparse point (dir /AL).
is_reparse() { win cmd /c dir /AL /B 2>/dev/null | tr -d '\r' | grep -qxF "$1"; }

for l in c go py java; do
    X=${CLI[$l]:-}; [ -n "$X" ] || continue
    d="$TMP/$l"; mkdir -p "$d"; cd "$d" || exit 1

    # ── accept-control: a plain path writes and reads ─────────────────────────
    if $X genpkey --algo hkex-gf --out k.pem > out.txt 2>&1 && [ -s k.pem ] &&
       $X pkey --in k.pem --pubout --out k_pub.pem > out.txt 2>&1 && [ -s k_pub.pem ]; then
        pass "[$l] accept-control: genpkey writes a key and pkey --pubout reads it"
    else
        fail "[$l] accept-control: genpkey/pkey on a plain path failed: $(tail -n 3 out.txt)"; continue
    fi

    # ── owner-only: one entry, the user, full access, not inherited ───────────
    for f in k.pem k_pub.pem; do
        a=$(aces "$f")
        n=$(printf '%s\n' "$a" | grep -c .)
        lc=$(printf '%s' "$a" | tr 'A-Z' 'a-z')
        if [ "$n" = 1 ] && [ "$lc" = "$ME:(f)" ]; then
            pass "[$l] a new $f has one ACL entry: full access for $ME, none inherited"
        else
            fail "[$l] a new $f: expected only \"$ME:(F)\", icacls shows: $(printf '%s' "$a" | tr '\n' ' ')"
        fi
    done
    # Negative control: a file made by the shell inherits the directory's ACL,
    # so the one-entry check above is not passing on every file.
    echo x > plain.txt
    if [ "$(aces plain.txt | grep -c .)" -gt 1 ] || aces plain.txt | grep -q '(I)'; then
        pass "[$l] control: a file the shell made inherits more than one entry"
    else
        fail "[$l] control: a shell-made file has a single entry; the owner-only check cannot tell"
    fi
    # An existing file keeps its ACL (as an existing file keeps its mode).
    echo old > e.pem
    before=$(aces e.pem)
    if $X genpkey --algo hkex-gf --out e.pem > out.txt 2>&1 && [ "$(aces e.pem)" = "$before" ] &&
       ! grep -q '^old' e.pem; then
        pass "[$l] an existing file is overwritten and keeps its ACL"
    else
        fail "[$l] an existing file: rewritten=$(grep -c '^old' e.pem) ACL before: $before after: $(aces e.pem)"
    fi

    # ── no write through a link ───────────────────────────────────────────────
    printf 'TARGET\n' > t.txt
    mklink file l.pem t.txt
    if ! is_reparse l.pem; then
        fail "[$l] setup: mklink did not make a symbolic link (need the symlink privilege)"
    else
        OUT=$($X genpkey --algo hkex-gf --out l.pem 2>&1) && RC=0 || RC=$?
        if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -qF 'is a symbolic link; refusing to write through it' &&
           [ "$(cat t.txt)" = TARGET ]; then
            pass "[$l] a symbolic link to a file as --out is refused; its target is untouched"
        else
            fail "[$l] a symbolic link as --out: rc=$RC target=$(head -c 20 t.txt) out: $OUT"
        fi
    fi
    mklink file dl.pem nowhere.txt
    OUT=$($X genpkey --algo hkex-gf --out dl.pem 2>&1) && RC=0 || RC=$?
    if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -qF 'is a symbolic link' && [ ! -e nowhere.txt ]; then
        pass "[$l] a dangling symbolic link as --out is refused; its target is not created"
    else
        fail "[$l] a dangling link as --out: rc=$RC created=$([ -e nowhere.txt ] && echo yes || echo no) out: $OUT"
    fi
    mkdir jdir; mklink junction jn.pem jdir
    OUT=$($X genpkey --algo hkex-gf --out jn.pem 2>&1) && RC=0 || RC=$?
    if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -qF 'is a symbolic link' && [ -z "$(ls -A jdir)" ]; then
        pass "[$l] a junction as --out is refused; the directory it points at is untouched"
    else
        fail "[$l] a junction as --out: rc=$RC jdir=$(ls -A jdir | tr '\n' ' ') out: $OUT"
    fi

    # ── the strict readers: <key>.idx ─────────────────────────────────────────
    printf 'hi' > m
    if $X genpkey --algo hpks-xmss --xmss-height 2 --out x.pem > out.txt 2>&1 &&
       $X sign --algo hpks-xmss --key x.pem --in m --out s1.pem > out.txt 2>&1 && [ -s s1.pem ]; then
        pass "[$l] accept-control: an XMSS key signs once through its plain <key>.idx"
        mv x.pem.idx idx.keep; cp idx.keep idx.orig
        mklink file x.pem.idx idx.keep
        OUT=$($X sign --algo hpks-xmss --key x.pem --in m --out s2.pem 2>&1) && RC=0 || RC=$?
        if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -qF 'is not a regular file' && [ ! -e s2.pem ] &&
           cmp -s idx.keep idx.orig; then
            pass "[$l] a <key>.idx behind a symbolic link is refused; no signature, the target untouched"
        else
            fail "[$l] a <key>.idx behind a link: rc=$RC sig=$([ -e s2.pem ] && echo yes || echo no) out: $OUT"
        fi
    else
        fail "[$l] accept-control: XMSS genpkey/sign failed: $(tail -n 3 out.txt)"
    fi

    # ── the strict readers: the threshold nonce ───────────────────────────────
    $X genpkey --algo hpks --out ka.pem > /dev/null 2>&1
    $X genpkey --algo hpks --out kb.pem > /dev/null 2>&1
    printf 'pay 1' > m1
    setup() {   # setup DIR
        mkdir -p "$1"
        $X threshold-commit --key ka.pem --commit-out "$1/ca.pem" --nonce-out "$1/na.pem" > /dev/null 2>&1
        $X threshold-commit --key kb.pem --commit-out "$1/cb.pem" --nonce-out "$1/nb.pem" > /dev/null 2>&1
        $X threshold-aggregate --commits "$1/ca.pem" "$1/cb.pem" --in m1 --out "$1/ag.pem" > /dev/null 2>&1
    }
    respond() {   # respond DIR NONCE OUT
        OUT=$($X threshold-respond --key ka.pem --commit "$1/ca.pem" --commit "$1/cb.pem" \
              --aggregate "$1/ag.pem" --nonce "$2" --in m1 --out "$3" 2>&1 < /dev/null) && RC=0 || RC=$?
    }
    setup ok; respond ok ok/na.pem ok/p.pem
    if [ "$RC" -eq 0 ] && [ -s ok/p.pem ]; then
        pass "[$l] accept-control: threshold-respond reads a plain nonce file"
        setup ln; cp ln/na.pem na.orig
        (cd ln && mklink file link.pem na.pem)
        respond ln ln/link.pem ln/p.pem
        if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -qF 'is not a regular file' && [ ! -e ln/p.pem ] &&
           cmp -s ln/na.pem na.orig; then
            pass "[$l] a nonce behind a symbolic link is refused; no partial, the target untouched"
        else
            fail "[$l] a nonce behind a link: rc=$RC partial=$([ -e ln/p.pem ] && echo yes || echo no) out: $OUT"
        fi
    else
        fail "[$l] accept-control: threshold-respond on a plain nonce failed (rc=$RC): $OUT"
    fi
done
cd "$ROOT" || exit 1

echo "n/a: the echo-off console prompt (a typed --passphrase) needs an interactive console"
echo "-- $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -gt 0 ]
