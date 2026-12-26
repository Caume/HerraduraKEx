#!/usr/bin/env bash
# tests/cli/test_untrusted_label.sh — TODO #479: a PEM label is printable ASCII,
# and no CLI echoes one that is not.
#
# WHY THIS FILE EXISTS.  Every CLI read a file's label as whatever bytes follow
# `-----BEGIN `, up to the next `-----`, and printed it unescaped in its
# `wrong key type: --pubkey holds '<label>'` refusal.  A public key, signature or
# ciphertext is what a peer sends, so a peer chose those bytes: a label of
# `ESC]0;pwned BEL ESC[2J HPKS PUBLIC KEY` retitled the terminal and cleared the
# screen in all four CLIs, one-shot.  The label sniffers now apply the PEM
# parser's own rule (0x20-0x7E), so such a file has no label and the parser
# refuses it as `PEM: malformed BEGIN line`.
#
# For each CLI:
#   * accept-control: a genuine key verifies (exit 0), and a genuine key of the
#     wrong type is still refused BY THE LABEL CHECK -- the sniffer still reads
#     a valid label;
#   * each crafted file, in each command that reads its label, exits non-zero
#     and prints no control byte (below 0x20 other than newline and tab, or DEL).
# The control-byte detector is shown to FIRE on a sample first, so a broken
# detector cannot pass every case.
#
# Claimed by ci.yml's native-interop job (all four CLIs built).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
. "$ROOT/tests/cli/lib_build.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
pass() { echo "PASS $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL $1"; FAIL=$((FAIL+1)); }

declare -A CLI=()
CLI[py]="python3 $ROOT/src/python/herradura_cli.py"
[ -x "$ROOT/bin/herradura_c" ]  && CLI[c]="$ROOT/bin/herradura_c"
[ -x "$ROOT/bin/herradura_go" ] && CLI[go]="$ROOT/bin/herradura_go"
if command -v javac >/dev/null 2>&1; then
    bash scripts/build_java.sh >/dev/null 2>&1
    CLI[java]="java -cp $ROOT/bin/java herradurakex.HerraduraCli"
fi
LANGS=()
for l in py c go java; do [ -n "${CLI[$l]:-}" ] && LANGS+=("$l"); done
echo "Languages under test: ${LANGS[*]}"
for l in c go; do [ -n "${CLI[$l]:-}" ] || echo "NOTE: $l CLI absent — $(hkx_why "$l")"; done
[ -n "${CLI[java]:-}" ] || echo "NOTE: java CLI absent — javac is not installed"

# has_ctl FILE: exit 0 if FILE holds a control byte the terminal would act on.
has_ctl() {
    python3 -c 'import sys
b = open(sys.argv[1], "rb").read()
sys.exit(0 if any((c < 0x20 and c not in (9, 10)) or c == 0x7F for c in b) else 1)' "$1"
}

# ── Controls for the detector ───────────────────────────────────────────────
printf 'holds \033[2J here\n' > "$TMP/ctl_yes"
printf 'plain text\twith a tab\n' > "$TMP/ctl_no"
if has_ctl "$TMP/ctl_yes"; then pass "detector control: an ESC byte is found"
else fail "detector control: an ESC byte is found"; fi
if has_ctl "$TMP/ctl_no"; then fail "detector control: plain text is clean"
else pass "detector control: plain text is clean"; fi

# ── Fixtures (Python CLI: no build needed) ──────────────────────────────────
F="$TMP/fx"; mkdir -p "$F"
PY=${CLI[py]}
echo "a message" > "$F/m.txt"
$PY genpkey --algo hpks --out "$F/k.pem"
$PY pkey --in "$F/k.pem" --pubout --out "$F/pub.pem"
$PY sign --algo hpks --key "$F/k.pem" --in "$F/m.txt" --out "$F/m.sig"
$PY genpkey --algo hpks-stern --out "$F/stern.pem"
$PY pkey --in "$F/stern.pem" --pubout --out "$F/stern_pub.pem"

# craft SRC DST LABEL: SRC with its BEGIN and END labels replaced by LABEL
# (printf escapes interpreted), so only the label differs from a genuine file.
craft() {
    python3 - "$1" "$2" "$(printf "$3")" <<'PYEOF'
import re, sys
src, dst, label = sys.argv[1], sys.argv[2], sys.argv[3]
t = open(src).read()
t = re.sub(r'-----(BEGIN|END) [^-]+-----', lambda m: '-----%s %s-----' % (m.group(1), label), t)
open(dst, 'w').write(t)
PYEOF
}
craft "$F/pub.pem" "$F/evil_title.pub" '\033]0;pwned\007\033[2J HERRADURA HPKS PUBLIC KEY'
craft "$F/pub.pem" "$F/evil_wrong.pub" '\033[31mHERRADURA HPKE PUBLIC KEY'
craft "$F/m.sig"   "$F/evil.sig"       '\033[2JHERRADURA SIGNATURE'
craft "$F/pub.pem" "$F/evil_del.pub"   'HERRADURA HPKS\177 PUBLIC KEY'

for l in "${LANGS[@]}"; do
    X=${CLI[$l]}
    out="$TMP/out_$l"
    # accept-controls
    if $X verify --algo hpks --pubkey "$F/pub.pem" --in "$F/m.txt" --sig "$F/m.sig" >"$out" 2>&1; then
        pass "$l: a genuine key verifies"
    else
        fail "$l: a genuine key verifies"; cat "$out"
    fi
    if ! $X verify --algo hpks --pubkey "$F/stern_pub.pem" --in "$F/m.txt" --sig "$F/m.sig" >"$out" 2>&1 \
       && grep -q "wrong key type" "$out"; then
        pass "$l: a genuine wrong-type key is still refused by the label check"
    else
        fail "$l: a genuine wrong-type key is still refused by the label check"; cat "$out"
    fi
    # crafted labels, in each command that reads one
    cases=(
        "verify-title|verify --algo hpks --pubkey $F/evil_title.pub --in $F/m.txt --sig $F/m.sig"
        "verify-wrong|verify --algo hpks --pubkey $F/evil_wrong.pub --in $F/m.txt --sig $F/m.sig"
        "verify-del|verify --algo hpks --pubkey $F/evil_del.pub --in $F/m.txt --sig $F/m.sig"
        "verify-sig|verify --algo hpks --pubkey $F/pub.pem --in $F/m.txt --sig $F/evil.sig"
        "enc|enc --algo hpke --pubkey $F/evil_wrong.pub --in $F/m.txt --out $TMP/c_$l.bin"
        "pkey-text|pkey --in $F/evil_title.pub --text"
    )
    for c in "${cases[@]}"; do
        name=${c%%|*}; cmd=${c#*|}
        # shellcheck disable=SC2086
        if $X $cmd >"$out" 2>&1; then
            fail "$l $name: a crafted label is refused (exit 0)"; cat -v "$out"
        elif has_ctl "$out"; then
            fail "$l $name: no control byte reaches the output"; cat -v "$out"
        else
            pass "$l $name: refused, no control byte in the output"
        fi
    done
done

echo
echo "Results: $PASS passed, $FAIL failed"
[ "${#LANGS[@]}" -ge 1 ] || exit 2
[ "$FAIL" -eq 0 ]
