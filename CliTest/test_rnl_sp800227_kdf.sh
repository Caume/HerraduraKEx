#!/usr/bin/env bash
# CliTest/test_rnl_sp800227_kdf.sh — HKEX-RNL's --kdf sp800227 context binding
# (TODO #165), as a four-CLI matrix since TODO #442 ported it to C, Go and Java.
#
#   K' = HFSCX-256-DS(0x06, K || C_A || m_A || C_B || hint_used ||
#                     "HERRADURA-HKEX-RNL-SP800227-v1")
#
# Verifies:
#   (1) AGREEMENT, every responder x completer pair: Bob's response key and
#       Alice's session key are the same bytes.  Bob and Alice compute K' from
#       different inputs (Alice re-derives C_A from her private key), so a pair
#       of two different CLIs agreeing is byte-identity of the two ports.
#   (2) THE FLAG IS NOT IGNORED (negative control): in every CLI, a responder
#       with sp800227 and a completer without it derive DIFFERENT keys.  A CLI
#       that parsed the value and ignored it would pass every same-CLI cell of
#       (1); it fails this, and fails every cross pair with a CLI that applies it.
#   (1b) the same at ring width n = 64, each CLI against Python both ways.
#   (3) SCOPE: every CLI rejects --kdf sp800227 on --algo hkex-gf, after an
#       accept-control on hkex-rnl (in (1)) so "everyone rejects" cannot pass.
#
# Claimed by ci.yml's cross-lang-compat job (all four CLIs built).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0

declare -A CLI=()
CLI[py]="python3 $ROOT/HerraduraCli/herradura.py"
[ -x "$ROOT/HerraduraCli/herradura_cli" ]    && CLI[c]="$ROOT/HerraduraCli/herradura_cli"
[ -x "$ROOT/HerraduraCli/herradura_cli_go" ] && CLI[go]="$ROOT/HerraduraCli/herradura_cli_go"
if command -v javac >/dev/null 2>&1; then
    bash bindings/java/build.sh >/dev/null 2>&1
    CLI[java]="java -cp $ROOT/bindings/java herradurakex.HerraduraCli"
fi

LANGS=()
for l in py c go java; do
    [ -n "${CLI[$l]:-}" ] && LANGS+=("$l")
done
echo "Languages under test: ${LANGS[*]}"

. "$ROOT/CliTest/lib_build.sh"
for l in c go; do
    [ -n "${CLI[$l]:-}" ] || echo "NOTE: $l CLI absent — $(hkx_why "$l")"
done
[ -n "${CLI[java]:-}" ] || echo "NOTE: java CLI absent — javac is not installed"
if [ "${#LANGS[@]}" -lt 2 ]; then
    echo "FAIL test_rnl_sp800227_kdf: fewer than 2 CLIs available, so no" \
         "cross-language pair was compared (build C/Go, install a JDK)." >&2
    [ "${HKX_ALLOW_SKIP:-0}" = "1" ] && exit 0
    exit 2
fi

pass() { echo "PASS $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL $1"; FAIL=$((FAIL+1)); }

# The first DER INTEGER of a PEM (the session key in both a SESSION KEY and an
# RNL RESPONSE), as hex with leading zero octets stripped.
first_int() {
    python3 - "$1" <<'EOF'
import base64, sys
lines = open(sys.argv[1]).read().split('\n')
der = base64.b64decode(''.join(l for l in lines if l and not l.startswith('-----')))
i = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7f)      # skip SEQUENCE header
assert der[i] == 0x02
L = der[i + 1]; j = i + 2
if L & 0x80:
    nb = L & 0x7f; L = int.from_bytes(der[j:j + nb], 'big'); j += nb
print(der[j:j + L].lstrip(b'\0').hex())
EOF
}

${CLI[py]} genpkey --algo hkex-rnl --out "$TMP/alice.pem" >/dev/null
${CLI[py]} pkey --pubout --in "$TMP/alice.pem" --out "$TMP/alice_pub.pem" >/dev/null
${CLI[py]} genpkey --algo hkex-rnl --out "$TMP/bob.pem" >/dev/null

# ── (1) Agreement, every responder x completer ──────────────────────────────
echo "=== sp800227 agreement: ${#LANGS[@]} x ${#LANGS[@]} ==="
for b in "${LANGS[@]}"; do
    if ! ${CLI[$b]} kex --algo hkex-rnl --kdf sp800227 --our "$TMP/bob.pem" \
            --their "$TMP/alice_pub.pem" --out "$TMP/resp_$b.pem" >/dev/null 2>&1; then
        fail "responder $b: --kdf sp800227 rejected on hkex-rnl (accept-control)"
        continue
    fi
    for a in "${LANGS[@]}"; do
        if ! ${CLI[$a]} kex --algo hkex-rnl --kdf sp800227 --our "$TMP/alice.pem" \
                --their "$TMP/resp_$b.pem" --out "$TMP/sk_${b}_$a.pem" >/dev/null 2>&1; then
            fail "completer $a on $b's response: --kdf sp800227 rejected"
            continue
        fi
        kb=$(first_int "$TMP/resp_$b.pem"); ka=$(first_int "$TMP/sk_${b}_$a.pem")
        if [ -n "$kb" ] && [ "$kb" = "$ka" ]; then
            pass "responder $b / completer $a: same session key"
        else
            fail "responder $b / completer $a: keys differ ($kb vs $ka)"
        fi
    done
done

# ── (1b) A second ring width (CLAUDE.md: run new code at a second width) ────
# n = 64: the polynomials pack to n coefficients and hint_used is n/2 bytes, so
# a port that sized either from the deployed ring would disagree here only.
echo "=== sp800227 at n = 64, each CLI against Python ==="
${CLI[py]} genpkey --algo hkex-rnl --bits 64 --out "$TMP/a64.pem" >/dev/null 2>&1
${CLI[py]} pkey --pubout --in "$TMP/a64.pem" --out "$TMP/a64_pub.pem" >/dev/null
${CLI[py]} genpkey --algo hkex-rnl --bits 64 --out "$TMP/b64.pem" >/dev/null 2>&1
for l in "${LANGS[@]}"; do
    [ "$l" = "py" ] && continue
    for pair in "$l py" "py $l"; do
        set -- $pair; b=$1; a=$2
        if ${CLI[$b]} kex --algo hkex-rnl --kdf sp800227 --our "$TMP/b64.pem" \
                --their "$TMP/a64_pub.pem" --out "$TMP/r64_${b}_$a.pem" >/dev/null 2>&1 \
           && ${CLI[$a]} kex --algo hkex-rnl --kdf sp800227 --our "$TMP/a64.pem" \
                --their "$TMP/r64_${b}_$a.pem" --out "$TMP/s64_${b}_$a.pem" >/dev/null 2>&1 \
           && [ "$(first_int "$TMP/r64_${b}_$a.pem")" = "$(first_int "$TMP/s64_${b}_$a.pem")" ]; then
            pass "n = 64: responder $b / completer $a agree"
        else
            fail "n = 64: responder $b / completer $a do not agree"
        fi
    done
done

# ── (2) Negative control: a completer without the flag must disagree ────────
echo "=== negative control: sp800227 responder, default completer ==="
for l in "${LANGS[@]}"; do
    [ -f "$TMP/resp_$l.pem" ] || { fail "$l: no sp800227 response to test against"; continue; }
    ${CLI[$l]} kex --algo hkex-rnl --our "$TMP/alice.pem" \
        --their "$TMP/resp_$l.pem" --out "$TMP/plain_$l.pem" >/dev/null 2>&1 \
        || { fail "$l: default completer failed"; continue; }
    if [ "$(first_int "$TMP/resp_$l.pem")" = "$(first_int "$TMP/plain_$l.pem")" ]; then
        fail "$l: sp800227 and the default derive the SAME key — the flag is ignored"
    else
        pass "$l: sp800227 changes the derived key"
    fi
done

# ── (3) Scope: undefined on hkex-gf ─────────────────────────────────────────
echo "=== scope: rejected on hkex-gf ==="
${CLI[py]} genpkey --algo hkex-gf --out "$TMP/gf.pem" >/dev/null
${CLI[py]} pkey --pubout --in "$TMP/gf.pem" --out "$TMP/gf_pub.pem" >/dev/null
for l in "${LANGS[@]}"; do
    if ${CLI[$l]} kex --algo hkex-gf --kdf sp800227 --our "$TMP/gf.pem" \
            --their "$TMP/gf_pub.pem" --out "$TMP/unused_$l.pem" >/dev/null 2>&1; then
        fail "$l: --kdf sp800227 accepted on hkex-gf, where it is undefined"
    else
        pass "$l: --kdf sp800227 rejected on hkex-gf"
    fi
done

echo
echo "Results: $PASS PASS / $FAIL FAIL"
[ "$FAIL" -eq 0 ]
