#!/usr/bin/env bash
# CliTest/test_sym_ct_tags.sh — TODO #459: every symmetric reader accepts only
# the ciphertext format tags its --algo writes.
#
#   hske, hske-nla2 -> tag 0      hske-nla1 -> tags 1, 2      hske-nla3 -> tags 0, 2
#
# Each tag has a fixed item count (0: 3, 1: 4, 2: 5).  Tags 3/4/5 (hske-duplex,
# hske-duplex3, hske-otp) are refused with the --algo to use, any other tag is
# refused as unknown, and a known tag with the wrong item count is refused.
# Before #459 an unknown tag read as tag 0 in Python and C (an HPKE ciphertext
# decrypted to garbage under `dec --algo hske`), and hske / hske-nla2 /
# hske-nla3 read tag 1 or 2 ignoring the nonce and the authentication tag.
#
# Tag 0 stays shared by hske, hske-nla2 and hske-nla3 (SPEC.md 5.1, SECURITY.md):
# those pairings are ACCEPTED here, and the decrypt gives garbage with exit 0.
# The test pins that too, so a later change to it is a decision, not drift.
#
# Every refusal is checked for its message (so it is this check refusing, not
# some later step) and for the absence of a crash; every own-writer cell is an
# accept control that must round-trip the plaintext.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
source "$ROOT/CliTest/lib_build.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
pass() { echo "PASS $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL $1"; FAIL=$((FAIL+1)); }

declare -A CLI=()
CLI[py]="python3 $ROOT/HerraduraCli/herradura.py"
[ -x HerraduraCli/herradura_cli ] && CLI[c]="$ROOT/HerraduraCli/herradura_cli"
[ -x HerraduraCli/herradura_cli_go ] && CLI[go]="$ROOT/HerraduraCli/herradura_cli_go"
if command -v javac >/dev/null 2>&1 && bash bindings/java/build.sh >/dev/null; then
    CLI[java]="java -cp $ROOT/bindings/java herradurakex.HerraduraCli"
else echo "NOTE: Java CLI not built (javac absent or the build failed)"; fi
LANGS=()
for l in c go py java; do [ -n "${CLI[$l]:-}" ] && LANGS+=("$l"); done
echo "CLIs under test: ${LANGS[*]}"
if [ "${#LANGS[@]}" -lt 2 ]; then
    echo "FAIL test_sym_ct_tags: fewer than two CLIs, so nothing was compared." >&2
    [ "${HKX_ALLOW_SKIP:-0}" = "1" ] && exit 0
    exit 2
fi
P="${CLI[py]}"

# ── Fixtures: one session key, one ciphertext of every kind ───────────────────
q() { "$@" >/dev/null 2>&1 || { fail "fixture: $*"; exit 1; }; }
head -c 32 /dev/urandom > "$TMP/m"
q $P genpkey --algo hkex-gf --out "$TMP/a.pem"
q $P genpkey --algo hkex-gf --out "$TMP/b.pem"
q $P pkey --in "$TMP/b.pem" --pubout --out "$TMP/b_pub.pem"
q $P kex --algo hkex-gf --our "$TMP/a.pem" --their "$TMP/b_pub.pem" --out "$TMP/k.pem"
q $P genpkey --algo hpke --out "$TMP/h.pem"
q $P pkey --in "$TMP/h.pem" --pubout --out "$TMP/h_pub.pem"

E() { q $P enc "$@" --key "$TMP/k.pem" --in "$TMP/m"; }
E --algo hske      --out "$TMP/ct_hske"
E --algo hske-nla2 --out "$TMP/ct_nla2"
E --algo hske-nla3 --out "$TMP/ct_nla3"
E --algo hske-nla1 --out "$TMP/ct_nla1"
E --algo hske-nla1 --aead --out "$TMP/ct_nla1a"
E --algo hske-nla3 --aead --out "$TMP/ct_nla3a"
E --algo hske-otp  --out "$TMP/ct_otp"
E --algo hske-duplex  --out "$TMP/ct_dup"
E --algo hske-duplex3 --out "$TMP/ct_dup3"
q $P enc --algo hpke --pubkey "$TMP/h_pub.pem" --in "$TMP/m" --out "$TMP/ct_hpke"
# Built by hand, in the 4-item layout so the spec's field-width rules
# (PEM_DER_FIELD_CAPS) pass them and the tag check is what answers: an unknown
# tag 7, and tag 0 with 4 items.  (A 3-item ciphertext whose tag is not 0 is read
# by those rules as HPKE's (R, E, n) and refused unless R is n/8 bytes, which is
# why the real HPKE ciphertext above is the 3-item unknown-tag case.)
python3 - "$TMP" <<'EOF' || { fail "fixture: hand-built ciphertexts"; exit 1; }
import sys
sys.path.insert(0, 'HerraduraCli')
from codec import der_seq, der_int, pem_wrap
t = sys.argv[1]
L = 'HERRADURA CIPHERTEXT'
open(t + '/ct_tag7', 'w').write(pem_wrap(L, der_seq(der_int(7), der_int(5, 32), der_int(9, 32), der_int(256))))
open(t + '/ct_tag0x4', 'w').write(pem_wrap(L, der_seq(der_int(0), der_int(5, 32), der_int(9, 32), der_int(256))))
EOF

# ── Expected verdict of reader ALGO on ciphertext KIND ────────────────────────
#   own  : accepted and round-trips      acc  : accepted (tag 0 shared: garbage, exit 0)
#   auth : accepted by the reader, refused by the authentication tag
#   R:<text> : refused by the tag check, message contains <text>
expect() {   # algo kind
    case "$2" in
        otp)   echo "R:use --algo hske-otp"; return ;;
        dup)   echo "R:use --algo hske-duplex"; return ;;
        dup3)  echo "R:use --algo hske-duplex3"; return ;;
        hpke)  echo "R:unknown ciphertext format tag"; return ;;
        tag7)  echo "R:unknown ciphertext format tag 7"; return ;;
    esac
    case "$1:$2" in
        hske:hske|hske-nla2:nla2|hske-nla3:nla3|hske-nla1:nla1) echo own ;;
        hske-nla1:nla1a|hske-nla3:nla3a) echo own ;;
        hske-nla1:nla3a|hske-nla3:nla1a) echo auth ;;
        hske:nla2|hske:nla3|hske-nla2:hske|hske-nla2:nla3|hske-nla3:hske|hske-nla3:nla2) echo acc ;;
        hske-nla1:hske|hske-nla1:nla2|hske-nla1:nla3) echo "R:does not read format tag 0" ;;
        *:nla1)  echo "R:does not read format tag 1" ;;
        *:nla1a|*:nla3a) echo "R:does not read format tag 2" ;;
        hske-nla1:tag0x4) echo "R:does not read format tag 0" ;;
        *:tag0x4) echo "R:format tag 0 has 3 items, this ciphertext has 4" ;;
        *) echo "?" ;;
    esac
}

KINDS="hske nla2 nla3 nla1 nla1a nla3a otp dup dup3 hpke tag7 tag0x4"
for l in "${LANGS[@]}"; do
    X="${CLI[$l]}"
    for a in hske hske-nla1 hske-nla2 hske-nla3; do
        for k in $KINDS; do
            want=$(expect $a $k)
            rm -f "$TMP/o"
            out=$(eval "$X dec --algo $a --key '$TMP/k.pem' --in '$TMP/ct_$k' --out '$TMP/o'" 2>&1); rc=$?
            name="$l dec --algo $a < $k: want $want"
            case "$out" in *Traceback*|*"panic:"*|*"Exception in thread"*|*AddressSanitizer*)
                fail "$name (crashed)"; continue ;; esac
            case "$want" in
                own)  if [ $rc -eq 0 ] && cmp -s "$TMP/o" "$TMP/m"; then pass "$name"
                      else fail "$name (rc=$rc: $out)"; fi ;;
                acc)  if [ $rc -eq 0 ] && ! cmp -s "$TMP/o" "$TMP/m"; then pass "$name"
                      else fail "$name (rc=$rc: $out)"; fi ;;
                auth) case "$rc:$out" in 0:*) fail "$name (accepted)" ;;
                          *"authentication tag mismatch"*) pass "$name" ;;
                          *) fail "$name (rc=$rc: $out)" ;; esac ;;
                R:*)  txt="${want#R:}"
                      if [ $rc -ne 0 ] && [[ "$out" == *"$txt"* ]]; then pass "$name"
                      else fail "$name (rc=$rc: $out)"; fi ;;
                *)    fail "$name (no expectation)" ;;
            esac
        done
    done
done

echo
echo "Results: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
