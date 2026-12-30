#!/usr/bin/env bash
# tests/cli/test_pkey_encrypt.sh — TODO #487: `pkey --encrypt` puts a
# passphrase on a private key that already exists, in all four CLIs.
#
# Until #487 the only way to an encrypted key was `genpkey --passphrase`, which
# makes a NEW key.  The envelope seals the cleartext PEM's exact bytes, so
# `pkey --encrypt` on a cleartext key is what `genpkey --passphrase` would have
# written for it, up to the fresh salt and nonce.  Asserted here:
#
#   1. Every genpkey key type, sealed by every CLI, is recovered BYTE FOR BYTE
#      by `pkey --decrypt`; for two types the full 4x4 writer x reader matrix.
#   2. The envelope has the structure genpkey --passphrase writes (label, six
#      DER items, the iteration count asked for), and the recovered key signs.
#   3. Encrypting one key twice gives two different envelopes (fresh salt and
#      nonce), and a wrong passphrase is refused by every reader.
#   4. Every refusal fires, in the same words in every CLI, each after an
#      accept-control on the same input, and none leaves an --out file behind:
#      flag combinations, a missing or empty passphrase, a public key, an
#      already-encrypted key, a corrupt key, --in -, and --out naming the same
#      file as --in (by name and through a hard link).
#   5. The output is owner-only (0600) under umask 000, a symlinked --out is
#      refused, --out - writes the envelope to stdout, and --passphrase-file
#      works.
set -uo pipefail

DIR=$(dirname "$0")
ROOT=$(cd "$DIR/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
pass() { echo "PASS $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL $1"; FAIL=$((FAIL+1)); }

. "$DIR/lib_build.sh"
hkx_require_built c go

declare -A CLI=()
CLI[py]="python3 $ROOT/src/python/herradura_cli.py"
CLI[c]="$ROOT/bin/herradura_c"
CLI[go]="$ROOT/bin/herradura_go"
LANGS="py c go"
if command -v javac >/dev/null 2>&1 && bash "$ROOT/scripts/build_java.sh" >/dev/null 2>&1; then
    CLI[java]="java -cp $ROOT/bin/java herradurakex.HerraduraCli"
    LANGS="$LANGS java"
else
    echo "NOTE: java CLI absent (javac not installed): its cells are n/a"
fi

PHRASE='correct horse battery staple'
ITER=50          # an explicit, small count: this file is about the envelope

# genpkey's key types, each with the flags that keep its keygen quick.
ALGOS="hkex-gf hkex-rnl hpks hpks-nl hpke hpke-nl hpke-nl3 hpks-stern hpke-stern
       hpke-stern-kem hpke-rnl-kem hpks-zkp-nl oprf hpks-xmss hpks-wots hcred"
keygen_flags() { case "$1" in hpks-xmss) echo "--xmss-height 2" ;; *) echo "" ;; esac; }

# ── 1. every key type round-trips byte for byte ───────────────────────────────
for a in $ALGOS; do
    key="$TMP/key_$a.pem"
    # shellcheck disable=SC2046
    if ! ${CLI[c]} genpkey --algo "$a" $(keygen_flags "$a") --out "$key" >/dev/null 2>&1; then
        fail "[$a] genpkey (cleartext) failed"; continue
    fi
    for w in $LANGS; do
        env="$TMP/env_${a}_$w.pem"
        if ! ${CLI[$w]} pkey --encrypt --in "$key" --out "$env" \
                --passphrase "$PHRASE" --kdf-iterations "$ITER" >/dev/null 2>"$TMP/err"; then
            fail "[$w] pkey --encrypt refused a $a key: $(tail -n1 "$TMP/err")"; continue
        fi
        if grep -q 'BEGIN HERRADURA ENCRYPTED PRIVATE KEY' < <(head -1 "$env") \
           && ! grep -q 'BEGIN HERRADURA [A-Z0-9 -]* PRIVATE KEY' <(grep -v ENCRYPTED "$env"); then
            :
        else
            fail "[$w] pkey --encrypt of a $a key did not write the envelope"; continue
        fi
        # The full matrix for two key types; every type through the C reader.
        case "$a" in hkex-gf|hpks-stern) readers=$LANGS ;; *) readers="c" ;; esac
        for r in $readers; do
            rm -f "$TMP/dec.pem"
            if ${CLI[$r]} pkey --decrypt --in "$env" --passphrase "$PHRASE" \
                   --out "$TMP/dec.pem" >/dev/null 2>&1 && cmp -s "$TMP/dec.pem" "$key"; then
                pass "[$a] sealed by $w, recovered byte for byte by $r"
            else
                fail "[$a] sealed by $w, NOT recovered byte for byte by $r"
            fi
        done
    done
done

# ── 2. the same envelope genpkey --passphrase writes ──────────────────────────
envelope_shape() {   # label, item count, iteration count
    python3 -I - "$1" "$ROOT/src/python" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from codec import pem_unwrap, der_parse_seq
label, der = pem_unwrap(open(sys.argv[1]).read())
items = der_parse_seq(der)
print(label, len(items), items[1] if len(items) > 1 else '-')
PY
}
for w in $LANGS; do
    ${CLI[$w]} genpkey --algo hpks --passphrase "$PHRASE" --kdf-iterations "$ITER" \
        --out "$TMP/gp_$w.pem" >/dev/null 2>&1 || { fail "[$w] genpkey --passphrase"; continue; }
    ${CLI[$w]} pkey --decrypt --in "$TMP/gp_$w.pem" --passphrase "$PHRASE" \
        --out "$TMP/gp_plain_$w.pem" >/dev/null 2>&1 || { fail "[$w] pkey --decrypt of genpkey's"; continue; }
    ${CLI[$w]} pkey --encrypt --in "$TMP/gp_plain_$w.pem" --passphrase "$PHRASE" \
        --kdf-iterations "$ITER" --out "$TMP/pe_$w.pem" >/dev/null 2>&1 \
        || { fail "[$w] pkey --encrypt of genpkey's key"; continue; }
    g=$(envelope_shape "$TMP/gp_$w.pem"); p=$(envelope_shape "$TMP/pe_$w.pem")
    if [ "$g" = "$p" ] && [ "$g" = "HERRADURA ENCRYPTED PRIVATE KEY 6 $ITER" ]; then
        pass "[$w] pkey --encrypt writes genpkey --passphrase's envelope ($g)"
    else
        fail "[$w] envelope differs: genpkey '$g', pkey --encrypt '$p'"
    fi
    ${CLI[$w]} pkey --decrypt --in "$TMP/pe_$w.pem" --passphrase "$PHRASE" \
        --out "$TMP/pe_plain_$w.pem" >/dev/null 2>&1
    echo "message $w" > "$TMP/msg"
    ${CLI[$w]} pkey --pubout --in "$TMP/pe_plain_$w.pem" --out "$TMP/pub_$w.pem" >/dev/null 2>&1
    if cmp -s "$TMP/pe_plain_$w.pem" "$TMP/gp_plain_$w.pem" \
       && ${CLI[$w]} sign --algo hpks --key "$TMP/pe_plain_$w.pem" --in "$TMP/msg" \
              --out "$TMP/sig_$w.pem" >/dev/null 2>&1 \
       && ${CLI[$w]} verify --algo hpks --pubkey "$TMP/pub_$w.pem" --in "$TMP/msg" \
              --sig "$TMP/sig_$w.pem" >/dev/null 2>&1; then
        pass "[$w] the re-sealed key decrypts to genpkey's key, which signs and verifies"
    else
        fail "[$w] the re-sealed key is not genpkey's key, or does not sign"
    fi
done

# ── 3. fresh randomness; a wrong passphrase ───────────────────────────────────
K="$TMP/key_hpks.pem"
for w in $LANGS; do
    ${CLI[$w]} pkey --encrypt --in "$K" --passphrase "$PHRASE" --kdf-iterations "$ITER" \
        --out "$TMP/r1_$w.pem" >/dev/null 2>&1
    ${CLI[$w]} pkey --encrypt --in "$K" --passphrase "$PHRASE" --kdf-iterations "$ITER" \
        --out "$TMP/r2_$w.pem" >/dev/null 2>&1
    if [ -s "$TMP/r1_$w.pem" ] && [ -s "$TMP/r2_$w.pem" ] && ! cmp -s "$TMP/r1_$w.pem" "$TMP/r2_$w.pem"; then
        pass "[$w] two encryptions of one key differ (fresh salt and nonce)"
    else
        fail "[$w] two encryptions of one key are identical, or missing"
    fi
    for r in $LANGS; do
        if ${CLI[$r]} pkey --decrypt --in "$TMP/r1_$w.pem" --passphrase 'wrong' \
               --out "$TMP/wr.pem" >/dev/null 2>"$TMP/err"; then
            fail "[$r] decrypted $w's envelope under a WRONG passphrase"
        elif grep -q 'wrong passphrase or corrupted/tampered file' "$TMP/err" && [ ! -s "$TMP/wr.pem" ]; then
            pass "[$r] refuses a wrong passphrase on $w's envelope"
        else
            fail "[$r] wrong passphrase: unexpected refusal '$(tail -n1 "$TMP/err")'"
        fi
        rm -f "$TMP/wr.pem"
    done
done

# ── 4. the refusals ───────────────────────────────────────────────────────────
${CLI[c]} pkey --pubout --in "$K" --out "$TMP/pub.pem" >/dev/null 2>&1
${CLI[c]} pkey --encrypt --in "$K" --passphrase "$PHRASE" --kdf-iterations "$ITER" \
    --out "$TMP/already.pem" >/dev/null 2>&1
# A corrupt key: a private-key label over a body that is not its DER.
printf -- '-----BEGIN HERRADURA HPKS PRIVATE KEY-----\nMAMCAQE=\n-----END HERRADURA HPKS PRIVATE KEY-----\n' \
    > "$TMP/corrupt.pem"
ln -f "$K" "$TMP/hardlink.pem"
# Each case: name | expected stderr text | args after `pkey`.  The accept-control
# is the same --in with the refused argument dropped.
refuse() {
    local w=$1 name=$2 want=$3; shift 3
    rm -f "$TMP/out.pem"
    if ${CLI[$w]} pkey "$@" >/dev/null 2>"$TMP/err" </dev/null; then
        fail "[$w] $name: ACCEPTED"
    elif grep -qF -- "$want" "$TMP/err"; then
        if [ -e "$TMP/out.pem" ]; then fail "[$w] $name: refused but left --out behind"
        else pass "[$w] $name: refused ('$want')"; fi
    else
        fail "[$w] $name: refused with '$(tail -n1 "$TMP/err")', want '$want'"
    fi
}
accept() {
    local w=$1 name=$2; shift 2
    rm -f "$TMP/out.pem"
    if ${CLI[$w]} pkey "$@" >/dev/null 2>&1 && [ -s "$TMP/out.pem" ]; then
        pass "[$w] $name: accept-control"
    else
        fail "[$w] $name: accept-control FAILED, so its refusal proves nothing"
    fi
}
for w in $LANGS; do
    O="--out $TMP/out.pem"
    accept "$w" "plain --encrypt" --encrypt --in "$K" --passphrase "$PHRASE" --kdf-iterations "$ITER" $O
    for m in --decrypt --pubout --text; do
        refuse "$w" "--encrypt $m" "pkey --encrypt: give it alone, without --decrypt, --pubout or --text" \
            --encrypt "$m" --in "$K" --passphrase "$PHRASE" $O
    done
    refuse "$w" "no passphrase" "pkey --encrypt: --passphrase required" --encrypt --in "$K" $O
    refuse "$w" "empty passphrase" "pkey --encrypt: --passphrase must not be empty" \
        --encrypt --in "$K" --passphrase '' $O
    accept "$w" "pubout of the public key's source" --pubout --in "$K" $O
    refuse "$w" "a public key" "is a public key (pkey reads a private key)" \
        --encrypt --in "$TMP/pub.pem" --passphrase "$PHRASE" $O
    refuse "$w" "an encrypted key" "is already a passphrase-encrypted private key" \
        --encrypt --in "$TMP/already.pem" --passphrase "$PHRASE" $O
    if ${CLI[$w]} pkey --encrypt --in "$TMP/corrupt.pem" --passphrase "$PHRASE" $O \
           >/dev/null 2>"$TMP/err"; then
        fail "[$w] a corrupt key: ACCEPTED and sealed"
    elif [ -e "$TMP/out.pem" ]; then
        fail "[$w] a corrupt key: refused but left --out behind"
    else
        pass "[$w] a corrupt key: refused ('$(tail -n1 "$TMP/err")')"
    fi
    rm -f "$TMP/out.pem"
    refuse "$w" "--in -" "pkey --encrypt: --in must name a file" \
        --encrypt --in - --passphrase "$PHRASE" $O
    cp "$K" "$TMP/same.pem"
    if ${CLI[$w]} pkey --encrypt --in "$TMP/same.pem" --out "$TMP/same.pem" \
           --passphrase "$PHRASE" >/dev/null 2>"$TMP/err"; then
        fail "[$w] --out = --in: ACCEPTED"
    elif grep -qF "pkey --encrypt: --out names the same file as --in" "$TMP/err" \
         && cmp -s "$TMP/same.pem" "$K"; then
        pass "[$w] --out = --in: refused, the key untouched"
    else
        fail "[$w] --out = --in: '$(tail -n1 "$TMP/err")', or the key changed"
    fi
    if ${CLI[$w]} pkey --encrypt --in "$K" --out "$TMP/hardlink.pem" \
           --passphrase "$PHRASE" >/dev/null 2>"$TMP/err"; then
        fail "[$w] --out a hard link to --in: ACCEPTED"
    elif grep -qF "pkey --encrypt: --out names the same file as --in" "$TMP/err" \
         && cmp -s "$TMP/hardlink.pem" "$K"; then
        pass "[$w] --out a hard link to --in: refused, the key untouched"
    else
        fail "[$w] --out a hard link to --in: '$(tail -n1 "$TMP/err")', or the key changed"
    fi
    refuse "$w" "--kdf-iterations without --encrypt" "pkey: --kdf-iterations requires --encrypt" \
        --pubout --in "$K" --kdf-iterations 5 $O
    refuse "$w" "--passphrase with neither mode" \
        "pkey: --passphrase is only meaningful with --decrypt or --encrypt" \
        --pubout --in "$K" --passphrase "$PHRASE" $O
done

# ── 5. file mode, links, stdout, --passphrase-file ───────────────────────────
printf '%s\n' "$PHRASE" > "$TMP/phrase.txt"
for w in $LANGS; do
    rm -f "$TMP/mode.pem"
    ( umask 000; ${CLI[$w]} pkey --encrypt --in "$K" --passphrase "$PHRASE" \
          --kdf-iterations "$ITER" --out "$TMP/mode.pem" >/dev/null 2>&1 )
    m=$(stat -c %a "$TMP/mode.pem" 2>/dev/null || echo none)
    if [ "$m" = 600 ]; then pass "[$w] the envelope is 0600 under umask 000"
    else fail "[$w] the envelope's mode is $m, not 600"; fi
    rm -f "$TMP/target.pem" "$TMP/link.pem"
    : > "$TMP/target.pem"; ln -s "$TMP/target.pem" "$TMP/link.pem"
    if ${CLI[$w]} pkey --encrypt --in "$K" --passphrase "$PHRASE" --kdf-iterations "$ITER" \
           --out "$TMP/link.pem" >/dev/null 2>&1; then
        fail "[$w] wrote the envelope through a symlinked --out"
    elif [ -s "$TMP/target.pem" ]; then
        fail "[$w] refused a symlinked --out but wrote its target"
    else
        pass "[$w] a symlinked --out is refused"
    fi
    if ${CLI[$w]} pkey --encrypt --in "$K" --passphrase-file "$TMP/phrase.txt" \
           --kdf-iterations "$ITER" > "$TMP/stdout.pem" 2>/dev/null \
       && ${CLI[c]} pkey --decrypt --in "$TMP/stdout.pem" --passphrase "$PHRASE" \
           --out "$TMP/stdout_dec.pem" >/dev/null 2>&1 \
       && cmp -s "$TMP/stdout_dec.pem" "$K"; then
        pass "[$w] --passphrase-file, envelope on stdout: recovered byte for byte"
    else
        fail "[$w] --passphrase-file or --out - did not round-trip"
    fi
    rm -f "$TMP/stdout.pem" "$TMP/stdout_dec.pem"
done

echo
echo "test_pkey_encrypt: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -gt 0 ]
