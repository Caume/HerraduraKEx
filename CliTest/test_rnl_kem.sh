#!/usr/bin/env bash
# CliTest/test_rnl_kem.sh — HPKE-RNL-KEM, 4x4 across the CLIs (TODO #455).
#
# A Saber-style LWR KEM on HKEX-RNL's ring with a Fujisaki–Okamoto transform and
# implicit rejection (SPEC.md §9.5).  Unlike hpke-stern-kem it has no decoding
# failures to retry: its failure rate is below 2^-307 (SecurityProofs-10.md
# §11.99), so this script does not source lib_dfr.sh and every mismatch is real.
#
# Cells:
#   keys     every CLI's `pkey --pubout` of one private key is byte-identical
#            (the public key is re-derived from d), and so is `pkey --text`.
#   accept   enc by every CLI, dec by every CLI, against every CLI's key.
#   reject   one byte flipped inside u: dec still exits 0 (implicit rejection
#            never errors) but returns something other than the plaintext --
#            and every CLI returns the SAME something, since the rejection key
#            KDF(z, H(ct)) is a function of the ciphertext.  Accept-control
#            first: the untampered ciphertext through the same comparison.
#   refused  a public key given as --key, a private key given as --pubkey, and
#            an hpke-stern-kem ciphertext given to dec --algo hpke-rnl-kem.
# Claimed by ci.yml's native-interop job.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
pass() { echo "PASS $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL $1"; FAIL=$((FAIL+1)); }

# shellcheck source=CliTest/lib_build.sh
. "$ROOT/CliTest/lib_build.sh"
hkx_require_built c go

declare -A CLI=()
CLI[py]="python3 $ROOT/HerraduraCli/herradura.py"
CLI[c]="$ROOT/HerraduraCli/herradura_cli"
CLI[go]="$ROOT/HerraduraCli/herradura_cli_go"
if command -v javac >/dev/null 2>&1 && bash bindings/java/build.sh >/dev/null 2>&1; then
    CLI[java]="java -cp $ROOT/bindings/java herradurakex.HerraduraCli"
else echo "NOTE: javac not found — skipping Java's cells"; fi
LANGS=()
for l in c go py java; do [ -n "${CLI[$l]:-}" ] && LANGS+=("$l"); done
echo "CLIs under test: ${LANGS[*]}"

A=hpke-rnl-kem
printf 'ABCDEFGHIJKLMNOPQRSTUVWXYZ012345' > "$TMP/msg.bin"

# ── keys ──────────────────────────────────────────────────────────────────────
for k in "${LANGS[@]}"; do
    ${CLI[$k]} genpkey --algo $A --out "$TMP/k_$k.pem" >/dev/null 2>&1 \
        || fail "fixture: $k genpkey"
    ${CLI[$k]} pkey --in "$TMP/k_$k.pem" --pubout --out "$TMP/p_$k.pem" >/dev/null 2>&1 \
        || fail "fixture: $k pkey --pubout"
done
for k in "${LANGS[@]}"; do
    ${CLI[$k]} pkey --in "$TMP/k_c.pem" --pubout --out "$TMP/pc_by_$k.pem" >/dev/null 2>&1
    if cmp -s "$TMP/pc_by_$k.pem" "$TMP/p_c.pem"; then pass "keys: $k re-derives C's public key byte for byte"
    else fail "keys: $k's pkey --pubout of C's key differs"; fi
    ${CLI[$k]} pkey --in "$TMP/k_c.pem" --text > "$TMP/text_$k.txt" 2>&1
    if grep -q "^algorithm" "$TMP/text_$k.txt" && cmp -s "$TMP/text_$k.txt" "$TMP/text_c.txt"; then
        pass "keys: $k's pkey --text matches C's"
    else fail "keys: $k's pkey --text differs from C's"; fi
done

# ── accept: 4x4 ───────────────────────────────────────────────────────────────
for e in "${LANGS[@]}"; do
    for d in "${LANGS[@]}"; do
        ct="$TMP/ct_${e}_$d.pem" out="$TMP/out_${e}_$d.bin"
        if ! ${CLI[$e]} enc --algo $A --pubkey "$TMP/p_$d.pem" --in "$TMP/msg.bin" --out "$ct" >/dev/null 2>&1; then
            fail "accept: $e enc to $d's key exited nonzero"; continue
        fi
        if ! ${CLI[$d]} dec --algo $A --key "$TMP/k_$d.pem" --in "$ct" --out "$out" >/dev/null 2>&1; then
            fail "accept: $d dec of $e's ciphertext exited nonzero"; continue
        fi
        if cmp -s "$TMP/msg.bin" "$out"; then pass "accept: $e -> $d"
        else fail "accept: $e -> $d decrypted to something else"; fi
    done
done

# ── reject: implicit rejection, identical across CLIs ─────────────────────────
# Flip one byte 100 bytes into the base64-decoded body: inside u, which starts
# after the SEQUENCE and INTEGER headers and runs 1280 bytes, so the DER stays
# well-formed and only the KEM sees the change.
python3 - "$TMP/ct_c_c.pem" "$TMP/ct_bad.pem" <<'EOF'
import base64, sys
lines = open(sys.argv[1]).read().strip().split('\n')
body = bytearray(base64.b64decode(''.join(lines[1:-1])))
body[100] ^= 0x01
b64 = base64.b64encode(bytes(body)).decode()
out = [lines[0]] + [b64[i:i + 64] for i in range(0, len(b64), 64)] + [lines[-1]]
open(sys.argv[2], 'w').write('\n'.join(out) + '\n')
EOF
for d in "${LANGS[@]}"; do
    # accept-control: the same comparison on the untampered ciphertext
    ${CLI[$d]} dec --algo $A --key "$TMP/k_c.pem" --in "$TMP/ct_c_c.pem" --out "$TMP/ok_$d.bin" >/dev/null 2>&1
    if cmp -s "$TMP/msg.bin" "$TMP/ok_$d.bin"; then pass "reject: $d control: the untampered ciphertext decrypts"
    else fail "reject: $d control: the untampered ciphertext did not decrypt"; fi
    if ! ${CLI[$d]} dec --algo $A --key "$TMP/k_c.pem" --in "$TMP/ct_bad.pem" --out "$TMP/rj_$d.bin" 2>"$TMP/rj_$d.err"; then
        fail "reject: $d dec of a tampered ciphertext exited nonzero: $(head -c 160 "$TMP/rj_$d.err")"; continue
    fi
    if [ -s "$TMP/rj_$d.bin" ] && ! cmp -s "$TMP/msg.bin" "$TMP/rj_$d.bin"; then
        pass "reject: $d returns a pseudorandom block, not the plaintext, and exits 0"
    else fail "reject: $d returned the plaintext (or nothing) for a tampered ciphertext"; fi
    if cmp -s "$TMP/rj_$d.bin" "$TMP/rj_c.bin"; then pass "reject: $d's rejection output equals C's"
    else fail "reject: $d's rejection output differs from C's"; fi
done

# ── refused: wrong PEM types ──────────────────────────────────────────────────
G="${CLI[c]}"
$G genpkey --algo hpke-stern-kem --out "$TMP/sk_stern.pem" >/dev/null 2>&1
$G pkey --in "$TMP/sk_stern.pem" --pubout --out "$TMP/pk_stern.pem" >/dev/null 2>&1
$G enc --algo hpke-stern-kem --pubkey "$TMP/pk_stern.pem" --in "$TMP/msg.bin" --out "$TMP/ct_stern.pem" >/dev/null 2>&1 \
    || fail "fixture: hpke-stern-kem ciphertext"
refuse() {   # $1 label, $2.. the command; refused means nonzero exit and no output file
    local l=$1; shift; local out rc
    rm -f "$TMP/refused.out"
    out=$("$@" 2>&1); rc=$?
    if [ $rc -ne 0 ] && [ ! -s "$TMP/refused.out" ]; then pass "$l"
    else fail "$l: rc=$rc: $(tail -1 <<<"$out" | head -c 160)"; fi
}
for k in "${LANGS[@]}"; do
    X="${CLI[$k]}"
    refuse "refused: $k dec with a public key as --key" \
        $X dec --algo $A --key "$TMP/p_c.pem" --in "$TMP/ct_c_c.pem" --out "$TMP/refused.out"
    refuse "refused: $k enc to a private key as --pubkey" \
        $X enc --algo $A --pubkey "$TMP/k_c.pem" --in "$TMP/msg.bin" --out "$TMP/refused.out"
    refuse "refused: $k dec of an hpke-stern-kem ciphertext" \
        $X dec --algo $A --key "$TMP/k_c.pem" --in "$TMP/ct_stern.pem" --out "$TMP/refused.out"
done

echo
echo "Results: $PASS PASS / $FAIL FAIL"
hkx_require_asserted "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
