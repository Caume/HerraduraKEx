#!/usr/bin/env bash
# tests/cli/test_stern_128.sh — TODO #382 stage 2: Stern-F's 128-bit parameter
# set, N = 2304 (k = 1152, t = 144), as a 4-language (C/Go/Python/Java) matrix.
#
# The long form (SPEC.md §11) carries its vectors as N/8-byte strings and its
# commitments, message and Fiat-Shamir state at 256 bits; every artifact keeps
# the short form's PEM layout with n = 2304.  This file checks, at that N:
#
#   keys        genpkey --level 128 in every CLI; every CLI's pkey --pubout of
#               every key is byte-identical, and --text agrees (level 128)
#   hpks-stern  every CLI signs, every CLI verifies (4x4), at a reduced round
#               count; one 206-round C signature verified at the default floor
#   hpks-ring   a two-member ring, 4x4
#   hpke-stern  every CLI refuses enc --algo hpke-stern (retired by TODO #413)
#   warning     the stderr warning names the key's own N, never sends an N = 2304
#               key to --level 128, and reads the same in every CLI (TODO #488)
#   hcred       a long-form issuer's credential, issued by every CLI and checked
#               by every CLI's cred-verify
#
# A rule all four ports got wrong the same way would pass every matrix above
# (CLAUDE.md, #298), so two checks are about ONE implementation each:
#   - the matrix rule, restated here from SPEC.md's text with the suite's
#     HFSCX-256 and nothing else, must reproduce a key's public syndrome, and
#     its error must have weight N/16;
#   - a signature's DER fields must have the long form's sizes (32-byte
#     commitments, N/8-byte responses).
# Every acceptance has rejection controls beside it: a changed message, a
# corrupted response, the wrong key, a wrong issuer, and a short-form signature
# against a long-form key, each refused by every verifier.  The sampled ones
# (message, key, issuer) run on a separate RJ-round artifact; see RJ below.
#
# Claimed by ci.yml's cross-lang-compat job (all four CLIs built).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
R=8          # reduced Fiat-Shamir rounds for the matrix (verifiers get --min-rounds)
# A rejection gets its own round count (CLAUDE.md: "Stern rejection tests need
# their own round count").  A changed message, a wrong key or a wrong issuer is
# caught only by a round whose challenge reaches the check it breaks, so a
# forged artifact survives each round with probability about 1/3: at R = 8 that
# is 1.5e-4, at the 4 rounds the ring and hcred matrices use it is 1/81 (and a
# CI run did hit it: every verifier accepted one wrong-issuer credential).  At
# RJ rounds it is (1/3)^24 ~ 3.5e-12.  Each RJ artifact is accepted by every
# verifier first, so a verifier that refuses everything cannot pass.
RJ=24
N=2304

declare -A CLI=()
CLI[py]="python3 $ROOT/src/python/herradura_cli.py"
[ -x "$ROOT/bin/herradura_c" ]    && CLI[c]="$ROOT/bin/herradura_c"
[ -x "$ROOT/bin/herradura_go" ] && CLI[go]="$ROOT/bin/herradura_go"
if command -v javac >/dev/null 2>&1; then
    bash scripts/build_java.sh >/dev/null 2>&1
    CLI[java]="java -cp $ROOT/bin/java herradurakex.HerraduraCli"
fi

LANGS=()
for l in py c go java; do
    [ -n "${CLI[$l]:-}" ] && LANGS+=("$l")
done
echo "Languages under test: ${LANGS[*]}"

. "$ROOT/tests/cli/lib_build.sh"
for l in c go; do
    [ -n "${CLI[$l]:-}" ] || echo "NOTE: $l CLI absent — $(hkx_why "$l")"
done
[ -n "${CLI[java]:-}" ] || echo "NOTE: java CLI absent — javac is not installed"
# The HCRED rows need the C CLI (its n = 256 HCRED prover; Python's defaults to 32).
if [ -z "${CLI[c]:-}" ] || [ "${#LANGS[@]}" -lt 2 ]; then
    echo "FAIL test_stern_128: needs the C CLI and at least one other, so nothing" \
         "was asserted (run ./scripts/build_c.sh and ./scripts/build_go.sh)." >&2
    [ "${HKX_ALLOW_SKIP:-0}" = "1" ] && exit 0
    exit 2
fi

pass() { echo "PASS $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL $1"; FAIL=$((FAIL+1)); }

accepts() {   # label, then the verify argv
    local label="$1"; shift
    local out rc
    out=$("$@" 2>&1) && rc=0 || rc=$?
    if [ "$rc" -eq 0 ] && grep -q "OK" <<<"$out"; then pass "$label"
    else fail "$label (rc=$rc): $out"; fi
}
rejects() {   # label, then the verify argv — must exit non-zero with no "OK"
    local label="$1"; shift
    local out rc
    out=$("$@" 2>&1) && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && ! grep -q "Signature OK\|Credential OK" <<<"$out"; then pass "$label"
    else fail "$label: expected a refusal (rc=$rc): $out"; fi
}

head -c 200 /dev/urandom > "$TMP/msg.bin"
printf 'other message' > "$TMP/msg2.bin"
printf 'thirty-two bytes of plaintext!!\n' > "$TMP/pt.bin"     # exactly 32 bytes

# ── Keys ──────────────────────────────────────────────────────────────────────
for s in "${LANGS[@]}"; do
    ${CLI[$s]} genpkey --algo hpks-stern --level 128 --out "$TMP/k_$s.pem" 2>/dev/null \
        || fail "genpkey --level 128 ($s)"
done
${CLI[c]} genpkey --algo hpks-stern --bits $N --out "$TMP/kb.pem" 2>/dev/null \
    && pass "genpkey --bits $N names the same set (c)" || fail "genpkey --bits $N (c)"
for s in "${LANGS[@]}"; do
    ref=""
    for v in "${LANGS[@]}"; do
        ${CLI[$v]} pkey --in "$TMP/k_$s.pem" --pubout --out "$TMP/p_${s}_$v.pem" 2>/dev/null \
            || { fail "pkey --pubout of $s's key ($v)"; continue; }
        if [ -z "$ref" ]; then ref="$TMP/p_${s}_$v.pem"
        elif cmp -s "$ref" "$TMP/p_${s}_$v.pem"; then pass "$s's key: $v's public key matches"
        else fail "$s's key: $v's public key differs"; fi
    done
    cp "$ref" "$TMP/k_${s}_pub.pem"
done
# --text: the whole dump, alike in every CLI (one layout since TODO #386),
# ending in the 128-bit row's level and estimate.
for s in "${LANGS[@]}"; do
    t_ref=""
    for v in "${LANGS[@]}"; do
        out=$(${CLI[$v]} pkey --in "$TMP/k_$s.pem" --text 2>/dev/null)
        if ! grep -q "^level *: 128\$" <<<"$out"; then fail "$s's key: $v's --text has no 'level : 128'"; continue; fi
        if ! grep -q "^n *: $N\$" <<<"$out"; then fail "$s's key: $v's --text does not say n = $N"; continue; fi
        if [ -z "$t_ref" ]; then t_ref="$out"
        elif [ "$out" = "$t_ref" ]; then pass "$s's key: $v's --text matches"
        else fail "$s's key: $v's --text differs"; fi
    done
done

# ── One implementation at a time: the matrix rule and the error weight ───────
# Restated from SPEC.md §11 with the suite's hash and nothing else: sk =
# HFSCX-256-DS(0x31, 0x06 || seed); row i = chunk(i, 0) || ... || chunk(i, 8),
# chunk(i, c) = HFSCX-256(i_hi || i_lo || c) with sk as the initial chaining
# value; the public syndrome's bit i is row i . e.  The negative control (row
# index's low byte only, the short form's habit) must disagree.
stern_ref() { python3 - "$ROOT" "$1" "$2" <<'PYEOF'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "src/python"))
import herradura_cli as H
S = H._suite_mod
_, (e, seed, n) = H._decode_privkey(sys.argv[2])
_, (syn, seed2, n2) = H._decode_pubkey(sys.argv[3])
nb = n // 8
sk = S.BitArray(256, int.from_bytes(S.hfscx_256_ds(0x31, bytes([6]) + seed.to_bytes(nb, "big")), "big"))
def syndrome(idx):
    s = 0
    for i in range(n // 2):
        row = b"".join(S.hfscx_256(bytes([idx(i) >> 8, idx(i) & 0xFF, c]), iv=sk) for c in range(n // 256))
        s |= (bin(int.from_bytes(row, "big") & e).count("1") & 1) << i
    return s
ok = n == n2 == 2304 and seed == seed2 and bin(e).count("1") == n // 16
print("rule" if ok and syndrome(lambda i: i) == syn and syndrome(lambda i: i & 0xFF) != syn
      else "weight" if not ok else "no-rule")
PYEOF
}
for s in c go; do
    [ -n "${CLI[$s]:-}" ] || continue
    got=$(stern_ref "$TMP/k_$s.pem" "$TMP/k_${s}_pub.pem" 2>&1 | tail -1)
    if [ "$got" = rule ]; then pass "$s's key: syndrome follows SPEC.md's matrix rule, weight N/16"
    else fail "$s's key: independent check says '$got'"; fi
done

# ── hpks-stern ────────────────────────────────────────────────────────────────
for s in "${LANGS[@]}"; do
    ${CLI[$s]} sign --algo hpks-stern --key "$TMP/k_$s.pem" --in "$TMP/msg.bin" \
        --rounds $R --out "$TMP/s_$s.pem" 2>/dev/null || fail "hpks-stern sign ($s)"
done
# The layout, read off the DER: item 3 is rounds x 3 x 32 bytes, item 5 rounds x 2 x N/8
# (item 2 is the grinding counter, TODO #500).
# TODO #432: each is a DER INTEGER, kept in its shortest form, so a field whose random
# bytes start with 0x00 encodes one byte short (1 signature in 256 per field).  Check
# the VALUE instead: it fits in the expected E bytes and needs more than E - 16 of them.
# A correct field misses the second half with probability 2^-128; the short form's
# fields (N/8 = 32-byte responses) are far below it.  The predicate's own controls run
# first, so a check that accepts everything, or refuses a leading 0x00, shows.
layout=$(python3 - "$ROOT" "$TMP/s_c.pem" "$R" <<'PYEOF'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "src/python"))
import herradura_cli as H
fits = lambda v, e: 8 * (e - 16) < v.bit_length() <= 8 * e
e = 64
assert fits(int.from_bytes(b"\x00\x80" + b"\xff" * (e - 2), "big"), e), "leading 0x00 refused"
assert not fits(1 << (8 * e), e), "an E+1-byte value accepted"
assert not fits((1 << (8 * (e - 16))) - 1, e), "a value 16 bytes short accepted"
label, der = H._read_pem(sys.argv[2])
vals = H._codec_mod.der_parse_seq(der, label)
r = int(sys.argv[3])
ok = len(vals) == 6 and fits(vals[3], r * 96) and fits(vals[5], r * 2 * 288)   # TODO #500: item 2 is grind
print("ok" if ok else H._codec_mod.der_scan(der, label))
PYEOF
)
[ "$layout" = ok ] && pass "c's signature: 32-byte commitments, N/8-byte responses" \
                  || fail "c's signature layout: $layout"
for v in "${LANGS[@]}"; do
    V=${CLI[$v]}
    for s in "${LANGS[@]}"; do
        accepts "hpks-stern $s->$v" $V verify --algo hpks-stern --pubkey "$TMP/k_${s}_pub.pem" \
            --in "$TMP/msg.bin" --sig "$TMP/s_$s.pem" --min-rounds $R
    done
done
# Rejection controls, each against every verifier.
python3 - "$ROOT" "$TMP/s_go.pem" "$TMP/s_bad.pem" <<'PYEOF'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "src/python"))
import herradura_cli as H
commits, chals, resps, grind, n = H._unpack_stern_sig(sys.argv[2])
a, v = resps[-1]
resps[-1] = (a, v ^ 1)            # one bit of the last response
open(sys.argv[3], "w").write(H._pack_stern_sig((commits, chals, resps, grind), n))
PYEOF
${CLI[c]} genpkey --algo hpks-stern --bits 256 --out "$TMP/k256.pem" 2>/dev/null
${CLI[c]} sign --algo hpks-stern --key "$TMP/k256.pem" --in "$TMP/msg.bin" --rounds $R \
    --out "$TMP/s256.pem" 2>/dev/null
${CLI[c]} sign --algo hpks-stern --key "$TMP/k_go.pem" --in "$TMP/msg.bin" --rounds $RJ \
    --out "$TMP/s_rj.pem" 2>/dev/null || fail "hpks-stern $RJ-round sign (c)"
for v in "${LANGS[@]}"; do
    V=${CLI[$v]}
    accepts "hpks-stern $RJ-round signature ($v), the rejections' control" $V verify \
        --algo hpks-stern --pubkey "$TMP/k_go_pub.pem" --in "$TMP/msg.bin" --sig "$TMP/s_rj.pem" \
        --min-rounds $RJ
    rejects "hpks-stern changed message ($v)" $V verify --algo hpks-stern \
        --pubkey "$TMP/k_go_pub.pem" --in "$TMP/msg2.bin" --sig "$TMP/s_rj.pem" --min-rounds $RJ
    rejects "hpks-stern corrupted response ($v)" $V verify --algo hpks-stern \
        --pubkey "$TMP/k_go_pub.pem" --in "$TMP/msg.bin" --sig "$TMP/s_bad.pem" --min-rounds $R
    rejects "hpks-stern wrong key ($v)" $V verify --algo hpks-stern \
        --pubkey "$TMP/k_py_pub.pem" --in "$TMP/msg.bin" --sig "$TMP/s_rj.pem" --min-rounds $RJ
    rejects "hpks-stern N=256 signature, N=2304 key ($v)" $V verify --algo hpks-stern \
        --pubkey "$TMP/k_go_pub.pem" --in "$TMP/msg.bin" --sig "$TMP/s256.pem" --min-rounds $R
    rejects "hpks-stern $R-round signature at the default floor ($v)" $V verify --algo hpks-stern \
        --pubkey "$TMP/k_go_pub.pem" --in "$TMP/msg.bin" --sig "$TMP/s_go.pem"
done
# The production count (206, with 8 bits of grinding; TODO #500), at the default floor.
${CLI[c]} sign --algo hpks-stern --key "$TMP/k_c.pem" --in "$TMP/msg.bin" \
    --out "$TMP/s206.pem" 2>/dev/null || fail "hpks-stern 206-round sign (c)"
for v in "${LANGS[@]}"; do
    accepts "hpks-stern 206 rounds c->$v (default floor)" ${CLI[$v]} verify --algo hpks-stern \
        --pubkey "$TMP/k_c_pub.pem" --in "$TMP/msg.bin" --sig "$TMP/s206.pem"
done

# ── hpks-ring ─────────────────────────────────────────────────────────────────
RING="$TMP/k_c_pub.pem,$TMP/k_go_pub.pem"
for s in "${LANGS[@]}"; do
    key="$TMP/k_c.pem"; [ "$s" = c ] || key="$TMP/k_go.pem"   # each signer, either member
    ${CLI[$s]} sign --algo hpks-ring --key "$key" --ring "$RING" --in "$TMP/msg.bin" \
        --rounds 4 --out "$TMP/r_$s.pem" 2>/dev/null || fail "hpks-ring sign ($s)"
done
${CLI[c]} sign --algo hpks-ring --key "$TMP/k_c.pem" --ring "$RING" --in "$TMP/msg.bin" \
    --rounds $RJ --out "$TMP/r_rj.pem" 2>/dev/null || fail "hpks-ring $RJ-round sign (c)"
for v in "${LANGS[@]}"; do
    for s in "${LANGS[@]}"; do
        accepts "hpks-ring $s->$v" ${CLI[$v]} verify --algo hpks-ring --ring "$RING" \
            --in "$TMP/msg.bin" --sig "$TMP/r_$s.pem" --min-rounds 4
    done
    accepts "hpks-ring $RJ-round signature ($v), the rejection's control" ${CLI[$v]} verify \
        --algo hpks-ring --ring "$RING" --in "$TMP/msg.bin" --sig "$TMP/r_rj.pem" --min-rounds $RJ
    rejects "hpks-ring changed message ($v)" ${CLI[$v]} verify --algo hpks-ring --ring "$RING" \
        --in "$TMP/msg2.bin" --sig "$TMP/r_rj.pem" --min-rounds $RJ
done

# ── hpke-stern: retired (TODO #413) ───────────────────────────────────────────
# The demo KEM's ciphertext carried the error vector, so anyone decrypted it;
# enc and dec --algo hpke-stern are refused at N = 2304 as at every width.
${CLI[c]} genpkey --algo hpke-stern --level 128 --out "$TMP/e.pem" 2>/dev/null
${CLI[c]} pkey --in "$TMP/e.pem" --pubout --out "$TMP/e_pub.pem" 2>/dev/null
for s in "${LANGS[@]}"; do
    if ${CLI[$s]} enc --algo hpke-stern --pubkey "$TMP/e_pub.pem" --in "$TMP/pt.bin" \
           --out "$TMP/x.pem" >/dev/null 2>&1 || [ -e "$TMP/x.pem" ]; then
        fail "hpke-stern enc accepted, or wrote output ($s)"; rm -f "$TMP/x.pem"
    else pass "hpke-stern enc refused at N = $N ($s)"; fi
done

# ── The stderr warning names the key's own width (TODO #488) ─────────────────
# One line, built from the key's N: below 2304 it gives that width's estimate and
# points at --level 128; at 2304 it must not send the user to the option they just
# used.  Asserting that it is printed at all is the accept-control for the absence
# check, and the N = 256 and 64 rows are the control that the pattern can match.
${CLI[c]} genpkey --algo hpks-stern --bits 64 --out "$TMP/k64.pem" 2>/dev/null
cp "$TMP/k_c.pem" "$TMP/k2304.pem"
${CLI[c]} genpkey --algo hcred --out "$TMP/whc.pem" 2>/dev/null
for n in 64 256 2304; do
    ${CLI[c]} pkey --in "$TMP/k$n.pem" --pubout --out "$TMP/w${n}_pub.pem" 2>/dev/null
    ${CLI[c]} sign --algo hpks-stern --key "$TMP/k$n.pem" --in "$TMP/msg.bin" --rounds 4 \
        --out "$TMP/w${n}_sig.pem" 2>/dev/null
    w_ref=""
    for s in "${LANGS[@]}"; do
        for op in genpkey genpkey-hpke sign ring verify cred-issue; do
            case $op in
                genpkey)      set -- genpkey --algo hpks-stern --bits $n --out "$TMP/w.pem" ;;
                genpkey-hpke) set -- genpkey --algo hpke-stern --bits $n --out "$TMP/w.pem" ;;
                sign)    set -- sign --algo hpks-stern --key "$TMP/k$n.pem" --in "$TMP/msg.bin" \
                             --rounds 4 --out "$TMP/w.pem" ;;
                ring)    set -- sign --algo hpks-ring --key "$TMP/k$n.pem" \
                             --ring "$TMP/w${n}_pub.pem,$TMP/w${n}_pub2.pem" --in "$TMP/msg.bin" \
                             --rounds 4 --out "$TMP/w.pem"
                         [ -e "$TMP/w${n}_pub2.pem" ] || {
                             ${CLI[c]} genpkey --algo hpks-stern --bits $n --out "$TMP/w2.pem" 2>/dev/null
                             ${CLI[c]} pkey --in "$TMP/w2.pem" --pubout --out "$TMP/w${n}_pub2.pem" 2>/dev/null; } ;;
                verify)  set -- verify --algo hpks-stern --pubkey "$TMP/w${n}_pub.pem" \
                             --in "$TMP/msg.bin" --sig "$TMP/w${n}_sig.pem" --min-rounds 4 ;;
                cred-issue) set -- cred-issue --our "$TMP/k$n.pem" --in "$TMP/whc.pem" \
                             --rounds 4 --out "$TMP/w.pem" ;;
            esac
            what="warning at N = $n, $op ($s)"
            ${CLI[$s]} "$@" >/dev/null 2>"$TMP/w.err" || { fail "$what: the command failed: $(cat "$TMP/w.err")"; continue; }
            w=$(grep '^WARNING: Stern-F' "$TMP/w.err" || true)
            [ -n "$w_ref" ] || w_ref="$w"
            if [ "$(grep -c '^WARNING: Stern-F' "$TMP/w.err" || true)" -ne 1 ]; then
                fail "$what: expected one Stern-F warning, got: $(cat "$TMP/w.err")"
            elif [[ "$w" != *"at N=$n is "* ]]; then fail "$what: does not name N=$n: $w"
            elif [ $n -eq 2304 ] && grep -q -e '--level 128' "$TMP/w.err"; then
                fail "$what: sends a 128-bit key to --level 128"
            elif [ $n -ne 2304 ] && [[ "$w" != *"--level 128"* ]]; then
                fail "$what: does not point at --level 128: $w"
            elif [ "$w" != "$w_ref" ]; then fail "$what: worded differently: $w"
            else pass "$what"; fi
        done
    done
done

# ── hcred: a long-form issuer ─────────────────────────────────────────────────
${CLI[c]} genpkey --algo hcred --out "$TMP/hc.pem" 2>/dev/null
${CLI[c]} pkey --in "$TMP/hc.pem" --pubout --out "$TMP/hc_pub.pem" 2>/dev/null
${CLI[c]} cred-prove --in "$TMP/hc.pem" --msg nonce --rounds 4 --out "$TMP/proof.pem" 2>/dev/null
for s in "${LANGS[@]}"; do
    ${CLI[$s]} cred-issue --our "$TMP/k_c.pem" --in "$TMP/hc_pub.pem" --rounds 4 \
        --out "$TMP/cred_$s.pem" 2>/dev/null || fail "cred-issue ($s)"
done
${CLI[c]} cred-issue --our "$TMP/k_c.pem" --in "$TMP/hc_pub.pem" --rounds $RJ \
    --out "$TMP/cred_rj.pem" 2>/dev/null || fail "cred-issue $RJ rounds (c)"
for v in "${LANGS[@]}"; do
    for s in "${LANGS[@]}"; do
        accepts "hcred credential $s->$v" ${CLI[$v]} cred-verify --proof "$TMP/proof.pem" \
            --pubkey "$TMP/hc_pub.pem" --msg nonce --min-rounds 4 \
            --cred "$TMP/cred_$s.pem" --issuer "$TMP/k_c_pub.pem"
    done
    accepts "hcred $RJ-round credential ($v), the rejection's control" ${CLI[$v]} cred-verify \
        --proof "$TMP/proof.pem" --pubkey "$TMP/hc_pub.pem" --msg nonce --min-rounds 4 \
        --cred "$TMP/cred_rj.pem" --issuer "$TMP/k_c_pub.pem"
    rejects "hcred credential, wrong issuer ($v)" ${CLI[$v]} cred-verify --proof "$TMP/proof.pem" \
        --pubkey "$TMP/hc_pub.pem" --msg nonce --min-rounds 4 \
        --cred "$TMP/cred_rj.pem" --issuer "$TMP/k_go_pub.pem"
done

# ── Levels the table does not list ────────────────────────────────────────────
for s in "${LANGS[@]}"; do
    if ${CLI[$s]} genpkey --algo hcred --level 128 --out "$TMP/x.pem" >/dev/null 2>&1; then
        fail "genpkey --algo hcred --level 128 accepted ($s): hcred's own key has no 128-bit set"
    else pass "genpkey --algo hcred --level 128 refused ($s)"; fi
done

echo
echo "Results: $PASS PASS / $FAIL FAIL (languages: ${LANGS[*]})"
[ "$FAIL" -eq 0 ]
