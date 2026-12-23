#!/usr/bin/env bash
# CliTest/test_threshold_respond_checks.sh -- TODO #462: threshold-respond signs
# only what it can recompute, in all four CLIs.
#
# Until #462 threshold-respond took no message.  It read e from the aggregate
# the coordinator wrote and signed it, so a co-signer could not tell what it
# authorised, and a coordinator could choose e freely (the precondition of the
# concurrent-session ROS / Wagner forgery on two-round Schnorr).  respond now
# takes --in (and --digest) and, before its nonce is consumed, recomputes and
# compares, in this order:
#   1. C_agg from the --commits members   "the aggregate's C_agg is not the key ..."
#   2. its own commitment's R_j1 = g^k_j1 and R_j2 = g^k_j2
#                                         "our commitment in --commits does not carry ..."
#   3. R = R1 * R2^b over --commits       "the aggregate's R is not R1 * R2^b ..."
#   4. e = H(R, message) for --in         "the aggregate's challenge e is not H(R, message) ..."
#
# Since TODO #466 (v24.0.0) each signer commits to TWO nonces (MuSig2) and the
# session nonce is R = R1 * R2^b, b = HFSCX-256-DS(0x34, C_agg || R1 || R2 || msg).
# b hashes the message, so a substituted message or --digest is caught at check
# 3 (R) before check 4 (e); check 4 still fires on a forged e alone.
#
#   A. writer x responder (4x4): an aggregate written by each CLI is accepted by
#      every respond (the accept-control), and every responder's partial for one
#      challenge from one nonce is byte-identical.
#   B. per responder, each refusal on a CONSTRUCTED input -- never sampled: a
#      forged e, a substituted message, a mismatched --digest, a commitment list
#      whose R_j1 and R_j2 for this signer are another nonce's, one whose R_j1
#      ALONE is, one whose R_j2 ALONE is, an aggregate R that is not R1 * R2^b,
#      an aggregate R computed the one-nonce way (R1 * R2, no b), and a C_agg
#      for another member list.  Each refusal must carry
#      its own message, write no partial and leave the nonce UNUSED; and the same
#      nonce must then answer the honest aggregate (so a refusal cannot be the
#      CLI refusing everything).
#   C. per CLI, the honest flow with --digest none and with the default verifies.
#
# Needs the C and Go CLIs built (./build_c.sh, ./build_go.sh); Java runs when a
# JDK is installed and is reported n/a otherwise.
set -euo pipefail

SCRIPT_DIR="$(dirname "$0")"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
. "$SCRIPT_DIR/lib_build.sh"
hkx_require_built c go

declare -A CLI=(
    [py]="python3 $ROOT/HerraduraCli/herradura.py"
    [c]="$ROOT/HerraduraCli/herradura_cli"
    [go]="$ROOT/HerraduraCli/herradura_cli_go"
)
LANGS=(py c go)
if command -v javac >/dev/null 2>&1; then
    bash "$ROOT/bindings/java/build.sh" >/dev/null 2>&1
    CLI[java]="java -cp $ROOT/bindings/java herradurakex.HerraduraCli"
    LANGS+=(java)
else
    echo "n/a: javac not found -- Java's rows did not run"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
q() { "$@" >/dev/null 2>&1; }

M_CAGG="the aggregate's C_agg is not the key the --commits members aggregate to"
M_RJ="our commitment in --commits does not carry this nonce's R_j1 = g^k_j1 and R_j2 = g^k_j2"
M_R="the aggregate's R is not R1 * R2^b for the --commits nonces and the message (--in, --digest)"
M_E="the aggregate's challenge e is not H(R, message) for --in"

C=${CLI[c]}
printf 'pay 1' > "$TMP/m1"
printf 'pay 1000000' > "$TMP/m2"
for k in ka kb kx; do q $C genpkey --algo hpks --out "$TMP/$k.pem"; done
for k in ka kb; do q $C pkey --in "$TMP/$k.pem" --pubout --out "$TMP/${k}_pub.pem"; done

# forge <src aggregate> <mode> <dst> [message file]: rewrite one field, keeping
# the PEM well formed, so only the check under test can refuse it.
#   e    e + 1 (R and C_agg untouched)
#   R    R * g, with e recomputed as H(R*g, message) so that only check 3 fires
#   nob  R = R1 * R2 over the commitments given after the message (the
#        one-nonce product, no b), with e recomputed for it
forge() {
    python3 -I - "$ROOT/HerraduraCli" "$@" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import herradura as H
src, mode, dst = sys.argv[2], sys.argv[3], sys.argv[4]
R, C_agg, e, n = H.decode_hpkst_aggregate(H._read_pem_text(src))
if mode == "e":
    e = (e + 1) % (1 << n)
elif mode == "R":
    poly = H.GF_POLY[n]
    R = H.gf_mul(R, H.GF_GEN, poly, n)
    msg = H._hpkst_msg_block(sys.argv[5], "hfscx-256", n)
    e = H.hpks_nl_challenge(H.BitArray(n, R), msg).uint
elif mode == "nob":
    poly = H.GF_POLY[n]
    R1s, R2s, _p, _n = H._hpkst_load_commits("forge", sys.argv[6:])
    R = 1
    for r in R1s + R2s:
        R = H.gf_mul(R, r, poly, n)
    msg = H._hpkst_msg_block(sys.argv[5], "hfscx-256", n)
    e = H.hpks_nl_challenge(H.BitArray(n, R), msg).uint
else:
    raise SystemExit("unknown mode " + mode)
open(dst, "w").write(H.encode_hpkst_aggregate(R, C_agg, e, n))
PY
}

# halfswap <ours> <other> <1|2> <dst>: our commitment with R_j1 (1) or R_j2 (2)
# taken from <other>, another nonce of the same key -- so the respond check must
# compare BOTH halves to refuse it.
halfswap() {
    python3 -I - "$ROOT/HerraduraCli" "$@" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import herradura as H
ours, other, which, dst = sys.argv[2:6]
a1, a2, C, n = H.decode_hpkst_commit(H._read_pem_text(ours))
b1, b2, _C, _n = H.decode_hpkst_commit(H._read_pem_text(other))
if which == "1":
    a1 = b1
else:
    a2 = b2
open(dst, "w").write(H.encode_hpkst_commit(a1, a2, C, n))
PY
}

# respond <lang> <out> <nonce> <aggregate> <msg> [extra args...] -> RC, OUT
# The member list is always ka's and kb's commitments, ca/cb in <dir>.
respond() {
    local l="$1" out="$2" nonce="$3" agg="$4" msg="$5"; shift 5
    OUT=$(${CLI[$l]} threshold-respond --key "$TMP/ka.pem" --commits "$D/ca.pem" "$D/cb.pem" \
          --aggregate "$agg" --nonce "$nonce" --in "$msg" "$@" --out "$out" 2>&1 </dev/null) \
        && RC=0 || RC=$?
}

# refused <desc> <want> <partial> <nonce> <unused copy>
refused() {
    if [ "$RC" -eq 0 ]; then fail "$1: accepted (expected a refusal)"
    elif ! printf '%s' "$OUT" | grep -qF "$2"; then fail "$1: refused, but without \"$2\": $OUT"
    elif [ -e "$3" ]; then fail "$1: refused, but wrote a partial signature"
    elif ! cmp -s "$4" "$5"; then fail "$1: refused, but the nonce was consumed"
    else pass "$1"; fi
}

# ── A. writer x responder: every aggregate is accepted by every respond ─────
D="$TMP/A"; mkdir -p "$D"
q $C threshold-commit --key "$TMP/ka.pem" --commit-out "$D/ca.pem" --nonce-out "$D/na.pem"
q $C threshold-commit --key "$TMP/kb.pem" --commit-out "$D/cb.pem" --nonce-out "$D/nb.pem"
for w in "${LANGS[@]}"; do
    q ${CLI[$w]} threshold-aggregate --commits "$D/ca.pem" "$D/cb.pem" --in "$TMP/m1" --out "$D/ag_$w.pem" \
        || fail "[$w] threshold-aggregate failed"
done
ref=""
for w in "${LANGS[@]}"; do
    for r in "${LANGS[@]}"; do
        # One nonce, one challenge: each cell answers from its own copy, and the
        # partials must be identical (s1 - s2 = 0 reveals nothing).
        cp "$D/na.pem" "$D/na_${w}_$r.pem"
        respond "$r" "$D/p_${w}_$r.pem" "$D/na_${w}_$r.pem" "$D/ag_$w.pem" "$TMP/m1"
        if [ "$RC" -ne 0 ] || [ ! -s "$D/p_${w}_$r.pem" ]; then
            fail "[$w aggregate -> $r respond] accept-control refused (rc=$RC): $OUT"; continue
        fi
        if [ -z "$ref" ]; then ref="$D/p_${w}_$r.pem"
            pass "[$w aggregate -> $r respond] accepted"
        elif cmp -s "$ref" "$D/p_${w}_$r.pem"; then
            pass "[$w aggregate -> $r respond] accepted; partial identical to the first cell's"
        else
            fail "[$w aggregate -> $r respond] accepted, but the partial differs from the first cell's"
        fi
    done
done

# ── B. per responder: each check refuses a constructed input ────────────────
for r in "${LANGS[@]}"; do
    D="$TMP/B_$r"; mkdir -p "$D"
    q $C threshold-commit --key "$TMP/ka.pem" --commit-out "$D/ca.pem" --nonce-out "$D/na.pem"
    q $C threshold-commit --key "$TMP/kb.pem" --commit-out "$D/cb.pem" --nonce-out "$D/nb.pem"
    q $C threshold-commit --key "$TMP/kx.pem" --commit-out "$D/cx.pem" --nonce-out "$D/nx.pem"
    # ca2: ka's commitment under ANOTHER nonce.  An honest aggregate over
    # (ca2, cb) is self-consistent -- its R, e and C_agg all check out -- but
    # this signer's nonce is na, whose R_j is not in it.
    q $C threshold-commit --key "$TMP/ka.pem" --commit-out "$D/ca2.pem" --nonce-out "$D/na2.pem"
    q $C threshold-aggregate --commits "$D/ca.pem" "$D/cb.pem" --in "$TMP/m1" --out "$D/ag.pem"
    q $C threshold-aggregate --commits "$D/ca.pem" "$D/cb.pem" --in "$TMP/m1" --digest none --out "$D/ag_none.pem"
    q $C threshold-aggregate --commits "$D/ca2.pem" "$D/cb.pem" --in "$TMP/m1" --out "$D/ag_ca2.pem"
    q $C threshold-aggregate --commits "$D/ca.pem" "$D/cb.pem" "$D/cx.pem" --in "$TMP/m1" --out "$D/ag_3.pem"
    forge "$D/ag.pem" e "$D/ag_e.pem"
    forge "$D/ag.pem" R "$D/ag_R.pem" "$TMP/m1"
    forge "$D/ag.pem" nob "$D/ag_nob.pem" "$TMP/m1" "$D/ca.pem" "$D/cb.pem"
    for h in 1 2; do
        halfswap "$D/ca.pem" "$D/ca2.pem" $h "$D/ca_h$h.pem"
        q $C threshold-aggregate --commits "$D/ca_h$h.pem" "$D/cb.pem" --in "$TMP/m1" --out "$D/ag_h$h.pem"
    done
    cp "$D/na.pem" "$D/na.keep"
    # The forgeries differ from the honest aggregate (or a refusal would be
    # testing nothing).
    for f in ag_e ag_R ag_nob ag_ca2 ag_3 ag_h1 ag_h2; do
        cmp -s "$D/ag.pem" "$D/$f.pem" && fail "[$r] construction: $f.pem equals the honest aggregate"
    done

    respond "$r" "$D/p_e.pem" "$D/na.pem" "$D/ag_e.pem" "$TMP/m1"
    refused "[$r] a forged e (the coordinator's own challenge)" "$M_E" "$D/p_e.pem" "$D/na.pem" "$D/na.keep"
    respond "$r" "$D/p_m2.pem" "$D/na.pem" "$D/ag.pem" "$TMP/m2"
    refused "[$r] a substituted message (aggregate for m1, signer shown m2)" "$M_R" "$D/p_m2.pem" "$D/na.pem" "$D/na.keep"
    respond "$r" "$D/p_dg.pem" "$D/na.pem" "$D/ag_none.pem" "$TMP/m1"
    refused "[$r] --digest differs (aggregate under none, respond under hfscx-256)" "$M_R" "$D/p_dg.pem" "$D/na.pem" "$D/na.keep"
    respond "$r" "$D/p_R.pem" "$D/na.pem" "$D/ag_R.pem" "$TMP/m1"
    refused "[$r] an aggregate R that is not R1 * R2^b" "$M_R" "$D/p_R.pem" "$D/na.pem" "$D/na.keep"
    respond "$r" "$D/p_nob.pem" "$D/na.pem" "$D/ag_nob.pem" "$TMP/m1"
    refused "[$r] an aggregate R computed the one-nonce way (R1 * R2, no b)" "$M_R" "$D/p_nob.pem" "$D/na.pem" "$D/na.keep"
    for h in 1 2; do
        OUT=$(${CLI[$r]} threshold-respond --key "$TMP/ka.pem" --commits "$D/ca_h$h.pem" "$D/cb.pem" \
              --aggregate "$D/ag_h$h.pem" --nonce "$D/na.pem" --in "$TMP/m1" --out "$D/p_h$h.pem" 2>&1 </dev/null) \
            && RC=0 || RC=$?
        refused "[$r] our commitment's R_j$h alone is another nonce's" "$M_RJ" "$D/p_h$h.pem" "$D/na.pem" "$D/na.keep"
    done
    OUT=$(${CLI[$r]} threshold-respond --key "$TMP/ka.pem" --commits "$D/ca2.pem" "$D/cb.pem" \
          --aggregate "$D/ag_ca2.pem" --nonce "$D/na.pem" --in "$TMP/m1" --out "$D/p_rj.pem" 2>&1 </dev/null) \
        && RC=0 || RC=$?
    refused "[$r] our R_j1, R_j2 missing (the list carries ka under another nonce)" "$M_RJ" "$D/p_rj.pem" "$D/na.pem" "$D/na.keep"
    respond "$r" "$D/p_3.pem" "$D/na.pem" "$D/ag_3.pem" "$TMP/m1"
    refused "[$r] a C_agg for another member list (ka, kb, kx)" "$M_CAGG" "$D/p_3.pem" "$D/na.pem" "$D/na.keep"

    # The same nonce still answers the honest aggregate, under --digest none too.
    respond "$r" "$D/p_ok.pem" "$D/na.pem" "$D/ag.pem" "$TMP/m1"
    if [ "$RC" -eq 0 ] && [ -s "$D/p_ok.pem" ]; then
        pass "[$r] after the refusals the unused nonce answers the honest aggregate"
    else
        fail "[$r] the honest aggregate was refused after the refusals (rc=$RC): $OUT"
    fi
    cp "$D/na.keep" "$D/na_none.pem"
    respond "$r" "$D/p_none.pem" "$D/na_none.pem" "$D/ag_none.pem" "$TMP/m1" --digest none
    if [ "$RC" -eq 0 ] && [ -s "$D/p_none.pem" ]; then
        pass "[$r] --digest none matching the aggregate is accepted"
    else
        fail "[$r] --digest none matching the aggregate was refused (rc=$RC): $OUT"
    fi
    # --in is required: an omitted message is refused before anything is read.
    cp "$D/na.keep" "$D/na_noin.pem"
    OUT=$(${CLI[$r]} threshold-respond --key "$TMP/ka.pem" --commits "$D/ca.pem" "$D/cb.pem" \
          --aggregate "$D/ag.pem" --nonce "$D/na_noin.pem" --out "$D/p_noin.pem" 2>&1 </dev/null) \
        && RC=0 || RC=$?
    if [ "$RC" -ne 0 ] && [ ! -e "$D/p_noin.pem" ] && cmp -s "$D/na_noin.pem" "$D/na.keep" \
       && printf '%s' "$OUT" | grep -q -- '--in'; then
        pass "[$r] threshold-respond without --in is refused, naming --in"
    else
        fail "[$r] threshold-respond without --in: rc=$RC, partial or burn: $OUT"
    fi
done

# ── C. per CLI: the honest flow verifies ────────────────────────────────────
for r in "${LANGS[@]}"; do
    D="$TMP/C_$r"; mkdir -p "$D"; x=${CLI[$r]}
    for dg in hfscx-256 none; do
        q $x threshold-commit --key "$TMP/ka.pem" --commit-out "$D/ca.pem" --nonce-out "$D/na.pem"
        q $x threshold-commit --key "$TMP/kb.pem" --commit-out "$D/cb.pem" --nonce-out "$D/nb.pem"
        q $x threshold-aggregate --commits "$D/ca.pem" "$D/cb.pem" --in "$TMP/m2" --digest $dg --out "$D/ag.pem"
        for k in a b; do
            q $x threshold-respond --key "$TMP/k$k.pem" --commits "$D/ca.pem" "$D/cb.pem" \
                --aggregate "$D/ag.pem" --nonce "$D/n$k.pem" --in "$TMP/m2" --digest $dg --out "$D/p$k.pem" || true
        done
        q $x threshold-combine --aggregate "$D/ag.pem" --partials "$D/pa.pem" "$D/pb.pem" --out "$D/sig.pem" || true
        if q $x verify --algo hpks-t --pubkey "$TMP/ka_pub.pem,$TMP/kb_pub.pem" --in "$TMP/m2" \
               --digest $dg --sig "$D/sig.pem"; then
            pass "[$r] four-phase signature with --digest $dg verifies"
        else
            fail "[$r] four-phase signature with --digest $dg does not verify"
        fi
        rm -f "$D"/*.pem
    done
done

echo
echo "threshold respond checks: $PASS passed, $FAIL failed"
[ "$PASS" -gt 0 ] || { echo "*** FAILED: nothing asserted ***"; exit 2; }
[ "$FAIL" -eq 0 ] || { echo "*** FAILED: $FAIL ***"; exit 1; }
echo "*** OK: threshold-respond signs only what it recomputes, in ${LANGS[*]} ***"
