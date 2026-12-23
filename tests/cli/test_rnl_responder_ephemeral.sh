#!/usr/bin/env bash
# CliTest/test_rnl_responder_ephemeral.sh — TODO #456: the HKEX-RNL responder
# holds no long-lived key, in all four CLIs.
#
# THE FINDING this enforces.  The responder publishes hint[i], a 2-bit readout
# of (s_B * lift(C_A))[i] for n/2 coefficients, and C_A is PEER-SUPPLIED.  A
# REUSED s_B is therefore recovered outright: SecurityProofsCode/rnl_key_reuse.py
# reads it with a crafted C_A, and rnl_uniform_differential.py reads it with
# C_A's that are each individually UNIFORM over Z_p^n (a base and two copies
# shifted by 3p/8 — the structure is in their DIFFERENCE, so no per-element
# guard can see it, which is why `rnl_validate_pub` cannot be the fix).  v22.0.0
# removed the responder's `--our`: its keypair is sampled per handshake, which
# it never needed a stored key for, since C_B = round_p(m_A * s_B) is derived
# from ALICE's m_blind.
#
# What this script asserts, per CLI:
#   1. ACCEPT-CONTROL, first: a responder step with NO --our still completes a
#      handshake, and the initiator derives the SAME session key.  Without it, a
#      CLI that refused every responder call would pass every rejection below.
#   2. The refusal fires: --our on the responder step exits non-zero and names
#      TODO #456.  (Refused, not ignored: an old script must not keep "working"
#      while passing a key that is no longer read.)
#   3. The initiator's step still REQUIRES --our — the flag was not removed
#      from the one step that reads a stored key.
#   4. Freshness: two responses to the SAME public key carry different C_B.  A
#      responder that had kept a stored key, or cached one, would repeat it.
#      This is the property the whole item is about, so it is asserted on the
#      wire rather than inferred from the absence of a flag.
#   5. Cross-CLI: every built CLI's response is completed by every other, so
#      the sampled-keypair responder stayed wire-compatible.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
. "$HERE/lib_build.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
pass() { echo "PASS $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL $1"; FAIL=$((FAIL+1)); }

declare -A CLI=()
CLI[py]="python3 $ROOT/HerraduraCli/herradura.py"
hkx_available c    && CLI[c]="$ROOT/HerraduraCli/herradura_cli"
hkx_available go   && CLI[go]="$ROOT/HerraduraCli/herradura_cli_go"
hkx_available java && CLI[java]="java -cp $ROOT/bindings/java herradurakex.HerraduraCli"
for l in c go java; do
    hkx_available "$l" || hkx_note_skip "$l" "$(hkx_why "$l")"
done
LANGS=("${!CLI[@]}")

# Alice's key is an INITIATOR key: she keeps it across her two steps.
${CLI[py]} genpkey --algo hkex-rnl --bits 256 --out "$TMP/alice.pem" 2>/dev/null
${CLI[py]} pkey --in "$TMP/alice.pem" --pubout --out "$TMP/alice_pub.pem"
printf 'RNL-RESPONDER-EPHEMERAL-MESSAGE!' > "$TMP/msg.bin"

for l in "${LANGS[@]}"; do
    c="${CLI[$l]}"

    # ── 1. accept-control ──────────────────────────────────────────────────
    if $c kex --algo hkex-rnl --their "$TMP/alice_pub.pem" \
              --out "$TMP/resp_$l.pem" >/dev/null 2>&1; then
        pass "$l: responder step with no --our produces a RESPONSE (accept-control)"
    else
        fail "$l: responder step with no --our failed — every rejection below is vacuous"
        continue
    fi
    # The two sides agree: encrypt under Bob's response, decrypt under Alice's
    # session key.  (Both PEMs carry the same key; a round-trip proves it
    # without either CLI having to print it.)
    ${CLI[py]} kex --algo hkex-rnl --our "$TMP/alice.pem" \
                   --their "$TMP/resp_$l.pem" --out "$TMP/sess_$l.pem" >/dev/null 2>&1
    $c enc --algo hske --key "$TMP/resp_$l.pem" --in "$TMP/msg.bin" \
           --out "$TMP/ct_$l.pem" >/dev/null 2>&1
    if ${CLI[py]} dec --algo hske --key "$TMP/sess_$l.pem" --in "$TMP/ct_$l.pem" \
                      --out "$TMP/pt_$l.bin" >/dev/null 2>&1 &&
       cmp -s "$TMP/msg.bin" "$TMP/pt_$l.bin"; then
        pass "$l: initiator derives the same session key from that response"
    else
        fail "$l: session keys disagree after a no---our responder step"
    fi

    # ── 2. the refusal fires, by name ──────────────────────────────────────
    out=$($c kex --algo hkex-rnl --our "$TMP/alice.pem" \
                 --their "$TMP/alice_pub.pem" --out "$TMP/x_$l.pem" 2>&1) && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q 'TODO #456'; then
        pass "$l: --our on the responder step is refused, naming TODO #456"
    else
        fail "$l: responder step accepted --our (rc=$rc) — the reuse path is back: $out"
    fi

    # ── 3. the initiator's --our was not removed with it ───────────────────
    if $c kex --algo hkex-rnl --their "$TMP/resp_$l.pem" \
              --out "$TMP/y_$l.pem" >/dev/null 2>&1; then
        fail "$l: initiator step ran without --our"
    else
        pass "$l: initiator step still requires --our"
    fi

    # ── 4. freshness on the wire ──────────────────────────────────────────
    $c kex --algo hkex-rnl --their "$TMP/alice_pub.pem" \
           --out "$TMP/resp2_$l.pem" >/dev/null 2>&1
    if cmp -s "$TMP/resp_$l.pem" "$TMP/resp2_$l.pem"; then
        fail "$l: two responses to the same public key are identical — s_B is not fresh"
    else
        pass "$l: two responses to the same public key differ (fresh s_B per handshake)"
    fi
done

# ── 5. cross-CLI completion of a sampled-keypair response ─────────────────
for r in "${LANGS[@]}"; do
    for a in "${LANGS[@]}"; do
        [ "$r" = "$a" ] && continue
        if ${CLI[$a]} kex --algo hkex-rnl --our "$TMP/alice.pem" \
                          --their "$TMP/resp_$r.pem" --out "$TMP/x_${r}_$a.pem" \
                          >/dev/null 2>&1 &&
           cmp -s "$TMP/sess_$r.pem" "$TMP/x_${r}_$a.pem"; then
            pass "$a completes $r's response to the same session key"
        else
            fail "$a could not complete $r's response"
        fi
    done
done

echo "--- $PASS passed, $FAIL failed ---"
hkx_require_asserted "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
