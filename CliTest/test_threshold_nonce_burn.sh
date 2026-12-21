#!/usr/bin/env bash
# CliTest/test_threshold_nonce_burn.sh -- TODO #461: threshold-respond consumes
# its nonce, in all four CLIs.
#
# Two partials s = k - x*mu*e under one nonce k and two challenges give
# x = (s1 - s2) / (mu * (e2 - e1)), the signer's private key.  Until #461 the
# nonce file survived threshold-respond and every CLI accepted it again.  Now
# the one strict nonce reader refuses stdin, a link and a non-regular file, and
# respond overwrites the file with the marker "HERRADURA HPKST NONCE CONSUMED\n"
# (fsync'd, fatal on failure) after every input is checked and before s_j
# exists.
#
#   1. commit-writer x responder (4x4): the first respond is accepted (the
#      accept-control) and leaves exactly the marker; a second respond on the
#      same file, under a second challenge, is refused and writes no partial.
#   2. the marker each CLI writes is refused by every CLI (4x4).
#   3. per responder: --nonce -, a symlink, a missing file and an unwritable
#      nonce are refused with no partial; a respond refused for another reason
#      (its key is not in the commit list) leaves the nonce UNUSED.
#   4. per CLI, the honest four-phase flow still produces a verifying signature.
#   5. negative control: a COPY taken before the respond is not protected (as a
#      copied <key>.idx is not); answering a second challenge with it lets the
#      key-recovery equation return the signer's real private key.  This shows
#      the property the burn protects is real, so the refusals above test it.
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
MARKER="$TMP/marker"
printf 'HERRADURA HPKST NONCE CONSUMED\n' > "$MARKER"

PASS=0; FAIL=0
pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
q() { "$@" >/dev/null 2>&1; }

C=${CLI[c]}
printf 'pay 1' > "$TMP/m1"
printf 'pay 1000000' > "$TMP/m2"
q $C genpkey --algo hpks --out "$TMP/ka.pem"
q $C genpkey --algo hpks --out "$TMP/kb.pem"
q $C pkey --in "$TMP/ka.pem" --pubout --out "$TMP/ka_pub.pem"
q $C pkey --in "$TMP/kb.pem" --pubout --out "$TMP/kb_pub.pem"

# setup <dir> <writer>: commitments, nonces and two aggregates (m1, m2) by <writer>.
setup() {
    local d="$1" w="${CLI[$2]}"
    mkdir -p "$d"
    q $w threshold-commit --key "$TMP/ka.pem" --commit-out "$d/ca.pem" --nonce-out "$d/na.pem"
    q $w threshold-commit --key "$TMP/kb.pem" --commit-out "$d/cb.pem" --nonce-out "$d/nb.pem"
    q $w threshold-aggregate --commits "$d/ca.pem" "$d/cb.pem" --in "$TMP/m1" --out "$d/ag1.pem"
    q $w threshold-aggregate --commits "$d/ca.pem" "$d/cb.pem" --in "$TMP/m2" --out "$d/ag2.pem"
}

# respond <lang> <dir> <aggregate> <nonce> <out> [key] -> RC, OUT
# The message is the aggregate's own (ag1 = m1, ag2 = m2): respond recomputes
# e = H(R, message) and refuses any other (TODO #462).
respond() {
    local key="${6:-$TMP/ka.pem}" msg="$TMP/m1"
    case "$3" in *ag2.pem) msg="$TMP/m2" ;; esac
    OUT=$(${CLI[$1]} threshold-respond --key "$key" --commit "$2/ca.pem" --commit "$2/cb.pem" \
          --aggregate "$3" --nonce "$4" --in "$msg" --out "$5" 2>&1 </dev/null) && RC=0 || RC=$?
}

# refused <desc> <want substring> <partial that must not exist>
refused() {
    if [ "$RC" -eq 0 ]; then fail "$1: accepted (expected a refusal)"
    elif ! printf '%s' "$OUT" | grep -qF "$2"; then fail "$1: refused, but without \"$2\": $OUT"
    elif [ -e "$3" ]; then fail "$1: refused, but wrote a partial signature"
    else pass "$1"; fi
}

# ── 1. writer x responder: accept once, then refuse ─────────────────────────
for w in "${LANGS[@]}"; do
    for r in "${LANGS[@]}"; do
        d="$TMP/m_${w}_$r"; setup "$d" "$w"
        respond "$r" "$d" "$d/ag1.pem" "$d/na.pem" "$d/p1.pem"
        if [ "$RC" -ne 0 ] || [ ! -s "$d/p1.pem" ]; then
            fail "[$w->$r] accept-control: first respond failed (rc=$RC): $OUT"; continue
        fi
        if cmp -s "$d/na.pem" "$MARKER"; then
            pass "[$w->$r] first respond accepted; the nonce now holds exactly the consumed marker"
        else
            fail "[$w->$r] first respond accepted, but the nonce file is not the consumed marker"
        fi
        respond "$r" "$d" "$d/ag2.pem" "$d/na.pem" "$d/p2.pem"
        refused "[$w->$r] second respond on the same nonce (second challenge)" "already consumed" "$d/p2.pem"
    done
done

# ── 2. every CLI's marker is refused by every CLI ───────────────────────────
for r in "${LANGS[@]}"; do
    burned="$TMP/m_c_$r/na.pem"          # consumed by $r in section 1
    for qq in "${LANGS[@]}"; do
        d="$TMP/x_${r}_$qq"; setup "$d" c
        cp "$burned" "$d/na.pem"
        respond "$qq" "$d" "$d/ag1.pem" "$d/na.pem" "$d/p.pem"
        refused "[$qq] refuses the marker written by $r" "already consumed" "$d/p.pem"
    done
done

# ── 3. per responder: what the strict reader and the burn refuse ────────────
for r in "${LANGS[@]}"; do
    d="$TMP/r_$r"; setup "$d" c
    cp "$d/na.pem" "$d/na.keep"

    OUT=$(${CLI[$r]} threshold-respond --key "$TMP/ka.pem" --commit "$d/ca.pem" --commit "$d/cb.pem" \
          --aggregate "$d/ag1.pem" --nonce - --in "$TMP/m1" --out "$d/p_stdin.pem" 2>&1 <"$d/na.keep") && RC=0 || RC=$?
    refused "[$r] --nonce - (stdin)" "must be a regular file" "$d/p_stdin.pem"

    ln -s "$d/na.pem" "$d/link.pem"
    respond "$r" "$d" "$d/ag1.pem" "$d/link.pem" "$d/p_link.pem"
    refused "[$r] --nonce through a symbolic link" "is not a regular file" "$d/p_link.pem"
    cmp -s "$d/na.pem" "$d/na.keep" && pass "[$r] the link's target is untouched" \
        || fail "[$r] the link's target was modified"

    respond "$r" "$d" "$d/ag1.pem" "$d/nope.pem" "$d/p_miss.pem"
    refused "[$r] a missing nonce file" "is missing" "$d/p_miss.pem"

    # Refused for another reason: kb's key with a commit list naming only ka.
    OUT=$(${CLI[$r]} threshold-respond --key "$TMP/kb.pem" --commit "$d/ca.pem" \
          --aggregate "$d/ag1.pem" --nonce "$d/na.pem" --in "$TMP/m1" --out "$d/p_other.pem" 2>&1 </dev/null) && RC=0 || RC=$?
    if [ "$RC" -ne 0 ] && [ ! -e "$d/p_other.pem" ] && cmp -s "$d/na.pem" "$d/na.keep"; then
        pass "[$r] a respond refused before the burn (key not in the commit list) leaves the nonce unused"
    else
        fail "[$r] a respond refused for another reason: rc=$RC, nonce changed or partial written: $OUT"
    fi

    if [ "$(id -u)" -eq 0 ]; then
        echo "n/a: [$r] unwritable-nonce case did not run (root ignores file modes)"
    else
        chmod 400 "$d/na.pem"
        respond "$r" "$d" "$d/ag1.pem" "$d/na.pem" "$d/p_ro.pem"
        refused "[$r] a nonce that cannot be consumed (read-only)" "cannot consume nonce file" "$d/p_ro.pem"
        chmod 600 "$d/na.pem"
    fi

    # And the unused nonce still answers exactly once.
    respond "$r" "$d" "$d/ag1.pem" "$d/na.pem" "$d/p_ok.pem"
    if [ "$RC" -eq 0 ] && [ -s "$d/p_ok.pem" ] && cmp -s "$d/na.pem" "$MARKER"; then
        pass "[$r] after the refusals the unused nonce answers once and is consumed"
    else
        fail "[$r] the unused nonce did not answer after the refusals (rc=$RC): $OUT"
    fi
done

# ── 4. per CLI: the honest flow still verifies ──────────────────────────────
for r in "${LANGS[@]}"; do
    d="$TMP/f_$r"; setup "$d" "$r"; x=${CLI[$r]}
    respond "$r" "$d" "$d/ag1.pem" "$d/na.pem" "$d/pa.pem"
    q $x threshold-respond --key "$TMP/kb.pem" --commit "$d/ca.pem" --commit "$d/cb.pem" \
        --aggregate "$d/ag1.pem" --nonce "$d/nb.pem" --in "$TMP/m1" --out "$d/pb.pem" || true
    q $x threshold-combine --aggregate "$d/ag1.pem" --partial "$d/pa.pem" --partial "$d/pb.pem" \
        --out "$d/sig.pem" || true
    if q $x verify --algo hpks-t --pubkey "$TMP/ka_pub.pem,$TMP/kb_pub.pem" --in "$TMP/m1" --sig "$d/sig.pem"; then
        pass "[$r] four-phase threshold signature verifies with burning nonces"
    else
        fail "[$r] four-phase threshold signature does not verify"
    fi
done

# ── 5. negative control: a reused nonce really does reveal the key ──────────
d="$TMP/neg"; setup "$d" py
cp "$d/na.pem" "$d/na_copy.pem"
respond py "$d" "$d/ag1.pem" "$d/na.pem" "$d/p1.pem"
respond py "$d" "$d/ag2.pem" "$d/na_copy.pem" "$d/p2.pem"
if [ "$RC" -ne 0 ]; then
    fail "negative control: the copied nonce was refused, so the control cannot fire: $OUT"
else
    VERDICT=$(python3 -I - "$ROOT" "$d" "$TMP/ka.pem" <<'PY'
import math, os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "HerraduraCli"))
import herradura as H
d, key = sys.argv[2], sys.argv[3]
rd = lambda p: H._read_pem_text(os.path.join(d, p))
_, _, e1, n = H.decode_hpkst_aggregate(rd("ag1.pem"))
_, _, e2, _ = H.decode_hpkst_aggregate(rd("ag2.pem"))
s1, _ = H.decode_hpkst_partial(rd("p1.pem"))
s2, _ = H.decode_hpkst_partial(rd("p2.pem"))
pubs = [H.BitArray(n, H.decode_hpkst_commit(rd(c))[1]) for c in ("ca.pem", "cb.pem")]
_, coeffs = H.hpkst_aggregate_pubkeys(pubs)
priv, pub, _ = H._load_hpks_privkey_for_threshold(key)
mu = coeffs[[p.uint for p in pubs].index(pub)]
o = (1 << n) - 1
A, B = mu * (e2 - e1) % o, (s1 - s2) % o
g = math.gcd(A, o)
if A == 0 or B % g:
    print("no-solution")
else:
    m = o // g
    x0 = (B // g) * pow(A // g, -1, m) % m
    print("recovered" if any((x0 + t * m) % o == priv % o for t in range(min(g, 1 << 16)))
          else "not-recovered")
PY
)
    if [ "$VERDICT" = recovered ]; then
        pass "negative control FIRES: two partials under one (copied) nonce recover the private key"
    else
        fail "negative control did not fire ($VERDICT): the attack the burn prevents was not reproduced"
    fi
fi

echo
echo "threshold nonce burn: $PASS passed, $FAIL failed"
[ "$PASS" -gt 0 ] || { echo "*** FAILED: nothing asserted ***"; exit 2; }
[ "$FAIL" -eq 0 ] || { echo "*** FAILED: $FAIL ***"; exit 1; }
echo "*** OK: threshold-respond consumes its nonce in ${LANGS[*]} ***"
