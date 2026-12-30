#!/usr/bin/env bash
# tests/cli/test_threshold_interop.sh — cross-language HPKS-T interop tests
# Tests that Python, C, Go, and Java CLIs produce interoperable threshold
# signatures. Requires: bin/herradura_c (C) and
# bin/herradura_go (Go); Java is optional (TODO #260) and
# degrades to a NOTE — skipping only Java's rows — if no JDK is installed.
set -euo pipefail

SCRIPT_DIR="$(dirname "$0")"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PY="python3 $SCRIPT_DIR/../../src/python/herradura_cli.py"
C="$SCRIPT_DIR/../../bin/herradura_c"
GO="$SCRIPT_DIR/../../bin/herradura_go"

# TODO #370: a missing C or Go CLI used to print SKIP and exit 0 -- a green
# run that asserted nothing.  lib_build.sh exits 2 instead (HKX_ALLOW_SKIP=1
# to override), and says whether the build or the toolchain is missing.
. "$SCRIPT_DIR/lib_build.sh"
hkx_require_built c go

HAVE_JAVA=1
if command -v javac >/dev/null 2>&1; then
  bash "$ROOT/scripts/build_java.sh" >/dev/null 2>&1
  JAVA="java -cp $ROOT/bin/java herradurakex.HerraduraCli"
else
  HAVE_JAVA=0
  echo "NOTE: javac not found — skipping Java's threshold-* rows"
fi

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT
MSG="$TMPDIR/msg.txt"
echo "cross-language threshold signing" > "$MSG"

pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1: $2"; exit 1; }

# ── Helper: run 4-phase threshold sign with given CLIs, C/Go's repeated-flag
# shape (--commit / --partial once per value) ───────────────────────────────
# Usage: threshold_sign <commit_cli> <agg_cli> <respond_cli> <combine_cli> <msg> <key_a> <key_b>
#        writes final sig to $TMPDIR/result_sig.pem
threshold_sign() {
  local cc="$1" ac="$2" rc="$3" bc="$4" msg="$5" ka="$6" kb="$7"
  # Phase 1
  $cc threshold-commit --key "$ka" --commit-out "$TMPDIR/ca.pem" --nonce-out "$TMPDIR/na.pem"
  $cc threshold-commit --key "$kb" --commit-out "$TMPDIR/cb.pem" --nonce-out "$TMPDIR/nb.pem"
  # Phase 2
  $ac threshold-aggregate --commit "$TMPDIR/ca.pem" --commit "$TMPDIR/cb.pem" \
    --in "$msg" --out "$TMPDIR/agg.pem"
  # Phase 3
  $rc threshold-respond --in "$msg" --key "$ka" --commit "$TMPDIR/ca.pem" --commit "$TMPDIR/cb.pem" \
    --aggregate "$TMPDIR/agg.pem" --nonce "$TMPDIR/na.pem" --out "$TMPDIR/pa.pem"
  $rc threshold-respond --in "$msg" --key "$kb" --commit "$TMPDIR/ca.pem" --commit "$TMPDIR/cb.pem" \
    --aggregate "$TMPDIR/agg.pem" --nonce "$TMPDIR/nb.pem" --out "$TMPDIR/pb.pem"
  # Phase 4
  $bc threshold-combine --aggregate "$TMPDIR/agg.pem" \
    --partial "$TMPDIR/pa.pem" --partial "$TMPDIR/pb.pem" --out "$TMPDIR/result_sig.pem"
}

# ── nargs-style variant (--commits / --partials, space-separated multiple
# values in one flag) — Python's and Java's shape, unlike C/Go's repeated
# flag above. Java's --ring uses a THIRD, comma-separated convention
# elsewhere in the CLI surface; threshold-* is not that one. ────────────────
nargs_threshold_sign() {
  local cli="$1" msg="$2" ka="$3" kb="$4"
  $cli threshold-commit --key "$ka" --commit-out "$TMPDIR/ca.pem" --nonce-out "$TMPDIR/na.pem"
  $cli threshold-commit --key "$kb" --commit-out "$TMPDIR/cb.pem" --nonce-out "$TMPDIR/nb.pem"
  $cli threshold-aggregate --commits "$TMPDIR/ca.pem" "$TMPDIR/cb.pem" \
    --in "$msg" --out "$TMPDIR/agg.pem"
  $cli threshold-respond --in "$msg" --key "$ka" \
    --commits "$TMPDIR/ca.pem" "$TMPDIR/cb.pem" \
    --aggregate "$TMPDIR/agg.pem" --nonce "$TMPDIR/na.pem" --out "$TMPDIR/pa.pem"
  $cli threshold-respond --in "$msg" --key "$kb" \
    --commits "$TMPDIR/ca.pem" "$TMPDIR/cb.pem" \
    --aggregate "$TMPDIR/agg.pem" --nonce "$TMPDIR/nb.pem" --out "$TMPDIR/pb.pem"
  $cli threshold-combine --aggregate "$TMPDIR/agg.pem" \
    --partials "$TMPDIR/pa.pem" "$TMPDIR/pb.pem" --out "$TMPDIR/result_sig.pem"
}

verify_all() {
  local label="$1"
  { _po=$($PY verify --algo hpks-t --pubkey "$GROUP" --in "$MSG" --sig "$TMPDIR/result_sig.pem") && grep -q "Signature OK" <<<"$_po"; } \
    || fail "$label" "Python verify failed"
  { _po=$($C  verify --algo hpks-t --pubkey "$GROUP" --in "$MSG" --sig "$TMPDIR/result_sig.pem") && grep -q "Signature OK" <<<"$_po"; } \
    || fail "$label" "C verify failed"
  { _po=$($GO verify --algo hpks-t --pubkey "$GROUP" --in "$MSG" --sig "$TMPDIR/result_sig.pem") && grep -q "Signature OK" <<<"$_po"; } \
    || fail "$label" "Go verify failed"
  if [ "$HAVE_JAVA" -eq 1 ]; then
    { _po=$($JAVA verify --algo hpks-t --pubkey "$GROUP" --in "$MSG" --sig "$TMPDIR/result_sig.pem") && grep -q "Signature OK" <<<"$_po"; } \
      || fail "$label" "Java verify failed"
  fi
  pass "$label → Python/C/Go$([ "$HAVE_JAVA" -eq 1 ] && echo "/Java") verify"
}

echo "=== HPKS-T cross-language interop tests ==="

# Generate shared keys with Python
$PY genpkey --algo hpks-nl --out "$TMPDIR/alice.pem"
$PY genpkey --algo hpks-nl --out "$TMPDIR/bob.pem"
# TODO #412: the group the signatures are verified against.
$PY pkey --in "$TMPDIR/alice.pem" --pubout --out "$TMPDIR/alice_pub.pem"
$PY pkey --in "$TMPDIR/bob.pem" --pubout --out "$TMPDIR/bob_pub.pem"
GROUP="$TMPDIR/alice_pub.pem,$TMPDIR/bob_pub.pem"

# 1. Pure Python
nargs_threshold_sign "$PY" "$MSG" "$TMPDIR/alice.pem" "$TMPDIR/bob.pem"
verify_all "Python sign"

# 2. C sign, verify with all
threshold_sign "$C" "$C" "$C" "$C" "$MSG" "$TMPDIR/alice.pem" "$TMPDIR/bob.pem"
verify_all "C sign"

# 3. Go sign, verify with all
threshold_sign "$GO" "$GO" "$GO" "$GO" "$MSG" "$TMPDIR/alice.pem" "$TMPDIR/bob.pem"
verify_all "Go sign"

# 4. Java sign, verify with all (nargs-style, like Python — TODO #260)
if [ "$HAVE_JAVA" -eq 1 ]; then
  nargs_threshold_sign "$JAVA" "$MSG" "$TMPDIR/alice.pem" "$TMPDIR/bob.pem"
  verify_all "Java sign"
fi

# 5. Mixed: Python commits, C aggregates, Go responds, Java combines (or C
# if Java is unavailable) — a genuine cross-CLI protocol run, not just
# cross-CLI verification of a single-CLI-produced signature.
$PY threshold-commit --key "$TMPDIR/alice.pem" --commit-out "$TMPDIR/ca.pem" --nonce-out "$TMPDIR/na.pem"
$PY threshold-commit --key "$TMPDIR/bob.pem"   --commit-out "$TMPDIR/cb.pem" --nonce-out "$TMPDIR/nb.pem"
$C  threshold-aggregate --commit "$TMPDIR/ca.pem" --commit "$TMPDIR/cb.pem" --in "$MSG" --out "$TMPDIR/agg.pem"
$GO threshold-respond --in "$MSG" --key "$TMPDIR/alice.pem" \
    --commit "$TMPDIR/ca.pem" --commit "$TMPDIR/cb.pem" \
    --aggregate "$TMPDIR/agg.pem" --nonce "$TMPDIR/na.pem" --out "$TMPDIR/pa.pem"
$GO threshold-respond --in "$MSG" --key "$TMPDIR/bob.pem" \
    --commit "$TMPDIR/ca.pem" --commit "$TMPDIR/cb.pem" \
    --aggregate "$TMPDIR/agg.pem" --nonce "$TMPDIR/nb.pem" --out "$TMPDIR/pb.pem"
if [ "$HAVE_JAVA" -eq 1 ]; then
  $JAVA threshold-combine --aggregate "$TMPDIR/agg.pem" \
      --partials "$TMPDIR/pa.pem" "$TMPDIR/pb.pem" --out "$TMPDIR/result_sig.pem"
  verify_all "Mixed (Python commit, C aggregate, Go respond, Java combine)"
else
  $C  threshold-combine --aggregate "$TMPDIR/agg.pem" \
      --partial "$TMPDIR/pa.pem" --partial "$TMPDIR/pb.pem" --out "$TMPDIR/result_sig.pem"
  verify_all "Mixed (Python commit, C aggregate, Go respond, C combine)"
fi

# ── TODO #270: flag-SPELLING portability ───────────────────────────────────
# The list flags had two spellings for the same capability: `--commits a b` in
# Python and Java, `--commit a --commit b` in C and Go, and `--partials` /
# `--partial` likewise.  All four implemented threshold signing and emitted
# identical PEMs, so every parity check before TODO #267's flag matrix passed --
# a documented command line simply did not port between CLIs.  This file is the
# evidence: the helpers above still carry one branch per shape because that is
# what it cost every caller.
#
# Since v6.4.0 all four accept BOTH names with BOTH syntaxes.  The assertions
# below drive each CLI with the spelling it historically did NOT accept, which is
# the only way to catch a regression that removes one of the two.
echo "--- TODO #270: both flag spellings, all CLIs ---"
CLIS=("$PY" "$C" "$GO")
CLINAMES=(python c go)
if [ "$HAVE_JAVA" -eq 1 ]; then CLIS+=("$JAVA"); CLINAMES+=(java); fi

$PY threshold-commit --key "$TMPDIR/alice.pem" --commit-out "$TMPDIR/sa.pem" --nonce-out "$TMPDIR/sna.pem"
$PY threshold-commit --key "$TMPDIR/bob.pem"   --commit-out "$TMPDIR/sb.pem" --nonce-out "$TMPDIR/snb.pem"

for i in "${!CLIS[@]}"; do
  cli="${CLIS[$i]}"; name="${CLINAMES[$i]}"
  # Every syntax must yield the SAME aggregate from that CLI: plural-multi,
  # singular-repeated, plural-repeated, and singular-multi.
  $cli threshold-aggregate --commits "$TMPDIR/sa.pem" "$TMPDIR/sb.pem" \
      --in "$MSG" --out "$TMPDIR/sp1.pem" 2>/dev/null \
      || fail "spelling ($name)" "--commits a b rejected"
  $cli threshold-aggregate --commit "$TMPDIR/sa.pem" --commit "$TMPDIR/sb.pem" \
      --in "$MSG" --out "$TMPDIR/sp2.pem" 2>/dev/null \
      || fail "spelling ($name)" "--commit a --commit b rejected"
  $cli threshold-aggregate --commits "$TMPDIR/sa.pem" --commits "$TMPDIR/sb.pem" \
      --in "$MSG" --out "$TMPDIR/sp3.pem" 2>/dev/null \
      || fail "spelling ($name)" "--commits a --commits b rejected"
  $cli threshold-aggregate --commit "$TMPDIR/sa.pem" "$TMPDIR/sb.pem" \
      --in "$MSG" --out "$TMPDIR/sp4.pem" 2>/dev/null \
      || fail "spelling ($name)" "--commit a b rejected"
  cmp -s "$TMPDIR/sp1.pem" "$TMPDIR/sp2.pem" \
      || fail "spelling ($name)" "plural and singular gave DIFFERENT aggregates"
  cmp -s "$TMPDIR/sp1.pem" "$TMPDIR/sp3.pem" \
      || fail "spelling ($name)" "repeated-plural gave a different aggregate"
  cmp -s "$TMPDIR/sp1.pem" "$TMPDIR/sp4.pem" \
      || fail "spelling ($name)" "multi-value singular gave a different aggregate"
  pass "spelling: all four --commits/--commit syntaxes agree ($name)"

  # Mixing the two NAMES is refused, not silently concatenated: the list order is
  # consensus-critical, so picking one would be a wrong signature, not an error.
  if $cli threshold-aggregate --commits "$TMPDIR/sa.pem" --commit "$TMPDIR/sb.pem" \
       --in "$MSG" --out "$TMPDIR/sx.pem" >/dev/null 2>&1; then
    fail "spelling ($name)" "mixing --commits and --commit was ACCEPTED"
  fi
  pass "spelling: mixing --commits with --commit is refused ($name)"

  # One diagnostic, four CLIs.  These messages diverged until v6.4.0 ("at least
  # one --commit required" in C and Go), which is the same wrong-but-plausible
  # class TODO #269 found in Go's `rand --bytes -1`.
  # `|| true`: the CLI exits 1 here by design, and `set -o pipefail` would make
  # the substitution itself fail under `set -e` before the message is examined.
  msg=$($cli threshold-aggregate --in "$MSG" --out "$TMPDIR/sx.pem" 2>&1 | tail -1 || true)
  case "$msg" in
    *"--commits (or --commit) is required"*) pass "spelling: missing-flag message ($name)" ;;
    *) fail "spelling ($name)" "missing-flag message differs: $msg" ;;
  esac
done

# ── TODO #272: a ceremony larger than 64 signers, agreeing across all four ──
# History, because the assertion here has now been inverted twice and the reason
# matters.  C collected list-flag values into a fixed 64-entry stack array and
# used to stop filling it SILENTLY, returning success: a ceremony with more than
# 64 signers aggregated over the FIRST 64 in C while Python, Go and Java used
# every one, so the same command line gave a DIFFERENT signature depending on
# which CLI aggregated it, with no diagnostic anywhere (found while verifying
# TODO #270).  #270 made it refuse loudly, which was containment.
#
# TODO #272 removed the limit instead, and the deciding fact is that the signer
# count NEVER REACHES THE WIRE: the HPKST aggregate PEM is (R, C_agg, e, n) with
# no count field, so no reader can observe how many signers contributed and 64
# was never a protocol constant -- only one implementation's buffer size.  So
# the assertion is no longer "C refuses" but "all four agree", which is the
# property that was actually broken.
echo "--- TODO #272: a 70-signer ceremony, identical in all four CLIs ---"
many=""
i=0; while [ $i -lt 70 ]; do many="$many $TMPDIR/sa.pem"; i=$((i+1)); done
over_ok=1
for e in "$PY:py" "$C:c" "$GO:go" ${HAVE_JAVA:+${JAVA:+"$JAVA:java"}}; do
  cli="${e%:*}"; name="${e##*:}"
  if $cli threshold-aggregate --commits $many --in "$MSG" \
        --out "$TMPDIR/over_$name.pem" >/dev/null 2>&1; then
    pass "over-limit: $name aggregates 70 commitments"
  else
    fail "over-limit" "$name refused a 70-signer ceremony"
    over_ok=0
  fi
done
# Agreement is the point: C truncating to 64 while the others used all 70 was
# invisible precisely because each CLI succeeded on its own.
if [ "$over_ok" -eq 1 ]; then
  if [ "$(md5sum "$TMPDIR"/over_*.pem | awk '{print $1}' | sort -u | wc -l)" -eq 1 ]; then
    pass "over-limit: all CLIs produce the SAME 70-signer aggregate"
  else
    fail "over-limit" "CLIs disagree about a 70-signer aggregate"
  fi
fi

# The old boundary must still work, or the change above is an off-by-one.
few=""
i=0; while [ $i -lt 64 ]; do few="$few $TMPDIR/sa.pem"; i=$((i+1)); done
$C threshold-aggregate --commits $few --in "$MSG" --out "$TMPDIR/at64.pem" >/dev/null 2>&1 \
  || fail "over-limit" "C rejected exactly 64 --commits values"
pass "over-limit: C still accepts exactly 64"

# ── TODO #271: the five HPKST PEMs must be BYTE-IDENTICAL across the CLIs ───
# Every threshold test above checks that the artifacts INTEROPERATE.  None
# checked that they are the SAME BYTES, and since the subcommand shipped they were not:
# Python and Java encoded the trailing `n` as a 4-byte DER INTEGER
# (02 04 00 00 01 00) where C and Go used the minimal 2-byte form
# (02 02 01 00).  Both decode to 256 and every reader accepted either, so the
# whole 4x4 matrix passed while the wire format quietly depended on which CLI
# wrote it.
#
# Two assertions, because the five labels split into two kinds:
#   * aggregate / partial / signature are a deterministic function of their
#     inputs, so from SHARED fixtures all four CLIs must produce identical
#     bytes -- the strongest form of the check.
#   * commitment / nonce carry a fresh random k_j, so identical bytes are
#     impossible; the `n` FIELD WIDTH is asserted directly instead.
echo "--- TODO #271: HPKST wire-format byte-identity across CLIs ---"

# Width of the LAST DER INTEGER in a PEM (the `n` field in all five labels).
hpkst_n_width() {
  python3 - "$1" <<'PYEOF'
import base64, sys
lines = [l.strip() for l in open(sys.argv[1]) if l.strip() and not l.startswith('-----')]
d = base64.b64decode(''.join(lines))
def rlen(b, o):
    x = b[o]
    if x < 0x80: return x, o + 1
    n = x & 0x7f
    return int.from_bytes(b[o+1:o+1+n], 'big'), o + 1 + n
assert d[0] == 0x30, 'not a DER SEQUENCE'
_, o = rlen(d, 1)
last = 0
while o < len(d):
    o += 1                      # tag
    vlen, o = rlen(d, o)
    last = vlen
    o += vlen
print(last)
PYEOF
}

# Shared fixtures: ONE set of commitments, nonces and message for every CLI.
$PY threshold-commit --key "$TMPDIR/alice.pem" \
  --commit-out "$TMPDIR/i271_ca.pem" --nonce-out "$TMPDIR/i271_na.pem"
$PY threshold-commit --key "$TMPDIR/bob.pem" \
  --commit-out "$TMPDIR/i271_cb.pem" --nonce-out "$TMPDIR/i271_nb.pem"

for i in "${!CLIS[@]}"; do
  cli="${CLIS[$i]}"; name="${CLINAMES[$i]}"
  $cli threshold-aggregate --commit "$TMPDIR/i271_ca.pem" --commit "$TMPDIR/i271_cb.pem" \
    --in "$MSG" --out "$TMPDIR/i271_agg_$name.pem"
  # threshold-respond consumes its nonce (TODO #461), so each CLI answers the
  # SAME challenge from its own copy of the shared nonce: same k, same e, so
  # the partials must be byte-identical (and reveal nothing: s1 - s2 = 0).
  cp "$TMPDIR/i271_na.pem" "$TMPDIR/i271_na_$name.pem"
  cp "$TMPDIR/i271_nb.pem" "$TMPDIR/i271_nb_$name.pem"
  $cli threshold-respond --in "$MSG" --key "$TMPDIR/alice.pem" \
    --commit "$TMPDIR/i271_ca.pem" --commit "$TMPDIR/i271_cb.pem" \
    --aggregate "$TMPDIR/i271_agg_$name.pem" --nonce "$TMPDIR/i271_na_$name.pem" \
    --out "$TMPDIR/i271_pa_$name.pem"
  # A second partial, so `combine` has a real n-of-n set to fold.
  $cli threshold-respond --in "$MSG" --key "$TMPDIR/bob.pem" \
    --commit "$TMPDIR/i271_ca.pem" --commit "$TMPDIR/i271_cb.pem" \
    --aggregate "$TMPDIR/i271_agg_$name.pem" --nonce "$TMPDIR/i271_nb_$name.pem" \
    --out "$TMPDIR/i271_pb_$name.pem"
  $cli threshold-combine --aggregate "$TMPDIR/i271_agg_$name.pem" \
    --partial "$TMPDIR/i271_pa_$name.pem" --partial "$TMPDIR/i271_pb_$name.pem" \
    --out "$TMPDIR/i271_sig_$name.pem"
  # Randomized pair: assert the field width rather than the bytes.
  $cli threshold-commit --key "$TMPDIR/alice.pem" \
    --commit-out "$TMPDIR/i271_co_$name.pem" --nonce-out "$TMPDIR/i271_no_$name.pem"
done

# CONTROL: the reference artifacts must exist and be non-empty before any
# comparison, or a CLI that failed to write anything would make every
# subsequent "identical" check vacuously true.
for kind in agg pa sig co no; do
  ref="$TMPDIR/i271_${kind}_${CLINAMES[0]}.pem"
  [ -s "$ref" ] || fail "byte-identity" "reference $kind artifact from ${CLINAMES[0]} is missing or empty"
done

for kind in agg pa sig; do
  ref="$TMPDIR/i271_${kind}_${CLINAMES[0]}.pem"
  for name in "${CLINAMES[@]}"; do
    cmp -s "$ref" "$TMPDIR/i271_${kind}_$name.pem" \
      || fail "byte-identity" "$kind PEM from $name differs byte-for-byte from ${CLINAMES[0]}'s"
  done
  pass "byte-identity: $kind PEM is identical across ${CLINAMES[*]}"
done

for kind in co no; do
  for name in "${CLINAMES[@]}"; do
    w=$(hpkst_n_width "$TMPDIR/i271_${kind}_$name.pem")
    [ "$w" = "2" ] \
      || fail "n-width" "$kind PEM from $name encodes n in $w bytes; the minimal form is 2"
  done
  pass "n-width: $kind PEM encodes n minimally (2 bytes) in ${CLINAMES[*]}"
done

# A pre-fix artifact (4-byte n).  Until v15.0.0 this asserted that it still
# READ everywhere.  TODO #373 made every non-fixed-width field minimal-only,
# so the 4-byte n is now REFUSED, in all four CLIs, with the minimal-encoding
# message (MIGRATING.md section 12).  Nothing usable is lost: a round from
# before 12.0.0 does not verify anyway.  Accept-control first: the same
# aggregate in its minimal form must be accepted, or a CLI refusing every
# aggregate would pass the refusal check.
python3 - "$TMPDIR/i271_agg_${CLINAMES[0]}.pem" "$TMPDIR/i271_agg_wide.pem" <<'PYEOF'
import base64, sys
src, dst = sys.argv[1], sys.argv[2]
lines = [l.strip() for l in open(src) if l.strip() and not l.startswith('-----')]
d = bytearray(base64.b64decode(''.join(lines)))
# Widen the trailing `02 02 01 00` back to the old `02 04 00 00 01 00`.
assert bytes(d[-4:]) == b'\x02\x02\x01\x00', 'unexpected trailing n encoding'
d[-4:] = b'\x02\x04\x00\x00\x01\x00'
d[1] += 2                      # SEQUENCE body grew by two bytes
body = base64.encodebytes(bytes(d)).decode().strip()
open(dst, 'w').write('-----BEGIN HERRADURA HPKST AGGREGATE-----\n%s\n'
                     '-----END HERRADURA HPKST AGGREGATE-----\n' % body)
PYEOF
WIDE_MSG='HERRADURA HPKST AGGREGATE: field 3 is encoded with a leading zero byte (expected minimal)'
for i in "${!CLIS[@]}"; do
  cli="${CLIS[$i]}"; name="${CLINAMES[$i]}"
  cp "$TMPDIR/i271_na.pem" "$TMPDIR/i271_na_min_$name.pem"   # consumed below (TODO #461)
  $cli threshold-respond --in "$MSG" --key "$TMPDIR/alice.pem" \
    --commit "$TMPDIR/i271_ca.pem" --commit "$TMPDIR/i271_cb.pem" \
    --aggregate "$TMPDIR/i271_agg_${CLINAMES[0]}.pem" --nonce "$TMPDIR/i271_na_min_$name.pem" \
    --out "$TMPDIR/i271_min_$name.pem" >/dev/null 2>&1 \
    || fail "pre-#271 control" "$name refused the minimal aggregate the 4-byte case is built from"
  rc=0
  out=$($cli threshold-respond --in "$MSG" --key "$TMPDIR/alice.pem" \
    --commit "$TMPDIR/i271_ca.pem" --commit "$TMPDIR/i271_cb.pem" \
    --aggregate "$TMPDIR/i271_agg_wide.pem" --nonce "$TMPDIR/i271_na.pem" \
    --out "$TMPDIR/i271_wide_$name.pem" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] \
    || fail "pre-#271 refusal" "$name accepted a 4-byte-n aggregate (TODO #373 expects a refusal)"
  grep -qF "$WIDE_MSG" <<<"$out" \
    || fail "pre-#271 refusal" "$name refused with unexpected text: $out"
done
pass "pre-#271 control: the minimal aggregate is accepted in ${CLINAMES[*]}"
pass "pre-#271 refusal: a 4-byte-n aggregate is refused as non-minimal in ${CLINAMES[*]}"

echo "--- TODO #388: a key narrower than 256 bits is refused at threshold-commit ---"
# HPKS-T is defined at 256 bits only.  Python and Go used to accept a 64-bit
# key here and write a commitment their own threshold-aggregate then refused
# (Python with a traceback).  Accept-control first: the 256-bit key commits in
# every CLI, so a CLI refusing everything cannot pass the refusal check.
for i in "${!CLIS[@]}"; do
  ${CLIS[$i]} threshold-commit --key "$TMPDIR/alice.pem" --commit-out "$TMPDIR/i388_c.pem" \
    --nonce-out "$TMPDIR/i388_n.pem" >/dev/null 2>&1 \
    || fail "#388 accept-control" "${CLINAMES[$i]} refused a 256-bit key at threshold-commit"
done
pass "#388 accept-control: a 256-bit key commits in ${CLINAMES[*]}"
for a in hpks hpks-nl; do
  for nb in 64 128; do
    $PY genpkey --algo "$a" --bits "$nb" --out "$TMPDIR/i388_$a$nb.pem" 2>/dev/null
    for i in "${!CLIS[@]}"; do
      rm -f "$TMPDIR/i388_c.pem"
      rc=0
      out=$(${CLIS[$i]} threshold-commit --key "$TMPDIR/i388_$a$nb.pem" \
        --commit-out "$TMPDIR/i388_c.pem" --nonce-out "$TMPDIR/i388_n.pem" 2>&1) || rc=$?
      [ "$rc" -eq 1 ] || fail "#388 refusal" "${CLINAMES[$i]} $a/$nb: threshold-commit rc=$rc (expected 1): $out"
      [ ! -e "$TMPDIR/i388_c.pem" ] || fail "#388 refusal" "${CLINAMES[$i]} $a/$nb wrote a commitment"
      # Every CLI loads the key and refuses it by name (Java refused at load,
      # with its PEM width message, until TODO #384).
      want="threshold: the key is $nb-bit; threshold signing runs at 256 bits only"
      grep -qF "$want" <<<"$out" \
        || fail "#388 refusal" "${CLINAMES[$i]} $a/$nb refused with unexpected text: $out"
    done
  done
done
pass "#388 refusal: 64- and 128-bit hpks / hpks-nl keys are refused at threshold-commit in ${CLINAMES[*]}"

echo "=== All HPKS-T interop tests PASSED ==="
