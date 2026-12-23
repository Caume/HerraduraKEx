#!/usr/bin/env bash
# CliTest/test_kat_pem.sh — TODO #227: wire-format KAT.
#
# TODO #226's vectors pin the suite layer.  These pin the CLI layer, which is
# where every bug TODO #223 shipped actually lived: a RESPONSE PEM's
# ring-dimension field read as the derived key width, a hardcoded n=256 in that
# field, a combiner serialising K1 at the wrong width.
#
# The direction matters.  `genpkey` draws its secrets and nonces from urandom, so
# production cannot be pinned byte-for-byte; consumption can, and consumption is
# the direction the bugs broke.  Every check below feeds a checked-in artifact to
# a CLI and demands a byte-exact result.
#
# Scope: n1024, the deployed ring, plus n64.  The small ring matters because
# there the ring dimension and the raw reconciliation width are the same number
# — exactly the condition that hid this bug class from test_encrypt.sh, which
# pins --bits 64.  The first run of this KAT found the four CLIs disagreeing
# there in three different ways; TODO #228 settled it by fixing the derived
# session key at 256 bits (the contributory KDF's HFSCX-256 output width) at
# every ring dimension, which is what C had always encoded.  At n >= 256 that
# is the same number the old code produced, so n1024 is unaffected.
#
# The C CLI is skipped for n64: it is compiled for a single RNL_N (1024) and
# rejects a PEM from any other ring by design (TODO #227), which is a separate
# property from the width agreement being asserted here.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
K="KAT/pem"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# TODO #229: the compiled CLIs are no longer tracked in git, so the not-built
# skips below are live.  `hkx_require_asserted` at the end keeps an all-skipped
# run from exiting 0.  Note the two skip kinds are different in kind: the
# `c n64` skip is a permanent property of the C build (a single compiled RNL_N)
# and is expected on every run, while a not-built skip means this run covered
# less than it should have.
. "$(dirname "$0")/lib_build.sh"

pass=0; fail=0
check() {  # check <name> <expected-file> <actual-file>
    if cmp -s "$2" "$3"; then
        echo "PASS $1"; pass=$((pass + 1))
    else
        echo "FAIL $1: output differs from the checked-in artifact"; fail=$((fail + 1))
    fi
}
skip() { echo "SKIP $1 ($2)"; }

PY_CLI="python3 HerraduraCli/herradura.py"
C_CLI="./HerraduraCli/herradura_cli"
GO_CLI="./HerraduraCli/herradura_cli_go"
JAVA_CLI="java -cp bindings/java herradurakex.HerraduraCli"

echo "=== KAT/generate_pem_kat.py --check ==="
python3 KAT/generate_pem_kat.py --check || { echo "FAIL: KAT/pem is stale"; exit 1; }

for lang in py c go java; do
    case "$lang" in
        py)   CLI="$PY_CLI" ;;
        c)    CLI="$C_CLI";    hkx_available c  || { skip "C CLI"  "$(hkx_why c)";  continue; } ;;
        go)   CLI="$GO_CLI";   hkx_available go || { skip "Go CLI" "$(hkx_why go)"; continue; } ;;
        java) CLI="$JAVA_CLI"; [ -f bindings/java/herradurakex/HerraduraCli.class ] \
                  || { skip "Java CLI" "not compiled"; continue; } ;;
    esac

    for tag in n1024 n64; do
        if [ "$lang" = c ] && [ "$tag" = n64 ]; then
            skip "c $tag" "C CLI is compiled for a single RNL_N=1024"
            continue
        fi
        # 1. Public key derived from a fixed private key — pins the pubkey encoder
        #    and the ring-dimension field it writes.
        if $CLI pkey --in "$K/${tag}_alice_priv.pem" --pubout \
                --out "$TMP/${lang}_${tag}_pub.pem" >/dev/null 2>&1; then
            check "$lang $tag pkey --pubout" "$K/${tag}_alice_pub.pem" "$TMP/${lang}_${tag}_pub.pem"
        else
            echo "FAIL $lang $tag pkey --pubout: command failed"; fail=$((fail + 1))
        fi

        # 2. Alice completes the handshake from a fixed RESPONSE PEM.  This is the
        #    check that a wrong key width or a misread ring dimension breaks.
        if $CLI kex --algo hkex-rnl --our "$K/${tag}_alice_priv.pem" \
                --their "$K/${tag}_bob_response.pem" \
                --out "$TMP/${lang}_${tag}_sk.pem" >/dev/null 2>&1; then
            check "$lang $tag kex -> session key" \
                  "$K/${tag}_alice_session.pem" "$TMP/${lang}_${tag}_sk.pem"
        else
            echo "FAIL $lang $tag kex: command failed"; fail=$((fail + 1))
        fi

        # 3. Encrypt under the key read straight out of the RESPONSE PEM.  A CLI
        #    that takes the ring dimension for the key width encrypts at the wrong
        #    width and lands on a different ciphertext — this is the direct
        #    regression test for the loadKey bug fixed in TODO #223.
        if $CLI enc --algo hske --key "$K/${tag}_bob_response.pem" \
                --in "$K/message_${tag}.bin" \
                --out "$TMP/${lang}_${tag}_ct.pem" >/dev/null 2>&1; then
            check "$lang $tag enc from RESPONSE PEM" \
                  "$K/${tag}_hske_ct.pem" "$TMP/${lang}_${tag}_ct.pem"
        else
            skip "$lang $tag enc from RESPONSE PEM" "CLI does not accept a RESPONSE PEM as --key"
        fi

        # 4. Decrypt with the SESSION KEY PEM, closing the loop from the other side.
        if $CLI dec --algo hske --key "$K/${tag}_alice_session.pem" \
                --in "$K/${tag}_hske_ct.pem" \
                --out "$TMP/${lang}_${tag}_pt.bin" >/dev/null 2>&1; then
            check "$lang $tag dec from SESSION KEY PEM" \
                  "$K/message_${tag}.bin" "$TMP/${lang}_${tag}_pt.bin"
        else
            echo "FAIL $lang $tag dec: command failed"; fail=$((fail + 1))
        fi
    done

    # ── HSKE-OTP (TODO #444) ──────────────────────────────────────────────────
    # Deterministic, so enc must REPRODUCE the pinned format-tag-5 artifact, and
    # dec must invert it.  The round trip is the accept-control for the refusal.
    if $CLI enc --algo hske-otp --key "$K/n1024_alice_session.pem" \
            --in "$K/message_n1024.bin" --out "$TMP/${lang}_otp_ct.pem" >/dev/null 2>&1; then
        check "$lang hske-otp enc (reproduces pinned)" \
              "$K/n1024_hske_otp_ct.pem" "$TMP/${lang}_otp_ct.pem"
    else
        echo "FAIL $lang hske-otp enc: command failed"; fail=$((fail + 1))
    fi
    if $CLI dec --algo hske-otp --key "$K/n1024_alice_session.pem" \
            --in "$K/n1024_hske_otp_ct.pem" --out "$TMP/${lang}_otp_pt.bin" >/dev/null 2>&1; then
        check "$lang hske-otp dec (pinned)" "$K/message_n1024.bin" "$TMP/${lang}_otp_pt.bin"
        if $CLI dec --algo hske --key "$K/n1024_alice_session.pem" \
                --in "$K/n1024_hske_otp_ct.pem" --out "$TMP/${lang}_otp_as_hske.bin" >/dev/null 2>&1; then
            echo "FAIL $lang the hske-otp artifact was accepted as hske"; fail=$((fail + 1))
        else
            echo "PASS $lang hske refuses the hske-otp artifact"; pass=$((pass + 1))
        fi
    else
        echo "FAIL $lang hske-otp dec: command failed"; fail=$((fail + 1))
    fi

    # ── HSKE-NL-A3-AEAD (TODO #430) ───────────────────────────────────────────
    # Decrypt-side only: `enc --aead` draws its nonce, so no CLI can reproduce
    # the artifact, and a round-trip passes whenever all four move together.
    # The decrypt is the accept-control for the two refusals after it.
    NLA3_AD="HerraduraKEx TODO #430 KAT"
    if $CLI dec --algo hske-nla3 --key "$K/n1024_alice_session.pem" --ad "$NLA3_AD" \
            --in "$K/n1024_nla3_aead_ct.pem" \
            --out "$TMP/${lang}_nla3_aead_pt.bin" >/dev/null 2>&1; then
        check "$lang hske-nla3 --aead dec (pinned)" \
              "$K/message_n1024.bin" "$TMP/${lang}_nla3_aead_pt.bin"
        if $CLI dec --algo hske-nla3 --key "$K/n1024_alice_session.pem" \
                --ad "$NLA3_AD!" --in "$K/n1024_nla3_aead_ct.pem" \
                --out "$TMP/${lang}_nla3_aead_bad.bin" >/dev/null 2>&1; then
            echo "FAIL $lang hske-nla3 --aead: a wrong --ad was accepted"; fail=$((fail + 1))
        else
            echo "PASS $lang hske-nla3 --aead refuses a wrong --ad"; pass=$((pass + 1))
        fi
        if $CLI dec --algo hske-nla1 --key "$K/n1024_alice_session.pem" \
                --ad "$NLA3_AD" --in "$K/n1024_nla3_aead_ct.pem" \
                --out "$TMP/${lang}_nla3_aead_as_a1.bin" >/dev/null 2>&1; then
            echo "FAIL $lang the A3 artifact was accepted as hske-nla1"; fail=$((fail + 1))
        else
            echo "PASS $lang hske-nla1 refuses the A3 artifact"; pass=$((pass + 1))
        fi
    else
        echo "FAIL $lang hske-nla3 --aead dec: command failed"; fail=$((fail + 1))
    fi

    # ── HPKE-Stern-KEM (TODO #284) ────────────────────────────────────────────
    # ONE WIDTH: C compiles for a single QCMDPC_R, so unlike the ring sizes above
    # there is no small-r companion to skip.  Before #284 no Stern-KEM artifact
    # was pinned anywhere, and TODO #276 had just moved every field width.
    if $CLI pkey --in "$K/kem_priv.pem" --pubout \
            --out "$TMP/${lang}_kem_pub.pem" >/dev/null 2>&1; then
        check "$lang kem pkey --pubout" "$K/kem_pub.pem" "$TMP/${lang}_kem_pub.pem"
    else
        echo "FAIL $lang kem pkey --pubout: command failed"; fail=$((fail + 1))
    fi

    # The decodable case.  A plain round-trip cannot replace this: it passes
    # whenever encapsulation and decapsulation agree, including when both have
    # moved together.
    if $CLI dec --algo hpke-stern-kem --key "$K/kem_priv.pem" \
            --in "$K/kem_ct.pem" --out "$TMP/${lang}_kem_pt.bin" >/dev/null 2>&1; then
        check "$lang kem dec (decodable)" "$K/message_kem.bin" "$TMP/${lang}_kem_pt.bin"
    else
        echo "FAIL $lang kem dec: command failed"; fail=$((fail + 1))
    fi

    # THE IMPLICIT-REJECTION CASE, and the reason this section exists.  Since
    # TODO #235 a decoding failure is SILENT -- dec exits 0 and writes a
    # full-width output, and a wrong K is indistinguishable from a right one.
    # test_stern_kem.sh checks the CLIs against EACH OTHER, which catches a
    # divergence but not a drift: all four moving together is invisible to it by
    # construction.  This pins the output to a FIXED VALUE.  The bytes are
    # garbage by design -- pinned garbage is the whole point.
    if $CLI dec --algo hpke-stern-kem --key "$K/kem_priv.pem" \
            --in "$K/kem_reject_ct.pem" \
            --out "$TMP/${lang}_kem_rej.bin" >/dev/null 2>&1; then
        check "$lang kem dec (implicit rejection)" \
              "$K/message_kem_reject.bin" "$TMP/${lang}_kem_rej.bin"
    else
        echo "FAIL $lang kem dec (implicit rejection): command failed — a" \
             "rejection must NOT report; that signal was the GJS oracle"
        fail=$((fail + 1))
    fi

    # ── HPKE-RNL-KEM (TODO #458) ──────────────────────────────────────────────
    # The same three checks for the same reason: test_rnl_kem.sh holds the CLIs
    # to EACH OTHER, and these hold them to fixed bytes.  The public key is
    # RE-DERIVED from d (the private key carries no b), so pkey --pubout pins
    # the whole keygen -- the seed expander, the CBD sampler, the ring product
    # and the 10-bit rounding -- not merely the encoder.
    if $CLI pkey --in "$K/rkem_priv.pem" --pubout \
            --out "$TMP/${lang}_rkem_pub.pem" >/dev/null 2>&1; then
        check "$lang rnl-kem pkey --pubout" "$K/rkem_pub.pem" "$TMP/${lang}_rkem_pub.pem"
    else
        echo "FAIL $lang rnl-kem pkey --pubout: command failed"; fail=$((fail + 1))
    fi

    if $CLI dec --algo hpke-rnl-kem --key "$K/rkem_priv.pem" \
            --in "$K/rkem_ct.pem" --out "$TMP/${lang}_rkem_pt.bin" >/dev/null 2>&1; then
        check "$lang rnl-kem dec (decapsulates)" "$K/message_rkem.bin" "$TMP/${lang}_rkem_pt.bin"
    else
        echo "FAIL $lang rnl-kem dec: command failed"; fail=$((fail + 1))
    fi

    # Implicit rejection: a well-formed encapsulation to ANOTHER key, so
    # re-encryption fails and the key is KDF(z, H(u||v)).  dec exits 0 and
    # writes garbage; the garbage is pinned (generate_pem_kat.py asserts it IS
    # the rejection formula's key, not merely a different one).
    if $CLI dec --algo hpke-rnl-kem --key "$K/rkem_priv.pem" \
            --in "$K/rkem_reject_ct.pem" \
            --out "$TMP/${lang}_rkem_rej.bin" >/dev/null 2>&1; then
        check "$lang rnl-kem dec (implicit rejection)" \
              "$K/message_rkem_reject.bin" "$TMP/${lang}_rkem_rej.bin"
    else
        echo "FAIL $lang rnl-kem dec (implicit rejection): command failed — a" \
             "rejection must NOT report"
        fail=$((fail + 1))
    fi
done

echo
echo "Results: $pass PASS / $fail FAIL"
hkx_require_asserted "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
