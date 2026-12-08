"""
hello_herradura.py — Minimal Python integration example for the Herradura suite.

Run from the repo root:
    python3 docs/examples/python/hello_herradura.py

The suite file has spaces in its name, so it must be loaded via importlib.
The pattern shown below works from any directory as long as you set SUITE_PATH.

What to deploy (SECURITY.md is authoritative): HKEX-GF, classical HSKE and
HPKS-Stern-F appear below for orientation and are rated demo-only / not for
production.  The production-track path is HKEX-RNL for the key, then
HSKE-NL-A3-AEAD (`hske-nla3 --aead` in the CLIs) for the data -- the last two
sections.  Exits non-zero if any check fails.
"""

import importlib.util
import pathlib
import sys

# ── Load the Herradura module ─────────────────────────────────────────────────
SUITE_PATH = pathlib.Path(__file__).parent.parent.parent.parent / "Herradura cryptographic suite.py"
_spec = importlib.util.spec_from_file_location("herradura", SUITE_PATH)
h = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(h)

FAILED = []


def check(ok, good, bad):
    print("✓ " + good if ok else "✗ " + bad)
    if not ok:
        FAILED.append(bad)


# ── HKEX-GF: Diffie-Hellman over GF(2^256)* ─────────────────────────────────
print("=== HKEX-GF key exchange ===")

n    = h.KEYBITS          # 256
poly = h.GF_POLY[n]
g    = h.GF_GEN           # 3

alice_priv = h.BitArray.random(n)
bob_priv   = h.BitArray.random(n)

alice_pub = h.BitArray(n, h.gf_pow(g, alice_priv.uint, poly, n))
bob_pub   = h.BitArray(n, h.gf_pow(g, bob_priv.uint,   poly, n))

alice_shared = h.BitArray(n, h.gf_pow(bob_pub.uint,   alice_priv.uint, poly, n))
bob_shared   = h.BitArray(n, h.gf_pow(alice_pub.uint, bob_priv.uint,   poly, n))

print(f"Alice shared: {alice_shared.hex}")
print(f"Bob   shared: {bob_shared.hex}")
check(alice_shared == bob_shared, "shared secrets agree", "shared secrets differ!")


# ── HSKE: symmetric encryption with the derived shared key ────────────────────
print("\n=== HSKE symmetric encryption ===")

plaintext  = h.BitArray.random(n)
ciphertext = h.fscx_revolve(plaintext, alice_shared, h.I_VALUE)
recovered  = h.fscx_revolve(ciphertext, alice_shared, h.R_VALUE)

print(f"Plaintext : {plaintext.hex}")
print(f"Ciphertext: {ciphertext.hex}")
print(f"Recovered : {recovered.hex}")
check(plaintext == recovered, "decryption correct", "decryption failed!")


# ── HKEX-RNL: Ring-LWR key exchange (PQC-hardened) ───────────────────────────
# The RNL ring dimension is h.RNLN (1024), NOT the 256-bit key width used above:
# n=256 is worth only ~32 Core-SVP bits (TODO #216/#223).  The derived key is
# still 256 bits — the ring is larger than the key it produces.
rnl_n = h.RNLN
key_n = h.KEYBITS
print(f"\n=== HKEX-RNL (Ring-LWR, ring n={rnl_n}, key {key_n} bits, q={h.RNLQ}) ===")

m_base  = h._rnl_m_poly(rnl_n)
a_rand  = h._rnl_rand_poly(rnl_n, h.RNLQ)
m_blind = h._rnl_poly_add(m_base, a_rand, h.RNLQ)

# Use the public aliases added in v1.7.4
sA, CA = h.hkex_rnl_keygen(m_blind, rnl_n, h.RNLQ, h.RNLP, h.RNLB)
sB, CB = h.hkex_rnl_keygen(m_blind, rnl_n, h.RNLQ, h.RNLP, h.RNLB)

kA, hint_A = h.hkex_rnl_agree(sA, CB, h.RNLQ, h.RNLP, h.RNLPP, rnl_n, key_n)
kB         = h.hkex_rnl_agree(sB, CA, h.RNLQ, h.RNLP, h.RNLPP, rnl_n, key_n, hint=hint_A)

# KDF: seed = ROL(K, n/8); sk = NL-FSCX-v1(seed, K, n/4)  — on the KEY width
skA = h.nl_fscx_revolve_v1(kA.rotated(key_n // 8), kA, key_n // 4)
skB = h.nl_fscx_revolve_v1(kB.rotated(key_n // 8), kB, key_n // 4)

print(f"sk (Alice): {skA.hex}")
print(f"sk (Bob)  : {skB.hex}")
check(kA == kB, "Ring-LWR keys agree", "Ring-LWR key disagreement!")


# ── HPKS-Stern-F: code-based signature (PQC) ─────────────────────────────────
print(f"\n=== HPKS-Stern-F (N={n}, t={h.SDFT}, rounds={h.SDFR}) ===")

seed, e_int, syndrome = h.stern_f_keygen(n)
msg = h.BitArray.random(n)
sig = h.hpks_stern_f_sign(msg, e_int, seed, syndrome, n)

result = h.hpks_stern_f_verify(msg, sig, seed, syndrome, n)
check(result, "Stern-F signature verified", "Stern-F signature invalid!")


# ── HSKE-NL-A3-AEAD: the recommended symmetric cipher (TODO #430) ─────────────
# Encrypt-then-MAC over a counter keystream from NL-FSCX v3, keyed here with the
# HKEX-RNL session key.  The nonce must never repeat under one key; the
# function draws a fresh random one when none is given.
print("\n=== HSKE-NL-A3-AEAD (authenticated encryption) ===")

msg_bytes = b"hello, Herradura"
ad        = b"header-v1"
nonce, ct, tag = h.hske_nla3_aead_encrypt(skA, msg_bytes, ad)
check(h.hske_nla3_aead_decrypt(skB, nonce, ct, tag, ad) == msg_bytes,
      "AEAD round-trip correct", "AEAD round-trip failed!")
bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
check(h.hske_nla3_aead_decrypt(skB, nonce, bad_ct, tag, ad) is None,
      "tampered ciphertext rejected", "tampered ciphertext accepted!")

sys.exit(1 if FAILED else 0)
