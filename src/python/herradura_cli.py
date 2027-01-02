#!/usr/bin/env python3
# src/python/herradura_cli.py — OpenSSL-style CLI for the Herradura Cryptographic Suite
#
# Usage examples:
#   python3 herradura_cli.py genpkey --algo hkex-gf  --bits 256 --out alice.pem
#   python3 herradura_cli.py pkey    --in alice.pem --pubout --out alice_pub.pem
#   python3 herradura_cli.py kex     --algo hkex-gf  --our alice.pem --their bob_pub.pem --out sk.pem
#   python3 herradura_cli.py kex     --algo hkex-gf  --our alice.pem --their bob_pub.pem --kdf hfscx-256 --out sk.pem
#   python3 herradura_cli.py enc     --algo hske      --key sk.pem --in msg.bin --out cipher.pem
#   python3 herradura_cli.py dec     --algo hske      --key sk.pem --in cipher.pem --out plain.bin
#   python3 herradura_cli.py enc     --algo hske-duplex --key sk.pem --in msg.bin --ad hdr --out cipher.pem
#   python3 herradura_cli.py dec     --algo hske-duplex --key sk.pem --in cipher.pem --ad hdr --out plain.bin
#   python3 herradura_cli.py sign    --algo hpks      --key sig.pem --in msg.bin --out s.pem
#   python3 herradura_cli.py sign    --algo hpks-nl   --key sig.pem --in large.bin --digest hfscx-256 --out s.pem
#   python3 herradura_cli.py genpkey --algo hpks-wots --out otk.pem            # ONE-TIME key
#   python3 herradura_cli.py sign    --algo hpks-wots --key otk.pem --in msg.bin --out s.pem  # signs once
#   python3 herradura_cli.py sign    --algo hpks-ring --key m1.pem --ring m0_pub.pem,m1_pub.pem,m2_pub.pem --in msg.bin --out s.pem
#   python3 herradura_cli.py verify  --algo hpks-ring --ring m0_pub.pem,m1_pub.pem,m2_pub.pem --in msg.bin --sig s.pem
#   python3 herradura_cli.py verify  --algo hpks      --pubkey sig.pem --in msg.bin --sig s.pem
#   python3 herradura_cli.py verify  --algo hpks-nl   --pubkey pub.pem --in large.bin --digest hfscx-256 --sig s.pem
#   python3 herradura_cli.py dgst                     --in file.bin               # hex to stdout
#   python3 herradura_cli.py dgst    --algo hfscx-256 --in file.bin --out d.pem   # PEM digest file
#   python3 herradura_cli.py rand    --seed seed.bin  --bytes 64 --hex            # deterministic bytes
#   python3 herradura_cli.py rand    --state st.pem   --bytes 64 --out r.bin      # resume DRBG stream
#   python3 herradura_cli.py encfile --algo hske-nla1 --key sk.pem --in large.bin --out cipher.hkx
#   python3 herradura_cli.py decfile --algo hske-nla1 --key sk.pem --in cipher.hkx --out plain.bin
#
# HKEX-RNL key exchange (2-round — Bob responds first, then Alice completes):
#   # Step 1: Bob responds to Alice's public key.  NO --our, and one is refused
#   #         (TODO #456): Bob's RNL private key is sampled for this handshake.
#   python3 herradura_cli.py kex --algo hkex-rnl --their alice_pub.pem \
#                            --out bob_session.pem
#   # Step 2: Alice completes using Bob's response
#   python3 herradura_cli.py kex --algo hkex-rnl --our alice.pem --their bob_session.pem \
#                            --out alice_session.pem
#
# HPKE-Stern-F is a KEM demo: e' is embedded in ciphertext (brute-force decap).
# Production use requires a QC-MDPC decoder (N=256, t=16).

import argparse
import errno
import hmac as _hmac
import sys
import os
import stat
import textwrap

# Add parent directory to path so relative imports work when run directly
sys.path.insert(0, os.path.dirname(__file__))

from codec import (der_int, der_seq, der_parse_seq, pem_wrap, pem_unwrap,
                   pack_poly, unpack_poly,
                   encode_zkp_rnl_proof, decode_zkp_rnl_proof,
                   encode_zkp_nl_privkey, decode_zkp_nl_privkey,
                   encode_zkp_nl_pubkey, decode_zkp_nl_pubkey,
                   encode_zkp_nl_proof, decode_zkp_nl_proof,
                   encode_zkp_nl_pp_proof, decode_zkp_nl_pp_proof,
                   encode_hpkst_commit, decode_hpkst_commit,
                   encode_hpkst_nonce, decode_hpkst_nonce,
                   encode_hpkst_aggregate, decode_hpkst_aggregate,
                   encode_hpkst_partial, decode_hpkst_partial,
                   encode_hpkst_sig, decode_hpkst_sig,
                   encode_hcred_privkey, decode_hcred_privkey,
                   encode_hcred_pubkey, decode_hcred_pubkey,
                   encode_hcred_credential, decode_hcred_credential,
                   encode_hcred_proof, decode_hcred_proof)
from primitives import (
    BitArray, fscx_revolve, nl_fscx_revolve_v1, nl_fscx_revolve_v2,
    nl_fscx_revolve_v2_inv, nl_v2_key_is_valid, gf_mul, gf_pow,
    nl_fscx_revolve_v3, nl_fscx_revolve_v3_inv, v3_rows,
    hfscx_256, hfscx_256_ds, hmac_hfscx_256, _HFSCX256_IV_BYTES, hpks_nl_challenge,
    rnl_kdf_seed, hske_nla1_encrypt, hske_nla1_decrypt,
    hske_otp_encrypt, hske_otp_decrypt,
    hske_nl_aead_encrypt, hske_nl_aead_decrypt,
    hske_nla3_aead_encrypt, hske_nla3_aead_decrypt,
    hske_nl_v2_duplex_encrypt, hske_nl_v2_duplex_decrypt,
    hske_nl_v3_duplex_encrypt, hske_nl_v3_duplex_decrypt,
    HDrbg, drbg_seed, drbg_generate, drbg_reseed, DRBG_MAX_BLOCKS,
    _rnl_keygen, _rnl_agree, _rnl_m_poly, _rnl_rand_poly, _rnl_poly_add,
    _rnl_lift, _rnl_poly_mul, rnl_validate_m_blind as _rnl_validate_m_blind,
    rnl_validate_pub as _rnl_validate_pub, gf_pub_is_valid,
    rnl_contributory_kdf as _rnl_contributory_kdf,
    hpks_sign, hpks_nl_sign,
    stern_f_keygen, hpks_stern_f_sign, hpks_stern_f_verify,
    hpks_stern_ring_sign, hpks_stern_ring_verify,
    qcmdpc_keygen, qcmdpc_encap, qcmdpc_decap_bgf, qcmdpc_bgf_decode,
    _QCMDPC_R, _QCMDPC_D, _QCMDPC_T, _QCMDPC_MBYTES,
    rnl_kem_keygen, rnl_kem_encap, rnl_kem_decap,
    RNL_KEM_P, RNL_KEM_T, RNL_KEM_PKBYTES, RNL_KEM_CTBYTES, RNL_KEM_SEEDBYTES,
    _qcp_inv, _qcp_mul,
    rnl_sigma_sign, rnl_sigma_verify,
    zkp_nl_keygen, zkp_nl_prove, zkp_nl_verify,
    zkp_nl_prove_pp, zkp_nl_verify_pp,
    KEYBITS, GF_POLY, GF_GEN, ORD, gf_gen_order,
    RNLN, RNLQ, RNLP, RNLPP, RNLB,
    I_VALUE, R_VALUE, R3_VALUE, I3_VALUE, SDFT, SDFNR, SDFR,
    _ZKP_NL_DEFAULT_N, _ZKP_NL_PROD_ROUNDS, _ZKP_NL_MAX_N,
    fpe_encrypt, fpe_decrypt, twk_encrypt, twk_decrypt,
    fpe_v3_encrypt, fpe_v3_decrypt, twk_v3_encrypt, twk_v3_decrypt,
    haccum_leaf, haccum_node, haccum_root, haccum_prove, haccum_verify,
    oprf_keygen, oprf_blind, oprf_eval, oprf_unblind, oprf_direct,
    hpake_register, hpake_login_demo,
    hpks_wots_keygen, hpks_wots_sign, hpks_wots_verify,
    hpks_xmss_keygen, hpks_xmss_sign, hpks_xmss_verify,
    _WOTS_L, _wots_pk_bytes,
    hpkst_aggregate_pubkeys, hpkst_nonce_coeff, hpkst_sign, hpkst_verify,
    hcred_phi, hcred_user_keygen, hcred_syndrome,
    hcred_prove, hcred_verify, hcred_issue, hcred_cred_verify,
    _HCRED_DEFAULT_N, _HCRED_DEMO_ROUNDS,
)
from primitives import _s as _suite_mod

# ---------------------------------------------------------------------------
# Label constants
# ---------------------------------------------------------------------------

_PRIV_ALGOS = {
    'hkex-gf':     'HERRADURA HKEX-GF PRIVATE KEY',
    'hkex-rnl':    'HERRADURA HKEX-RNL PRIVATE KEY',
    'hpks':        'HERRADURA HPKS PRIVATE KEY',
    'hpks-nl':     'HERRADURA HPKS-NL PRIVATE KEY',
    'hpke':        'HERRADURA HPKE PRIVATE KEY',
    'hpke-nl':     'HERRADURA HPKE-NL PRIVATE KEY',
    'hpke-nl3':    'HERRADURA HPKE-NL3 PRIVATE KEY',
    'hpks-stern':  'HERRADURA HPKS-STERN PRIVATE KEY',
    'hpke-stern':     'HERRADURA HPKE-STERN PRIVATE KEY',
    'hpke-stern-kem': 'HERRADURA HPKE-STERN-KEM PRIVATE KEY',
    'hpke-rnl-kem':   'HERRADURA HPKE-RNL-KEM PRIVATE KEY',
    'hpks-zkp-nl': 'HERRADURA ZKP-NL PRIVATE KEY',
    'oprf':        'HERRADURA OPRF PRIVATE KEY',
    'hpks-xmss':   'HERRADURA HPKS-XMSS PRIVATE KEY',
    'hpks-wots':   'HERRADURA HPKS-WOTS PRIVATE KEY',
}

_PUB_ALGOS = {k: v.replace('PRIVATE', 'PUBLIC') for k, v in _PRIV_ALGOS.items()}

_LABEL_TO_ALGO = {v: k for k, v in _PRIV_ALGOS.items()}
_LABEL_TO_ALGO.update({v: k for k, v in _PUB_ALGOS.items()})

# TODO #366: which key labels each (subcommand, --algo, key flag) accepts.  The
# table is generated from spec/generate_spec.py's KEY_LABEL_SITES, which holds
# the reasoning; C, Go and Java carry the same rows.
# BEGIN GENERATED key-label table (spec/generate_spec.py, TODO #366) -- DO NOT EDIT.
_KEY_SITES = {
    ('kex', 'hkex-gf', '--our'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PRIVATE KEY', 'HERRADURA HPKS PRIVATE KEY', 'HERRADURA HPKS-NL PRIVATE KEY', 'HERRADURA HPKE PRIVATE KEY', 'HERRADURA HPKE-NL PRIVATE KEY',)),
    ('kex', 'hkex-gf', '--their'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PUBLIC KEY', 'HERRADURA HPKS PUBLIC KEY', 'HERRADURA HPKS-NL PUBLIC KEY', 'HERRADURA HPKE PUBLIC KEY', 'HERRADURA HPKE-NL PUBLIC KEY',)),
    ('kex', 'hkex-rnl', '--our'): ('hkex-rnl', ('HERRADURA HKEX-RNL PRIVATE KEY',)),
    ('kex', 'hkex-rnl', '--their'): ('hkex-rnl', ('HERRADURA HKEX-RNL PUBLIC KEY',)),
    ('kex', 'hybrid-rnl-stern', '--our'): ('hkex-rnl', ('HERRADURA HKEX-RNL PRIVATE KEY',)),
    ('kex', 'hybrid-rnl-stern', '--their'): ('hkex-rnl', ('HERRADURA HKEX-RNL PUBLIC KEY',)),
    ('kex', 'hybrid-rnl-stern', '--our-kem'): ('hpke-stern-kem', ('HERRADURA HPKE-STERN-KEM PRIVATE KEY',)),
    ('kex', 'hybrid-rnl-stern', '--their-kem'): ('hpke-stern-kem', ('HERRADURA HPKE-STERN-KEM PUBLIC KEY',)),
    ('enc', 'hpke', '--pubkey'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PUBLIC KEY', 'HERRADURA HPKS PUBLIC KEY', 'HERRADURA HPKS-NL PUBLIC KEY', 'HERRADURA HPKE PUBLIC KEY', 'HERRADURA HPKE-NL PUBLIC KEY',)),
    ('dec', 'hpke', '--key'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PRIVATE KEY', 'HERRADURA HPKS PRIVATE KEY', 'HERRADURA HPKS-NL PRIVATE KEY', 'HERRADURA HPKE PRIVATE KEY', 'HERRADURA HPKE-NL PRIVATE KEY',)),
    ('enc', 'hpke-nl', '--pubkey'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PUBLIC KEY', 'HERRADURA HPKS PUBLIC KEY', 'HERRADURA HPKS-NL PUBLIC KEY', 'HERRADURA HPKE PUBLIC KEY', 'HERRADURA HPKE-NL PUBLIC KEY',)),
    ('dec', 'hpke-nl', '--key'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PRIVATE KEY', 'HERRADURA HPKS PRIVATE KEY', 'HERRADURA HPKS-NL PRIVATE KEY', 'HERRADURA HPKE PRIVATE KEY', 'HERRADURA HPKE-NL PRIVATE KEY',)),
    ('enc', 'hpke-nl3', '--pubkey'): ('hpke-nl3', ('HERRADURA HPKE-NL3 PUBLIC KEY',)),
    ('dec', 'hpke-nl3', '--key'): ('hpke-nl3', ('HERRADURA HPKE-NL3 PRIVATE KEY',)),
    ('enc', 'hpke-stern-kem', '--pubkey'): ('hpke-stern-kem', ('HERRADURA HPKE-STERN-KEM PUBLIC KEY',)),
    ('dec', 'hpke-stern-kem', '--key'): ('hpke-stern-kem', ('HERRADURA HPKE-STERN-KEM PRIVATE KEY',)),
    ('enc', 'hpke-rnl-kem', '--pubkey'): ('hpke-rnl-kem', ('HERRADURA HPKE-RNL-KEM PUBLIC KEY',)),
    ('dec', 'hpke-rnl-kem', '--key'): ('hpke-rnl-kem', ('HERRADURA HPKE-RNL-KEM PRIVATE KEY',)),
    ('sign', 'hpks', '--key'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PRIVATE KEY', 'HERRADURA HPKS PRIVATE KEY', 'HERRADURA HPKS-NL PRIVATE KEY', 'HERRADURA HPKE PRIVATE KEY', 'HERRADURA HPKE-NL PRIVATE KEY',)),
    ('verify', 'hpks', '--pubkey'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PUBLIC KEY', 'HERRADURA HPKS PUBLIC KEY', 'HERRADURA HPKS-NL PUBLIC KEY', 'HERRADURA HPKE PUBLIC KEY', 'HERRADURA HPKE-NL PUBLIC KEY',)),
    ('sign', 'hpks-nl', '--key'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PRIVATE KEY', 'HERRADURA HPKS PRIVATE KEY', 'HERRADURA HPKS-NL PRIVATE KEY', 'HERRADURA HPKE PRIVATE KEY', 'HERRADURA HPKE-NL PRIVATE KEY',)),
    ('verify', 'hpks-nl', '--pubkey'): ('hkex-gf, hpks, hpks-nl, hpke, hpke-nl', ('HERRADURA HKEX-GF PUBLIC KEY', 'HERRADURA HPKS PUBLIC KEY', 'HERRADURA HPKS-NL PUBLIC KEY', 'HERRADURA HPKE PUBLIC KEY', 'HERRADURA HPKE-NL PUBLIC KEY',)),
    ('sign', 'hpks-stern', '--key'): ('hpks-stern, hpke-stern', ('HERRADURA HPKS-STERN PRIVATE KEY', 'HERRADURA HPKE-STERN PRIVATE KEY',)),
    ('verify', 'hpks-stern', '--pubkey'): ('hpks-stern, hpke-stern', ('HERRADURA HPKS-STERN PUBLIC KEY', 'HERRADURA HPKE-STERN PUBLIC KEY',)),
    ('sign', 'hpks-ring', '--key'): ('hpks-stern, hpke-stern', ('HERRADURA HPKS-STERN PRIVATE KEY', 'HERRADURA HPKE-STERN PRIVATE KEY',)),
    ('verify', 'hpks-ring', '--ring'): ('hpks-stern, hpke-stern', ('HERRADURA HPKS-STERN PUBLIC KEY', 'HERRADURA HPKE-STERN PUBLIC KEY',)),
    ('sign', 'rnl-sigma', '--key'): ('hkex-rnl', ('HERRADURA HKEX-RNL PRIVATE KEY',)),
    ('verify', 'rnl-sigma', '--pubkey'): ('hkex-rnl', ('HERRADURA HKEX-RNL PUBLIC KEY',)),
    ('sign', 'nl-zkboo', '--key'): ('hpks-zkp-nl', ('HERRADURA ZKP-NL PRIVATE KEY',)),
    ('verify', 'nl-zkboo', '--pubkey'): ('hpks-zkp-nl', ('HERRADURA ZKP-NL PUBLIC KEY',)),
    ('sign', 'nl-zkbpp', '--key'): ('hpks-zkp-nl', ('HERRADURA ZKP-NL PRIVATE KEY',)),
    ('verify', 'nl-zkbpp', '--pubkey'): ('hpks-zkp-nl', ('HERRADURA ZKP-NL PUBLIC KEY',)),
    ('sign', 'hpks-xmss', '--key'): ('hpks-xmss', ('HERRADURA HPKS-XMSS PRIVATE KEY',)),
    ('verify', 'hpks-xmss', '--pubkey'): ('hpks-xmss', ('HERRADURA HPKS-XMSS PUBLIC KEY',)),
    ('sign', 'hpks-wots', '--key'): ('hpks-wots', ('HERRADURA HPKS-WOTS PRIVATE KEY',)),
    ('verify', 'hpks-wots', '--pubkey'): ('hpks-wots', ('HERRADURA HPKS-WOTS PUBLIC KEY',)),
    ('verify', 'hpks-t', '--pubkey'): ('hpks, hpks-nl', ('HERRADURA HPKS PUBLIC KEY', 'HERRADURA HPKS-NL PUBLIC KEY',)),
    ('threshold-commit', '', '--key'): ('hpks, hpks-nl', ('HERRADURA HPKS PRIVATE KEY', 'HERRADURA HPKS-NL PRIVATE KEY',)),
    ('threshold-respond', '', '--key'): ('hpks, hpks-nl', ('HERRADURA HPKS PRIVATE KEY', 'HERRADURA HPKS-NL PRIVATE KEY',)),
    ('oprf-eval', '', '--key'): ('oprf', ('HERRADURA OPRF PRIVATE KEY',)),
    ('pake-register', '', '--key'): ('oprf', ('HERRADURA OPRF PRIVATE KEY',)),
    ('pake-demo', '', '--key'): ('oprf', ('HERRADURA OPRF PRIVATE KEY',)),
    ('cred-issue', '', '--our'): ('hpks-stern, hpke-stern', ('HERRADURA HPKS-STERN PRIVATE KEY', 'HERRADURA HPKE-STERN PRIVATE KEY',)),
    ('cred-issue', '', '--in'): ('hcred', ('HERRADURA HCRED PUBLIC KEY', 'HERRADURA HCRED PRIVATE KEY',)),
    ('cred-prove', '', '--in'): ('hcred', ('HERRADURA HCRED PRIVATE KEY',)),
    ('cred-verify', '', '--pubkey'): ('hcred', ('HERRADURA HCRED PUBLIC KEY', 'HERRADURA HCRED PRIVATE KEY',)),
    ('cred-verify', '', '--issuer'): ('hpks-stern, hpke-stern', ('HERRADURA HPKS-STERN PUBLIC KEY', 'HERRADURA HPKE-STERN PUBLIC KEY',)),
}

# TODO #367: DER INTEGER items each DER-SEQUENCE label carries (min, max).
_DER_ITEMS = {
    'HERRADURA CIPHERTEXT': (3, 6),
    'HERRADURA DIGEST': (1, 1),
    'HERRADURA ENCRYPTED PRIVATE KEY': (6, 6),
    'HERRADURA HCRED CREDENTIAL': (5, 6),
    'HERRADURA HDRBG STATE': (2, 2),
    'HERRADURA HKEX-GF PRIVATE KEY': (3, 3),
    'HERRADURA HKEX-GF PUBLIC KEY': (2, 2),
    'HERRADURA HKEX-RNL PRIVATE KEY': (3, 4),
    'HERRADURA HKEX-RNL PUBLIC KEY': (3, 4),
    'HERRADURA HKEX-RNL RESPONSE': (5, 6),
    'HERRADURA HPKE PRIVATE KEY': (3, 3),
    'HERRADURA HPKE PUBLIC KEY': (2, 2),
    'HERRADURA HPKE-NL PRIVATE KEY': (3, 3),
    'HERRADURA HPKE-NL PUBLIC KEY': (2, 2),
    'HERRADURA HPKE-NL3 PRIVATE KEY': (3, 3),
    'HERRADURA HPKE-NL3 PUBLIC KEY': (2, 2),
    'HERRADURA HPKE-RNL-KEM CIPHERTEXT': (3, 3),
    'HERRADURA HPKE-RNL-KEM PRIVATE KEY': (2, 2),
    'HERRADURA HPKE-RNL-KEM PUBLIC KEY': (2, 2),
    'HERRADURA HPKE-STERN PRIVATE KEY': (3, 3),
    'HERRADURA HPKE-STERN PUBLIC KEY': (3, 3),
    'HERRADURA HPKE-STERN-KEM PRIVATE KEY': (6, 6),
    'HERRADURA HPKE-STERN-KEM PUBLIC KEY': (2, 2),
    'HERRADURA HPKS PRIVATE KEY': (3, 3),
    'HERRADURA HPKS PUBLIC KEY': (2, 2),
    'HERRADURA HPKS-NL PRIVATE KEY': (3, 3),
    'HERRADURA HPKS-NL PUBLIC KEY': (2, 2),
    'HERRADURA HPKS-RING-V2 SIGNATURE': (5, 6),
    'HERRADURA HPKS-STERN PRIVATE KEY': (3, 3),
    'HERRADURA HPKS-STERN PUBLIC KEY': (3, 3),
    'HERRADURA HPKS-WOTS PRIVATE KEY': (2, 2),
    'HERRADURA HPKS-WOTS PUBLIC KEY': (2, 2),
    'HERRADURA HPKS-WOTS SIGNATURE': (2, 2),
    'HERRADURA HPKS-XMSS PRIVATE KEY': (4, 4),
    'HERRADURA HPKS-XMSS PUBLIC KEY': (2, 2),
    'HERRADURA HPKS-XMSS SIGNATURE': (5, 5),
    'HERRADURA HPKST AGGREGATE': (4, 4),
    'HERRADURA HPKST COMMITMENT': (4, 4),
    'HERRADURA HPKST NONCE': (3, 3),
    'HERRADURA HPKST PARTIAL': (2, 2),
    'HERRADURA HPKST SIGNATURE': (4, 4),
    'HERRADURA HYBRID-RNL-STERN RESPONSE': (9, 9),
    'HERRADURA OPRF CLIENT STATE': (3, 3),
    'HERRADURA OPRF EVALUATION': (2, 2),
    'HERRADURA OPRF PRIVATE KEY': (2, 2),
    'HERRADURA PAKE RECORD': (3, 3),
    'HERRADURA SESSION KEY': (2, 2),
    'HERRADURA SIGNATURE': (4, 6),
}


# TODO #373: the value rules.  Each returns the refusal, or None.  A rule reads
# a fixed-width field, which the encoding check has already held to its width.
def _rule_coef(label, k, x, w, cnt, bound, cbd):
    b = x.to_bytes(w * cnt, 'big')
    for j in range(cnt):
        c = int.from_bytes(b[j * w:(j + 1) * w], 'big')
        if cbd and c not in (0, 1, bound - 1):
            return f"{label}: field {k} coefficient {j} is {c} (expected 0, 1 or {bound - 1})"
        if not cbd and c >= bound:
            return f"{label}: field {k} coefficient {j} is {c} (expected below {bound})"
    return None


def _rule_bits(label, k, x, r, le):
    # le: an r-bit little-endian byte string (spare bits in the LAST byte);
    # otherwise a plain integer below 2^r.
    if (r % 8 and (x & 0xff) >> (r % 8)) if le else x >> r:
        return f"{label}: field {k} has bits at or above r = {r}"
    return None


def _rule_support(label, k, x, d, r):
    b, seen = x.to_bytes(2 * d, 'big'), set()
    for j in range(d):
        idx = int.from_bytes(b[2 * j:2 * j + 2], 'big')
        if idx >= r:
            return f"{label}: field {k} index {j} is {idx} (expected below r = {r})"
        if idx in seen:
            return f"{label}: field {k} repeats index {idx}"
        seen.add(idx)
    return None


def _rule_le_poly_of(label, k, x, s, sup, d, r):
    b, want = sup.to_bytes(2 * d, 'big'), bytearray((r + 7) // 8)
    for j in range(d):
        idx = int.from_bytes(b[2 * j:2 * j + 2], 'big')
        if idx < r:
            want[idx >> 3] |= 1 << (idx & 7)
    if x != int.from_bytes(want, 'big'):
        return f"{label}: field {k} is not the polynomial of field {s}"
    return None


def _rule_equals(label, k, x, want):
    return None if x == want else f"{label}: field {k} is {x} (expected {want})"


# TODO #372 / #373: per DER-SEQUENCE label, each field's width cap
# (significant bytes), its encoding (exactly its width, or minimal) and the
# value rules.  enc[k] is (encoded width, lead): lead 1 when it starts with a
# 0x00 the sign does not need, 2 with a sign byte.
def _der_field_check(label, v, enc):
    """The refusal for the first field of v that breaks its row, else None."""
    n = len(v)
    F = [x if x.bit_length() <= 48 else -1 for x in v]
    L = [(x.bit_length() + 7) // 8 for x in v]
    e = None
    if label == 'HERRADURA HKEX-GF PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HKEX-GF PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA HPKS PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKS PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA HPKS-NL PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKS-NL PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA HPKE PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKE PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA HPKE-NL PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKE-NL PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA HPKE-NL3 PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKE-NL3 PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA HKEX-RNL PRIVATE KEY':
        if 3 <= n <= 4:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 3 and L[3] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 32)
            if n > 0 and L[0] > (F[2] * 4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2] * 4)
            if n > 1 and L[1] > (F[2] * 4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2] * 4)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 3 and enc[3][0] != (32) and not (enc[3][1] == 2 and enc[3][0] + 1 == (32)) and not ((32) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], 32)
            if n > 0 and enc[0][0] != (F[2] * 4) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2] * 4)) and not ((F[2] * 4) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2] * 4)
            if n > 1 and enc[1][0] != (F[2] * 4) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2] * 4)) and not ((F[2] * 4) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2] * 4)
            e = _rule_coef(label, 0, v[0], 4, F[2], 65537, True)
            if e:
                return e
            e = _rule_coef(label, 1, v[1], 4, F[2], 65537, False)
            if e:
                return e
            return None
    elif label == 'HERRADURA HKEX-RNL PUBLIC KEY':
        if 3 <= n <= 4:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 3 and L[3] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 32)
            if n > 0 and L[0] > (F[2] * 2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2] * 2)
            if n > 1 and L[1] > (F[2] * 4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2] * 4)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 3 and enc[3][0] != (32) and not (enc[3][1] == 2 and enc[3][0] + 1 == (32)) and not ((32) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], 32)
            if n > 0 and enc[0][0] != (F[2] * 2) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2] * 2)) and not ((F[2] * 2) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2] * 2)
            if n > 1 and enc[1][0] != (F[2] * 4) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2] * 4)) and not ((F[2] * 4) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2] * 4)
            e = _rule_coef(label, 0, v[0], 2, F[2], 4096, False)
            if e:
                return e
            e = _rule_coef(label, 1, v[1], 4, F[2], 65537, False)
            if e:
                return e
            return None
    elif label == 'HERRADURA HKEX-RNL RESPONSE':
        if 5 <= n <= 6:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 4 and L[4] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 2)
            if n > 5 and L[5] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], 32)
            if n > 1 and L[1] > (F[3] * 2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[3] * 2)
            if n > 2 and L[2] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[3]//8)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 4 and enc[4][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 4)
            if n > 5 and enc[5][0] != (32) and not (enc[5][1] == 2 and enc[5][0] + 1 == (32)) and not ((32) == 0 and enc[5][0] == 1 and L[5] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 5, enc[5][0], 32)
            if n > 1 and enc[1][0] != (F[3] * 2) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[3] * 2)) and not ((F[3] * 2) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[3] * 2)
            if n > 2 and enc[2][0] != (F[3]//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[3]//8)
            e = _rule_coef(label, 1, v[1], 2, F[3], 4096, False)
            if e:
                return e
            e = _rule_equals(label, 4, F[4], F[3]//2)
            if e:
                return e
            return None
    elif label == 'HERRADURA HYBRID-RNL-STERN RESPONSE':
        if 9 <= n <= 9:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 4 and L[4] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 2)
            if n > 5 and L[5] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], 32)
            if n > 7 and L[7] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 7, L[7], 32)
            if n > 8 and L[8] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 8, L[8], 2)
            if n > 1 and L[1] > (F[3] * 2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[3] * 2)
            if n > 2 and L[2] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[3]//8)
            if n > 6 and L[6] > ((F[8] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 6, L[6], (F[8] + 7)//8)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 4 and enc[4][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 4)
            if n > 5 and enc[5][0] != (32) and not (enc[5][1] == 2 and enc[5][0] + 1 == (32)) and not ((32) == 0 and enc[5][0] == 1 and L[5] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 5, enc[5][0], 32)
            if n > 7 and enc[7][0] != (32) and not (enc[7][1] == 2 and enc[7][0] + 1 == (32)) and not ((32) == 0 and enc[7][0] == 1 and L[7] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 7, enc[7][0], 32)
            if n > 8 and enc[8][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 8)
            if n > 1 and enc[1][0] != (F[3] * 2) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[3] * 2)) and not ((F[3] * 2) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[3] * 2)
            if n > 2 and enc[2][0] != (F[3]//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[3]//8)
            if n > 6 and enc[6][0] != ((F[8] + 7)//8) and not (enc[6][1] == 2 and enc[6][0] + 1 == ((F[8] + 7)//8)) and not (((F[8] + 7)//8) == 0 and enc[6][0] == 1 and L[6] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 6, enc[6][0], (F[8] + 7)//8)
            e = _rule_coef(label, 1, v[1], 2, F[3], 4096, False)
            if e:
                return e
            e = _rule_equals(label, 4, F[4], F[3]//2)
            if e:
                return e
            e = _rule_bits(label, 6, v[6], F[8], False)
            if e:
                return e
            return None
    elif label == 'HERRADURA HPKS-STERN PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKS-STERN PUBLIC KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKE-STERN PRIVATE KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKE-STERN PUBLIC KEY':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKE-STERN-KEM PRIVATE KEY':
        if 6 <= n <= 6:
            if n > 4 and L[4] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 2)
            if n > 5 and L[5] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], 2)
            if n > 0 and L[0] > ((F[4] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], (F[4] + 7)//8)
            if n > 1 and L[1] > ((F[4] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], (F[4] + 7)//8)
            if n > 2 and L[2] > (F[5] * 2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[5] * 2)
            if n > 3 and L[3] > (F[5] * 2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], F[5] * 2)
            if n > 4 and enc[4][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 4)
            if n > 5 and enc[5][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 5)
            if n > 0 and enc[0][0] != ((F[4] + 7)//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == ((F[4] + 7)//8)) and not (((F[4] + 7)//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], (F[4] + 7)//8)
            if n > 1 and enc[1][0] != ((F[4] + 7)//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == ((F[4] + 7)//8)) and not (((F[4] + 7)//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], (F[4] + 7)//8)
            if n > 2 and enc[2][0] != (F[5] * 2) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[5] * 2)) and not ((F[5] * 2) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[5] * 2)
            if n > 3 and enc[3][0] != (F[5] * 2) and not (enc[3][1] == 2 and enc[3][0] + 1 == (F[5] * 2)) and not ((F[5] * 2) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], F[5] * 2)
            e = _rule_support(label, 2, v[2], F[5], F[4])
            if e:
                return e
            e = _rule_support(label, 3, v[3], F[5], F[4])
            if e:
                return e
            e = _rule_le_poly_of(label, 0, v[0], 2, v[2], F[5], F[4])
            if e:
                return e
            e = _rule_le_poly_of(label, 1, v[1], 3, v[3], F[5], F[4])
            if e:
                return e
            return None
    elif label == 'HERRADURA HPKE-STERN-KEM PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > ((F[1] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], (F[1] + 7)//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != ((F[1] + 7)//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == ((F[1] + 7)//8)) and not (((F[1] + 7)//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], (F[1] + 7)//8)
            e = _rule_bits(label, 0, v[0], F[1], True)
            if e:
                return e
            return None
    elif label == 'HERRADURA HPKE-RNL-KEM PRIVATE KEY':
        if 2 <= n <= 2:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 1 and L[1] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 32)
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            if n > 1 and enc[1][0] != (32) and not (enc[1][1] == 2 and enc[1][0] + 1 == (32)) and not ((32) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], 32)
            return None
    elif label == 'HERRADURA HPKE-RNL-KEM PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 1 and L[1] > (1280):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 1280)
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            if n > 1 and enc[1][0] != (1280) and not (enc[1][1] == 2 and enc[1][0] + 1 == (1280)) and not ((1280) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], 1280)
            return None
    elif label == 'HERRADURA HPKE-RNL-KEM CIPHERTEXT':
        if 3 <= n <= 3:
            if n > 0 and L[0] > (1280):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 1280)
            if n > 1 and L[1] > (96):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 96)
            if n > 2 and L[2] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 32)
            if n > 0 and enc[0][0] != (1280) and not (enc[0][1] == 2 and enc[0][0] + 1 == (1280)) and not ((1280) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 1280)
            if n > 1 and enc[1][0] != (96) and not (enc[1][1] == 2 and enc[1][0] + 1 == (96)) and not ((96) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], 96)
            if n > 2 and enc[2][0] != (32) and not (enc[2][1] == 2 and enc[2][0] + 1 == (32)) and not ((32) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], 32)
            return None
    elif label == 'HERRADURA HPKS-WOTS PRIVATE KEY':
        if 2 <= n <= 2:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 1 and L[1] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 4)
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            return None
    elif label == 'HERRADURA HPKS-WOTS PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1] * 32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1] * 32)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1] * 32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1] * 32)) and not ((F[1] * 32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1] * 32)
            return None
    elif label == 'HERRADURA HPKS-WOTS SIGNATURE':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1] * 32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1] * 32)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1] * 32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1] * 32)) and not ((F[1] * 32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1] * 32)
            return None
    elif label == 'HERRADURA HPKS-XMSS PRIVATE KEY':
        if 4 <= n <= 4:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 1 and L[1] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 1)
            if n > 2 and L[2] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 4)
            if n > 3 and L[3] > (32 * (1 << min(F[1], 32))):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 32 * (1 << min(F[1], 32)))
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 3 and enc[3][0] != (32 * (1 << min(F[1], 32))) and not (enc[3][1] == 2 and enc[3][0] + 1 == (32 * (1 << min(F[1], 32)))) and not ((32 * (1 << min(F[1], 32))) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], 32 * (1 << min(F[1], 32)))
            return None
    elif label == 'HERRADURA HPKS-XMSS PUBLIC KEY':
        if 2 <= n <= 2:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 1 and L[1] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 1)
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            return None
    elif label == 'HERRADURA HPKS-XMSS SIGNATURE':
        if 5 <= n <= 5:
            if n > 0 and L[0] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 4)
            if n > 3 and L[3] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 1)
            if n > 4 and L[4] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 2)
            if n > 1 and L[1] > (67 * (F[4]//8)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 67 * (F[4]//8))
            if n > 2 and L[2] > (F[3] * 32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[3] * 32)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 4 and enc[4][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 4)
            if n > 1 and enc[1][0] != (67 * (F[4]//8)) and not (enc[1][1] == 2 and enc[1][0] + 1 == (67 * (F[4]//8))) and not ((67 * (F[4]//8)) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], 67 * (F[4]//8))
            if n > 2 and enc[2][0] != (F[3] * 32) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[3] * 32)) and not ((F[3] * 32) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[3] * 32)
            return None
    elif label == 'HERRADURA HPKS-RING-V2 SIGNATURE':
        if 5 <= n <= 5:
            if n > 0 and L[0] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 2)
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 3 and L[3] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 32)
            if n > 4 and L[4] > (F[2] * (96 + 2 * (F[1] * (F[0]//8) + (F[1] + 7)//8))):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], F[2] * (96 + 2 * (F[1] * (F[0]//8) + (F[1] + 7)//8)))
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 3 and enc[3][0] != (32) and not (enc[3][1] == 2 and enc[3][0] + 1 == (32)) and not ((32) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], 32)
            if n > 4 and enc[4][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 4)
            return None
        if 6 <= n <= 6:
            if n > 0 and L[0] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 2)
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 3 and L[3] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 32)
            if n > 4 and L[4] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 4)
            if n > 5 and L[5] > (F[2] * (96 + 2 * (F[1] * (F[0]//8) + (F[1] + 7)//8))):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], F[2] * (96 + 2 * (F[1] * (F[0]//8) + (F[1] + 7)//8)))
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 3 and enc[3][0] != (32) and not (enc[3][1] == 2 and enc[3][0] + 1 == (32)) and not ((32) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], 32)
            if n > 4 and enc[4][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 4)
            if n > 5 and enc[5][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 5)
            return None
    elif label == 'HERRADURA OPRF PRIVATE KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA OPRF CLIENT STATE':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA OPRF EVALUATION':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA PAKE RECORD':
        if 3 <= n <= 3:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 1 and L[1] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 4)
            if n > 2 and L[2] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 4)
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            if n > 1 and enc[1][0] != (4) and not (enc[1][1] == 2 and enc[1][0] + 1 == (4)) and not ((4) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], 4)
            if n > 2 and enc[2][0] != (4) and not (enc[2][1] == 2 and enc[2][0] + 1 == (4)) and not ((4) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], 4)
            return None
    elif label == 'HERRADURA HPKST COMMITMENT':
        if 4 <= n <= 4:
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 0 and L[0] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[3]//8)
            if n > 1 and L[1] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[3]//8)
            if n > 2 and L[2] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[3]//8)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 0 and enc[0][0] != (F[3]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[3]//8)
            if n > 1 and enc[1][0] != (F[3]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[3]//8)
            if n > 2 and enc[2][0] != (F[3]//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[3]//8)
            return None
    elif label == 'HERRADURA HPKST NONCE':
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[2]//8)
            if n > 1 and L[1] > (F[2]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[2]//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != (F[2]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[2]//8)
            if n > 1 and enc[1][0] != (F[2]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[2]//8)) and not ((F[2]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[2]//8)
            return None
    elif label == 'HERRADURA HPKST AGGREGATE':
        if 4 <= n <= 4:
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 0 and L[0] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[3]//8)
            if n > 1 and L[1] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[3]//8)
            if n > 2 and L[2] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[3]//8)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 0 and enc[0][0] != (F[3]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[3]//8)
            if n > 1 and enc[1][0] != (F[3]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[3]//8)
            if n > 2 and enc[2][0] != (F[3]//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[3]//8)
            return None
    elif label == 'HERRADURA HPKST PARTIAL':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][0] != (F[1]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[1]//8)) and not ((F[1]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[1]//8)
            return None
    elif label == 'HERRADURA HPKST SIGNATURE':
        if 4 <= n <= 4:
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 0 and L[0] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[3]//8)
            if n > 1 and L[1] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[3]//8)
            if n > 2 and L[2] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[3]//8)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 0 and enc[0][0] != (F[3]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[3]//8)
            if n > 1 and enc[1][0] != (F[3]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[3]//8)
            if n > 2 and enc[2][0] != (F[3]//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[3]//8)
            return None
    elif label == 'HERRADURA HCRED CREDENTIAL':
        if 5 <= n <= 5:
            if n > 0 and L[0] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 2)
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 2 and L[2] > (F[1] * 3 * min(F[0]//8, 32)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[1] * 3 * min(F[0]//8, 32))
            if n > 3 and L[3] > ((F[1] + 3)//4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], (F[1] + 3)//4)
            if n > 4 and L[4] > (F[1] * 2 * (F[0]//8)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], F[1] * 2 * (F[0]//8))
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][0] != (F[1] * 3 * min(F[0]//8, 32)) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[1] * 3 * min(F[0]//8, 32))) and not ((F[1] * 3 * min(F[0]//8, 32)) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[1] * 3 * min(F[0]//8, 32))
            if n > 3 and enc[3][0] != ((F[1] + 3)//4) and not (enc[3][1] == 2 and enc[3][0] + 1 == ((F[1] + 3)//4)) and not (((F[1] + 3)//4) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], (F[1] + 3)//4)
            if n > 4 and enc[4][0] != (F[1] * 2 * (F[0]//8)) and not (enc[4][1] == 2 and enc[4][0] + 1 == (F[1] * 2 * (F[0]//8))) and not ((F[1] * 2 * (F[0]//8)) == 0 and enc[4][0] == 1 and L[4] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 4, enc[4][0], F[1] * 2 * (F[0]//8))
            return None
        if 6 <= n <= 6:
            if n > 0 and L[0] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 2)
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 2 and L[2] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 4)
            if n > 3 and L[3] > (F[1] * 3 * min(F[0]//8, 32)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], F[1] * 3 * min(F[0]//8, 32))
            if n > 4 and L[4] > ((F[1] + 3)//4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], (F[1] + 3)//4)
            if n > 5 and L[5] > (F[1] * 2 * (F[0]//8)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], F[1] * 2 * (F[0]//8))
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 3 and enc[3][0] != (F[1] * 3 * min(F[0]//8, 32)) and not (enc[3][1] == 2 and enc[3][0] + 1 == (F[1] * 3 * min(F[0]//8, 32))) and not ((F[1] * 3 * min(F[0]//8, 32)) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], F[1] * 3 * min(F[0]//8, 32))
            if n > 4 and enc[4][0] != ((F[1] + 3)//4) and not (enc[4][1] == 2 and enc[4][0] + 1 == ((F[1] + 3)//4)) and not (((F[1] + 3)//4) == 0 and enc[4][0] == 1 and L[4] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 4, enc[4][0], (F[1] + 3)//4)
            if n > 5 and enc[5][0] != (F[1] * 2 * (F[0]//8)) and not (enc[5][1] == 2 and enc[5][0] + 1 == (F[1] * 2 * (F[0]//8))) and not ((F[1] * 2 * (F[0]//8)) == 0 and enc[5][0] == 1 and L[5] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 5, enc[5][0], F[1] * 2 * (F[0]//8))
            return None
    elif label == 'HERRADURA SESSION KEY':
        if 2 <= n <= 2:
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 0 and L[0] > (F[1]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[1]//8)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            return None
    elif label == 'HERRADURA DIGEST':
        if 1 <= n <= 1:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            return None
    elif label == 'HERRADURA HDRBG STATE':
        if 2 <= n <= 2:
            if n > 0 and L[0] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 32)
            if n > 1 and L[1] > (8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 8)
            if n > 0 and enc[0][0] != (32) and not (enc[0][1] == 2 and enc[0][0] + 1 == (32)) and not ((32) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 32)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            return None
    elif label == 'HERRADURA ENCRYPTED PRIVATE KEY':
        if 6 <= n <= 6:
            if n > 0 and L[0] > (16):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 16)
            if n > 1 and L[1] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 4)
            if n > 2 and L[2] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 32)
            if n > 4 and L[4] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 32)
            if n > 5 and L[5] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], 4)
            if n > 3 and L[3] > (F[5]):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], F[5])
            if n > 0 and enc[0][0] != (16) and not (enc[0][1] == 2 and enc[0][0] + 1 == (16)) and not ((16) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], 16)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][0] != (32) and not (enc[2][1] == 2 and enc[2][0] + 1 == (32)) and not ((32) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], 32)
            if n > 4 and enc[4][0] != (32) and not (enc[4][1] == 2 and enc[4][0] + 1 == (32)) and not ((32) == 0 and enc[4][0] == 1 and L[4] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 4, enc[4][0], 32)
            if n > 5 and enc[5][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 5)
            if n > 3 and enc[3][0] != (F[5]) and not (enc[3][1] == 2 and enc[3][0] + 1 == (F[5])) and not ((F[5]) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], F[5])
            return None
    elif label == 'HERRADURA CIPHERTEXT':
        if 3 <= n <= 3 and (F[0] == 0):
            if n > 0 and L[0] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 1)
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 1 and L[1] > ((F[2] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], (F[2] + 7)//8)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 1 and enc[1][0] != ((F[2] + 7)//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == ((F[2] + 7)//8)) and not (((F[2] + 7)//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], (F[2] + 7)//8)
            return None
        if 3 <= n <= 3:
            if n > 2 and L[2] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 2)
            if n > 0 and L[0] > ((F[2] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], (F[2] + 7)//8)
            if n > 1 and L[1] > ((F[2] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], (F[2] + 7)//8)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 0 and enc[0][0] != ((F[2] + 7)//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == ((F[2] + 7)//8)) and not (((F[2] + 7)//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], (F[2] + 7)//8)
            if n > 1 and enc[1][0] != ((F[2] + 7)//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == ((F[2] + 7)//8)) and not (((F[2] + 7)//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], (F[2] + 7)//8)
            return None
        if 4 <= n <= 4 and (F[3] == 12323):
            if n > 1 and L[1] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 32)
            if n > 2 and L[2] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 32)
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 0 and L[0] > ((F[3] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], (F[3] + 7)//8)
            if n > 1 and enc[1][0] != (32) and not (enc[1][1] == 2 and enc[1][0] + 1 == (32)) and not ((32) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], 32)
            if n > 2 and enc[2][0] != (32) and not (enc[2][1] == 2 and enc[2][0] + 1 == (32)) and not ((32) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], 32)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 0 and enc[0][0] != ((F[3] + 7)//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == ((F[3] + 7)//8)) and not (((F[3] + 7)//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], (F[3] + 7)//8)
            e = _rule_bits(label, 0, v[0], F[3], True)
            if e:
                return e
            return None
        if 4 <= n <= 4 and (F[0] == 5):
            if n > 0 and L[0] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 1)
            if n > 1 and L[1] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 1)
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 2 and L[2] > ((F[3] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], (F[3] + 7)//8)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 2 and enc[2][0] != ((F[3] + 7)//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == ((F[3] + 7)//8)) and not (((F[3] + 7)//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], (F[3] + 7)//8)
            e = _rule_equals(label, 1, F[1], F[3]//4 + 1)
            if e:
                return e
            return None
        if 4 <= n <= 4:
            if n > 0 and L[0] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 1)
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 1 and L[1] > ((F[3] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], (F[3] + 7)//8)
            if n > 2 and L[2] > ((F[3] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], (F[3] + 7)//8)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 1 and enc[1][0] != ((F[3] + 7)//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == ((F[3] + 7)//8)) and not (((F[3] + 7)//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], (F[3] + 7)//8)
            if n > 2 and enc[2][0] != ((F[3] + 7)//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == ((F[3] + 7)//8)) and not (((F[3] + 7)//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], (F[3] + 7)//8)
            return None
        if 5 <= n <= 5:
            if n > 0 and L[0] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 1)
            if n > 3 and L[3] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 32)
            if n > 4 and L[4] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 2)
            if n > 1 and L[1] > ((F[4] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], (F[4] + 7)//8)
            if n > 2 and L[2] > ((F[4] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], (F[4] + 7)//8)
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 3 and enc[3][0] != (32) and not (enc[3][1] == 2 and enc[3][0] + 1 == (32)) and not ((32) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], 32)
            if n > 4 and enc[4][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 4)
            if n > 1 and enc[1][0] != ((F[4] + 7)//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == ((F[4] + 7)//8)) and not (((F[4] + 7)//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], (F[4] + 7)//8)
            if n > 2 and enc[2][0] != ((F[4] + 7)//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == ((F[4] + 7)//8)) and not (((F[4] + 7)//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], (F[4] + 7)//8)
            return None
        if 6 <= n <= 6:
            if n > 0 and L[0] > (1):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 1)
            if n > 2 and L[2] > (6):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 6)
            if n > 4 and L[4] > (32):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], 32)
            if n > 5 and L[5] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], 2)
            if n > 1 and L[1] > ((F[5] + 7)//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], (F[5] + 7)//8)
            if n > 3 and L[3] > (F[2]):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], F[2])
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 4 and enc[4][0] != (32) and not (enc[4][1] == 2 and enc[4][0] + 1 == (32)) and not ((32) == 0 and enc[4][0] == 1 and L[4] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 4, enc[4][0], 32)
            if n > 5 and enc[5][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 5)
            if n > 1 and enc[1][0] != ((F[5] + 7)//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == ((F[5] + 7)//8)) and not (((F[5] + 7)//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], (F[5] + 7)//8)
            if n > 3 and enc[3][0] != (F[2]) and not (enc[3][1] == 2 and enc[3][0] + 1 == (F[2])) and not ((F[2]) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], F[2])
            return None
    elif label == 'HERRADURA SIGNATURE':
        if 4 <= n <= 4:
            if n > 3 and L[3] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], 2)
            if n > 0 and L[0] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], F[3]//8)
            if n > 1 and L[1] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], F[3]//8)
            if n > 2 and L[2] > (F[3]//8):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[3]//8)
            if n > 3 and enc[3][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 3)
            if n > 0 and enc[0][0] != (F[3]//8) and not (enc[0][1] == 2 and enc[0][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[0][0] == 1 and L[0] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 0, enc[0][0], F[3]//8)
            if n > 1 and enc[1][0] != (F[3]//8) and not (enc[1][1] == 2 and enc[1][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[1][0] == 1 and L[1] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 1, enc[1][0], F[3]//8)
            if n > 2 and enc[2][0] != (F[3]//8) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[3]//8)) and not ((F[3]//8) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[3]//8)
            return None
        if 5 <= n <= 5:
            if n > 0 and L[0] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 2)
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 2 and L[2] > (F[1] * 3 * min(F[0]//8, 32)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], F[1] * 3 * min(F[0]//8, 32))
            if n > 3 and L[3] > ((F[1] + 3)//4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], (F[1] + 3)//4)
            if n > 4 and L[4] > (F[1] * 2 * (F[0]//8)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], F[1] * 2 * (F[0]//8))
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][0] != (F[1] * 3 * min(F[0]//8, 32)) and not (enc[2][1] == 2 and enc[2][0] + 1 == (F[1] * 3 * min(F[0]//8, 32))) and not ((F[1] * 3 * min(F[0]//8, 32)) == 0 and enc[2][0] == 1 and L[2] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 2, enc[2][0], F[1] * 3 * min(F[0]//8, 32))
            if n > 3 and enc[3][0] != ((F[1] + 3)//4) and not (enc[3][1] == 2 and enc[3][0] + 1 == ((F[1] + 3)//4)) and not (((F[1] + 3)//4) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], (F[1] + 3)//4)
            if n > 4 and enc[4][0] != (F[1] * 2 * (F[0]//8)) and not (enc[4][1] == 2 and enc[4][0] + 1 == (F[1] * 2 * (F[0]//8))) and not ((F[1] * 2 * (F[0]//8)) == 0 and enc[4][0] == 1 and L[4] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 4, enc[4][0], F[1] * 2 * (F[0]//8))
            return None
        if 6 <= n <= 6:
            if n > 0 and L[0] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 0, L[0], 2)
            if n > 1 and L[1] > (2):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 1, L[1], 2)
            if n > 2 and L[2] > (4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 2, L[2], 4)
            if n > 3 and L[3] > (F[1] * 3 * min(F[0]//8, 32)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 3, L[3], F[1] * 3 * min(F[0]//8, 32))
            if n > 4 and L[4] > ((F[1] + 3)//4):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 4, L[4], (F[1] + 3)//4)
            if n > 5 and L[5] > (F[1] * 2 * (F[0]//8)):
                return '%s: field %d is %d bytes (expected at most %d)' % (label, 5, L[5], F[1] * 2 * (F[0]//8))
            if n > 0 and enc[0][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 0)
            if n > 1 and enc[1][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 1)
            if n > 2 and enc[2][1] == 1:
                return '%s: field %d is encoded with a leading zero byte (expected minimal)' % (label, 2)
            if n > 3 and enc[3][0] != (F[1] * 3 * min(F[0]//8, 32)) and not (enc[3][1] == 2 and enc[3][0] + 1 == (F[1] * 3 * min(F[0]//8, 32))) and not ((F[1] * 3 * min(F[0]//8, 32)) == 0 and enc[3][0] == 1 and L[3] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 3, enc[3][0], F[1] * 3 * min(F[0]//8, 32))
            if n > 4 and enc[4][0] != ((F[1] + 3)//4) and not (enc[4][1] == 2 and enc[4][0] + 1 == ((F[1] + 3)//4)) and not (((F[1] + 3)//4) == 0 and enc[4][0] == 1 and L[4] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 4, enc[4][0], (F[1] + 3)//4)
            if n > 5 and enc[5][0] != (F[1] * 2 * (F[0]//8)) and not (enc[5][1] == 2 and enc[5][0] + 1 == (F[1] * 2 * (F[0]//8))) and not ((F[1] * 2 * (F[0]//8)) == 0 and enc[5][0] == 1 and L[5] == 0):
                return '%s: field %d is encoded in %d bytes (expected exactly %d)' % (label, 5, enc[5][0], F[1] * 2 * (F[0]//8))
            return None
    return None

# TODO #379: genpkey's key parameter sets (--bits / --level); bits -1: no
# --bits value names the row.  ports: the CLIs that run the row today.
_PARAM_SETS = (
    ('hkex-gf', 32, None, False, 'demo',
     'at most 2^8 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hkex-gf', 64, None, False, 'demo',
     'at most 2^11 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hkex-gf', 128, None, False, 'demo',
     'at most 2^23 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hkex-gf', 256, 'demo', True, 'demo',
     'at most 2^36 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks', 32, None, False, 'demo',
     'at most 2^8 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks', 64, None, False, 'demo',
     'at most 2^11 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks', 128, None, False, 'demo',
     'at most 2^23 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks', 256, 'demo', True, 'demo',
     'at most 2^36 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks-nl', 32, None, False, 'demo',
     'at most 2^8 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks-nl', 64, None, False, 'demo',
     'at most 2^11 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks-nl', 128, None, False, 'demo',
     'at most 2^23 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpks-nl', 256, 'demo', True, 'demo',
     'at most 2^36 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke', 32, None, False, 'demo',
     'at most 2^8 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke', 64, None, False, 'demo',
     'at most 2^11 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke', 128, None, False, 'demo',
     'at most 2^23 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke', 256, 'demo', True, 'demo',
     'at most 2^36 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl', 32, None, False, 'demo',
     'at most 2^8 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl', 64, None, False, 'demo',
     'at most 2^11 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl', 128, None, False, 'demo',
     'at most 2^23 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl', 256, 'demo', True, 'demo',
     'at most 2^36 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl3', 32, None, False, 'demo',
     'at most 2^8 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl3', 64, None, False, 'demo',
     'at most 2^11 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl3', 128, None, False, 'demo',
     'at most 2^23 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hpke-nl3', 256, 'demo', True, 'demo',
     'at most 2^36 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('oprf', 32, None, False, 'demo',
     'at most 2^8 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('oprf', 64, None, False, 'demo',
     'at most 2^11 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('oprf', 128, None, False, 'demo',
     'at most 2^23 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('oprf', 256, 'demo', True, 'demo',
     'at most 2^36 (Pohlig-Hellman; index calculus is cheaper)', 'py go c java', None),
    ('hkex-rnl', 32, None, False, 'demo',
     'far below 2^87 (not estimated)', 'py go c java', None),
    ('hkex-rnl', 64, None, False, 'demo',
     'far below 2^87 (not estimated)', 'py go c java', None),
    ('hkex-rnl', 128, None, False, 'demo',
     'far below 2^87 (not estimated)', 'py go c java', None),
    ('hkex-rnl', 256, 'demo', False, 'demo',
     'far below 2^87 (not estimated)', 'py go c java', None),
    ('hkex-rnl', 512, None, False, 'withdrawn',
     '~2^87 classical, ~2^79 quantum', '', 'SECURITY.md withdraws ring dimension 512 (HKEX-RNL-128): about 87 classical bits, short of the 128 it was claimed to give'),
    ('hkex-rnl', 1024, '128', True, 'production',
     '>= 2^128 classical (conjectured; SECURITY.md)', 'py go c java', None),
    ('hpks-stern', 32, None, False, 'demo',
     'below 2^24', 'py go c java', None),
    ('hpks-stern', 64, None, False, 'demo',
     'below 2^24', 'py go c java', None),
    ('hpks-stern', 128, None, False, 'demo',
     'below 2^24', 'py go c java', None),
    ('hpks-stern', 256, 'demo', True, 'demo',
     '~2^24 by BJMM, ~2^38 by Prange (SECURITY.md)', 'py go c java', None),
    ('hpke-stern', 32, None, False, 'demo',
     'below 2^24', 'py go c java', None),
    ('hpke-stern', 64, None, False, 'demo',
     'below 2^24', 'py go c java', None),
    ('hpke-stern', 128, None, False, 'demo',
     'below 2^24', 'py go c java', None),
    ('hpke-stern', 256, 'demo', True, 'demo',
     '~2^24 by BJMM, ~2^38 by Prange (SECURITY.md)', 'py go c java', None),
    ('hcred', 32, None, False, 'demo',
     'research construction; its Stern-F half below 2^24', 'py go c java', None),
    ('hcred', 64, None, False, 'demo',
     'research construction; its Stern-F half below 2^24', 'py go c java', None),
    ('hcred', 128, None, False, 'demo',
     'research construction; its Stern-F half below 2^24', 'py go c java', None),
    ('hcred', 256, 'demo', True, 'demo',
     'research construction; its Stern-F half ~2^24 by BJMM, ~2^38 by Prange (SECURITY.md)', 'py go c java', None),
    ('hpks-stern', 2304, '128', False, 'demo-only',
     '~2^133 classical (depth-3 BJMM), ~2^106 quantum (Grover-over-Prange); SecurityProofs-5.md 11.8.3', 'py go c java', None),
    ('hpke-stern', 2304, '128', False, 'demo-only',
     '~2^133 classical (depth-3 BJMM), ~2^106 quantum (Grover-over-Prange); SecurityProofs-5.md 11.8.3', 'py go c java', None),
    ('hpke-stern-kem', -1, '128', True, 'demo-only',
     '2^128 classical by its parameters (BIKE-128)', 'py go c java', None),
    ('hpke-rnl-kem', -1, '128', True, 'research',
     '~2^241 classical Core-SVP (conjectured; SecurityProofs-10.md 11.99)', 'py go c java', None),
    ('hpks-zkp-nl', 8, 'demo', True, 'demo',
     'demonstration keypair; no security claim', 'py go c java', None),
)
_PARAM_LEVELS = ('demo', '128', '192', '256')
_PARAM_FIXED = ('hpks-wots', 'hpks-xmss')
_PARAM_OWN_BITS = ('hpks-zkp-nl',)
_PARAM_LEVEL_NOTES = {
    'hcred': "hcred's own key (a Ring-LWR and syndrome-decoding pair proved in ZKBoo) has no 128-bit set; the ISSUER's hpks-stern key does: genpkey --algo hpks-stern --level 128",
    'hkex-gf': 'the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)',
    'hpke': 'the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)',
    'hpke-nl': 'the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)',
    'hpke-nl3': 'the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)',
    'hpks': 'the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)',
    'hpks-nl': 'the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)',
    'oprf': 'the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)',
}

# TODO #414: each enc/dec --algo's integrity (tag | none | aead-flag) and the
# warning enc/dec print to stderr when there is no tag.
_ENC_INTEGRITY = {
    'hske': ('none',
        '--algo hske has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping ciphertext bit j flips plaintext bits j and j +/- n/4 under every key); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)'),
    'hske-otp': ('none',
        '--algo hske-otp has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping ciphertext bit j flips a fixed 85-bit pattern of plaintext bits under every key; and the key is ONE-TIME: two ciphertexts under one key give away the XOR of their plaintexts); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)'),
    'hske-nla1': ('aead-flag',
        '--algo hske-nla1 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (without --aead, flipping ciphertext bit j flips plaintext bit j); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)'),
    'hske-nla2': ('none',
        '--algo hske-nla2 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (a flipped bit scrambles about half the block, and nothing detects it); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)'),
    'hske-nla3': ('aead-flag',
        '--algo hske-nla3 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (without --aead, a flipped bit scrambles about half the block, and nothing detects it); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)'),
    'hske-duplex': ('tag',
        None),
    'hske-duplex3': ('tag',
        None),
    'hpke': ('none',
        '--algo hpke has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping bit j of E flips plaintext bits j and j +/- n/4 under every key); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)'),
    'hpke-nl': ('none',
        '--algo hpke-nl has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (a flipped bit scrambles about half the block, and nothing detects it); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)'),
    'hpke-nl3': ('none',
        '--algo hpke-nl3 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (a flipped bit scrambles about half the block, and nothing detects it); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)'),
    'hpke-stern-kem': ('none',
        '--algo hpke-stern-kem has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping bit j of E flips plaintext bits j and j +/- n/4 under every key; a corrupt syndrome decrypts to garbage by design, as implicit rejection requires (TODO #235)); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)'),
    'hpke-rnl-kem': ('none',
        '--algo hpke-rnl-kem has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping bit j of E flips plaintext bits j and j +/- n/4 under every key; a corrupt u or v decrypts to garbage by design, as implicit rejection requires (TODO #455)); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)'),
}

# END GENERATED key-label table


def _pem_file_label(path):
    """The first PEM BEGIN label in *path*, or None (unreadable, or not PEM)."""
    try:
        with open(path, 'rb') as f:
            text = f.read().decode('ascii', errors='replace')
    except OSError:
        return None
    i = text.find('-----BEGIN ')
    j = text.find('-----', i + 11) if i >= 0 else -1
    label = text[i + 11:j] if j > 0 else None
    # TODO #479: a label is printable ASCII, the PEM parser's own rule.  A byte
    # outside 0x20-0x7E is a peer's terminal escape, not a label: no label, so
    # nothing echoes it and the loader refuses the file as malformed.
    if label is not None and any(not 0x20 <= ord(c) <= 0x7E for c in label):
        return None
    return label


def _check_key_labels(cmd, algo, values):
    """TODO #366: refuse a key whose PEM label this operation does not accept.

    *values* maps each key flag to its argument.  Only KEY labels are judged
    (ending in PRIVATE KEY or PUBLIC KEY; the passphrase envelope is refused
    by name, TODO #397):
    a response, session key or hex key goes on to the loader, whose own
    message is the more specific one."""
    for (c, a, flag), (tags, labels) in _KEY_SITES.items():
        if c != cmd or a != (algo or '') or not values.get(flag):
            continue
        # A key LIST: hpks-ring's --ring, and hpks-t's --pubkey (TODO #412).
        is_list = flag == '--ring' or (flag == '--pubkey' and a == 'hpks-t')
        paths = values[flag].split(',') if is_list else [values[flag]]
        for path in paths:
            label = _pem_file_label(path.strip())
            # TODO #397: an envelope is refused here, by name, in every key
            # slot; four slots' loaders read it as key material and exited 0.
            if label == _LABEL_ENC_PRIV:
                where = f"{cmd} --algo {algo}" if algo else cmd
                q = path.strip()
                sys.exit(f"{where}: {q} is a passphrase-encrypted private key; decrypt it "
                         f"first with `pkey --decrypt --passphrase ... --in {q} --out plain.pem`")
            if (label is None or
                    not label.endswith(('PRIVATE KEY', 'PUBLIC KEY'))):
                continue
            if label not in labels:
                where = f"{cmd} --algo {algo}" if algo else cmd
                sys.exit(f"{where}: wrong key type: {flag} holds '{label}'; "
                         f"accepted: {tags}")

_LABEL_SESSION     = 'HERRADURA SESSION KEY'
_LABEL_RNL_RESP    = 'HERRADURA HKEX-RNL RESPONSE'
_LABEL_SIG         = 'HERRADURA SIGNATURE'
_LABEL_CT          = 'HERRADURA CIPHERTEXT'
_LABEL_DIGEST      = 'HERRADURA DIGEST'
_LABEL_ZKP_RNL     = 'HERRADURA ZKP-RNL PROOF'
_LABEL_ZKP_NL      = 'HERRADURA ZKP-NL PROOF'
_LABEL_ZKP_NL_PP   = 'HERRADURA ZKP-NL-PP SIGNATURE'
_LABEL_OPRF_STATE  = 'HERRADURA OPRF CLIENT STATE'   # (r, alpha, nbits) — client keeps this
_LABEL_OPRF_EVAL   = 'HERRADURA OPRF EVALUATION'     # (beta, nbits) — server response
_LABEL_PAKE_RECORD = 'HERRADURA PAKE RECORD'         # (salt, B, y) — server-side aPAKE record
_LABEL_HDRBG_STATE = 'HERRADURA HDRBG STATE'         # (state[32], blocks) — DRBG checkpoint (TODO #119)
_LABEL_RING_SIG    = 'HERRADURA HPKS-RING-V2 SIGNATURE'  # (n, k, rounds, D, blob) — ring signature (TODO #415)
_LABEL_RING_SIG_V1 = 'HERRADURA HPKS-RING SIGNATURE'     # the forgeable OR-composition (TODO #121); refused
_LABEL_HCRED_PRIV  = 'HERRADURA HCRED PRIVATE KEY'
_LABEL_HCRED_PUB   = 'HERRADURA HCRED PUBLIC KEY'
_LABEL_HCRED_CRED  = 'HERRADURA HCRED CREDENTIAL'
_LABEL_HCRED_PROOF = 'HERRADURA HCRED PROOF'
_HCRED_CLI_ROUNDS  = 219   # production rounds (128-bit soundness); demo=4

# TODO #162: hybrid HKEX-RNL + HPKE-Stern-KEM combiner
_LABEL_HYBRID_RESP  = 'HERRADURA HYBRID-RNL-STERN RESPONSE'
_HYBRID_COMBINE_DS  = 0x05   # hfscx_256_ds tag for the hybrid key combiner (§11.9.7 tags)

# TODO #165: SP 800-227-style context-bound KDF for plain (non-hybrid) HKEX-RNL
_RNL_SP800227_DS    = 0x06   # hfscx_256_ds tag for --kdf sp800227

# TODO #166: optional passphrase-based encryption for exported private-key PEM files
_LABEL_ENC_PRIV       = 'HERRADURA ENCRYPTED PRIVATE KEY'
_PBKDF2_SALT_BYTES    = 16
# NIST SP 800-132 guidance recommends >=200,000 PBKDF2 iterations as of 2026 — but a
# pure-Python HFSCX-256 call runs at only ~300/sec (~3ms each), so 200,000 would take
# roughly 10-12 minutes per genpkey/decrypt call. Demo default is deliberately much
# lower for CLI responsiveness; --kdf-iterations lets a caller opt into the SP 800-132
# floor (or higher) at the cost of a multi-minute wait, matching this repo's existing
# demo-vs-production-parameter pattern (e.g. Stern-F rounds=32 demo / 219 production).
_PBKDF2_HFSCX256_ITER_DEMO = 1_000
# The C, Go and Java CLIs' default (TODO #464): about 1 s there on the reference
# aarch64 SBC, ~30 s here.  Python keeps the demo value and WARNS when it is used.
_PBKDF2_HFSCX256_ITER_COMPILED = 20_000
_PBKDF2_HFSCX256_ITER_MAX  = 100_000_000  # the most any writer may choose, or reader honour
_PBKDF2_HFSCX256_ITER_PROD = 200_000

_ZKP_NL_ALGOS      = {'hpks-zkp-nl'}
_ZKP_CLI_ROUNDS    = _ZKP_NL_PROD_ROUNDS   # CLI default: full 128-bit soundness
_HCRED_CLI_N       = 256  # genpkey --algo hcred default width; == C's HCRED_N (TODO #369)

# Binary container format for encfile / decfile (.hkx files)
_HKX_MAGIC     = b'HKX1'   # 4-byte magic
_HKX_ALGO_NLA1 = 0x01      # algo byte: HSKE-NL-A1 CTR-mode AEAD
_HKX_BLOCK     = 32        # cipher block = 256 bits

# ---------------------------------------------------------------------------
# I/O helpers
# ---------------------------------------------------------------------------

def _read_file(path):
    if path == '-':
        return sys.stdin.buffer.read()
    with open(path, 'rb') as f:
        return f.read()


_WIN_REPARSE = object()   # _win_open's "the last component is a reparse point"


def _win_open(path, write):
    """TODO #486: open `path` on Windows as the Linux rules require, through
    ctypes to the Win32 calls the C and Go CLIs make (no third-party module).
    Windows has no mode bits, and NTFS has symbolic links and junctions:
      - a NEW file (write) gets a protected DACL with one entry, full access for
        the current user's SID (SDDL D:P(A;;FA;;;<SID>)), set by CreateFile
        itself, so no other account can read it at any moment; an existing
        file keeps its ACL, as an existing file keeps its mode on Linux;
      - the last component is opened with FILE_FLAG_OPEN_REPARSE_POINT, so a
        link or junction there is opened ITSELF, never followed, and the
        handle is judged: a reparse point (or a directory) is refused before a
        byte is truncated.  Parent components are followed, as on Linux.
    Returns (fd, None, is_disk), or (None, _WIN_REPARSE or an OSError, False)."""
    import ctypes
    import msvcrt
    from ctypes import wintypes as W
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    adv = ctypes.WinDLL('advapi32', use_last_error=True)
    HANDLE, INVALID = W.HANDLE, ctypes.c_void_p(-1).value
    k32.CreateFileW.restype = HANDLE
    k32.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD,
                                W.DWORD, HANDLE]
    k32.GetFileAttributesW.restype = W.DWORD
    k32.GetFileAttributesW.argtypes = [W.LPCWSTR]
    k32.GetFileType.restype = W.DWORD
    k32.GetFileType.argtypes = [HANDLE]
    k32.CloseHandle.argtypes = [HANDLE]
    k32.SetEndOfFile.argtypes = [HANDLE]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.GetCurrentProcess.restype = HANDLE

    class BHFI(ctypes.Structure):
        _fields_ = [('attrs', W.DWORD), ('t1', W.FILETIME), ('t2', W.FILETIME),
                    ('t3', W.FILETIME), ('vol', W.DWORD), ('sz_hi', W.DWORD),
                    ('sz_lo', W.DWORD), ('links', W.DWORD), ('idx_hi', W.DWORD),
                    ('idx_lo', W.DWORD)]

    class SA(ctypes.Structure):
        _fields_ = [('n', W.DWORD), ('sd', ctypes.c_void_p), ('inherit', W.BOOL)]
    k32.GetFileInformationByHandle.argtypes = [HANDLE, ctypes.POINTER(BHFI)]
    REPARSE, DIRECTORY = 0x400, 0x10
    INVALID_ATTRS = 0xFFFFFFFF

    def is_reparse():
        a = k32.GetFileAttributesW(path)
        return a != INVALID_ATTRS and bool(a & REPARSE)

    sa, sd = None, ctypes.c_void_p()
    if write:
        tok = HANDLE()
        adv.OpenProcessToken.argtypes = [HANDLE, W.DWORD, ctypes.POINTER(HANDLE)]
        adv.GetTokenInformation.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, W.DWORD,
                                            ctypes.POINTER(W.DWORD)]
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(W.LPWSTR)]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            W.LPCWSTR, W.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        ok = False
        if adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
            n = W.DWORD(0)
            adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(n))   # 1 = TokenUser
            buf = ctypes.create_string_buffer(n.value or 1)
            sid_s = W.LPWSTR()
            if (n.value and adv.GetTokenInformation(tok, 1, buf, n, ctypes.byref(n))
                    and adv.ConvertSidToStringSidW(
                        ctypes.c_void_p.from_buffer(buf).value, ctypes.byref(sid_s))):
                sddl = 'D:P(A;;FA;;;%s)' % sid_s.value
                k32.LocalFree(sid_s)
                ok = bool(adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl, 1, ctypes.byref(sd), None))
            k32.CloseHandle(tok)
        if not ok:
            sys.exit(f"{path}: cannot build an owner-only ACL; refusing to write")
        sa = SA(ctypes.sizeof(SA), sd.value, False)
    # GENERIC_WRITE + OPEN_ALWAYS (nothing truncated until the handle is judged),
    # or GENERIC_READ + OPEN_EXISTING; FILE_SHARE_READ | FILE_SHARE_WRITE;
    # FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT.
    h = k32.CreateFileW(path, 0x40000000 if write else 0x80000000, 0x3,
                        ctypes.byref(sa) if sa else None, 4 if write else 3,
                        0x80 | 0x00200000, None)
    err = ctypes.get_last_error()
    if sd:
        k32.LocalFree(sd)
    if h is None or h == INVALID:
        if is_reparse():
            return None, _WIN_REPARSE, False
        return None, OSError(None, ctypes.FormatError(err), path, err), False
    disk = k32.GetFileType(h) == 1                                 # FILE_TYPE_DISK
    if disk:
        bi = BHFI()
        if (not k32.GetFileInformationByHandle(h, ctypes.byref(bi))
                or bi.attrs & (REPARSE | DIRECTORY)):
            k32.CloseHandle(h)
            return None, _WIN_REPARSE, False
        if write and not k32.SetEndOfFile(h):                      # O_TRUNC
            err = ctypes.get_last_error()
            k32.CloseHandle(h)
            return None, OSError(None, ctypes.FormatError(err), path, err), False
    fd = msvcrt.open_osfhandle(h, os.O_BINARY | (os.O_WRONLY if write else os.O_RDONLY))
    return fd, None, disk


def _open_out(path, mode):
    """Open an output file for writing, creating it 0600 (TODO #395).

    Every file the CLI writes comes through here, public outputs included, so
    nothing it produces is world-readable under the default umask.  A file that
    already exists keeps its mode: O_CREAT's mode applies only on creation.

    TODO #417: the last path component must not be a symbolic link.  Following
    one truncated the link's target and left a private key in whatever mode
    that target had (a world-readable file stayed world-readable).  O_NOFOLLOW
    refuses it; a regular existing file is still overwritten.  For stdout use
    '-' (/dev/stdout is itself a link).
    """
    if os.name == 'nt':   # TODO #486: the owner-only DACL, the reparse-point refusal
        fd, err, _ = _win_open(path, True)
        if err is _WIN_REPARSE:
            sys.exit(f"{path}: is a symbolic link; refusing to write through it "
                     "(use - for stdout)")
        if err is not None:
            raise err
        # newline='': no \n -> \r\n in text mode, so a PEM or a state
        # sidecar holds the bytes the other CLIs write (TODO #484).
        return os.fdopen(fd, mode) if 'b' in mode else os.fdopen(fd, mode, newline='')
    flags = (os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
             | getattr(os, 'O_NOFOLLOW', 0))
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):   # EMLINK: FreeBSD's O_NOFOLLOW
            sys.exit(f"{path}: is a symbolic link; refusing to write through it "
                     "(use - for stdout)")
        raise
    return os.fdopen(fd, mode)


def _write_idx_state(sp, value):
    """Write a one-time-signature state sidecar, durably, or exit (TODO #417).

    The leaf is consumed BEFORE its signature is produced, and any failure stops
    the command before a signature exists; a failure after the burn only wastes
    the leaf, which is the safe side."""
    try:
        with _open_out(sp, 'w') as f:
            f.write(str(value) + '\n')
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        sys.exit(f"cannot write one-time-signature state file {sp}: {e}")


def _write_file(path, data):
    if path == '-':
        if isinstance(data, str):
            sys.stdout.write(data)
        else:
            sys.stdout.buffer.write(data)
        return
    mode = 'w' if isinstance(data, str) else 'wb'
    with _open_out(path, mode) as f:
        f.write(data)


# TODO #396: the longest secret --passphrase-file / --password-file may hold.
_SECRET_FILE_MAX = 1024


class _PromptForSecret:
    """argparse `const` of a secret flag given WITHOUT a value (TODO #467).

    Not a str, so nothing that reads flag values as paths or labels (the key
    label check, `vars(args)` scans) can mistake it for one."""
    def __repr__(self):
        return '<prompt>'


_PROMPT = _PromptForSecret()

# TODO #467: called just before a secret prompt is shown, so the interactive
# shell can take its spinner off the terminal first.  None outside the shell.
_BEFORE_PROMPT = None


def _shell_mod():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    try:
        import herradura_shell
    finally:
        sys.path.pop(0)
    return herradura_shell


def _shell_msg():
    """The shared prompt and refusal texts (TODO #471): generated into
    herradura_shell.py from SHELL_SPEC, the same rows the C, Go and Java CLIs
    print."""
    return _shell_mod().MSG


def _prompt_secret(cmd, flag, confirm):
    """Read --FLAG's secret from the terminal with echo off (TODO #467).

    Off a terminal it is refused by name and nothing is read: a secret is never
    taken from a pipe that was not named as its source (--FLAG-file -).  When
    the secret is being SET (*confirm*), it is asked for twice and two entries
    that differ are refused.  The result meets the --FLAG-file rules (#396)."""
    M, f = _shell_msg(), '--' + flag
    if not sys.stdin.isatty():
        sys.exit(M['secret_no_tty'] % (cmd, f, f))
    import getpass
    if _BEFORE_PROMPT is not None:
        _BEFORE_PROMPT()
    try:
        # TODO #480: getpass turns echo off; a kill while it waits must not
        # leave it off (getpass restores only on a normal return or Ctrl-C).
        with _shell_mod().restore_on_signal(sys.stdin.fileno()):
            secret = getpass.getpass(M['secret_prompt'] % (cmd, f))
            if confirm and getpass.getpass(M['secret_again'] % (cmd, f)) != secret:
                sys.exit(M['secret_differ'] % (cmd, f))
    except (EOFError, KeyboardInterrupt):
        sys.exit("\n" + M['secret_none'] % (cmd, f))
    try:
        raw = secret.encode('utf-8')
    except UnicodeEncodeError:
        sys.exit(M['secret_utf8'] % (cmd, f))
    if len(raw) > _SECRET_FILE_MAX:
        sys.exit(M['secret_too_long'] % (cmd, f, str(_SECRET_FILE_MAX)))
    if '\0' in secret:
        sys.exit(M['secret_nul'] % (cmd, f))
    return secret


def _secret_arg(cmd, flag, inline, path, stdin_taken=False, confirm=False):
    """The value of --FLAG or --FLAG-file, whichever was given (TODO #396).

    Returns None when neither was.  The file form keeps the secret off the
    command line, where any local user can read it.  The secret is the file's
    bytes with at most one trailing line ending removed; it must be one line of
    valid UTF-8 with no NUL and at most _SECRET_FILE_MAX bytes, so all four
    CLIs hash the same bytes.  The caller applies the inline flag's own checks
    (#376) to the result.

    TODO #467: --FLAG given without a value prompts for it on the terminal
    (_prompt_secret), twice when *confirm*, i.e. when the secret is being set."""
    if inline is _PROMPT:
        if path is not None:
            sys.exit(f"{cmd}: give only one of --{flag} or --{flag}-file")
        return _prompt_secret(cmd, flag, confirm)
    if path is None:
        return inline
    if inline is not None:
        sys.exit(f"{cmd}: give only one of --{flag} or --{flag}-file")
    if path == '-' and stdin_taken:
        sys.exit(f"{cmd}: --{flag}-file -: another input already reads stdin")
    try:
        if path == '-':
            raw = sys.stdin.buffer.read(_SECRET_FILE_MAX + 3)
        else:
            with open(path, 'rb') as f:
                raw = f.read(_SECRET_FILE_MAX + 3)
    except OSError:
        sys.exit(f"{cmd}: cannot read --{flag}-file {path}")
    if raw.endswith(b'\r\n'):
        raw = raw[:-2]
    elif raw.endswith(b'\n'):
        raw = raw[:-1]
    if len(raw) > _SECRET_FILE_MAX:
        sys.exit(f"{cmd}: --{flag}-file holds more than {_SECRET_FILE_MAX} bytes")
    if b'\0' in raw:
        sys.exit(f"{cmd}: --{flag}-file holds a NUL byte")
    if b'\r' in raw or b'\n' in raw:
        sys.exit(f"{cmd}: --{flag}-file must hold one line")
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        sys.exit(f"{cmd}: --{flag}-file is not valid UTF-8")


def _zkp_proof_n_first(sig_pem: str, n: int) -> None:
    """TODO #408: a ZKP-NL proof over another n is not about this key, and its
    fields are sized from its own n, so compare before reading them.  Same
    text in all four CLIs."""
    _lbl, body = pem_unwrap(sig_pem)
    if len(body) >= 4:
        pn = int.from_bytes(body[:4], 'big')
        if pn != n:
            raise ValueError(f"proof n mismatch with pubkey n ({pn} vs {n})")


def _read_pem_text(path):
    # latin-1 maps each byte to one character, so a non-ASCII byte in a PEM
    # body reaches the base64 grammar and is refused there by name ("invalid
    # character", TODO #398) instead of as a UnicodeDecodeError.  Every label
    # and every valid body is ASCII, so nothing that read before reads
    # differently.
    return _read_file(path).decode('latin-1')


def _read_pem(path):
    return pem_unwrap(_read_pem_text(path))


# TODO #367: the width and fixed-size fields of each DER-SEQUENCE label, checked
# once in _der_items so no decoder sizes a buffer, a polynomial or a GF(2^n)
# exponentiation from an unbounded wire value.  Go bounds the same fields at
# its call sites (rnlWireN, sternWireN, gfWidth, fitBytes); C and Java already
# did.  Kinds: 'gf' = 32/64/128/256; 'rnl' = a power of two 8..RNLN; 'stern' =
# _bounded_n; 'kem_r' = _QCMDPC_R exactly; 'kem_d' = 1.._QCMDPC_D; an int = the
# field's value must fit that many bytes.
_GF_LABELS = [(_PRIV_ALGOS[a], _PUB_ALGOS[a]) for a in
              ('hkex-gf', 'hpks', 'hpks-nl', 'hpke', 'hpke-nl', 'hpke-nl3')]
_WIRE_FIELDS = {}
for _pr, _pu in _GF_LABELS:
    # The width first: ('fitn', i) then holds the other fields to n bits.
    _WIRE_FIELDS[_pr] = [(2, 'gf'), (0, ('fitn', 2)), (1, ('fitn', 2))]
    _WIRE_FIELDS[_pu] = [(1, 'gf'), (0, ('fitn', 1))]
for _a in ('hpks-stern', 'hpke-stern'):
    _WIRE_FIELDS[_PRIV_ALGOS[_a]] = [(2, 'stern')]
    _WIRE_FIELDS[_PUB_ALGOS[_a]] = [(2, 'stern')]
# TODO #385: the OPRF runs at the GF family's four widths.
_WIRE_FIELDS[_PRIV_ALGOS['oprf']] = [(1, 'gf'), (0, ('fitn', 1))]
_WIRE_FIELDS['HERRADURA OPRF CLIENT STATE'] = [(2, 'gf'), (0, ('fitn', 2)), (1, ('fitn', 2))]
_WIRE_FIELDS['HERRADURA OPRF EVALUATION'] = [(1, 'gf'), (0, ('fitn', 1))]
_WIRE_FIELDS[_PRIV_ALGOS['hkex-rnl']] = [(2, 'rnl'), (3, 32)]
_WIRE_FIELDS[_PUB_ALGOS['hkex-rnl']] = [(2, 'rnl'), (3, 32)]
_WIRE_FIELDS[_PRIV_ALGOS['hpke-stern-kem']] = [(4, 'kem_r'), (5, 'kem_d'),
                                               (0, (_QCMDPC_R + 7) // 8),
                                               (1, (_QCMDPC_R + 7) // 8),
                                               (2, 2 * _QCMDPC_D), (3, 2 * _QCMDPC_D)]
_WIRE_FIELDS[_PUB_ALGOS['hpke-stern-kem']] = [(1, 'kem_r'), (0, (_QCMDPC_R + 7) // 8)]
_WIRE_FIELDS[_PRIV_ALGOS['hpks-wots']] = [(0, 32)]
_WIRE_FIELDS[_PRIV_ALGOS['hpks-xmss']] = [(0, 32)]
_WIRE_FIELDS[_LABEL_RNL_RESP] = [(3, 'rnl'), (5, 32)]
_WIRE_FIELDS[_LABEL_HYBRID_RESP] = [(3, 'rnl'), (5, 32), (6, (_QCMDPC_R + 7) // 8), (7, 32),
                                    (8, 'kem_r')]
_WIRE_FIELDS[_LABEL_SESSION] = [(1, 'sym')]
del _pr, _pu, _a


def _fit(v, nbytes, what, where):
    """v.to_bytes(nbytes), or exit(1) when v does not fit (TODO #367): an
    oversized wire field raised OverflowError, i.e. a traceback."""
    if _int_nbytes(v) > nbytes:
        sys.exit(f"{where}: {what} is {_int_nbytes(v)} bytes (expected at most {nbytes})")
    return int(v).to_bytes(nbytes, 'big')


def _check_wire_fields(label, ints, fields=None):
    for idx, kind in (fields if fields is not None else _WIRE_FIELDS.get(label, ())):
        if idx >= len(ints):
            continue
        v = ints[idx]
        if isinstance(kind, tuple):          # ('fitn', width index)
            nb = ints[kind[1]] // 8
            if _int_nbytes(v) > nb:
                sys.exit(f"{label}: field {idx} is {_int_nbytes(v)} bytes (expected at most {nb})")
        elif isinstance(kind, int):
            if _int_nbytes(v) > kind:
                sys.exit(f"{label}: field {idx} is {_int_nbytes(v)} bytes (expected at most {kind})")
        elif kind == 'gf':
            if v not in (32, 64, 128, 256):
                sys.exit(f"{label}: n is {v} (expected 32, 64, 128 or 256)")
        elif kind == 'rnl':
            _bounded(v, 8, RNLN, 'ring dimension n', label)
            if v & (v - 1):
                sys.exit(f"{label}: ring dimension n is {v} (expected a power of two)")
        elif kind == 'sym':
            if v % 8 or not 16 <= v <= _suite_mod.BA_MAX_BITS:
                sys.exit(f"{label}: session key width is {v} (expected a multiple of 8, "
                         f"16..{_suite_mod.BA_MAX_BITS})")
        elif kind == 'stern':
            _bounded_stern_n(v, label)
        elif kind == 'kem_r':
            _bounded(v, _QCMDPC_R, _QCMDPC_R, 'QC-MDPC r', label)
        elif kind == 'kem_d':
            _bounded(v, 1, _QCMDPC_D, 'QC-MDPC row weight d', label)


def _der_items(label, der):
    """Parse a DER SEQUENCE of INTEGERs and check its item count against the
    generated _DER_ITEMS table (TODO #367), so a decoder never indexes past the
    end of a short list.  ValueError is the codec's "malformed artifact" signal,
    which main() reports as one line."""
    ints = der_parse_seq(der, label)
    enc = _codec_mod.der_scan(der, label)         # TODO #373
    lim = _DER_ITEMS.get(label)
    if lim is not None and not lim[0] <= len(ints) <= lim[1]:
        want = str(lim[0]) if lim[0] == lim[1] else f'{lim[0]}..{lim[1]}'
        raise ValueError(f"malformed PEM '{label}': {len(ints)} DER items, expected {want}")
    _check_field_caps(label, ints, enc)
    _check_wire_fields(label, ints)
    return ints


def _check_field_caps(label, ints, enc):
    """The generated PEM_DER_FIELD_CAPS check: no field wider than its writer
    pads it to (TODO #372), each field encoded the one way its writer does and
    holding a value in range (TODO #373); same text in all four CLIs."""
    msg = _der_field_check(label, ints, enc)
    if msg:
        raise ValueError(msg)


import codec as _codec_mod                   # noqa: E402  (the module the decoders live in)
_codec_mod.FIELD_CAPS_CHECK = _check_field_caps


def _read_pem_ints(path):
    label, der = _read_pem(path)
    return label, _der_items(label, der)


# ---------------------------------------------------------------------------
# TODO #240: bound the PEM fields that size an allocation.
#
# TODO #239 did this for the C CLI and stopped there, so every reader below was
# still multiplying counts straight off the wire into a to_bytes() length.  A
# four-byte edit to a signature turned into a MemoryError traceback rather than
# a diagnostic, and — because these are the same wire fields the C reader now
# refuses — into a disagreement between the two CLIs about what a valid
# artifact is.  The bounds are C's: RING_MAX_K, SDF_MAX_ROUNDS, QCMDPC_D and
# the XMSS height cap genpkey already enforced.
#
# Reject rather than clamp, and reject inside the reader: a check applied after
# the reader returns (hpks-ring verify's `sig_n != n` and `k != len(ring_keys)`
# are both of that kind) runs after the allocation it was meant to guard.
# ---------------------------------------------------------------------------

_RING_MAX_K     = 1024    # herradura_cli.c RING_MAX_K == the suites' ring bound (TODO #415)
_SDF_MAX_ROUNDS = 4096    # herradura.h SDF_MAX_ROUNDS (TODO #236)
_XMSS_MAX_H     = 20      # herradura_cli.c XMSS_MAX_H; genpkey's --xmss-height cap
_STERN_MAX_N    = KEYBITS # the widest short-form Stern instance
_STERN_LONG_N   = 2304    # the long form's one listed N (TODO #382): suite STERN_LONG_N

# TODO #364: the verifier's round-count floor.  The round count travels in the
# artifact (TODO #236), so without a floor the SIGNER chose the verifier's
# soundness: a 1-round Stern-F / ZKBoo artifact is forgeable without the witness
# by grinding the Fiat-Shamir commitment until the challenge is one of the two
# (of three) a cheater can answer.  219 rounds is the 128-bit count
# ((2/3)^219 < 2^-128); `verify` / `cred-verify --min-rounds N` lowers it, so a
# weaker check is something the VERIFIER asks for.  The signing defaults below
# meet it, so an artifact made with default flags verifies with default flags.
_MIN_VERIFY_ROUNDS = 219  # == ZKP_NL_PROD_ROUNDS: nl-zkboo / nl-zkbpp / the HCRED proof
# hpks-stern, hpks-ring and the HCRED credential grind 8 bits (TODO #500, v26.0.0),
# so ceil((128 - 8) / log2(3/2)) = 206 rounds reach the same 128 bits.
_MIN_STERN_ROUNDS  = 206  # == SDF_PRODUCTION_ROUNDS
_STERN_CLI_ROUNDS  = 206  # sign --algo hpks-stern / hpks-ring default (219 before v26.0.0)

# A Stern-F signature, ring signature or credential from before v26.0.0 has no
# grinding counter: one DER field fewer (TODO #500).  Named, then refused.
_STERN_PRE_GRIND = ("was made before v26.0.0 and has no grinding counter (TODO #500); "
                    "re-sign it with this release")


def _round_floor(args, where, default=_MIN_VERIFY_ROUNDS):
    """The --min-rounds floor this run enforces, bounded like a wire round count.
    default: 219 for the ZKP-NL family, _MIN_STERN_ROUNDS (206) for the Stern
    artifacts that grind (TODO #500)."""
    v = getattr(args, 'min_rounds', None)
    if v is None:
        return default
    return v   # already held to 1.._SDF_MAX_ROUNDS by its argparse type (TODO #380)


def _require_rounds(rounds, floor, what, where, full=_MIN_VERIFY_ROUNDS):
    """Refuse an artifact declaring fewer rounds than the floor (TODO #364).
    full: the round count that is 128-bit Fiat-Shamir soundness for this
    artifact (206 with the Stern grinding, TODO #500; 219 without)."""
    if rounds < floor:
        sys.exit(f"{where}: {what} declares {rounds} rounds, below the --min-rounds "
                 f"floor of {floor} ({full} = 128-bit Fiat-Shamir "
                 f"soundness); pass --min-rounds {rounds} to accept it anyway")


def _dec_range_arg(s, lo, hi, cmd, flag):
    """THE numeric-flag parser (TODO #375, #380): a decimal integer in [lo, hi],
    digits only (no sign, space, 0x, underscore or exponent), refused by name
    otherwise, with the message the other three CLIs print.  argparse's int()
    alone takes ' 1', '+1', '-1' and '1_0', and has no range."""
    if not s or not all('0' <= c <= '9' for c in s) or not lo <= int(s) <= hi:
        sys.exit(f"{cmd}: {flag} must be a decimal integer from {lo} to {hi}, got '{s}'")
    return int(s)


def _dec_type(cmd, flag, lo, hi):
    """An argparse `type` running _dec_range_arg: it is applied only to a value
    actually given, so an explicit 0 is refused rather than read as omitted."""
    return lambda s: _dec_range_arg(s, lo, hi, cmd, flag)


def _bounded(value, lo, hi, what, where):
    """Return int(value), or exit(1) if it falls outside [lo, hi].

    `what` names the field as the wire calls it; `where` is the subcommand, so
    the message shape matches the C CLI's.
    """
    v = int(value)
    if v < lo or v > hi:
        shown = v if v.bit_length() <= 64 else f"a {v.bit_length()}-bit value"
        sys.exit(f"{where}: {what} is {shown} (expected {lo}..{hi})")
    return v


def _int_nbytes(v) -> int:
    """Byte width of a parsed DER INTEGER's value, as it will be re-serialised."""
    v = int(v)
    return (v.bit_length() + 7) // 8


def _bounded_n(value, where, what='n'):
    """Bound a wire-supplied bit width: a multiple of 8 no wider than the suite's."""
    v = _bounded(value, 8, _STERN_MAX_N, what, where)
    if v % 8:
        sys.exit(f"{where}: {what} is {v} (expected a multiple of 8)")
    return v


def _bounded_stern_n(value, where, what='n'):
    """A Stern-F code length: _bounded_n's, or the long form's N = 2304 (TODO #382)."""
    if value == _STERN_LONG_N:
        return value
    return _bounded_n(value, where, what)


# TODO #382 stage 2: the Stern-F long form (N > 256) carries its vectors as
# integers and its commitments, message and Fiat-Shamir state at 256 bits.
def _stern_long(n):
    return n > _STERN_MAX_N


def _stern_seed(seed_int, n):
    """The seed as the suite takes it: a BitArray up to 256 bits, an int above."""
    return seed_int if _stern_long(n) else BitArray(n, seed_int)


def _stern_syn(seed_int, e_int, n):
    if _stern_long(n):
        return _suite_mod.stern_l_syndrome(seed_int, e_int, n)
    return _suite_mod._stern_syndrome(seed_int, e_int, n, n // 2)


def _stern_msg(in_bytes, n):
    """The signed message: min(n, 256) bits of the (pre-hashed) input."""
    w = min(n, 256)
    return BitArray(w, int.from_bytes(in_bytes[:w // 8].ljust(w // 8, b'\x00'), 'big'))


# ---------------------------------------------------------------------------
# TODO #166: optional passphrase-based encryption for exported private keys
# ---------------------------------------------------------------------------

def _pbkdf2_hfscx256(password: bytes, salt: bytes, iterations: int,
                     dklen: int = 32) -> bytes:
    """PBKDF2 (RFC 8018) using HMAC-HFSCX-256-DM as the underlying PRF.

    This suite has no PBKDF2/Argon2-class password KDF, so rather than invent an
    unreviewed bespoke construction, this follows PBKDF2's well-studied iterated-PRF
    structure exactly, swapping in the suite's own already-implemented HMAC-HFSCX-256
    (§11.9.6) in place of HMAC-SHA256 — self-contained (no external dependency) while
    keeping the KDF itself a standard, analyzed shape. Only single-block output
    (dklen == 32, the PRF's native output size) is needed here.
    """
    if dklen != 32:
        raise ValueError("_pbkdf2_hfscx256 only supports dklen=32 (single PRF block)")
    # HMAC-HFSCX-256 requires an exactly-32-byte key; hash an arbitrary-length
    # password down first, matching standard HMAC over-length-key handling.
    key = hfscx_256(password)
    u = hmac_hfscx_256(key, salt + (1).to_bytes(4, 'big'))
    t = bytearray(u)
    for _ in range(iterations - 1):
        u = hmac_hfscx_256(key, u)
        for j in range(32):
            t[j] ^= u[j]
    return bytes(t)


def _encrypt_pem(pem_text: str, passphrase: str,
                 iterations: int = _PBKDF2_HFSCX256_ITER_DEMO) -> str:
    """Wrap an existing (cleartext) PEM's exact bytes in an AEAD-encrypted envelope.

    Encrypts the whole PEM text (any algorithm) as opaque bytes under a
    PBKDF2-HFSCX256-derived key, using the existing HSKE-NL-AEAD construction
    (already implemented and tested for encfile/decfile). Recovering the passphrase
    yields the byte-for-byte original PEM, so this composes with every existing
    command that consumes a private-key PEM — decrypt first, then feed the result
    to any other subcommand unmodified.
    """
    salt = os.urandom(_PBKDF2_SALT_BYTES)
    key_bytes = _pbkdf2_hfscx256(passphrase.encode('utf-8'), salt, iterations)
    key = BitArray(KEYBITS, int.from_bytes(key_bytes, 'big'))
    pt = pem_text.encode('utf-8')
    nonce, ct, tag = hske_nl_aead_encrypt(key, pt)
    der = der_seq(der_int(int.from_bytes(salt, 'big'), _PBKDF2_SALT_BYTES),
                  der_int(iterations),
                  der_int(nonce.uint, KEYBITS // 8),
                  der_int(int.from_bytes(ct, 'big'), max(1, len(ct))),
                  der_int(int.from_bytes(tag, 'big'), 32),
                  der_int(len(pt)))
    return pem_wrap(_LABEL_ENC_PRIV, der)


def _decrypt_pem(enc_pem_text: str, passphrase: str, path: str = '-') -> str:
    """Inverse of `_encrypt_pem`. Raises ValueError on a wrong passphrase or a
    corrupted/tampered envelope (AEAD tag mismatch) — never returns garbage.

    TODO #397: each message is the one the other three CLIs print after
    `pkey --decrypt: `."""
    try:
        label, der = pem_unwrap(enc_pem_text)
    except ValueError as e:
        # TODO #398, #400: every framing or base64 refusal keeps its name, as in
        # the other three.
        raise ValueError(f"cannot parse PEM from: {path}: {e}") from None
    if not der:
        raise ValueError(f"cannot parse PEM from: {path}")
    if label != _LABEL_ENC_PRIV:
        raise ValueError(f"expected PEM label '{_LABEL_ENC_PRIV}', got '{label}'")
    salt_int, iterations, nonce_int, ct_int, tag_int, pt_len = _der_items(label, der)
    # pt_len comes off the wire and sizes the allocation below: `to_bytes` of a
    # declared 2^62 raised MemoryError before TODO #280, with no bound anywhere
    # on this path.  The ciphertext cannot be longer than the envelope carrying
    # it, which is the same bound C and Go apply, and the same field class
    # TODO #239/#240/#275 exist over.
    if not 1 <= pt_len <= len(der):
        raise ValueError("declared plaintext length does not match ciphertext")
    if ct_int.bit_length() > 8 * pt_len:
        raise ValueError("declared plaintext length does not match ciphertext")
    # TODO #380: the bound C, Go and Java apply.  Without it Python alone read
    # (and, before #380, wrote) a 0-iteration envelope.
    if not 1 <= iterations <= _PBKDF2_HFSCX256_ITER_MAX:
        raise ValueError(f"iteration count out of range ({iterations})")
    salt = _fit(salt_int, _PBKDF2_SALT_BYTES, 'salt', 'pem')
    ct   = _fit(ct_int, pt_len, 'ct', 'pem')
    tag  = _fit(tag_int, 32, 'tag', 'pem')
    key_bytes = _pbkdf2_hfscx256(passphrase.encode('utf-8'), salt, iterations)
    key = BitArray(KEYBITS, int.from_bytes(key_bytes, 'big'))
    nonce = BitArray(KEYBITS, nonce_int)
    pt = hske_nl_aead_decrypt(key, nonce, ct, tag)
    if pt is None:
        raise ValueError("wrong passphrase or corrupted/tampered file")
    return pt.decode('utf-8')


# ---------------------------------------------------------------------------
# Key serialization helpers
# ---------------------------------------------------------------------------

_WEAK_V2_KEY_MSG = (
    "NL-FSCX v2 weak key — the set bits of delta(K) lie in a cyclic arc of at "
    "most n/4 bits (this includes delta(K) = 0 and 2^(n-1), which make the "
    "permutation GF(2)-affine); use a uniformly random key "
    "(SecurityProofs-10.md \u00a711.81, TODO #168, #354)")

_CLASSICAL_GF_ALGOS = {'hkex-gf', 'hpks', 'hpks-nl', 'hpke', 'hpke-nl',
                       'hpke-nl3'}

# NL-FSCX v3 has NO weak-key class and therefore no key check: v2's two classes
# are artefacts of its linear-then-add-constant round and both dissolve under
# chi (SecurityProofs-8.md §11.34.4).  What v3 does constrain is the WIDTH — chi
# needs an all-odd row partition with every row >= 5, which not every n admits.
def _v3_width_ok(nbits, ctx):
    """sys.exit with a readable message if *nbits* admits no chi row partition."""
    try:
        v3_rows(nbits)
    except ValueError as e:
        sys.exit(f"{ctx}: {e}")


# HSKE-NL-A1's plain mode ran at any width but 256 only by accident until TODO
# #314: below 256 the four ports produced four different keystreams, so #313
# refused every width but 256 in all four CLIs.  Pass 6 RELAXED that refusal —
# C, Go, Python and Java now agree octet for octet at 32, 64, 128 and 256 —
# and what is left is the width's own validity (BITARRAY.md §2) plus the rule
# that a width is never coerced (§3).  The refusal is not merely deleted: a
# width that is not a legal BitArray width was never representable, and a
# ciphertext whose declared width disagrees with the key is a MIXED WIDTH,
# which §3 makes an error rather than something to resolve by preferring one of
# the two.  See MIGRATING.md §23.
_NLA1_MIN_WIDTH = 16
_NLA1_MAX_WIDTH = _suite_mod.BA_MAX_BITS   # read, not copied: one capacity


def _nla1_width_ok(nbits, ctx, what='key'):
    """sys.exit unless *nbits* is a legal BitArray width (BITARRAY.md §2)."""
    if (nbits % 8) or not (_NLA1_MIN_WIDTH <= nbits <= _NLA1_MAX_WIDTH):
        sys.exit(f"{ctx}: hske-nla1 {what} width must be a multiple of 8 "
                 f"between {_NLA1_MIN_WIDTH} and {_NLA1_MAX_WIDTH}; "
                 f"got {nbits}-bit (BITARRAY.md §2)")


def _nla1_same_width(key_n, ct_n, ctx):
    """sys.exit unless the ciphertext's declared width matches the key's."""
    if key_n != ct_n:
        sys.exit(f"{ctx}: hske-nla1 ciphertext declares {ct_n}-bit, key is "
                 f"{key_n}-bit (BITARRAY.md §3: a mixed width is never coerced)")


def _r3(nbits):
    """NL-FSCX v3's round count at width *nbits* (5n/8; 160 at n=256)."""
    return 5 * nbits // 8
_STERN_ALGOS        = {'hpks-stern', 'hpke-stern'}


def _stern_demo_warning(n):
    """TODO #488: Stern-F's stderr warning, built from the key's own N and the
    key_parameter_sets table; the same words in all four CLIs."""
    rows = [r for r in _PARAM_SETS if r[0] == 'hpks-stern']
    n128 = next(r[1] for r in rows if r[2] == '128')
    if n >= n128:
        msg = (f"WARNING: Stern-F at N={n} is the 128-bit parameter set, but the "
               "implementation is demo-only (its secret-dependent steps are not all "
               "constant-time). Do not use for production.")
    else:
        sec = next((r[5] for r in rows if r[1] == n), 'not estimated')
        msg = (f"WARNING: Stern-F at N={n} is a demonstration parameter set "
               f"(estimated security: {sec}); the 128-bit set is N={n128} "
               "(genpkey --level 128). Do not use for production.")
    print(msg, file=sys.stderr)


def _encode_classical_privkey(priv_int, pub_int, nbits, algo):
    der = der_seq(der_int(priv_int, nbits // 8),
                  der_int(pub_int,  nbits // 8),
                  der_int(nbits))
    return pem_wrap(_PRIV_ALGOS[algo], der)


def _encode_classical_pubkey(pub_int, nbits, algo):
    der = der_seq(der_int(pub_int, nbits // 8), der_int(nbits))
    return pem_wrap(_PUB_ALGOS[algo], der)


def _rnl_privkey_fields(n, s_poly, m_poly):
    s_packed, s_nb = pack_poly(s_poly, 4)   # Z_q coeff → 4 bytes (q = 65537 ≤ 3 bytes; padded)
    m_packed, m_nb = pack_poly(m_poly, 4)   # m_blind in Z_q → 4 bytes per coeff
    return s_packed, s_nb, m_packed, m_nb


def _encode_rnl_privkey(s_poly, m_poly, n, n_a: bytes = None):
    """Encode HKEX-RNL private key with optional Alice nonce n_a (32 bytes)."""
    s_packed, s_nb, m_packed, m_nb = _rnl_privkey_fields(n, s_poly, m_poly)
    if n_a is None:
        der = der_seq(der_int(s_packed, s_nb), der_int(m_packed, m_nb), der_int(n))
    else:
        na_int = int.from_bytes(n_a, 'big')
        der = der_seq(der_int(s_packed, s_nb), der_int(m_packed, m_nb),
                      der_int(n), der_int(na_int, len(n_a)))
    return pem_wrap(_PRIV_ALGOS['hkex-rnl'], der)


def _encode_rnl_pubkey(C_poly, m_poly, n, n_a: bytes = None):
    """Encode HKEX-RNL public key with optional Alice nonce n_a (32 bytes)."""
    C_packed, C_nb = pack_poly(C_poly, 2)   # Z_p coeff → 2 bytes (p = 4096)
    m_packed, m_nb = pack_poly(m_poly, 4)
    if n_a is None:
        der = der_seq(der_int(C_packed, C_nb), der_int(m_packed, m_nb), der_int(n))
    else:
        na_int = int.from_bytes(n_a, 'big')
        der = der_seq(der_int(C_packed, C_nb), der_int(m_packed, m_nb),
                      der_int(n), der_int(na_int, len(n_a)))
    return pem_wrap(_PUB_ALGOS['hkex-rnl'], der)


def _decode_rnl_privkey(ints):
    """Return (s_poly, m_poly, n, n_a_bytes) from parsed private key integers."""
    if len(ints) >= 4:
        s_packed, m_packed, n, na_int = ints[0], ints[1], ints[2], ints[3]
        n_a = _fit(na_int, 32, 'na', 'pem')
    else:
        s_packed, m_packed, n = ints[0], ints[1], ints[2]
        n_a = bytes(32)
    s_poly = unpack_poly(s_packed, n, 4)
    m_poly = unpack_poly(m_packed, n, 4)
    return s_poly, m_poly, n, n_a


def _decode_rnl_pubkey(ints):
    """Return (C_poly, m_poly, n, n_a_bytes) from parsed public key integers."""
    if len(ints) >= 4:
        C_packed, m_packed, n, na_int = ints[0], ints[1], ints[2], ints[3]
        n_a = _fit(na_int, 32, 'na', 'pem')
    else:
        C_packed, m_packed, n = ints[0], ints[1], ints[2]
        n_a = bytes(32)
    C_poly = unpack_poly(C_packed, n, 2)
    m_poly = unpack_poly(m_packed, n, 4)
    return C_poly, m_poly, n, n_a


def _rnl_key_bits(n):
    """RAW reconciliation width for an HKEX-RNL ring of dimension n (TODO #223).

    Reconciliation extracts 2 bits from each of key_bits//2 coefficients, so a
    ring of n coefficients can supply at most 2n key bits.  Since TODO #223 the
    ring dimension (RNLN = 1024) and the key width (KEYBITS = 256) are separate:
    a production ring is far larger than the key needs, so the raw agreement is
    capped at KEYBITS.  Small demo/test rings (--bits 32/64) can only supply n
    raw bits, so that is what reconciliation extracts there.

    This is the width of `K_raw` — the input to the contributory KDF, and the
    width at which `K_raw` is serialised inside it.  It is NOT the width of the
    session key that comes out; see `_rnl_session_bits` (TODO #228).
    """
    return KEYBITS if n >= KEYBITS else n


def _rnl_session_bits(n=None):
    """DERIVED session-key width for HKEX-RNL — always KEYBITS (TODO #228).

    `_rnl_contributory_kdf` returns an HFSCX-256 digest, so the session key is
    256 bits wide whatever the ring dimension is; the ring only bounds how much
    raw entropy reconciliation can extract into the KDF's input.  Labelling the
    session key with `_rnl_key_bits(n)` made the two numbers disagree below
    n=256, where the CLIs then diverged four ways: Python stored a full 256-bit
    digest under an `nbits=64` label, Go truncated the digest to match the
    label, Java did a third thing, and C — which has only ever encoded KEYBITS
    here — could not read a small ring at all.  All four now agree that the
    answer is 256.  At n >= 256 the two functions coincide, so the deployed
    n=1024 wire format is unchanged.

    `n` is accepted and ignored so call sites read symmetrically with
    `_rnl_key_bits(n)`.  HKEX-GF is genuinely nbits-wide and must not use this.
    """
    return KEYBITS


def _rnl_derive_C(m_poly, s_poly, n):
    """Compute C = round_p(m_blind * s) given m_blind and s (both as Z_q polys)."""
    ms = _rnl_poly_mul(m_poly, s_poly, RNLQ, n)
    return _suite_mod._rnl_round(ms, RNLQ, RNLP)


def _rnl_responder_keypair(m_A, n):
    """TODO #456: the RESPONDER's RNL keypair, sampled fresh for this handshake.

    The responder publishes hint[i], a 2-bit readout of (s_B * lift(C_A))[i],
    for n/2 coefficients -- and C_A is PEER-SUPPLIED.  A reused s_B is
    therefore recovered outright: three handshakes with C_A's that are each
    individually UNIFORM over Z_p^n (a base and two copies shifted by 3p/8,
    whose DIFFERENCE is the structure) read every coefficient of s_B directly,
    and no per-element guard can see it.  v22.0.0 removed the responder's
    `--our` for that reason, so there is no long-lived key to reuse.

    The responder never needed one: C_B = round_p(m_A * s_B) is derived from
    ALICE's m_blind, so the keypair is generated here, used once, and dropped.
    `_rnl_keygen` returns exactly (s_B, C_B) -- its C is `_rnl_derive_C`'s.
    """
    return _rnl_keygen(m_A, n, RNLQ, RNLP, RNLB)


def _rnl_no_responder_key(algo, our_path):
    """Refuse `--our` on the responder step rather than ignoring it (TODO #456).

    Ignoring it would leave every old script passing a key that is no longer
    read -- a silent change of meaning for the one flag whose removal is the
    fix.  The refusal names the replacement instead."""
    if our_path is not None:
        sys.exit(
            f"kex {algo}: the responder step takes no --our (TODO #456): its "
            f"HKEX-RNL private key is sampled per handshake and discarded, so "
            f"there is no key to reuse.  Re-run without --our; `--their` stays "
            f"the peer's PUBLIC KEY and `--out` the RESPONSE PEM.  (--our is "
            f"still required for the initiator's completing step, where "
            f"`--their` is a RESPONSE PEM.)")


def _rnl_require_our(algo, our_path, role):
    """The steps that DO read a stored key (TODO #456 left these untouched).

    `--our` stopped being argparse-required when the responder stopped taking
    one, so every step that still needs it says so itself."""
    if our_path is None:
        sys.exit(f"kex {algo}: --our required ({role})")


# _rnl_validate_m_blind is imported from the suite above (TODO #261).  It used to
# be a private copy here -- C, Go and Java all kept the equivalent in their SUITE,
# so Python was the one language where a non-CLI caller could not reach the peer
# m_blind substitution guard, and where the thresholds lived in two places.
#
# _rnl_contributory_kdf is imported the same way and for the same reason (TODO
# #261, v6.1.0).  It was a private copy here until the manifest census found the
# asymmetry a second time: C and Java derived the HKEX-RNL session key in their
# suites, Go and Python only in their CLIs.  Deriving a session key is the more
# consequential of the two to keep in one place.


def _encode_stern_privkey(e_int, seed, n, algo):
    nbytes = n // 8
    seed = seed.uint if isinstance(seed, BitArray) else seed
    der = der_seq(der_int(e_int, nbytes), der_int(seed, nbytes), der_int(n))
    return pem_wrap(_PRIV_ALGOS[algo], der)


def _encode_stern_pubkey(syn_int, seed, n, algo):
    nbytes = n // 8
    seed = seed.uint if isinstance(seed, BitArray) else seed
    der = der_seq(der_int(syn_int, nbytes), der_int(seed, nbytes), der_int(n))
    return pem_wrap(_PUB_ALGOS[algo], der)


def _encode_xmss_privkey(master_seed: bytes, h: int, next_idx: int,
                         leaf_hashes: list) -> str:
    """
    XMSS private key PEM.
    DER: SEQUENCE { seed(32B), h(int), next_idx(int), leaf_hashes_blob(bytes) }
    leaf_hashes_blob = 32 * 2^h bytes (concatenated 32-byte leaf hashes).
    """
    blob = b''.join(leaf_hashes)
    der = der_seq(
        der_int(int.from_bytes(master_seed, 'big'), 32),
        der_int(h),
        der_int(next_idx),
        der_int(int.from_bytes(blob, 'big'), len(blob)),
    )
    return pem_wrap(_PRIV_ALGOS['hpks-xmss'], der)


def _decode_xmss_privkey(path):
    """Returns (master_seed, h, next_idx, leaf_hashes, root)."""
    label, der = _read_pem(path)
    ints = _der_items(label, der)
    seed_int, h_int, next_idx, blob_int = ints
    master_seed = _fit(seed_int, 32, 'seed', 'pem')
    # h sizes `1 << h` leaves and the 32-bytes-per-leaf blob behind them.
    h = _bounded(h_int, 1, _XMSS_MAX_H, 'XMSS height', 'pkey')
    num_leaves = 1 << h
    blob = _fit(blob_int, 32 * num_leaves, 'XMSS leaf blob', 'pkey')
    leaf_hashes = [blob[i*32:(i+1)*32] for i in range(num_leaves)]
    from primitives import haccum_root as _haccum_root
    root = _haccum_root(leaf_hashes)
    return master_seed, h, int(next_idx), leaf_hashes, root


def _encode_xmss_pubkey(root: bytes, h: int) -> str:
    """XMSS public key PEM: just the 32-byte Merkle root + h."""
    der = der_seq(der_int(int.from_bytes(root, 'big'), 32), der_int(h))
    return pem_wrap(_PUB_ALGOS['hpks-xmss'], der)


def _decode_xmss_pubkey(path):
    """Returns (root, h)."""
    label, der = _read_pem(path)
    root_int, h_int = _der_items(label, der)
    return _fit(root_int, 32, 'root', 'pem'), int(h_int)


def _pack_xmss_sig(sig: dict, n: int) -> str:
    """
    PEM-encode an XMSS signature.
    DER: SEQUENCE { leaf_idx, wots_sig_blob, auth_path_blob }
    wots_sig_blob = ℓ × (n//8) bytes; auth_path_blob = h × 32 bytes.
    """
    leaf_idx  = sig['leaf_idx']
    sig_blob  = b''.join(v.uint.to_bytes(n // 8, 'big') for v in sig['wots_sig'])
    path_blob = b''.join(sig['auth_path'])
    h         = len(sig['auth_path'])
    der = der_seq(
        der_int(leaf_idx),
        der_int(int.from_bytes(sig_blob, 'big'), len(sig_blob)),
        der_int(int.from_bytes(path_blob, 'big'), len(path_blob)),
        der_int(h),
        der_int(n),
    )
    return pem_wrap('HERRADURA HPKS-XMSS SIGNATURE', der)


def _unpack_xmss_sig(path: str):
    """Returns sig dict for hpks_xmss_verify (pk is recovered during verify)."""
    label, der = _read_pem(path)
    leaf_idx, sig_int, path_int, h_int, n_int = _der_items(label, der)
    leaf_idx  = int(leaf_idx)
    n         = _bounded_n(n_int, 'verify')
    h         = _bounded(h_int, 1, _XMSS_MAX_H, 'XMSS signature depth', 'verify')
    nbytes    = n // 8
    sig_blob  = _fit(sig_int, _WOTS_L * nbytes, 'sig', 'pem')
    path_blob = _fit(path_int, h * 32, 'path', 'pem')
    wots_sig  = [BitArray(n, int.from_bytes(sig_blob[i*nbytes:(i+1)*nbytes], 'big'))
                 for i in range(_WOTS_L)]
    auth_path = [path_blob[i*32:(i+1)*32] for i in range(h)]
    return {'leaf_idx': leaf_idx, 'wots_sig': wots_sig, 'auth_path': auth_path}


def _xmss_state_path(key_path: str) -> str:
    """State file path: <key>.idx — stores next leaf index (one integer per line)."""
    return key_path + '.idx'


def _ots_require_key_file(cmd: str, path, flag: str):
    """TODO #420: a one-time-signature key must be a regular file, because its
    state lives beside it in <key>.idx.  From stdin (`-`), a pipe or a device
    there is no such place: C and Go used to keep it in ./-.idx, shared by every
    key piped in from that directory, and Java kept none at all."""
    bad = not path or path == '-'
    if not bad:
        try:
            bad = not stat.S_ISREG(os.stat(path).st_mode)
        except OSError:
            pass
    if bad:
        sys.exit(f"{cmd}: a one-time-signature key must be a regular file given by {flag} "
                 "(its state lives in <key>.idx); it cannot be read from or written to "
                 "stdin, a pipe or a device")


def _open_strict_in(path):
    """The strict readers' open (the one-time state, the threshold nonce).
    O_NOFOLLOW refuses a link at the open, O_NONBLOCK keeps a FIFO from hanging
    it; the caller then judges the opened fd with fstat.  On Windows (TODO #486)
    the last component is opened as a reparse point and the HANDLE is judged:
    a link, a junction, a directory or anything but a disk file raises ELOOP,
    read as "not a regular file"."""
    if os.name == 'nt':
        fd, err, disk = _win_open(path, False)
        if err is _WIN_REPARSE or (err is None and not disk):
            if fd is not None:
                os.close(fd)
            raise OSError(errno.ELOOP, 'not a regular file', path)
        if err is not None:
            if err.winerror in (2, 3):              # file / path not found
                raise OSError(errno.ENOENT, 'missing', path)
            raise err
        return fd
    return os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                   | getattr(os, 'O_NONBLOCK', 0))


def _ots_state_read(key_path: str, maximum: int) -> int:
    """The ONE reader of a one-time-signature state sidecar, for WOTS (max 1)
    and XMSS (max 2^h).  TODO #419: it fails CLOSED -- the file must exist, be
    a regular file (not a link), and hold exactly one canonical decimal (`0`,
    or digits with no leading zero, at most 10, an optional single trailing
    newline) no larger than max.  Anything else used to read as 0 (unused), so
    an empty file left by a crash let a WOTS key sign again."""
    sp = _xmss_state_path(key_path)
    why, v, b = None, 0, b''
    # Open first, then judge what was OPENED: an lstat of the name followed by
    # an open of the same name let the entry be swapped in between (the race
    # CodeQL reported in the C CLI).  O_NOFOLLOW refuses a link at the open;
    # O_NONBLOCK keeps a FIFO from hanging the open before fstat refuses it.
    try:
        fd = _open_strict_in(sp)
    except OSError as e:
        why = ('missing' if e.errno == errno.ENOENT else
               'not a regular file' if e.errno in (errno.ELOOP, errno.EMLINK) else
               'unreadable')
    else:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                why = 'not a regular file'
            else:
                b = b''
                while len(b) < 16:
                    chunk = os.read(fd, 16 - len(b))
                    if not chunk:
                        break
                    b += chunk
        except OSError:
            why = 'unreadable'
        finally:
            os.close(fd)
    if why is None:
        d = b[:-1] if b.endswith(b'\n') else b
        ok = (len(b) < 16 and 1 <= len(d) <= 10
              and all(0x30 <= c <= 0x39 for c in d)
              and not (len(d) > 1 and d[0] == 0x30))
        if not ok:
            why = 'damaged (not one canonical decimal count)'
        else:
            v = int(d)
            if v > maximum:
                why = 'damaged (count out of range)'
    if why:
        sys.exit(f"sign: one-time-signature state file {sp} is {why}; refusing to sign "
                 "(restore it, or generate a new key)")
    return v


def _xmss_read_idx(key_path: str, h: int) -> int:
    return _ots_state_read(key_path, 1 << h)   # TODO #419


def _xmss_write_idx(key_path: str, next_idx: int):
    _write_idx_state(_xmss_state_path(key_path), next_idx)


# TODO #461: a threshold nonce is used ONCE.  Two partials s = k - x*mu*e under
# one k and two challenges give x = (s1 - s2) / (mu * (e2 - e1)), the signer's
# private key.  threshold-respond overwrites the nonce file with this marker
# before it computes s_j, so a second respond on the same file refuses.  The
# bytes are the same in all four CLIs.
_HPKST_NONCE_CONSUMED = b'HERRADURA HPKST NONCE CONSUMED\n'


def _hpkst_nonce_read(path) -> str:
    """The ONE reader of a threshold nonce file (TODO #461).  It fails CLOSED:
    the file must be a regular file (not stdin, a link, a pipe or a device),
    since it is overwritten when used, and must not hold the consumed marker.
    The bytes it returns are the ones it judged; nothing reopens the name."""
    if not path or path == '-':
        sys.exit("threshold-respond: --nonce must be a regular file (it is consumed "
                 "when used); it cannot be stdin, a pipe or a device")
    why, b = None, b''
    try:
        fd = _open_strict_in(path)
    except OSError as e:
        why = ('missing' if e.errno == errno.ENOENT else
               'not a regular file' if e.errno in (errno.ELOOP, errno.EMLINK) else
               'unreadable')
    else:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                why = 'not a regular file'
            else:
                chunks = []
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                b = b''.join(chunks)
        except OSError:
            why = 'unreadable'
        finally:
            os.close(fd)
    if why:
        sys.exit(f"threshold-respond: nonce file {path} is {why}")
    if b == _HPKST_NONCE_CONSUMED:
        sys.exit(f"threshold-respond: nonce file {path} was already consumed by "
                 "threshold-respond; run threshold-commit again (two responses under "
                 "one nonce reveal the private key)")
    return b.decode('latin-1')


def _hpkst_nonce_burn(path):
    """Overwrite a threshold nonce file with the consumed marker, durably, or
    exit (TODO #461).  Runs BEFORE the partial signature exists; a failure
    after the burn only wastes the nonce, which is the safe side."""
    try:
        with _open_out(path, 'wb') as f:
            f.write(_HPKST_NONCE_CONSUMED)
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        sys.exit(f"threshold-respond: cannot consume nonce file {path} ({e}); "
                 "no partial signature written")


# ---------------------------------------------------------------------------
# HPKS-WOTS-F one-time signature codec (TODO #120)
#
# A WOTS-F key signs EXACTLY ONCE.  The private key is (master_seed, leaf_idx);
# the public key is the list of ℓ=67 chain endpoints.  One-time use is enforced
# via a `.idx` state file alongside the private key (0 = unused, 1 = burned).
# ---------------------------------------------------------------------------

_LABEL_WOTS_SIG = 'HERRADURA HPKS-WOTS SIGNATURE'


def _encode_wots_privkey(master_seed: bytes, leaf_idx: int) -> str:
    der = der_seq(der_int(int.from_bytes(master_seed, 'big'), 32),
                  der_int(leaf_idx))
    return pem_wrap(_PRIV_ALGOS['hpks-wots'], der)


def _decode_wots_privkey(path):
    """Returns (master_seed, leaf_idx)."""
    label, der = _read_pem(path)
    if label != _PRIV_ALGOS['hpks-wots']:
        raise ValueError(f"Expected HPKS-WOTS private key, got {label!r}")
    seed_int, leaf_idx = _der_items(label, der)
    return seed_int.to_bytes(32, 'big'), _bounded(leaf_idx, 0, 0xFFFFFFFF, 'WOTS leaf index', 'sign')


def _encode_wots_pubkey(pk: list) -> str:
    """Public key PEM: the ℓ chain endpoints (ℓ × 32 bytes) + ℓ."""
    nbytes = KEYBITS // 8
    blob = b''.join(v.uint.to_bytes(nbytes, 'big') for v in pk)
    der = der_seq(der_int(int.from_bytes(blob, 'big'), len(blob)),
                  der_int(len(pk)))
    return pem_wrap(_PUB_ALGOS['hpks-wots'], der)


def _decode_wots_pubkey(path):
    """Returns pk as a list of ℓ BitArrays."""
    label, der = _read_pem(path)
    if label != _PUB_ALGOS['hpks-wots']:
        raise ValueError(f"Expected HPKS-WOTS public key, got {label!r}")
    blob_int, ell = _der_items(label, der)
    # The shipped parameters fix the chain count, so anything else is malformed
    # rather than merely large.
    ell = _bounded(ell, _WOTS_L, _WOTS_L, 'WOTS chain count', 'verify')
    nbytes = KEYBITS // 8
    blob = _fit(blob_int, ell * nbytes, 'blob', 'pem')
    return [BitArray(KEYBITS, int.from_bytes(blob[i*nbytes:(i+1)*nbytes], 'big'))
            for i in range(ell)]


def _pack_wots_sig(sig: list) -> str:
    """Signature PEM: the ℓ chain values (ℓ × 32 bytes) + ℓ."""
    nbytes = KEYBITS // 8
    blob = b''.join(v.uint.to_bytes(nbytes, 'big') for v in sig)
    der = der_seq(der_int(int.from_bytes(blob, 'big'), len(blob)),
                  der_int(len(sig)))
    return pem_wrap(_LABEL_WOTS_SIG, der)


def _unpack_wots_sig(path: str):
    """Returns the signature as a list of ℓ BitArrays."""
    label, der = _read_pem(path)
    if label != _LABEL_WOTS_SIG:
        raise ValueError(f"Expected HPKS-WOTS signature, got {label!r}")
    blob_int, ell = _der_items(label, der)
    # The shipped parameters fix the chain count, so anything else is malformed
    # rather than merely large.
    ell = _bounded(ell, _WOTS_L, _WOTS_L, 'WOTS chain count', 'verify')
    nbytes = KEYBITS // 8
    blob = _fit(blob_int, ell * nbytes, 'blob', 'pem')
    return [BitArray(KEYBITS, int.from_bytes(blob[i*nbytes:(i+1)*nbytes], 'big'))
            for i in range(ell)]


def _wots_is_used(key_path: str) -> bool:
    return _ots_state_read(key_path, 1) != 0   # TODO #419; reuses <key>.idx


def _wots_mark_used(key_path: str):
    _write_idx_state(_xmss_state_path(key_path), 1)


def _load_zkp_nl_privkey(path):
    """Load a ZKP-NL private key PEM; return (A, B, y, n)."""
    pem_text = _read_pem_text(path)
    return decode_zkp_nl_privkey(pem_text)


def _load_zkp_nl_pubkey(path):
    """Load a ZKP-NL public key PEM; return (B, y, n)."""
    pem_text = _read_pem_text(path)
    return decode_zkp_nl_pubkey(pem_text)


def _decode_privkey(path):
    """Load a private key PEM; return (algo, fields_list).

    For ZKP-NL keys the fields_list contains raw bytes (not DER integers);
    use _load_zkp_nl_privkey() directly when algo is known to be hpks-zkp-nl.
    """
    raw = _read_pem_text(path)
    label, _ = pem_unwrap(raw)
    if label == _LABEL_ENC_PRIV:
        # TODO #397: the other three CLIs' words.
        raise ValueError(
            f"{path} is a passphrase-encrypted private key; decrypt it first with "
            f"`pkey --decrypt --passphrase ... --in {path} --out plain.pem`"
        )
    if label == _PRIV_ALGOS.get('hpks-zkp-nl'):
        A, B, y, n = decode_zkp_nl_privkey(raw)
        return 'hpks-zkp-nl', (A, B, y, n)
    if label == _LABEL_HCRED_PRIV:
        return 'hcred', decode_hcred_privkey(raw)
    label2, ints = _read_pem_ints(path)
    algo = _LABEL_TO_ALGO.get(label2)
    if algo is None:
        raise ValueError(f"Unrecognised PEM label: {label2!r}")
    return algo, ints


def _decode_pubkey(path):
    """Load a public key PEM; return (algo, fields_list)."""
    raw = _read_pem_text(path)
    label, _ = pem_unwrap(raw)
    if label == _PUB_ALGOS.get('hpks-zkp-nl'):
        B, y, n = decode_zkp_nl_pubkey(raw)
        return 'hpks-zkp-nl', (B, y, n)
    if label == _LABEL_HCRED_PUB:
        return 'hcred', decode_hcred_pubkey(raw)
    label2, ints = _read_pem_ints(path)
    algo = _LABEL_TO_ALGO.get(label2)
    if algo is None:
        raise ValueError(f"Unrecognised PEM label: {label2!r}")
    return algo, ints


# ---------------------------------------------------------------------------
# Session key serialization
# ---------------------------------------------------------------------------

def _encode_session_key(key_int, nbits):
    """Encode a plain session key (HKEX-GF or completed HKEX-RNL)."""
    nbytes = max(1, (key_int.bit_length() + 7) // 8)
    der = der_seq(der_int(key_int, nbytes), der_int(nbits))
    return pem_wrap(_LABEL_SESSION, der)


def _encode_rnl_response(K_int, C_B_poly, hint, n, n_b: bytes = None):
    """Encode Bob's HKEX-RNL response: (K_B, C_B, hint, n, hint_len[, n_B]).

    K_B is Bob's session key (stored so enc/dec can use this file directly).
    C_B and hint are the public parts Alice uses to complete the handshake.
    n_b (32 bytes) is Bob's contributory nonce; omitted for old-format output.
    """
    K_nb    = max(1, (K_int.bit_length() + 7) // 8)
    C_packed, C_nb = pack_poly(C_B_poly, 2)
    # Only the first n//2 coefficients are used in reconciliation; cap to match
    # C's hint[RNL_N/8] buffer (n//4 bytes = n//2 coefficients × 2 bits).
    hint_used = hint[:n // 2]
    hint_int = 0
    for i, b in enumerate(hint_used):
        hint_int |= (b & 3) << (2 * i)
    hint_nb = max(1, (2 * len(hint_used) + 7) // 8)
    fields = [der_int(K_int,    K_nb),
              der_int(C_packed, C_nb),
              der_int(hint_int, hint_nb),
              der_int(n),
              der_int(len(hint_used))]
    if n_b is not None:
        nb_int = int.from_bytes(n_b, 'big')
        fields.append(der_int(nb_int, len(n_b)))
    der = der_seq(*fields)
    return pem_wrap(_LABEL_RNL_RESP, der)


def _decode_session_key(path):
    """Return (key_int, nbits) from either SESSION KEY or RNL RESPONSE PEM."""
    label, ints = _read_pem_ints(path)
    if label == _LABEL_SESSION:
        key_int, nbits = ints
        return key_int, nbits
    elif label == _LABEL_RNL_RESP:
        # K_B (already contributory-KDF-derived) is the first field.  ints[3] is
        # the RING dimension, which since TODO #223 is no longer the key width —
        # the ring is 1024 while the derived key stays 256 bits.  Returning it
        # raw makes `enc` use a 1024-bit width against a SESSION KEY PEM's 256,
        # breaking the cross-party round trip.
        K_int = ints[0]
        return K_int, _rnl_session_bits(ints[3])
    elif label == _LABEL_HYBRID_RESP:
        # K (already combined) is the first field; ints[3] is the ring dimension,
        # not the key width — see the RNL RESPONSE case above.
        K_int = ints[0]
        return K_int, _rnl_session_bits(ints[3])
    else:
        raise ValueError(f"Expected SESSION KEY or RNL RESPONSE PEM, got {label!r}")


def _decode_rnl_response(path):
    """Return (K_int, C_B_poly, hint, n, n_b_bytes) from a HKEX-RNL RESPONSE PEM."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_RNL_RESP:
        raise ValueError(f"Expected HKEX-RNL RESPONSE PEM, got {label!r}")
    K_int, C_packed, hint_int, n, hint_len = ints[0], ints[1], ints[2], ints[3], ints[4]
    # TODO #367: hint_len sized a list comprehension, so it is bounded.  Since
    # TODO #373 the loader's generated check holds it to exactly n//2, which
    # every writer now emits (Go wrote n until then).
    hint_len = _bounded(hint_len, 0, n, 'hint length', 'kex')
    C_B_poly = unpack_poly(C_packed, n, 2)
    hint = [(hint_int >> (2 * i)) & 3 for i in range(hint_len)]
    n_b = ints[5].to_bytes(32, 'big') if len(ints) >= 6 else bytes(32)
    return K_int, C_B_poly, hint, n, n_b


# ---------------------------------------------------------------------------
# TODO #162: hybrid HKEX-RNL + HPKE-Stern-KEM combiner
# ---------------------------------------------------------------------------

def _hybrid_rnl_stern_combine(K1_int, K2_int, C_A, m_A, C_B, hint_used, h_pub, syn,
                              c1, n, r_qc):
    """SP 800-227 §4.6-style IND-CCA-preserving key combiner (TODO #162, #165).

    K = HFSCX-256-DS(0x05, K1 || K2 || C_A || m_A || C_B || hint || h_pub || syn || c1 || v2)

    c1 and the v2 tag since TODO #447: the KEM ciphertext is (syn, c1) now.

    Binds both component shared secrets (K1 from HKEX-RNL, K2 from HPKE-Stern-KEM) to
    the full public transcript — both parties' public polynomials, the reconciliation
    hint, the KEM public key, and the KEM ciphertext — rather than naively hashing just
    K1||K2. Per SP 800-227 §4.6.2 (citing Giacon et al.), the naive combiner does not
    generically preserve IND-CCA security if only one component KEM is IND-CCA; this
    shape (matching SP 800-227's own worked example) does.
    """
    C_A_packed, C_A_nb = pack_poly(C_A, 2)
    m_A_packed, m_A_nb = pack_poly(m_A, 4)
    C_B_packed, C_B_nb = pack_poly(C_B, 2)
    rb = (r_qc + 7) // 8
    # K1 is serialised at the KEY width, not the ring dimension.  Those were the
    # same number until TODO #223 moved the ring to 1024 while the derived key
    # stayed 256 bits; using n here writes 128 zero-padded bytes where C's
    # combiner writes KEYBYTES (32), so the two sides derive different keys.
    data = (_fit(K1_int, _rnl_session_bits(n) // 8, 'K1', 'pem')
            + _fit(K2_int, KEYBITS // 8, 'K2', 'pem')
            + C_A_packed.to_bytes(C_A_nb, 'big')
            + m_A_packed.to_bytes(m_A_nb, 'big')
            + C_B_packed.to_bytes(C_B_nb, 'big')
            + bytes(hint_used)
            + h_pub.to_bytes(rb, 'big')
            + syn.to_bytes(rb, 'big')
            + bytes(c1)
            + b'HERRADURA-HYBRID-RNL-STERN-v2')
    return int.from_bytes(hfscx_256_ds(_HYBRID_COMBINE_DS, data), 'big')


def _hkex_rnl_sp800227_kdf(K_int, n, C_A, m_A, C_B, hint_used):
    """SP 800-227 §4.5-style context-bound KDF for plain (non-hybrid) HKEX-RNL
    (TODO #165, `--kdf sp800227`).

    K' = HFSCX-256-DS(0x06, K || C_A || m_A || C_B || hint || v1)

    The contributory KDF (`_rnl_contributory_kdf`) already binds K to both parties'
    per-session nonces, but not to the public polynomials/ciphertext exchanged that
    session. This opt-in KDF variant additionally binds the full public transcript,
    matching SP 800-227's own worked combiner example (§4.6) and TODO #162's hybrid
    combiner's approach (§11.16) — applied here to the plain, non-hybrid case. Not the
    default (`--kdf none`/`hfscx-256` are unaffected) to avoid a breaking wire-format
    change to existing HKEX-RNL sessions; both sides must opt in with the same flag.
    """
    C_A_packed, C_A_nb = pack_poly(C_A, 2)
    m_A_packed, m_A_nb = pack_poly(m_A, 4)
    C_B_packed, C_B_nb = pack_poly(C_B, 2)
    data = (_fit(K_int, n // 8, 'K', 'pem')
            + C_A_packed.to_bytes(C_A_nb, 'big')
            + m_A_packed.to_bytes(m_A_nb, 'big')
            + C_B_packed.to_bytes(C_B_nb, 'big')
            + bytes(hint_used)
            + b'HERRADURA-HKEX-RNL-SP800227-v1')
    return int.from_bytes(hfscx_256_ds(_RNL_SP800227_DS, data), 'big')


def _encode_hybrid_response(K_int, C_B_poly, hint_used, n, n_b, syn, c1, r_qc):
    """Encode Bob's hybrid-rnl-stern response:
    (K, C_B, hint, n, hint_len, n_B, syn, c1, r) -- c1 since TODO #447."""
    C_packed, C_nb = pack_poly(C_B_poly, 2)
    hint_int = 0
    for i, b in enumerate(hint_used):
        hint_int |= (b & 3) << (2 * i)
    hint_nb = max(1, (2 * len(hint_used) + 7) // 8)
    K_nb    = max(1, (K_int.bit_length() + 7) // 8)
    nb_int  = int.from_bytes(n_b, 'big')
    rb      = (r_qc + 7) // 8
    der = der_seq(der_int(K_int,    K_nb),
                  der_int(C_packed, C_nb),
                  der_int(hint_int, hint_nb),
                  der_int(n),
                  der_int(len(hint_used)),
                  der_int(nb_int, len(n_b)),
                  der_int(syn, rb),
                  der_int(int.from_bytes(c1, 'big'), _QCMDPC_MBYTES),
                  der_int(r_qc))
    return pem_wrap(_LABEL_HYBRID_RESP, der)


def _decode_hybrid_response(path):
    """Return (K_int, C_B_poly, hint, n, n_b_bytes, syn, c1, r_qc) from a HYBRID RESPONSE PEM."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_HYBRID_RESP:
        raise ValueError(f"Expected HYBRID-RNL-STERN RESPONSE PEM, got {label!r}")
    (K_int, C_packed, hint_int, n, hint_len,
     nb_int, syn, c1_int, r_qc) = ints
    hint_len = _bounded(hint_len, 0, n, 'hint length', 'kex')   # TODO #367; n//2 since #373
    C_B_poly = unpack_poly(C_packed, n, 2)
    hint = [(hint_int >> (2 * i)) & 3 for i in range(hint_len)]
    n_b = _fit(nb_int, 32, 'nb', 'pem')
    c1 = _fit(c1_int, _QCMDPC_MBYTES, 'QC-MDPC c1', 'pem')
    return K_int, C_B_poly, hint, n, n_b, syn, c1, r_qc


# ---------------------------------------------------------------------------
# Ciphertext serialization (symmetric)
# ---------------------------------------------------------------------------

def _encode_sym_ct(algo, E_int, nbits, nonce_int=None, tag_int=None):
    nbytes = nbits // 8
    if algo in ('hske-nla1', 'hske-nla3') and nonce_int is not None and tag_int is not None:
        der = der_seq(der_int(2),               # format tag 2: NLA1 AEAD (TODO #95)
                      der_int(nonce_int, nbytes),
                      der_int(E_int, nbytes),
                      der_int(tag_int, 32),
                      der_int(nbits))
    elif algo == 'hske-nla1' and nonce_int is not None:
        der = der_seq(der_int(1),               # format tag 1: NLA1 with nonce
                      der_int(nonce_int, nbytes),
                      der_int(E_int, nbytes),
                      der_int(nbits))
    else:
        der = der_seq(der_int(0),               # format tag 0: no nonce
                      der_int(E_int, nbytes),
                      der_int(nbits))
    return pem_wrap(_LABEL_CT, der)


# TODO #444: hske-otp's ciphertext is format tag 5, SEQ(5, steps, E, nbits).
# It records the step count -- the thing whose absence kept #444 from
# shipping in place -- and its four items make an older build's three-item
# format-0 reader fail to parse it rather than decrypt it at (64, 192).
_FMT_HSKE_OTP = 5


def _encode_otp_ct(E_int, nbits):
    nbytes = nbits // 8
    return pem_wrap(_LABEL_CT, der_seq(der_int(_FMT_HSKE_OTP),
                                       der_int(nbits // 4 + 1),
                                       der_int(E_int, nbytes),
                                       der_int(nbits)))


def _decode_otp_ct(path):
    """Return (E_int, nbits) of an hske-otp ciphertext; refuse anything else."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_CT:
        raise ValueError(f"Expected CIPHERTEXT PEM, got {label!r}")
    if ints[0] != _FMT_HSKE_OTP or len(ints) != 4:
        sys.exit("dec: not an hske-otp ciphertext (format tag 5); "
                 "use the --algo that produced it")
    _, _steps, E_int, nbits = ints
    return E_int, nbits


# TODO #459: the format tags each symmetric --algo writes, and each tag's item
# count.  A reader accepts only its own tags: before #459 an unknown tag read as
# tag 0, and hske / hske-nla2 / hske-nla3 read tag 1 or 2 ignoring the nonce and
# auth tag.  Tag 0 stays shared by hske, hske-nla2 and hske-nla3 (SPEC.md 5.1).
_SYM_CT_TAGS = {'hske': (0,), 'hske-nla2': (0,), 'hske-nla1': (1, 2),
                'hske-nla3': (0, 2)}
_SYM_CT_ITEMS = {0: 3, 1: 4, 2: 5}
_SYM_CT_WRITERS = {0: "hske, hske-nla2 or hske-nla3", 1: "hske-nla1",
                   2: "hske-nla1 or hske-nla3 with --aead"}
_SYM_CT_ELSEWHERE = {3: "hske-duplex", 4: "hske-duplex3", 5: "hske-otp"}


def _sym_ct_tag_ok(algo, fmt, n_items):
    """Exit unless format tag fmt with n_items items is a ciphertext algo reads."""
    if fmt in _SYM_CT_ELSEWHERE:
        other = _SYM_CT_ELSEWHERE[fmt]
        sys.exit(f"dec: this is an {other} ciphertext (format tag {fmt}); "
                 f"use --algo {other}")
    if fmt not in _SYM_CT_ITEMS:
        sys.exit(f"dec: unknown ciphertext format tag {fmt}" if fmt <= 255
                 else "dec: unknown ciphertext format tag (above 255)")
    if fmt not in _SYM_CT_TAGS[algo]:
        sys.exit(f"dec: --algo {algo} does not read format tag {fmt} "
                 f"(written by {_SYM_CT_WRITERS[fmt]})")
    if n_items != _SYM_CT_ITEMS[fmt]:
        sys.exit(f"dec: format tag {fmt} has {_SYM_CT_ITEMS[fmt]} items, "
                 f"this ciphertext has {n_items}")


def _decode_sym_ct(path, algo):
    """Return (E_int, nbits, nonce_int_or_None, tag_int_or_None)."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_CT:
        raise ValueError(f"Expected CIPHERTEXT PEM, got {label!r}")
    fmt = ints[0]
    _sym_ct_tag_ok(algo, fmt, len(ints))
    if fmt == 2:
        _, nonce_int, E_int, tag_int, nbits = ints
        return E_int, nbits, nonce_int, tag_int
    elif fmt == 1:
        _, nonce_int, E_int, nbits = ints
        return E_int, nbits, nonce_int, None
    else:
        _, E_int, nbits = ints
        return E_int, nbits, None, None


# ---------------------------------------------------------------------------
# Ciphertext serialization (HSKE-NL-V2-Duplex AEAD — TODO #118)
#
# Unlike the single-block sym formats above, the duplex AEAD handles
# arbitrary-length plaintext, so the ciphertext is stored length-prefixed:
#   format tag 3, nonce (KEYBYTES), ct_len, ct (ct_len bytes), tag (32), nbits.
# Format tag 4 is the same shape over HSKE-NL-V3-Duplex (TODO #255).  A distinct
# tag rather than a shared one, so feeding a v2 artifact to `dec --algo
# hske-duplex3` is rejected by the parser rather than surfacing as an opaque
# tag mismatch 160 rounds later.
# ---------------------------------------------------------------------------

def _encode_duplex_ct(nonce_int, ct_bytes, tag_int, nbits, v3=False):
    nbytes = nbits // 8
    ct_len = len(ct_bytes)
    der = der_seq(der_int(4 if v3 else 3),          # 3: V2-Duplex, 4: V3-Duplex
                  der_int(nonce_int, nbytes),
                  der_int(ct_len),
                  der_int(int.from_bytes(ct_bytes, 'big'), max(1, ct_len)),
                  der_int(tag_int, 32),
                  der_int(nbits))
    return pem_wrap(_LABEL_CT, der)


def _decode_duplex_ct(path, v3=False):
    """Return (nonce_int, ct_bytes, tag_int, nbits)."""
    label, der = _read_pem(path)
    ints = _der_items(label, der)
    if label != _LABEL_CT:
        raise ValueError(f"Expected CIPHERTEXT PEM, got {label!r}")
    want = 4 if v3 else 3
    if ints[0] != want:
        raise ValueError(f"Expected {'V3' if v3 else 'V2'}-Duplex ciphertext "
                         f"(format {want}), got {ints[0]}")
    _, nonce_int, ct_len, ct_int, tag_int, nbits = ints
    _fit(tag_int, 32, 'authentication tag', 'dec')     # TODO #367
    # The declared length sizes the buffer.  It cannot exceed the DER actually
    # read, and the payload cannot be longer than the length claiming to
    # describe it; shorter is legal (DER strips leading zero bytes) and is
    # zero-padded by to_bytes.
    ct_len = _bounded(ct_len, 0, len(der), 'declared ciphertext length', 'dec')
    if _int_nbytes(ct_int) > ct_len:
        sys.exit(f"dec: V2-Duplex ciphertext declares {ct_len} bytes but "
                 f"carries {_int_nbytes(ct_int)}")
    ct_bytes = _fit(ct_int, ct_len, 'ct', 'pem') if ct_len else b''
    return nonce_int, ct_bytes, tag_int, nbits


# ---------------------------------------------------------------------------
# Ciphertext serialization (asymmetric HPKE / HPKE-NL)
# ---------------------------------------------------------------------------

def _encode_asym_ct(R_int, E_int, nbits):
    nbytes = nbits // 8
    der = der_seq(der_int(R_int, nbytes), der_int(E_int, nbytes), der_int(nbits))
    return pem_wrap(_LABEL_CT, der)


def _decode_asym_ct(path):
    label, ints = _read_pem_ints(path)
    if label != _LABEL_CT:
        raise ValueError(f"Expected CIPHERTEXT PEM, got {label!r}")
    R_int, E_int, nbits = ints
    return R_int, E_int, nbits


_LABEL_KEM_PRIV = 'HERRADURA HPKE-STERN-KEM PRIVATE KEY'
_LABEL_KEM_PUB  = 'HERRADURA HPKE-STERN-KEM PUBLIC KEY'
_QCMDPC_RBYTES  = (_QCMDPC_R + 7) // 8  # 66


def _encode_kem_privkey(sup0, sup1, h0, h1):
    """HPKE-Stern-KEM private key: SEQUENCE(h0, h1, sup0_bytes, sup1_bytes, r, d)."""
    rb = _QCMDPC_RBYTES
    d  = _QCMDPC_D
    h0b = h0.to_bytes(rb, 'little')
    h1b = h1.to_bytes(rb, 'little')
    s0b = b''.join(int(p).to_bytes(2, 'big') for p in sorted(sup0))
    s1b = b''.join(int(p).to_bytes(2, 'big') for p in sorted(sup1))
    der = der_seq(der_int(int.from_bytes(h0b, 'big'), rb),
                  der_int(int.from_bytes(h1b, 'big'), rb),
                  der_int(int.from_bytes(s0b, 'big'), d * 2),
                  der_int(int.from_bytes(s1b, 'big'), d * 2),
                  der_int(_QCMDPC_R),
                  der_int(d))
    return pem_wrap(_LABEL_KEM_PRIV, der)


def _decode_kem_privkey(path):
    """Returns (sup0 set, sup1 set, h0 int, h1 int)."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_KEM_PRIV:
        raise ValueError(f"Expected HPKE-Stern-KEM private key, got {label!r}")
    h0_int, h1_int, s0_int, s1_int, r, d = ints
    # r and d each size a to_bytes() below.  d additionally indexes the support
    # arrays, and in the C reader it sized a fixed stack buffer (TODO #239).
    r  = _bounded(r, 1, _QCMDPC_R, 'QC-MDPC block length r', 'pkey')
    d  = _bounded(d, 1, _QCMDPC_D, 'QC-MDPC row weight d',   'pkey')
    rb = (r + 7) // 8
    h0 = int.from_bytes(_fit(h0_int, rb, 'h0', 'pem'), 'little')
    h1 = int.from_bytes(_fit(h1_int, rb, 'h1', 'pem'), 'little')
    s0b = _fit(s0_int, d * 2, 'QC-MDPC support', 'pkey')
    s1b = _fit(s1_int, d * 2, 'QC-MDPC support', 'pkey')
    sup0 = {int.from_bytes(s0b[k*2:k*2+2], 'big') for k in range(d)}
    sup1 = {int.from_bytes(s1b[k*2:k*2+2], 'big') for k in range(d)}
    return sup0, sup1, h0, h1


def _encode_kem_pubkey(h_pub):
    """HPKE-Stern-KEM public key: SEQUENCE(h_pub, r)."""
    rb = _QCMDPC_RBYTES
    hpb = int.from_bytes(h_pub.to_bytes(rb, 'little'), 'big')
    der = der_seq(der_int(hpb, rb), der_int(_QCMDPC_R))
    return pem_wrap(_LABEL_KEM_PUB, der)


def _decode_kem_pubkey(path):
    """Returns (h_pub int, r int)."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_KEM_PUB:
        raise ValueError(f"Expected HPKE-Stern-KEM public key, got {label!r}")
    hpb_int, r = ints
    rb = (r + 7) // 8
    h_pub = int.from_bytes(_fit(hpb_int, rb, 'hpb', 'pem'), 'little')
    return h_pub, r


def _encode_kem_ct(syn, c1, E_int):
    """HPKE-Stern-KEM ciphertext: SEQUENCE(syn, E, c1, r).  No e' — BGF decodes.
    c1, BIKE's 32-byte mask on m, since TODO #447."""
    rb = _QCMDPC_RBYTES
    syn_int = int.from_bytes(syn.to_bytes(rb, 'little'), 'big')
    der = der_seq(der_int(syn_int, rb),
                  der_int(E_int, KEYBITS // 8),
                  der_int(int.from_bytes(c1, 'big'), _QCMDPC_MBYTES),
                  der_int(_QCMDPC_R))
    return pem_wrap(_LABEL_CT, der)


def _decode_kem_ct(path):
    """Returns (syn int, E_int int, c1 bytes, r int)."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_CT:
        raise ValueError(f"Expected CIPHERTEXT PEM, got {label!r}")
    if len(ints) != 4:
        raise ValueError(f"malformed PEM '{label}': {len(ints)} DER items, expected 4")
    syn_int, E_int, c1_int, r = ints
    r  = _bounded(r, _QCMDPC_R, _QCMDPC_R, 'QC-MDPC r', 'dec')
    rb = (r + 7) // 8
    syn = int.from_bytes(_fit(syn_int, rb, 'QC-MDPC syndrome', 'dec'), 'little')
    c1 = _fit(c1_int, _QCMDPC_MBYTES, 'QC-MDPC c1', 'dec')
    return syn, E_int, c1, r


# HPKE-RNL-KEM (TODO #455).  Every field is a fixed-width byte string carried
# as one DER INTEGER: the private key is its two 32-byte seeds (d, z), the
# public key is (seed_a, b packed 10 bits a coefficient), and the ciphertext is
# (u packed 10 bits, v packed 3 bits, E), E being the one-block payload
# encrypted under the KEM key as hpke-stern-kem does.
_LABEL_RKEM_PRIV = 'HERRADURA HPKE-RNL-KEM PRIVATE KEY'
_LABEL_RKEM_PUB  = 'HERRADURA HPKE-RNL-KEM PUBLIC KEY'
_LABEL_RKEM_CT   = 'HERRADURA HPKE-RNL-KEM CIPHERTEXT'
_RKEM_UBYTES     = RNL_KEM_PKBYTES - RNL_KEM_SEEDBYTES           # 1280
_RKEM_VBYTES     = RNL_KEM_CTBYTES - _RKEM_UBYTES                 # 96


def _encode_rkem_privkey(sk: bytes):
    der = der_seq(der_int(int.from_bytes(sk[:32], 'big'), 32),
                  der_int(int.from_bytes(sk[32:], 'big'), 32))
    return pem_wrap(_LABEL_RKEM_PRIV, der)


def _decode_rkem_privkey(ints) -> bytes:
    d, z = ints
    return _fit(d, 32, 'd', 'pem') + _fit(z, 32, 'z', 'pem')


def _encode_rkem_pubkey(pk: bytes):
    der = der_seq(der_int(int.from_bytes(pk[:RNL_KEM_SEEDBYTES], 'big'), RNL_KEM_SEEDBYTES),
                  der_int(int.from_bytes(pk[RNL_KEM_SEEDBYTES:], 'big'), _RKEM_UBYTES))
    return pem_wrap(_LABEL_RKEM_PUB, der)


def _decode_rkem_pubkey(ints) -> bytes:
    seed, b = ints
    return _fit(seed, RNL_KEM_SEEDBYTES, 'seed_a', 'pem') + _fit(b, _RKEM_UBYTES, 'b', 'pem')


def _encode_rkem_ct(ct: bytes, E_int: int):
    der = der_seq(der_int(int.from_bytes(ct[:_RKEM_UBYTES], 'big'), _RKEM_UBYTES),
                  der_int(int.from_bytes(ct[_RKEM_UBYTES:], 'big'), _RKEM_VBYTES),
                  der_int(E_int, KEYBITS // 8))
    return pem_wrap(_LABEL_RKEM_CT, der)


def _decode_rkem_ct(path):
    """Returns (ct bytes, E_int)."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_RKEM_CT:
        raise ValueError(f"Expected HPKE-RNL-KEM CIPHERTEXT PEM, got {label!r}")
    u, v, E_int = ints
    return (_fit(u, _RKEM_UBYTES, 'u', 'dec') + _fit(v, _RKEM_VBYTES, 'v', 'dec'), E_int)


# ---------------------------------------------------------------------------
# Signature serialization (HPKS / HPKS-NL — Schnorr)
# ---------------------------------------------------------------------------

def _encode_schnorr_sig(s_int, R_int, e_int, nbits):
    nbytes = nbits // 8
    der = der_seq(der_int(s_int, nbytes),
                  der_int(R_int, nbytes),
                  der_int(e_int, nbytes),
                  der_int(nbits))
    return pem_wrap(_LABEL_SIG, der)


def _decode_schnorr_sig(path):
    label, ints = _read_pem_ints(path)
    if label != _LABEL_SIG:
        raise ValueError(f"Expected SIGNATURE PEM, got {label!r}")
    s_int, R_int, e_int, nbits = ints
    return s_int, R_int, e_int, nbits


# ---------------------------------------------------------------------------
# Signature serialization (HPKS-Stern-F)
# Stores: n, rounds, packed commits (3×rounds×n bits), packed challenges
# (2 bits each), packed responses (2×n bits per round).
# ---------------------------------------------------------------------------

def _pack_stern_sig(sig, n):
    commits, challenges, responses, grind = sig
    rounds  = len(commits)
    nbytes  = n // 8
    cbytes  = min(n, 256) // 8     # commitments: 256 bits above N = 256 (TODO #382)

    commits_ba = bytearray()
    for c0, c1, c2 in commits:
        commits_ba += c0.uint.to_bytes(cbytes, 'big')
        commits_ba += c1.uint.to_bytes(cbytes, 'big')
        commits_ba += c2.uint.to_bytes(cbytes, 'big')

    chal_bytes = bytearray((rounds + 3) // 4)
    for i, b in enumerate(challenges):
        chal_bytes[i // 4] |= (b & 3) << ((i % 4) * 2)

    resp_ba = bytearray()
    for resp in responses:
        v0 = resp[0].uint if isinstance(resp[0], BitArray) else resp[0]
        v1 = resp[1].uint if isinstance(resp[1], BitArray) else resp[1]
        resp_ba += v0.to_bytes(nbytes, 'big')
        resp_ba += v1.to_bytes(nbytes, 'big')

    c_int  = int.from_bytes(commits_ba, 'big')
    ch_int = int.from_bytes(chal_bytes, 'big')
    r_int  = int.from_bytes(resp_ba,   'big')

    der = der_seq(der_int(n),
                  der_int(rounds),
                  der_int(grind),                     # TODO #500
                  der_int(c_int,  len(commits_ba)),
                  der_int(ch_int, len(chal_bytes)),
                  der_int(r_int,  len(resp_ba)))
    return pem_wrap(_LABEL_SIG, der)


def _unpack_stern_sig(path):
    """Return (commits, challenges, responses, grind, n) from a Stern-F signature PEM."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_SIG:
        raise ValueError(f"Expected SIGNATURE PEM, got {label!r}")
    if len(ints) == 5:
        sys.exit(f"verify: this hpks-stern signature {_STERN_PRE_GRIND}")
    if len(ints) != 6:
        raise ValueError(f"{label}: expected 6 fields, got {len(ints)}")
    n, rounds, grind, c_int, ch_int, r_int = ints
    n      = _bounded_stern_n(n, 'verify')
    rounds = _bounded(rounds, 1, _SDF_MAX_ROUNDS, 'round count', 'verify')
    grind  = _bounded(grind, 0, 0xFFFFFFFF, 'grinding counter', 'verify')
    nbytes = n // 8
    cw     = min(n, 256)
    cb     = cw // 8

    commits_ba = _fit(c_int, 3 * rounds * cb, 'c', 'pem')
    commits = []
    for i in range(rounds):
        off = i * 3 * cb
        c0 = BitArray(cw, int.from_bytes(commits_ba[off       :off + cb],     'big'))
        c1 = BitArray(cw, int.from_bytes(commits_ba[off + cb  :off + 2 * cb], 'big'))
        c2 = BitArray(cw, int.from_bytes(commits_ba[off + 2*cb:off + 3 * cb], 'big'))
        commits.append((c0, c1, c2))

    chal_nb    = (rounds + 3) // 4
    chal_bytes = _fit(ch_int, chal_nb, 'ch', 'pem')
    challenges = [(chal_bytes[i // 4] >> ((i % 4) * 2)) & 3 for i in range(rounds)]

    resp_ba   = _fit(r_int, 2 * rounds * nbytes, 'r', 'pem')
    responses = []
    for i in range(rounds):
        off = i * 2 * nbytes
        v0  = int.from_bytes(resp_ba[off:off + nbytes],          'big')
        v1  = int.from_bytes(resp_ba[off + nbytes:off + 2*nbytes], 'big')
        b   = challenges[i]
        if b == 0 or _stern_long(n):     # the long form's pi_seed is an int
            responses.append((v0, v1))
        else:
            responses.append((BitArray(n, v0), v1))

    return commits, challenges, responses, grind, n


# ---------------------------------------------------------------------------
# HPKS-Ring signature codec (TODO #415)
#
# PEM 'HERRADURA HPKS-RING-V2 SIGNATURE': SEQ(n, k, rounds, D, grind, blob).  D is
# the 32-byte transcript digest and grind the 32-bit grinding counter (TODO #500,
# v26.0.0; a 5-field signature predates it and is refused by name); blob is the
# rest of the suite's signature (per round the unopened commitment and the
# opening), minimal DER, its exact length fixed by the challenges (D, grind)
# derive.  SPEC.md §11.2.
# ---------------------------------------------------------------------------

_RING_V1_REFUSED = ("this is a version-1 HPKS-Ring signature (HERRADURA HPKS-RING SIGNATURE), "
                    "which is forgeable without any member's key (TODO #415) and is no longer "
                    "accepted; re-sign it with this release")


def _pack_ring_sig(sig, n, k, rounds):
    der = der_seq(der_int(n), der_int(k), der_int(rounds),
                  der_int(int.from_bytes(sig[:32], 'big'), 32),
                  der_int(int.from_bytes(sig[32:36], 'big')),
                  der_int(int.from_bytes(sig[36:], 'big')))
    return pem_wrap(_LABEL_RING_SIG, der)


def _unpack_ring_sig(path):
    """Return (sig bytes, n, k, rounds)."""
    label, der = _read_pem(path)
    if label == _LABEL_RING_SIG_V1:
        sys.exit(f"verify: {_RING_V1_REFUSED}")
    if label != _LABEL_RING_SIG:
        raise ValueError(f"Expected HPKS-RING-V2 SIGNATURE PEM, got {label!r}")
    ints = _der_items(label, der)
    if len(ints) == 5:
        sys.exit(f"verify: this HPKS-Ring signature {_STERN_PRE_GRIND}")
    if len(ints) != 6:
        raise ValueError(f"{label}: expected 6 fields, got {len(ints)}")
    n      = _bounded_stern_n(ints[0], 'verify')
    k      = _bounded(ints[1], 1, _RING_MAX_K,     'ring member count', 'verify')
    rounds = _bounded(ints[2], 1, _SDF_MAX_ROUNDS, 'round count',       'verify')
    D = _fit(ints[3], 32, 'digest', 'verify')
    grind = _bounded(ints[4], 0, 0xFFFFFFFF, 'grinding counter', 'verify')
    blen = _suite_mod.hpks_stern_ring_sig_len(D, grind, k, n, rounds) - 36
    return (D + grind.to_bytes(4, 'big') + _fit(ints[5], blen, 'signature body', 'verify'),
            n, k, rounds)


def _load_ring_pubkeys(ring_arg):
    """Parse a comma-separated list of hpks-stern public-key PEM paths.

    Returns (ring_keys, n) where ring_keys[i] = (seed int, syndrome int)."""
    paths = [p for p in ring_arg.split(',') if p]
    if not paths:
        sys.exit("hpks-ring: --ring needs at least one member public key")
    if len(paths) > _RING_MAX_K:
        sys.exit(f"hpks-ring: --ring lists {len(paths)} members, at most {_RING_MAX_K} supported")
    ring_keys, ring_n = [], None
    for p in paths:
        algo_i, ints_i = _decode_pubkey(p)
        if algo_i != 'hpks-stern':
            sys.exit(f"hpks-ring: ring member '{p}' is {algo_i}, expected hpks-stern")
        syn_i, seed_i, n_i = ints_i
        if ring_n is None:
            ring_n = n_i
        elif n_i != ring_n:
            sys.exit("hpks-ring: all ring members must share the same n")
        if (seed_i, syn_i) in ring_keys:
            sys.exit(f"hpks-ring: --ring lists the member '{p}' twice")
        ring_keys.append((seed_i, syn_i))
    return ring_keys, ring_n


# ---------------------------------------------------------------------------
# Key-loading helper for enc/dec (accepts both SESSION KEY and RNL RESPONSE)
# ---------------------------------------------------------------------------

def _load_key(path):
    """Return (key_int, nbits) from a session key PEM or a 0x... hex string.

    The hex form's width is set by its DIGIT COUNT, rounded up to a multiple
    of 32 (at least 32), never by its value (TODO #355): 64 hex digits are a
    256-bit key even when the top digits are zero.  The value rule this
    replaced ran such a key at 224 bits, about one random key in 2^32.  All
    four CLIs apply the same rule."""
    raw = _read_file(path)
    key_str = raw.decode('ascii', errors='replace').strip()
    if key_str.startswith('0x') or key_str.startswith('0X'):
        digits = key_str[2:]
        if not digits or any(c not in '0123456789abcdefABCDEF' for c in digits):
            sys.exit(f"{path}: invalid hex key (expected 0x followed by hex digits)")
        nbits = max(32, ((4 * len(digits) + 31) // 32) * 32)
        if nbits > _suite_mod.BA_MAX_BITS:
            sys.exit(f"{path}: hex key is {nbits}-bit; the maximum is "
                     f"{_suite_mod.BA_MAX_BITS}")
        return int(digits, 16), nbits
    return _decode_session_key(path)


# TODO #356: hske, hske-nla2, hske-nla3, fpe and twk agree across the four CLIs
# at 256 bits only.  Below it C zero-extends the key to 256 while Python and Go
# ran at the key's width, so cells of the cross-CLI matrix decrypted to garbage
# with exit 0; and NL-FSCX v2's inverse M^(n/2 - 1) is M^-1 only at powers of
# two, so at 224 bits even a port reading its own ciphertext got garbage.  So
# every one of them refuses any other width, on the key and (at dec) on the
# ciphertext, as #313 did for hske-nla1 before #314 gave it a width contract.
# MIGRATING.md §27.
_SYM_256_ALGOS = ('hske', 'hske-nla2', 'hske-nla3', 'hske-otp')


# TODO #378.  Which --algo values each AEAD flag means anything for.  Every
# other algorithm has nowhere to put associated data and no tag, so a flag
# given there would be dropped without a word -- the ciphertext of
# `enc --algo hske --ad X` was byte-for-byte that of no --ad.
_AD_ALGOS = ('hske-duplex', 'hske-duplex3', 'hske-nla1', 'hske-nla3')
# TODO #430: the --algo values --aead authenticates (format tag 2).
_AEAD_ALGOS = ('hske-nla1', 'hske-nla3')


def _warn_no_integrity(cmd, algo, authenticated=False):
    """TODO #414: say on stderr that this mode cannot detect a modified
    ciphertext or a wrong key, from the generated _ENC_INTEGRITY table."""
    integrity, warning = _ENC_INTEGRITY.get(algo, ('tag', None))
    if integrity == 'none' or (integrity == 'aead-flag' and not authenticated):
        print(f"{cmd}: warning: {warning}", file=sys.stderr)


def _no_integrity_epilog():
    """The --help line naming the modes with no tag (TODO #414)."""
    names = [a + (' (unless --aead)' if i == 'aead-flag' else '')
             for a, (i, _w) in _ENC_INTEGRITY.items() if i != 'tag']
    return textwrap.fill('NO INTEGRITY (TODO #414): ' + ', '.join(names) + '.  Under '
                         'these a modified ciphertext or a wrong key decrypts to wrong '
                         'bytes with exit 0, and enc/dec print a warning to stderr.',
                         width=78, break_on_hyphens=False)


def _aead_flags_ok(cmd, algo, ad, aead=False):
    """Refuse --aead / --ad on an --algo that would ignore them (TODO #378).
    Presence is what counts: `--ad ''` is a flag given, not one omitted."""
    if aead and algo not in _AEAD_ALGOS:
        sys.exit(f"{cmd}: --aead is only for --algo hske-nla1 or hske-nla3, not '{algo}'")
    if ad is not None and algo not in _AD_ALGOS:
        sys.exit(f"{cmd}: --ad is only for --algo hske-duplex, hske-duplex3, "
                 f"hske-nla1 or hske-nla3, not '{algo}'")


def _one_block_ok(algo, in_len, nbytes):
    """Refuse input longer than the one block a single-block --algo encrypts
    (TODO #378).  The CLIs used to keep the first `nbytes` and drop the rest,
    exit 0, and let `dec` hand back a prefix of the message."""
    if in_len > nbytes:
        hint = ("use encfile --algo hske-nla1 for longer input"
                if algo.startswith('hske') else
                "for longer input, encrypt a session key with it and the "
                "message with encfile --algo hske-nla1")
        sys.exit(f"enc: --algo {algo} encrypts one {nbytes}-byte block; "
                 f"--in is {in_len} bytes ({hint})")


def _sym256_ok(nbits, ctx, what='key'):
    """sys.exit unless *nbits* is 256 (TODO #356)."""
    if nbits != 256:
        sys.exit(f"{ctx}: requires a 256-bit {what}; got {nbits}-bit")


# ---------------------------------------------------------------------------
# Sub-command: genpkey
# ---------------------------------------------------------------------------

def _resolve_key_params(algo, bits_s, level_s, port='py'):
    """TODO #379: resolve genpkey's --bits / --level against _PARAM_SETS (the
    generated table).  Returns the row's bits (-1 for a row with no width), or
    None when the algorithm has fixed parameters and neither flag was given, or
    the string 'own' when --bits goes to the algorithm's own rule (hpks-zkp-nl).
    Every refusal happens here, before any key is generated."""
    if algo in _PARAM_FIXED:
        if bits_s is not None or level_s is not None:
            sys.exit(f"genpkey: --algo {algo} has fixed parameters; "
                     f"--bits and --level do not apply")
        return None
    if bits_s is not None and level_s is not None:
        sys.exit("genpkey: give --bits or --level, not both")
    rows = [r for r in _PARAM_SETS if r[0] == algo]
    if not rows:
        return None
    if level_s is not None:
        if level_s not in _PARAM_LEVELS:
            sys.exit(f"genpkey: --level must be one of {', '.join(_PARAM_LEVELS)}, "
                     f"got '{level_s}'")
        match = [r for r in rows if r[2] == level_s]
        if not match:
            avail = ', '.join(l for l in _PARAM_LEVELS if any(r[2] == l for r in rows))
            note = _PARAM_LEVEL_NOTES.get(algo)
            sys.exit(f"genpkey: --level {level_s} is not available for --algo {algo} "
                     f"(available: {avail})" + (f"; {note}" if note else ""))
        row = match[0]
    elif bits_s is not None:
        if algo in _PARAM_OWN_BITS:
            return 'own'
        listed = [r for r in rows if r[1] > 0 and not r[7]]
        if not listed:
            sys.exit(f"genpkey: --bits does not apply to --algo {algo} "
                     f"(use --level {next(r[2] for r in rows if r[2])})")
        match = [r for r in rows if r[1] > 0 and str(r[1]) == bits_s]
        if not match:
            sys.exit(f"genpkey: --bits must be one of "
                     f"{', '.join(str(r[1]) for r in listed)} for --algo {algo}, got '{bits_s}'")
        row = match[0]
        if row[7]:
            sys.exit(f"genpkey: --bits {row[1]} for --algo {algo} is withdrawn: {row[7]}")
    else:
        row = next(r for r in rows if r[3])
    if port not in row[6].split():
        here = ', '.join(str(r[1]) for r in rows if port in r[6].split() and r[1] > 0)
        sys.exit(f"genpkey: --algo {algo} at {row[1]} bits is not yet supported by "
                 f"this CLI (supported here: {here})")
    dflt = next(r for r in rows if r[3])[1]
    if 0 < row[1] < dflt:
        print(f"WARNING: --algo {algo} at {row[1]} bits is a demonstration width "
              f"(estimated security: {row[5]})", file=sys.stderr)
    return row[1]


def cmd_genpkey(args):
    algo = args.algo
    # TODO #376: a GIVEN passphrase must be non-empty.  Before #376 this read
    # --passphrase '' as no passphrase and wrote the key in the clear, and
    # accepted --kdf-iterations alone and ignored it.  Both are refused before
    # any key is generated.
    args.passphrase = _secret_arg('genpkey', 'passphrase', args.passphrase,
                                  args.passphrase_file, confirm=True)
    if args.passphrase == '':
        sys.exit("genpkey: --passphrase must not be empty")
    if args.kdf_iterations is not None and args.passphrase is None:
        sys.exit("genpkey: --kdf-iterations requires --passphrase")
    # TODO #379: every width comes from the parameter-set table.
    bits = _resolve_key_params(algo, args.bits, args.level)

    if algo in _CLASSICAL_GF_ALGOS:
        poly    = GF_POLY[bits]
        a       = BitArray.random(bits)
        C       = BitArray(bits, gf_pow(GF_GEN, a.uint, poly, bits))
        pem_out = _encode_classical_privkey(a.uint, C.uint, bits, algo)

    elif algo == 'hkex-rnl':
        # Ring dimension is independent of the derived key width (TODO #223):
        # the ring must be 1024 for 128-bit security, the session key stays
        # KEYBITS.  --bits still overrides, for interop with older/other sizes.
        n       = bits
        m_base  = _rnl_m_poly(n)
        a_rand  = _rnl_rand_poly(n, RNLQ)
        m_blind = _rnl_poly_add(m_base, a_rand, RNLQ)   # randomised m_blind
        s, C    = _rnl_keygen(m_blind, n, RNLQ, RNLP, RNLB)
        n_a     = os.urandom(32)                          # Alice's contributory nonce
        pem_out = _encode_rnl_privkey(s, m_blind, n, n_a)

    elif algo in _STERN_ALGOS:
        _stern_demo_warning(bits)
        if _stern_long(bits):
            seed, e_int, syn = _suite_mod.stern_l_keygen(bits)
        else:
            seed, e_int, syn = stern_f_keygen(bits)
        pem_out = _encode_stern_privkey(e_int, seed, bits, algo)

    elif algo in _ZKP_NL_ALGOS:
        # TODO #374: "unset" is args.bits is None, not bits == KEYBITS -- an
        # explicit --bits 256 used to read as unset and wrote an n = 8 key.
        n = _ZKP_NL_DEFAULT_N
        if bits == 'own':
            # TODO #379: the flag is now a string, read as decimal digits here.
            if not (args.bits.isascii() and args.bits.isdigit()):
                sys.exit(f'genpkey hpks-zkp-nl: --bits must be a positive even '
                         f'integer <= {_ZKP_NL_MAX_N}, got {args.bits}')
            n = int(args.bits)
        # TODO #283: _ZKP_NL_MAX_N is a WIRE bound, and until v6.7.1 it was
        # enforced only on the way IN -- codec.decode_zkp_nl_privkey applies it,
        # genpkey did not -- so this was the one path in the Python CLI that
        # could write an artifact nothing, this CLI included, can read back:
        # `--bits 128` exited 0 and every later use of the file died with
        # "ZKP-NL private key: n out of range (128)".  Odd widths are refused
        # for the same reason zkp_nl_keygen's docstring gives (n must be a
        # positive multiple of 2).  Go and Java refuse the same input up front
        # and name the bound (TODO #261, #281); the message shape matches
        # theirs deliberately, so the three read alike in a diff.
        if n <= 0 or n % 2 != 0 or n > _ZKP_NL_MAX_N:
            sys.exit(f'genpkey hpks-zkp-nl: --bits must be a positive even '
                     f'integer <= {_ZKP_NL_MAX_N}, got {n}')
        A, B, y = zkp_nl_keygen(n)
        pem_out = encode_zkp_nl_privkey(A, B, y, n)

    elif algo == 'oprf':
        k   = oprf_keygen(bits)            # TODO #385: at the --bits width
        der = der_seq(der_int(k, bits // 8), der_int(bits))
        pem_out = pem_wrap(_PRIV_ALGOS['oprf'], der)

    elif algo == 'hpks-xmss':
        _ots_require_key_file('genpkey', args.out, '--out')   # TODO #420
        import secrets as _sec
        h_val = getattr(args, 'xmss_height', None)
        # `or 10` here until TODO #278, which made 0 FALSY and therefore silently
        # mean 10 -- the other three refuse it.  argparse already defaults to 10.
        if h_val is None:
            h_val = 10
        # _XMSS_MAX_H's own comment calls itself "genpkey's --xmss-height cap",
        # and until TODO #278 genpkey was the one path that did not apply it --
        # the decode paths (pkey, verify) did.  Unbounded, --xmss-height 32 asks
        # for 2^32 leaves and the process simply never returns; C and Go refuse
        # the same input up front, and Java did not either (it wrapped `1 << h`
        # on an int and wrote a ONE-leaf tree labelled h = 32, exit 0).
        master_seed = _sec.token_bytes(32)
        print(f"Generating XMSS tree (h={h_val}, {1<<h_val} leaves) — may take a moment…",
              file=sys.stderr)
        sk_seed, root, leaf_hashes = hpks_xmss_keygen(master_seed, h_val)
        pem_out = _encode_xmss_privkey(master_seed, h_val, 0, leaf_hashes)
        # Write state file alongside output if output is a named file
        _xmss_write_idx(args.out, 0)

    elif algo == 'hpks-wots':
        _ots_require_key_file('genpkey', args.out, '--out')   # TODO #420
        import secrets as _sec
        master_seed = _sec.token_bytes(32)
        pem_out = _encode_wots_privkey(master_seed, 0)
        _xmss_write_idx(args.out, 0)   # 0 = unused (one-time key)
        print("HPKS-WOTS: ONE-TIME key — it may sign exactly one message.",
              file=sys.stderr)

    elif algo == 'hcred':
        # TODO #369: an omitted --bits means n = 256 (_HCRED_CLI_N), as in C, Go
        # and Java -- it meant the suite's demo width, 32, which C and Java
        # refuse.  --bits N still chooses N; --bits 32 is the fast demo width.
        n = bits
        m_base  = _suite_mod._rnl_m_poly(n)
        a_rand  = _suite_mod._rnl_rand_poly(n, RNLQ)
        m_blind = [(m_base[i] + a_rand[i]) % RNLQ for i in range(n)]
        s, C, e_int = hcred_user_keygen(m_blind, n)
        seed_H = BitArray.random(n)
        syndr  = hcred_syndrome(seed_H, e_int, n)
        pem_out = encode_hcred_privkey(s, C, m_blind, seed_H.uint, syndr, n)

    elif algo == 'hpke-stern-kem':
        sup0, sup1, h0, h1, h_pub = qcmdpc_keygen()
        pem_out = _encode_kem_privkey(sup0, sup1, h0, h1)

    elif algo == 'hpke-rnl-kem':
        _pk, sk = rnl_kem_keygen()
        pem_out = _encode_rkem_privkey(sk)

    else:
        sys.exit(f"Unknown algorithm: {algo!r}")

    passphrase = args.passphrase
    if passphrase is not None:
        iterations = (args.kdf_iterations if args.kdf_iterations is not None
                      else _PBKDF2_HFSCX256_ITER_DEMO)
        if args.kdf_iterations is None:
            _warn_demo_iterations('genpkey')
        pem_out = _encrypt_pem(pem_out, passphrase, iterations)

    _write_file(args.out or '-', pem_out)


def _warn_demo_iterations(cmd):
    """TODO #464: a demo count must not be chosen in silence (genpkey, and
    pkey --encrypt since TODO #487)."""
    print(f"{cmd}: warning: --kdf-iterations not given; this Python CLI uses "
          f"{_PBKDF2_HFSCX256_ITER_DEMO} PBKDF2 iterations (demo speed), which "
          f"an offline guesser tests quickly.  For a key that matters give "
          f"--kdf-iterations {_PBKDF2_HFSCX256_ITER_COMPILED} or more (the C, Go "
          f"and Java default), or encrypt it with one of those CLIs.",
          file=sys.stderr)


# ---------------------------------------------------------------------------
# Sub-command: pkey
# ---------------------------------------------------------------------------

def _param_text_lines(algo, width):
    """TODO #386: `pkey --text`'s closing lines, from the key's
    key_parameter_sets row: `level` where the row has one, then `security`.
    Nothing for a key no row describes (WOTS, XMSS, an unlisted width)."""
    for a, b, level, _dflt, _status, sec, _ports, _wd in _PARAM_SETS:
        if a == algo and b == width:
            return ([f"level     : {level}"] if level else []) + [f"security  : {sec}"]
    return []


def cmd_pkey(args):
    in_path = getattr(args, 'in')
    encrypt = getattr(args, 'encrypt', False)
    passphrase = _secret_arg('pkey', 'passphrase', args.passphrase,
                             args.passphrase_file, stdin_taken=(in_path == '-'),
                             confirm=encrypt)
    if args.kdf_iterations is not None and not encrypt:
        sys.exit("pkey: --kdf-iterations requires --encrypt")
    if encrypt:
        _pkey_encrypt(args, in_path, passphrase)
        return

    if getattr(args, 'decrypt', False):
        # TODO #166: recover the original cleartext PEM (any algorithm) from a
        # passphrase-encrypted envelope. The result is byte-for-byte the original
        # PEM, so it can be fed to any other subcommand unmodified.
        # TODO #376: '' is a passphrase here, so a key C or Java encrypted
        # under '' before #376 stays readable.
        if passphrase is None:
            sys.exit("pkey --decrypt: --passphrase required")
        try:
            enc_text = _read_pem_text(in_path)
        except UnicodeDecodeError:
            sys.exit(f"pkey --decrypt: cannot parse PEM from: {in_path}")
        try:
            plain_pem = _decrypt_pem(enc_text, passphrase, in_path)
        except ValueError as e:
            sys.exit(f"pkey --decrypt: {e}")
        _write_file(args.out or '-', plain_pem)
        return
    # As in the other three CLIs (TODO #396 closed Python's gap).
    if passphrase is not None:
        sys.exit("pkey: --passphrase is only meaningful with --decrypt or --encrypt")

    # TODO #386: a public key is refused by label, in the same words in all
    # four CLIs (Python unpacked it as a private key and died in a traceback).
    _lbl, _ = _read_pem(in_path)
    if _lbl.endswith(' PUBLIC KEY'):
        sys.exit(f"pkey: '{_lbl}' is a public key (pkey reads a private key)")

    algo, ints = _decode_privkey(in_path)
    _pkey_pubout_or_text(args, in_path, algo, ints)


def _pkey_pubout_or_text(args, in_path, algo, ints, check_only=False):
    """pkey --pubout / --text.  With *check_only* (pkey --encrypt, TODO #487)
    the public key is derived exactly as --pubout derives it, so a key that
    --pubout would refuse is refused, and nothing is written."""
    if args.pubout:
        if algo in _CLASSICAL_GF_ALGOS:
            priv_int, pub_int, nbits = ints
            pem_out = _encode_classical_pubkey(pub_int, nbits, algo)
        elif algo == 'hkex-rnl':
            s_poly, m_poly, n, n_a = _decode_rnl_privkey(ints)
            C_poly  = _rnl_derive_C(m_poly, s_poly, n)
            pem_out = _encode_rnl_pubkey(C_poly, m_poly, n, n_a)
        elif algo in _STERN_ALGOS:
            e_int, seed_int, n = ints
            syn   = _stern_syn(seed_int, e_int, n)
            pem_out = _encode_stern_pubkey(syn, seed_int, n, algo)
        elif algo in _ZKP_NL_ALGOS:
            A, B, y, n = ints
            pem_out = encode_zkp_nl_pubkey(B, y, n)
        elif algo == 'hpks-xmss':
            master_seed, h, _, leaf_hashes, root = _decode_xmss_privkey(in_path)
            pem_out = _encode_xmss_pubkey(root, h)
        elif algo == 'hpks-wots':
            master_seed, leaf_idx = _decode_wots_privkey(in_path)
            _sk, pk = hpks_wots_keygen(master_seed, leaf_idx)
            pem_out = _encode_wots_pubkey(pk)
        elif algo == 'hcred':
            s, C, m, seed_H_int, syndr, n = ints
            pem_out = encode_hcred_pubkey(C, m, seed_H_int, syndr, n)
        elif algo == 'hpke-stern-kem':
            sup0, sup1, h0, h1 = _decode_kem_privkey(in_path)
            h0_inv = _qcp_inv(h0, _QCMDPC_R)
            h_pub  = _qcp_mul(h1, h0_inv, _QCMDPC_R)
            pem_out = _encode_kem_pubkey(h_pub)
        elif algo == 'hpke-rnl-kem':
            # The private key is the seed pair; the public key is re-derived.
            sk = _decode_rkem_privkey(ints)
            pk, _sk = rnl_kem_keygen(sk[:32], sk[32:])
            pem_out = _encode_rkem_pubkey(pk)
        elif algo == 'oprf':
            if check_only:
                return                   # decoded above; it has no public half
            sys.exit("pkey --pubout: oprf has no public key")   # TODO #374
        else:
            sys.exit(f"Unknown algorithm: {algo!r}")
        if not check_only:
            _write_file(args.out or '-', pem_out)

    elif args.text:
        # TODO #386 / #387: one layout per algorithm, identical in all four
        # CLIs, ending in the key's parameter-set row (level, security) where
        # key_parameter_sets has one for its (algo, width).
        tw = None                        # the width the row is looked up by
        if algo in _CLASSICAL_GF_ALGOS:
            priv_int, pub_int, nbits = ints
            tw = nbits
            print(f"algorithm : {algo}")
            print(f"bits      : {nbits}")
            print(f"private   : {priv_int:0{nbits//4}x}")
            print(f"public    : {pub_int:0{nbits//4}x}")
        elif algo == 'hkex-rnl':
            s_poly, m_poly, n, n_a = _decode_rnl_privkey(ints)
            C_poly = _rnl_derive_C(m_poly, s_poly, n)
            C_packed, _ = pack_poly(C_poly, 2)
            s_packed, _ = pack_poly(s_poly, 4)
            tw = n
            print(f"algorithm : {algo}")
            print(f"n         : {n}")
            # 4 and 2 bytes a coefficient, every leading zero kept (TODO #387:
            # the widths were n and n/2 digits, so the dump lost its zeros)
            print(f"s_packed  : {s_packed:0{8 * n}x}")
            print(f"C_packed  : {C_packed:0{4 * n}x}")
            if len(ints) >= 4:           # a key that carries Alice's nonce
                print(f"n_A       : {n_a.hex()}")
        elif algo in _STERN_ALGOS:
            e_int, seed_int, n = ints
            tw = n
            print(f"algorithm : {algo}")
            print(f"n         : {n}")
            print(f"e_int     : {e_int:0{n//4}x}")
            print(f"seed      : {seed_int:0{n//4}x}")
        elif algo == 'hcred':
            s, C, m, seed_H_int, syndr, n = ints
            tw = n
            print(f"algorithm : hcred")
            print(f"n         : {n}")
            print(f"seed_H    : {seed_H_int:0{n//4}x}")
            print(f"syndr     : {syndr:0{n//8}x}")
            print(f"W (weight): {bin(hcred_phi(s)).count('1')}")
        # TODO #374: the five branches below were missing, so --text printed
        # nothing and exited 0 for these keys; an unhandled label now fails.
        elif algo in _ZKP_NL_ALGOS:
            A, B, y, n = ints
            tw = n
            w = 2 * ((n + 7) // 8)
            print(f"algorithm : {algo}")
            print(f"n         : {n}")
            print(f"A (priv)  : {A:0{w}x}")
            print(f"B (pub)   : {B:0{w}x}")
            print(f"y (pub)   : {y:0{w}x}")
        elif algo == 'hpke-stern-kem':
            _decode_kem_privkey(in_path)          # validates the key
            tw = -1                               # the row --bits cannot name
            print(f"algorithm : {algo}")
            print(f"r         : {_QCMDPC_R}")
            print(f"d         : {_QCMDPC_D}")
        elif algo == 'hpke-rnl-kem':
            _decode_rkem_privkey(ints)            # validates the key
            tw = -1                               # the row --bits cannot name
            print(f"algorithm : {algo}")
            print(f"n         : {RNLN}")
            print(f"p         : {RNL_KEM_P}")
            print(f"T         : {RNL_KEM_T}")
        elif algo == 'hpks-wots':
            _master_seed, leaf_idx = _decode_wots_privkey(in_path)
            print(f"algorithm : {algo}")
            print(f"leaf_idx  : {leaf_idx}")
        elif algo == 'hpks-xmss':
            _ms, h, _idx, _leaves, root = _decode_xmss_privkey(in_path)
            print(f"algorithm : {algo}")
            print(f"h         : {h} ({1 << h} leaves)")
            print(f"root      : {root.hex() if isinstance(root, bytes) else format(root, '064x')}")
        elif algo == 'oprf':
            _k, nbits = _load_oprf_key(in_path)
            tw = nbits
            print(f"algorithm : {algo}")
            print(f"bits      : {nbits}")
        else:
            sys.exit(f"pkey --text: no text form for {algo!r}")
        for line in _param_text_lines(algo, tw):
            print(line)
    else:
        sys.exit("Specify --pubout or --text")


# ---------------------------------------------------------------------------
# Sub-command: kex
# ---------------------------------------------------------------------------

def _pkey_encrypt(args, in_path, passphrase):
    """TODO #487: seal an existing cleartext private key in the envelope
    genpkey --passphrase writes, byte for byte the same input, so
    pkey --decrypt returns the file unchanged.  The refusals read the same in
    all four CLIs."""
    if args.decrypt or args.pubout or args.text:
        sys.exit("pkey --encrypt: give it alone, without --decrypt, --pubout or --text")
    if in_path == '-':
        sys.exit("pkey --encrypt: --in must name a file")
    if passphrase is None:
        sys.exit("pkey --encrypt: --passphrase required")
    if passphrase == '':
        sys.exit("pkey --encrypt: --passphrase must not be empty")
    lbl, _ = _read_pem(in_path)
    if lbl.endswith(' PUBLIC KEY'):
        sys.exit(f"pkey: '{lbl}' is a public key (pkey reads a private key)")
    if lbl == _LABEL_ENC_PRIV:
        sys.exit(f"pkey --encrypt: {in_path} is already a passphrase-encrypted private key")
    out = args.out or '-'
    if out != '-':
        try:
            same = os.path.samefile(in_path, out)
        except OSError:
            same = False                 # --out does not exist yet
        if same:
            sys.exit("pkey --encrypt: --out names the same file as --in")
    # The key must decode, and yield its public key, as pkey --pubout would.
    algo, ints = _decode_privkey(in_path)
    args.pubout = True
    _pkey_pubout_or_text(args, in_path, algo, ints, check_only=True)
    iterations = (args.kdf_iterations if args.kdf_iterations is not None
                  else _PBKDF2_HFSCX256_ITER_DEMO)
    if args.kdf_iterations is None:
        _warn_demo_iterations('pkey --encrypt')
    _write_file(out, _encrypt_pem(_read_pem_text(in_path), passphrase, iterations))


def cmd_kex(args):
    algo     = args.algo
    our_path = args.our
    their_path = args.their
    kdf_mode = getattr(args, 'kdf', 'none')
    if kdf_mode == 'sp800227' and algo != 'hkex-rnl':
        sys.exit("kex: --kdf sp800227 is only defined for --algo hkex-rnl (TODO #165)")

    def _apply_kdf(k_int, nbits):
        if kdf_mode != 'hfscx-256':
            return k_int
        raw = _fit(k_int, nbits // 8, 'k', 'pem')
        return int.from_bytes(hfscx_256(raw), 'big')

    if algo == 'hkex-gf':
        _rnl_require_our('hkex-gf', our_path, 'our HKEX-GF private key')
        our_algo,   our_ints   = _decode_privkey(our_path)
        their_algo, their_ints = _decode_pubkey(their_path)
        priv_int, _, nbits = our_ints
        pub_int = their_ints[0]
        # TODO #383: a peer key at another width is refused, not reduced into ours
        if their_ints[-1] != nbits:
            sys.exit(f"kex: their public key n is {their_ints[-1]}, our private key n is {nbits}")
        if not gf_pub_is_valid(pub_int):
            sys.exit("kex: their public key is the GF(2^n)* identity/zero element (rejected: degenerate key)")
        poly    = GF_POLY.get(nbits, GF_POLY[256])
        sk_int  = _apply_kdf(gf_pow(pub_int, priv_int, poly, nbits), nbits)
        # TODO #389: with --kdf hfscx-256 the session key IS the whole 256-bit
        # digest of the n-bit shared value, at every n, and is labelled n = 256
        # (as HKEX-RNL's session key already is, TODO #228); without --kdf it is
        # the raw n-bit g^ab, labelled n.
        sk_bits = 256 if kdf_mode == 'hfscx-256' else nbits
        _write_file(args.out, _encode_session_key(sk_int, sk_bits))

    elif algo == 'hkex-rnl':
        # Detect protocol step from the type of --their file
        their_label, their_ints = _read_pem_ints(their_path)

        if their_label == _PUB_ALGOS['hkex-rnl']:
            # ── STEP 1: Bob responds to Alice's public key ──────────────────
            # Bob reads C_A and m_A from Alice's pubkey and SAMPLES s_B here
            # (TODO #456: a reused responder key is recovered from the hint).
            # C_B = round_p(m_A * s_B) comes out of the same keygen.
            # Generates n_B, applies contributory KDF, writes RESPONSE PEM.
            _rnl_no_responder_key('hkex-rnl', our_path)
            C_A, m_A, n, n_a = _decode_rnl_pubkey(their_ints)
            if not _rnl_validate_m_blind(m_A):
                sys.exit("kex hkex-rnl: peer m_blind failed entropy check — possible substitution attack")
            s_B, C_B  = _rnl_responder_keypair(m_A, n)
            if not _rnl_validate_pub(C_A):
                sys.exit("kex hkex-rnl: peer C failed entropy check (rejected: degenerate key)")
            K_B, hint = _rnl_agree(s_B, C_A, RNLQ, RNLP, RNLPP, n, _rnl_key_bits(n))
            n_b       = os.urandom(32)
            K_B_int   = _rnl_contributory_kdf(K_B.uint, _rnl_key_bits(n), n_a, n_b)
            if kdf_mode == 'sp800227':
                K_B_int = _hkex_rnl_sp800227_kdf(K_B_int, _rnl_session_bits(n), C_A, m_A, C_B, hint[:n // 2])
            else:
                K_B_int = _apply_kdf(K_B_int, _rnl_session_bits(n))
            _write_file(args.out, _encode_rnl_response(K_B_int, C_B, hint, n, n_b))

        elif their_label == _LABEL_RNL_RESP:
            # ── STEP 2: Alice completes the handshake ───────────────────────
            # Alice has: s_A (private), reads C_B, hint, n_B from Bob's response.
            # Applies contributory KDF with her n_A and Bob's n_B.
            _rnl_require_our('hkex-rnl', our_path,
                             "the initiator's own HKEX-RNL private key")
            our_algo, our_ints = _decode_privkey(our_path)
            s_A, m_A, n, n_a = _decode_rnl_privkey(our_ints)
            _, C_B, hint, n_resp, n_b = _decode_rnl_response(their_path)
            if n != n_resp:
                sys.exit(f"Ring size mismatch: ours n={n}, response n={n_resp}")
            if not _rnl_validate_pub(C_B):
                sys.exit("kex hkex-rnl: peer C failed entropy check (rejected: degenerate key)")
            K_A     = _rnl_agree(s_A, C_B, RNLQ, RNLP, RNLPP, n, _rnl_key_bits(n), hint)
            K_A_int = _rnl_contributory_kdf(K_A.uint, _rnl_key_bits(n), n_a, n_b)
            if kdf_mode == 'sp800227':
                C_A     = _rnl_derive_C(m_A, s_A, n)
                K_A_int = _hkex_rnl_sp800227_kdf(K_A_int, _rnl_session_bits(n), C_A, m_A, C_B, hint[:n // 2])
            else:
                K_A_int = _apply_kdf(K_A_int, _rnl_session_bits(n))
            _write_file(args.out, _encode_session_key(K_A_int, _rnl_session_bits(n)))

        else:
            sys.exit(
                f"kex hkex-rnl: --their must be an HKEX-RNL PUBLIC KEY or RESPONSE PEM "
                f"(got label {their_label!r})"
            )

    elif algo == 'hybrid-rnl-stern':
        # TODO #162: hybrid classical-PQC-diversity combiner — HKEX-RNL (lattice-based)
        # + HPKE-Stern-KEM/QC-MDPC (code-based) as two independent PQC assumptions,
        # combined per SP 800-227 §4.6's IND-CCA-preserving shape (TODO #165's finding).
        their_label, their_ints = _read_pem_ints(their_path)

        if their_label == _PUB_ALGOS['hkex-rnl']:
            # ── STEP 1: Bob responds — encapsulator for both components ──────
            if not args.their_kem:
                sys.exit("kex hybrid-rnl-stern: --their-kem required "
                         "(Alice's HPKE-Stern-KEM public key)")
            _rnl_no_responder_key('hybrid-rnl-stern', our_path)
            C_A, m_A, n, n_a = _decode_rnl_pubkey(their_ints)
            if not _rnl_validate_m_blind(m_A):
                sys.exit("kex hybrid-rnl-stern: peer m_blind failed entropy "
                         "check — possible substitution attack")
            h_pub, r_qc = _decode_kem_pubkey(args.their_kem)

            # TODO #456: the RNL half's responder key is sampled per handshake.
            s_B, C_B    = _rnl_responder_keypair(m_A, n)
            if not _rnl_validate_pub(C_A):
                sys.exit("kex hybrid-rnl-stern: peer C failed entropy check (rejected: degenerate key)")
            K1, hint    = _rnl_agree(s_B, C_A, RNLQ, RNLP, RNLPP, n, _rnl_key_bits(n))
            n_b         = os.urandom(32)
            K1_int      = _rnl_contributory_kdf(K1.uint, _rnl_key_bits(n), n_a, n_b)
            K1_int      = _apply_kdf(K1_int, _rnl_session_bits(n))

            syn, c1, K2_int = qcmdpc_encap(h_pub)

            hint_used = hint[:n // 2]
            K_int = _hybrid_rnl_stern_combine(K1_int, K2_int, C_A, m_A, C_B,
                                              hint_used, h_pub, syn, c1, n, r_qc)
            _write_file(args.out, _encode_hybrid_response(
                K_int, C_B, hint_used, n, n_b, syn, c1, r_qc))

        elif their_label == _LABEL_HYBRID_RESP:
            # ── STEP 2: Alice completes — decapsulator for the KEM component ─
            if not args.our_kem:
                sys.exit("kex hybrid-rnl-stern: --our-kem required "
                         "(Alice's own HPKE-Stern-KEM private key)")
            _rnl_require_our('hybrid-rnl-stern', our_path,
                             "the initiator's own HKEX-RNL private key")
            our_algo, our_ints = _decode_privkey(our_path)
            s_A, m_A, n, n_a = _decode_rnl_privkey(our_ints)
            (_, C_B, hint_used, n_resp, n_b,
             syn, c1, r_qc) = _decode_hybrid_response(their_path)
            if n != n_resp:
                sys.exit(f"Ring size mismatch: ours n={n}, response n={n_resp}")
            sup0, sup1, h0, h1 = _decode_kem_privkey(args.our_kem)
            h0_inv = _qcp_inv(h0, r_qc)
            h_pub  = _qcp_mul(h1, h0_inv, r_qc)
            C_A    = _rnl_derive_C(m_A, s_A, n)

            if not _rnl_validate_pub(C_B):
                sys.exit("kex hybrid-rnl-stern: peer C failed entropy check (rejected: degenerate key)")
            K1     = _rnl_agree(s_A, C_B, RNLQ, RNLP, RNLPP, n, _rnl_key_bits(n), hint_used)
            K1_int = _rnl_contributory_kdf(K1.uint, _rnl_key_bits(n), n_a, n_b)
            K1_int = _apply_kdf(K1_int, _rnl_session_bits(n))

            # Implicit rejection (TODO #235): decapsulation always yields a
            # key.  A DFR event or a corrupt ciphertext now shows up as a
            # session key Bob disagrees with, never as an error here.
            K2_int = qcmdpc_decap_bgf(syn, c1, sup0, sup1, h0)

            K_int = _hybrid_rnl_stern_combine(K1_int, K2_int, C_A, m_A, C_B,
                                              hint_used, h_pub, syn, c1, n, r_qc)
            _write_file(args.out, _encode_session_key(K_int, _rnl_session_bits(n)))

        else:
            sys.exit(
                f"kex hybrid-rnl-stern: --their must be an HKEX-RNL PUBLIC KEY or "
                f"HYBRID-RNL-STERN RESPONSE PEM (got label {their_label!r})"
            )

    else:
        sys.exit(f"kex: unsupported algorithm {algo!r}")


# ---------------------------------------------------------------------------
# Sub-command: enc
# ---------------------------------------------------------------------------

def cmd_enc(args):
    algo     = args.algo
    in_bytes = _read_file(getattr(args, 'in'))
    out_path = args.out
    _aead_flags_ok('enc', algo, args.ad, args.aead)
    _warn_no_integrity('enc', algo, args.aead)

    # ── HSKE-NL-V2-Duplex AEAD (arbitrary-length, single-pass) ──────────────
    if algo in ('hske-duplex', 'hske-duplex3'):
        key_path = args.key
        if not key_path:
            sys.exit(f"--key required for {algo}")
        key_int, nbits = _load_key(key_path)
        if nbits != 256:
            sys.exit(f"enc: {algo} requires a 256-bit key")
        K = BitArray(nbits, key_int)
        ad = (args.ad or '').encode()
        if algo == 'hske-duplex3':
            nonce, ct, tag = hske_nl_v3_duplex_encrypt(K, in_bytes, ad)
        else:
            nonce, ct, tag = hske_nl_v2_duplex_encrypt(K, in_bytes, ad)
        _write_file(out_path, _encode_duplex_ct(
            nonce.uint, ct, int.from_bytes(tag, 'big'), nbits,
            v3=(algo == 'hske-duplex3')))
        return

    # ── HSKE-OTP (TODO #444) ────────────────────────────────────────────────
    if algo == 'hske-otp':
        if not args.key:
            sys.exit("--key required for hske-otp")
        key_int, nbits = _load_key(args.key)
        _sym256_ok(nbits, "enc hske-otp")
        nbytes = nbits // 8
        _one_block_ok(algo, len(in_bytes), nbytes)
        P = BitArray(nbits, int.from_bytes(in_bytes.ljust(nbytes, b'\x00'), 'big'))
        E = hske_otp_encrypt(P, BitArray(nbits, key_int))
        _write_file(out_path, _encode_otp_ct(E.uint, nbits))
        return

    # ── Symmetric algos ─────────────────────────────────────────────────────
    if algo in ('hske', 'hske-nla1', 'hske-nla2', 'hske-nla3'):
        key_path = args.key
        if not key_path:
            sys.exit(f"--key required for {algo}")
        key_int, nbits = _load_key(key_path)
        if algo in _SYM_256_ALGOS:
            _sym256_ok(nbits, f"enc {algo}")
        nbytes  = nbits // 8
        _one_block_ok(algo, len(in_bytes), nbytes)
        in_padded = in_bytes[:nbytes].ljust(nbytes, b'\x00')
        P = BitArray(nbits, int.from_bytes(in_padded, 'big'))
        K = BitArray(nbits, key_int)

        if algo == 'hske':
            E = fscx_revolve(P, K, nbits // 4)
            _write_file(out_path, _encode_sym_ct('hske', E.uint, nbits))

        elif algo == 'hske-nla1':
            N_nonce = BitArray.random(nbits)
            if getattr(args, 'aead', False):
                # HSKE-NL-AEAD (TODO #95): format tag 2 with auth tag
                if nbits != 256:
                    sys.exit("enc: --aead requires a 256-bit key")
                ad = (args.ad or '').encode()
                _, ct, tag = hske_nl_aead_encrypt(K, in_padded, ad, nonce=N_nonce)
                _write_file(out_path, _encode_sym_ct(
                    'hske-nla1', int.from_bytes(ct, 'big'), nbits,
                    nonce_int=N_nonce.uint, tag_int=int.from_bytes(tag, 'big')))
                return
            if args.ad is not None:
                sys.exit("enc: --ad requires --aead")
            _nla1_width_ok(nbits, 'enc')
            E = hske_nla1_encrypt(P, K, N_nonce)
            _write_file(out_path, _encode_sym_ct('hske-nla1', E.uint, nbits, nonce_int=N_nonce.uint))

        elif algo == 'hske-nla2':
            if not nl_v2_key_is_valid(K):
                sys.exit("enc hske-nla2: %s" % _WEAK_V2_KEY_MSG)
            E = nl_fscx_revolve_v2(P, K, 3 * nbits // 4)
            _write_file(out_path, _encode_sym_ct('hske-nla2', E.uint, nbits))

        else:  # hske-nla3 — no key check: v3 has no weak class (TODO #255)
            _v3_width_ok(nbits, 'enc hske-nla3')
            if getattr(args, 'aead', False):
                # HSKE-NL-A3-AEAD (TODO #430): format tag 2 with auth tag.
                # _sym256_ok above already holds the key to 256 bits.
                ad = (args.ad or '').encode()
                N_nonce, ct, tag = hske_nla3_aead_encrypt(K, in_padded, ad)
                _write_file(out_path, _encode_sym_ct(
                    'hske-nla3', int.from_bytes(ct, 'big'), nbits,
                    nonce_int=N_nonce.uint, tag_int=int.from_bytes(tag, 'big')))
                return
            if args.ad is not None:
                sys.exit("enc: --ad requires --aead")
            E = nl_fscx_revolve_v3(P, K, _r3(nbits))
            _write_file(out_path, _encode_sym_ct('hske-nla3', E.uint, nbits))
        return

    # ── Asymmetric algos ────────────────────────────────────────────────────
    pubkey_path = args.pubkey
    if not pubkey_path:
        sys.exit(f"--pubkey required for {algo}")
    their_algo, their_ints = _decode_pubkey(pubkey_path)
    if algo in ('hpke', 'hpke-nl', 'hpke-nl3') and not gf_pub_is_valid(their_ints[0]):
        sys.exit("enc: public key is the GF(2^n)* identity/zero element (rejected: degenerate key)")

    if algo == 'hpke':
        pub_int, nbits = their_ints
        poly    = GF_POLY.get(nbits, GF_POLY[256])
        nbytes  = nbits // 8
        _one_block_ok(algo, len(in_bytes), nbytes)
        P       = BitArray(nbits, int.from_bytes(in_bytes[:nbytes].ljust(nbytes, b'\x00'), 'big'))
        r       = BitArray.random(nbits)
        R       = BitArray(nbits, gf_pow(GF_GEN, r.uint, poly, nbits))
        enc_key = BitArray(nbits, gf_pow(pub_int, r.uint, poly, nbits))
        E       = fscx_revolve(P, enc_key, nbits // 4)
        _write_file(out_path, _encode_asym_ct(R.uint, E.uint, nbits))

    elif algo == 'hpke-nl':
        pub_int, nbits = their_ints
        poly    = GF_POLY.get(nbits, GF_POLY[256])
        nbytes  = nbits // 8
        _one_block_ok(algo, len(in_bytes), nbytes)
        P       = BitArray(nbits, int.from_bytes(in_bytes[:nbytes].ljust(nbytes, b'\x00'), 'big'))
        # r is ours to choose, so resample past the ~2^-96 short-arc weak-key
        # class (TODO #168, #354) rather than failing an honest encryption.
        for _ in range(64):
            r       = BitArray.random(nbits)
            R       = BitArray(nbits, gf_pow(GF_GEN, r.uint, poly, nbits))
            enc_key = BitArray(nbits, gf_pow(pub_int, r.uint, poly, nbits))
            if nl_v2_key_is_valid(enc_key):
                break
        else:
            sys.exit("enc hpke-nl: could not sample a non-degenerate ephemeral key")
        E       = nl_fscx_revolve_v2(P, enc_key, nbits // 4)
        _write_file(out_path, _encode_asym_ct(R.uint, E.uint, nbits))

    elif algo == 'hpke-nl3':
        pub_int, nbits = their_ints
        _v3_width_ok(nbits, 'enc hpke-nl3')
        poly    = GF_POLY.get(nbits, GF_POLY[256])
        nbytes  = nbits // 8
        _one_block_ok(algo, len(in_bytes), nbytes)
        P       = BitArray(nbits, int.from_bytes(in_bytes[:nbytes].ljust(nbytes, b'\x00'), 'big'))
        # No resampling loop, unlike hpke-nl: v3 has no affine-degenerate key
        # class to sample past (SecurityProofs-8.md §11.34.4).
        r       = BitArray.random(nbits)
        R       = BitArray(nbits, gf_pow(GF_GEN, r.uint, poly, nbits))
        enc_key = BitArray(nbits, gf_pow(pub_int, r.uint, poly, nbits))
        E       = nl_fscx_revolve_v3(P, enc_key, _r3(nbits))
        _write_file(out_path, _encode_asym_ct(R.uint, E.uint, nbits))

    elif algo == 'hpke-stern-kem':
        h_pub, r = _decode_kem_pubkey(pubkey_path)
        nbytes = KEYBITS // 8
        _one_block_ok(algo, len(in_bytes), nbytes)
        P = BitArray(KEYBITS, int.from_bytes(in_bytes[:nbytes].ljust(nbytes, b'\x00'), 'big'))
        syn, c1, K_int = qcmdpc_encap(h_pub)
        K = BitArray(KEYBITS, K_int)
        E = fscx_revolve(P, K, I_VALUE)
        _write_file(out_path, _encode_kem_ct(syn, c1, E.uint))

    elif algo == 'hpke-rnl-kem':
        pk = _decode_rkem_pubkey(their_ints)
        nbytes = KEYBITS // 8
        _one_block_ok(algo, len(in_bytes), nbytes)
        P = BitArray(KEYBITS, int.from_bytes(in_bytes[:nbytes].ljust(nbytes, b'\x00'), 'big'))
        ct, K_bytes = rnl_kem_encap(pk)
        E = fscx_revolve(P, BitArray(KEYBITS, int.from_bytes(K_bytes, 'big')), I_VALUE)
        _write_file(out_path, _encode_rkem_ct(ct, E.uint))

    else:
        sys.exit(f"enc: unsupported algorithm {algo!r}")


# ---------------------------------------------------------------------------
# Sub-command: dec
# ---------------------------------------------------------------------------

def cmd_dec(args):
    algo     = args.algo
    out_path = args.out
    _aead_flags_ok('dec', algo, args.ad)
    # hske-nla1's integrity is the ciphertext's (format tag 2): warned below.
    _warn_no_integrity('dec', algo, authenticated=(algo in _AEAD_ALGOS))

    # ── HSKE-NL-V2/V3-Duplex AEAD (arbitrary-length, single-pass) ──────────
    if algo in ('hske-duplex', 'hske-duplex3'):
        key_path = args.key
        if not key_path:
            sys.exit(f"--key required for {algo}")
        key_int, nbits = _load_key(key_path)
        if nbits != 256:
            sys.exit(f"dec: {algo} requires a 256-bit key")
        K = BitArray(nbits, key_int)
        v3 = (algo == 'hske-duplex3')
        nonce_int, ct_bytes, tag_int, _nb = _decode_duplex_ct(
            getattr(args, 'in'), v3=v3)
        ad = (getattr(args, 'ad', None) or '').encode()
        dec_fn = hske_nl_v3_duplex_decrypt if v3 else hske_nl_v2_duplex_decrypt
        pt = dec_fn(K, BitArray(nbits, nonce_int), ct_bytes,
                    _fit(tag_int, 32, 'tag', 'pem'), ad)
        if pt is None:
            sys.exit("dec: authentication tag mismatch — "
                     "ciphertext corrupt, wrong key, or wrong --ad")
        _write_file(out_path, pt)
        return

    # ── HSKE-OTP (TODO #444) ────────────────────────────────────────────────
    if algo == 'hske-otp':
        if not args.key:
            sys.exit("--key required for hske-otp")
        key_int, nbits = _load_key(args.key)
        _sym256_ok(nbits, "dec hske-otp")
        E_int, ct_nbits = _decode_otp_ct(getattr(args, 'in'))
        _sym256_ok(ct_nbits, "dec hske-otp", what='ciphertext')
        D = hske_otp_decrypt(BitArray(nbits, E_int), BitArray(nbits, key_int))
        _write_file(out_path, D.uint.to_bytes(nbits // 8, 'big'))
        return

    # ── Symmetric algos ─────────────────────────────────────────────────────
    if algo in ('hske', 'hske-nla1', 'hske-nla2', 'hske-nla3'):
        key_path = args.key
        if not key_path:
            sys.exit(f"--key required for {algo}")
        key_int, nbits = _load_key(key_path)
        if algo in _SYM_256_ALGOS:
            _sym256_ok(nbits, f"dec {algo}")
        K = BitArray(nbits, key_int)

        E_int, ct_nbits, nonce_int, tag_int = _decode_sym_ct(getattr(args, 'in'), algo)
        if algo in _SYM_256_ALGOS:
            _sym256_ok(ct_nbits, f"dec {algo}", what='ciphertext')
        E = BitArray(nbits, E_int)

        if algo == 'hske-nla1' and tag_int is not None:
            # HSKE-NL-AEAD (TODO #95): verify-then-decrypt
            ad = (getattr(args, 'ad', None) or '').encode()
            pt = hske_nl_aead_decrypt(K, BitArray(nbits, nonce_int),
                                      _fit(E_int, nbits // 8, 'E', 'pem'),
                                      _fit(tag_int, 32, 'tag', 'pem'), ad)
            if pt is None:
                sys.exit("dec: authentication tag mismatch — "
                         "ciphertext corrupt, wrong key, or wrong --ad")
            _write_file(out_path, pt)
            return

        if algo == 'hske-nla3' and tag_int is not None:
            # HSKE-NL-A3-AEAD (TODO #430): verify-then-decrypt
            ad = (getattr(args, 'ad', None) or '').encode()
            pt = hske_nla3_aead_decrypt(K, BitArray(nbits, nonce_int),
                                        _fit(E_int, nbits // 8, 'E', 'pem'),
                                        _fit(tag_int, 32, 'tag', 'pem'), ad)
            if pt is None:
                sys.exit("dec: authentication tag mismatch — "
                         "ciphertext corrupt, wrong key, or wrong --ad")
            _write_file(out_path, pt)
            return

        if algo in _AEAD_ALGOS and args.ad is not None:
            # TODO #378: format tags 0 and 1 have no tag to bind associated data to.
            sys.exit(f"dec: --ad given, but this {algo} ciphertext is not "
                     "an AEAD one (it has no tag to bind it to)")
        if algo in _AEAD_ALGOS:
            _warn_no_integrity('dec', algo)
        if algo == 'hske':
            D = fscx_revolve(E, K, 3 * nbits // 4)
        elif algo == 'hske-nla1':
            if nonce_int is None:
                sys.exit("hske-nla1 ciphertext missing nonce")
            _nla1_width_ok(nbits, 'dec')
            _nla1_width_ok(ct_nbits, 'dec', what='ciphertext')
            _nla1_same_width(nbits, ct_nbits, 'dec')
            N_nonce = BitArray(nbits, nonce_int)
            D = hske_nla1_decrypt(E, K, N_nonce)
        elif algo == 'hske-nla2':
            if not nl_v2_key_is_valid(K):
                sys.exit("dec hske-nla2: %s" % _WEAK_V2_KEY_MSG)
            D = nl_fscx_revolve_v2_inv(E, K, 3 * nbits // 4)
        else:  # hske-nla3 — no key check: v3 has no weak class (TODO #255)
            _v3_width_ok(nbits, 'dec hske-nla3')
            D = nl_fscx_revolve_v3_inv(E, K, _r3(nbits))

        _write_file(out_path, D.uint.to_bytes(nbits // 8, 'big'))
        return

    # ── Asymmetric algos ────────────────────────────────────────────────────
    key_path = args.key
    if not key_path:
        sys.exit(f"--key required for {algo}")
    our_algo, our_ints = _decode_privkey(key_path)

    if algo == 'hpke':
        priv_int, _, nbits = our_ints
        poly    = GF_POLY.get(nbits, GF_POLY[256])
        R_int, E_int, _nb = _decode_asym_ct(getattr(args, 'in'))
        if _nb != nbits:   # TODO #383: a ciphertext at another width is refused
            sys.exit(f"dec: ciphertext n is {_nb}, private key n is {nbits}")
        if not gf_pub_is_valid(R_int):
            sys.exit("dec: ciphertext R is the GF(2^n)* identity/zero element (rejected: degenerate key)")
        E       = BitArray(nbits, E_int)
        dec_key = BitArray(nbits, gf_pow(R_int, priv_int, poly, nbits))
        D       = fscx_revolve(E, dec_key, 3 * nbits // 4)
        _write_file(out_path, D.uint.to_bytes(nbits // 8, 'big'))

    elif algo == 'hpke-nl':
        priv_int, _, nbits = our_ints
        poly    = GF_POLY.get(nbits, GF_POLY[256])
        R_int, E_int, _nb = _decode_asym_ct(getattr(args, 'in'))
        if _nb != nbits:   # TODO #383: a ciphertext at another width is refused
            sys.exit(f"dec: ciphertext n is {_nb}, private key n is {nbits}")
        if not gf_pub_is_valid(R_int):
            sys.exit("dec: ciphertext R is the GF(2^n)* identity/zero element (rejected: degenerate key)")
        E       = BitArray(nbits, E_int)
        dec_key = BitArray(nbits, gf_pow(R_int, priv_int, poly, nbits))
        if not nl_v2_key_is_valid(dec_key):
            sys.exit("dec hpke-nl: %s" % _WEAK_V2_KEY_MSG)
        D       = nl_fscx_revolve_v2_inv(E, dec_key, nbits // 4)
        _write_file(out_path, D.uint.to_bytes(nbits // 8, 'big'))

    elif algo == 'hpke-nl3':
        priv_int, _, nbits = our_ints
        _v3_width_ok(nbits, 'dec hpke-nl3')
        poly    = GF_POLY.get(nbits, GF_POLY[256])
        R_int, E_int, _nb = _decode_asym_ct(getattr(args, 'in'))
        if _nb != nbits:   # TODO #383: a ciphertext at another width is refused
            sys.exit(f"dec: ciphertext n is {_nb}, private key n is {nbits}")
        if not gf_pub_is_valid(R_int):
            sys.exit("dec: ciphertext R is the GF(2^n)* identity/zero element (rejected: degenerate key)")
        E       = BitArray(nbits, E_int)
        dec_key = BitArray(nbits, gf_pow(R_int, priv_int, poly, nbits))
        D       = nl_fscx_revolve_v3_inv(E, dec_key, _r3(nbits))
        _write_file(out_path, D.uint.to_bytes(nbits // 8, 'big'))

    elif algo == 'hpke-stern-kem':
        key_path = args.key
        sup0, sup1, h0, h1 = _decode_kem_privkey(key_path)
        syn, E_int, c1, r = _decode_kem_ct(getattr(args, 'in'))
        # Implicit rejection (TODO #235): no failure path — a DFR event or a
        # corrupt ciphertext decrypts to garbage rather than reporting.
        K_int = qcmdpc_decap_bgf(syn, c1, sup0, sup1, h0)
        K = BitArray(KEYBITS, K_int)
        E = BitArray(KEYBITS, E_int)
        D = fscx_revolve(E, K, R_VALUE)
        _write_file(out_path, D.uint.to_bytes(KEYBITS // 8, 'big'))

    elif algo == 'hpke-rnl-kem':
        _our_algo, our_ints = _decode_privkey(args.key)
        sk = _decode_rkem_privkey(our_ints)
        ct, E_int = _decode_rkem_ct(getattr(args, 'in'))
        # Implicit rejection: a tampered ciphertext decrypts to garbage, never
        # to an error (SPEC.md §9.5).
        K = BitArray(KEYBITS, int.from_bytes(rnl_kem_decap(sk, ct), 'big'))
        D = fscx_revolve(BitArray(KEYBITS, E_int), K, R_VALUE)
        _write_file(out_path, D.uint.to_bytes(KEYBITS // 8, 'big'))

    else:
        sys.exit(f"dec: unsupported algorithm {algo!r}")


# ---------------------------------------------------------------------------
# Sub-command: sign
# ---------------------------------------------------------------------------

def cmd_sign(args):
    algo     = args.algo
    key_path = args.key
    in_bytes = _read_file(getattr(args, 'in'))
    if args.digest == 'hfscx-256':
        in_bytes = hfscx_256(in_bytes)   # pre-hash: sign the 32-byte digest

    if algo in ('hpks-wots', 'hpks-xmss'):
        _ots_require_key_file('sign', key_path, '--key')   # TODO #420
    our_algo, our_ints = _decode_privkey(key_path)

    if algo in ('hpks', 'hpks-nl'):
        priv_int, pub_int, nbits = our_ints
        poly = GF_POLY.get(nbits, GF_POLY[256])
        msg  = BitArray(nbits, int.from_bytes(in_bytes[:nbits // 8].ljust(nbits // 8, b'\x00'), 'big'))
        # TODO #308: call the suite operation rather than transcribing it.
        # hpks_sign/hpks_nl_sign draw the Schnorr nonce themselves, so the draw
        # this CLI used to make now lands in a censused suite consumer.  e is
        # recomputed here because it travels in the signature PEM and the suite
        # operation returns only (R, s).
        if algo == 'hpks':
            R, s = hpks_sign(msg, priv_int, poly, nbits)
            e = fscx_revolve(R, msg, nbits // 4)
        else:
            R, s = hpks_nl_sign(msg, priv_int, poly, nbits)
            e = hpks_nl_challenge(R, msg)
        _write_file(args.out, _encode_schnorr_sig(s, R.uint, e.uint, nbits))

    elif algo == 'hpks-stern':
        e_int, seed_int, n = our_ints
        _stern_demo_warning(n)
        msg    = _stern_msg(in_bytes, n)
        rounds = args.rounds if args.rounds is not None else _STERN_CLI_ROUNDS
        if _stern_long(n):
            sig = _suite_mod.hpks_stern_l_sign(msg, e_int, seed_int, n, rounds)
        else:
            seed = BitArray(n, seed_int)
            syn  = _suite_mod._stern_syndrome(seed_int, e_int, n, n // 2)
            sig  = hpks_stern_f_sign(msg, e_int, seed, syn, n, rounds)
        _write_file(args.out, _pack_stern_sig(sig, n))

    elif algo == 'hpks-ring':
        if our_algo != 'hpks-stern':
            sys.exit(f"hpks-ring sign: signer key must be hpks-stern, got {our_algo!r}")
        if not getattr(args, 'ring', None):
            sys.exit("hpks-ring sign: --ring (comma-separated member public keys) required")
        e_int, seed_int, n = our_ints
        _stern_demo_warning(n)
        ring_keys, ring_n = _load_ring_pubkeys(args.ring)
        if ring_n != n:
            sys.exit(f"hpks-ring sign: signer n={n} != ring n={ring_n}")
        # The signer's own public key, matched by seed AND syndrome.
        own = (seed_int, _stern_syn(seed_int, e_int, n))
        j = next((idx for idx, m in enumerate(ring_keys) if m == own), None)
        if j is None:
            sys.exit("hpks-ring sign: signer's public key is not in --ring "
                     "(run pkey --pubout on the signer key and include it)")
        msg    = _stern_msg(in_bytes, 256)
        rounds = args.rounds if args.rounds is not None else _STERN_CLI_ROUNDS
        sig = hpks_stern_ring_sign(msg, e_int, j, ring_keys, n, rounds)
        _write_file(args.out, _pack_ring_sig(sig, n, len(ring_keys), rounds))
        print(f"Ring signature created (k={len(ring_keys)}); signer index is hidden.",
              file=sys.stderr)

    elif algo == 'rnl-sigma':
        # Sign using an HKEX-RNL private key: proves knowledge of s s.t. C = round_p(m·s)
        if our_algo != 'hkex-rnl':
            sys.exit(f"rnl-sigma sign: expected hkex-rnl key, got {our_algo!r}")
        s_poly, m_poly, n, _ = _decode_rnl_privkey(our_ints)
        C_poly = _rnl_derive_C(m_poly, s_poly, n)
        # Pad/truncate to 32 bytes to match C/Go behavior (TODO #261) — C passes
        # `msg.b, KEYBYTES` and Go `msgPad(inBytes, 32)`.  Same omission as the
        # nl-zkboo branch below, and with the same consequence: Python's
        # rnl-sigma proofs were rejected by C and Go, and theirs by Python.
        msg = (in_bytes + b'\x00' * 32)[:32]
        w, c, z = rnl_sigma_sign(s_poly, m_poly, C_poly, n, msg)
        pem_out = encode_zkp_rnl_proof(w, c, z, n)
        _write_file(args.out, pem_out)

    elif algo == 'nl-zkboo':
        # Sign using a ZKP-NL private key: proves knowledge of A s.t. nl_fscx_v1(A,B)=y
        if our_algo != 'hpks-zkp-nl':
            sys.exit(f"nl-zkboo sign: expected hpks-zkp-nl key, got {our_algo!r}")
        A, B, y, n = our_ints
        rounds = args.rounds if args.rounds is not None else _ZKP_CLI_ROUNDS
        # Pad/truncate to 32 bytes to match C/Go behavior.  TODO #261 found this
        # line missing here while it was present in the nl-zkbpp branch below:
        # C passes `msg_bytes, KEYBYTES` and Go `msgPad(inBytes, 32)`, so an
        # unpadded Python message produced signatures neither of them accepted,
        # and rejected theirs.  Nothing tested nl-zkboo across languages, so the
        # split shipped.  See MIGRATING.md.
        msg = (in_bytes + b'\x00' * 32)[:32]
        proof_rounds = zkp_nl_prove(A, B, y, n, rounds, msg)
        pem_out = encode_zkp_nl_proof(proof_rounds, n)
        _write_file(args.out, pem_out)

    elif algo == 'nl-zkbpp':
        # ZKB++ compact encoding (Chase et al. 2017) of the same statement
        if our_algo != 'hpks-zkp-nl':
            sys.exit(f"nl-zkbpp sign: expected hpks-zkp-nl key, got {our_algo!r}")
        A, B, y, n = our_ints
        rounds = args.rounds if args.rounds is not None else _ZKP_CLI_ROUNDS
        # Pad/truncate to 32 bytes to match C/Go behavior
        msg = (in_bytes + b'\x00' * 32)[:32]
        proof_rounds = zkp_nl_prove_pp(A, B, y, n, rounds, msg)
        pem_out = encode_zkp_nl_pp_proof(proof_rounds, n)
        _write_file(args.out, pem_out)

    elif algo == 'hpks-xmss':
        master_seed, h, stored_idx, leaf_hashes, root = _decode_xmss_privkey(key_path)
        leaf_idx = _xmss_read_idx(key_path, h)
        num_leaves = 1 << h
        if leaf_idx >= num_leaves:
            sys.exit(f"sign: XMSS key exhausted ({num_leaves} leaves used). Generate a new key.")
        _xmss_write_idx(key_path, leaf_idx + 1)   # TODO #417: consume the leaf first
        sig  = hpks_xmss_sign(in_bytes, master_seed, leaf_hashes, leaf_idx)
        pem_out = _pack_xmss_sig(sig, KEYBITS)
        _write_file(args.out, pem_out)
        print(f"XMSS leaf {leaf_idx} used; {num_leaves - leaf_idx - 1} leaves remaining.",
              file=sys.stderr)

    elif algo == 'hpks-wots':
        if our_algo != 'hpks-wots':
            sys.exit(f"hpks-wots sign: expected hpks-wots key, got {our_algo!r}")
        if _wots_is_used(key_path):
            sys.exit("sign: this HPKS-WOTS key was already used — WOTS keys are "
                     "ONE-TIME. Generate a fresh key (genpkey --algo hpks-wots).")
        master_seed, leaf_idx = _decode_wots_privkey(key_path)
        _wots_mark_used(key_path)                 # TODO #417: burn the key first
        sig, _pk = hpks_wots_sign(in_bytes, master_seed, leaf_idx)
        _write_file(args.out, _pack_wots_sig(sig))
        print("HPKS-WOTS key burned (one-time use); do not sign again with it.",
              file=sys.stderr)

    else:
        sys.exit(f"sign: unsupported algorithm {algo!r}")


# ---------------------------------------------------------------------------
# Sub-commands: threshold signing phases (TODO #106)
# ---------------------------------------------------------------------------

def _load_hpks_privkey_for_threshold(key_path):
    """Load an hpks or hpks-nl private key; return (priv_int, pub_int, nbits)."""
    algo, ints = _decode_privkey(key_path)
    if algo not in ('hpks', 'hpks-nl'):
        sys.exit(f"threshold: expected hpks or hpks-nl key, got {algo!r}")
    priv_int, pub_int, nbits = ints   # nbits already held to the GF widths (_WIRE_FIELDS)
    # TODO #388: HPKS-T (MuSig2 coefficients, aggregation, verify) is defined at
    # 256 bits only; refuse a narrower key here, before it writes a commitment
    # that threshold-aggregate cannot read (same message as C and Go).
    if nbits != 256:
        sys.exit(f"threshold: the key is {nbits}-bit; threshold signing runs at 256 bits only")
    _fit(priv_int, nbits // 8, 'private key', 'threshold')
    _fit(pub_int, nbits // 8, 'public key', 'threshold')
    return ints  # (priv_int, pub_int, nbits)


def cmd_threshold_commit(args):
    """Phase 1: generate nonces k_j1, k_j2 (MuSig2, TODO #466), write the
    commitment PEM and the nonce PEM."""
    priv_int, pub_int, nbits = _load_hpks_privkey_for_threshold(args.key)
    poly = GF_POLY.get(nbits, GF_POLY[256])
    k_1  = BitArray.random(nbits)
    k_2  = BitArray.random(nbits)
    R_1  = gf_pow(GF_GEN, k_1.uint, poly, nbits)
    R_2  = gf_pow(GF_GEN, k_2.uint, poly, nbits)
    _write_file(args.commit_out, encode_hpkst_commit(R_1, R_2, pub_int, nbits).encode())
    _write_file(args.nonce_out,  encode_hpkst_nonce(k_1.uint, k_2.uint, nbits).encode())


def _multi_flag(subcmd, plural_name, plural_val, singular_name, singular_val):
    """Merge a threshold subcommand's plural/singular path flags (TODO #270).

    `--commits a b` and `--commit a --commit b` name the same list.  Python and
    Java shipped only the plural, C and Go only the singular, so the CAPABILITY
    was in all four CLIs under two spellings and a documented command line did
    not port between them -- TODO #267's flag matrix is what surfaced it, since
    every earlier parity check compared --algo tags and PEM bytes, and the PEMs
    here are identical.

    All four now accept BOTH names with BOTH syntaxes (repeated, multi-valued, or
    mixed).  Mixing the two NAMES is rejected rather than concatenated: the list
    order is consensus-critical -- threshold-respond must see the same order
    threshold-aggregate did, or the Lagrange-style coefficients differ -- so
    there is no defensible interleaving of two flags, and silently picking one
    would be a wrong signature rather than an error.
    """
    plural = [x for group in (plural_val or []) for x in group]
    singular = [x for group in (singular_val or []) for x in group]
    if plural and singular:
        sys.exit(f"{subcmd}: use {plural_name} or {singular_name}, not both "
                 f"(they name the same list, and mixing them leaves its order undefined)")
    paths = plural or singular
    if not paths:
        sys.exit(f"{subcmd}: {plural_name} (or {singular_name}) is required")
    return paths


def _hpkst_msg_block(in_path, digest, nbits):
    """The HPKS-T message block: --in, pre-hashed unless --digest none, else its
    first n/8 bytes zero-padded.  ONE helper for aggregate and respond, so a
    signer recomputes e over exactly what the coordinator hashed (TODO #462)."""
    in_bytes = _read_file(in_path)
    if digest == 'hfscx-256':
        in_bytes = hfscx_256(in_bytes)
    return BitArray(nbits, int.from_bytes(in_bytes[:nbits // 8].ljust(nbits // 8, b'\x00'), 'big'))


def _hpkst_load_commits(subcmd, paths):
    """Load the --commits list: ([R_j1], [R_j2], [C_j BitArray], n)."""
    R1s, R2s, pubkeys, nbits = [], [], [], None
    for cp in paths:
        R_j1, R_j2, C_j, n = decode_hpkst_commit(_read_pem_text(cp))
        if nbits is None:
            nbits = n
        elif nbits != n:
            sys.exit(f"{subcmd}: commitment n mismatch")
        R1s.append(R_j1)
        R2s.append(R_j2)
        pubkeys.append(BitArray(n, C_j))
    return R1s, R2s, pubkeys, nbits


def _hpkst_session_nonce(R1s, R2s, C_agg, msg, nbits):
    """The HPKS-T session nonce (MuSig2, TODO #466): R1 = prod R_j1,
    R2 = prod R_j2, b = hpkst_nonce_coeff(C_agg, R1, R2, msg), R = R1 * R2^b.
    ONE helper for aggregate and respond, so a signer recomputes R exactly as
    the coordinator did.  Returns (b, R) as ints."""
    poly = GF_POLY.get(nbits, GF_POLY[256])
    R1 = R2 = 1
    for r1, r2 in zip(R1s, R2s):
        R1 = gf_mul(R1, r1, poly, nbits)
        R2 = gf_mul(R2, r2, poly, nbits)
    b = hpkst_nonce_coeff(C_agg, BitArray(nbits, R1), BitArray(nbits, R2), msg).uint
    return b, gf_mul(R1, gf_pow(R2, b, poly, nbits), poly, nbits)


def cmd_threshold_aggregate(args):
    """Phase 2 (coordinator): read all commitment PEMs + message, write aggregate PEM."""
    commit_paths = _multi_flag('threshold-aggregate', '--commits', args.commits,
                               '--commit', args.commit)
    R1s, R2s, pubkeys, nbits = _hpkst_load_commits('aggregate', commit_paths)
    msg   = _hpkst_msg_block(getattr(args, 'in'), args.digest, nbits)
    C_agg, _coeffs = hpkst_aggregate_pubkeys(pubkeys)
    _b, R_val = _hpkst_session_nonce(R1s, R2s, C_agg, msg, nbits)
    R     = BitArray(nbits, R_val)
    e     = hpks_nl_challenge(R, msg)
    _write_file(args.out, encode_hpkst_aggregate(R.uint, C_agg.uint, e.uint, nbits).encode())


def cmd_threshold_respond(args):
    """Phase 3: each signer reads aggregate PEM + nonce PEM, writes partial sig PEM."""
    priv_int, pub_int, nbits = _load_hpks_privkey_for_threshold(args.key)

    # Load all commit PEMs to recompute mu_j
    commit_paths = _multi_flag('threshold-respond', '--commits', args.commits,
                               '--commit', args.commit)
    R1s, R2s, pubkeys, _n = _hpkst_load_commits('respond', commit_paths)

    # Load aggregate PEM
    agg_text       = _read_pem_text(args.aggregate)
    R_val, C_agg_val, e_val, n2 = decode_hpkst_aggregate(agg_text)
    if n2 != nbits:
        sys.exit("respond: aggregate n mismatch with key")

    # Load nonce PEM through its one strict reader (TODO #461)
    nonce_text     = _hpkst_nonce_read(args.nonce)
    k_1, k_2, n3   = decode_hpkst_nonce(nonce_text)
    if n3 != nbits:
        sys.exit("respond: nonce n mismatch with key")

    # Compute mu_j for this signer
    C_agg_computed, coeffs = hpkst_aggregate_pubkeys(pubkeys)
    # Find our pubkey index
    our_pub = BitArray(nbits, pub_int)
    try:
        idx = next(i for i, pk in enumerate(pubkeys) if pk.uint == our_pub.uint)
    except StopIteration:
        sys.exit("respond: our public key not found in commit list")
    mu_j = coeffs[idx]

    # TODO #462: recompute what this signer is asked to sign and refuse a
    # mismatch, in this order (each check assumes the ones before it): C_agg
    # from the --commits members, our commitment's R_j1 = g^k_j1 and
    # R_j2 = g^k_j2, R = R1 * R2^b (MuSig2, TODO #466; b binds C_agg and the
    # message), e = H(R, msg) for --in.  Before #462 the coordinator's e was
    # signed as given, so a co-signer could not tell which message, R or group
    # it authorised.
    if C_agg_computed.uint != C_agg_val:
        sys.exit("threshold-respond: the aggregate's C_agg is not the key the --commits members aggregate to")
    poly = GF_POLY.get(nbits, GF_POLY[256])
    if (gf_pow(GF_GEN, k_1, poly, nbits) != R1s[idx]
            or gf_pow(GF_GEN, k_2, poly, nbits) != R2s[idx]):
        sys.exit("threshold-respond: our commitment in --commits does not carry this nonce's "
                 "R_j1 = g^k_j1 and R_j2 = g^k_j2")
    msg = _hpkst_msg_block(getattr(args, 'in'), args.digest, nbits)
    b, R_calc = _hpkst_session_nonce(R1s, R2s, C_agg_computed, msg, nbits)
    if R_calc != R_val:
        sys.exit("threshold-respond: the aggregate's R is not R1 * R2^b for the --commits "
                 "nonces and the message (--in, --digest)")
    if hpks_nl_challenge(BitArray(nbits, R_calc), msg).uint != e_val:
        sys.exit("threshold-respond: the aggregate's challenge e is not H(R, message) for --in; "
                 "it signs a different message (or --digest differs)")

    # TODO #461: every input has been read and checked; consume the nonce
    # before s_j exists, so this file can never answer a second challenge.
    _hpkst_nonce_burn(args.nonce)

    ord_n = (1 << nbits) - 1
    s_j   = (k_1 + b * k_2 - priv_int * mu_j * e_val) % ord_n   # MuSig2 (TODO #466)
    _write_file(args.out, encode_hpkst_partial(s_j, nbits).encode())


def cmd_threshold_combine(args):
    """Phase 4 (coordinator): read all partial PEMs, write final HPKST SIGNATURE PEM."""
    # Load aggregate PEM for R and C_agg
    agg_text           = _read_pem_text(args.aggregate)
    R_val, C_agg_val, _e_val, nbits = decode_hpkst_aggregate(agg_text)

    ord_n  = (1 << nbits) - 1
    s_acc  = 0
    for pp in _multi_flag('threshold-combine', '--partials', args.partials,
                          '--partial', args.partial):
        text = _read_pem_text(pp)
        s_j, n = decode_hpkst_partial(text)
        if n != nbits:
            sys.exit("combine: partial n mismatch")
        s_acc = (s_acc + s_j) % ord_n

    _write_file(args.out, encode_hpkst_sig(C_agg_val, R_val, s_acc, nbits).encode())


# ---------------------------------------------------------------------------
# Sub-command: verify
# ---------------------------------------------------------------------------

def cmd_verify(args):
    algo        = args.algo
    pubkey_path = args.pubkey
    in_bytes    = _read_file(getattr(args, 'in'))
    if args.digest == 'hfscx-256':
        in_bytes = hfscx_256(in_bytes)   # pre-hash: verify against 32-byte digest
    sig_path    = args.sig

    if algo == 'hpks-t':
        sig_text       = _read_pem_text(sig_path)
        C_agg_val, R_val, s_val, nbits = decode_hpkst_sig(sig_text)
        # TODO #412: the signature carries its aggregate key, and checking it
        # against that key alone proves only that SOME group signed.  The group
        # to trust is --pubkey's: every member's public key, comma-separated (L
        # is built sorted, so their order does not matter).  The signature must
        # carry exactly the aggregate those keys give.
        if not pubkey_path:
            sys.exit("verify: hpks-t needs --pubkey: the signing group's public keys, "
                     "comma-separated")
        members = []
        for path in pubkey_path.split(','):
            path = path.strip()
            _a, ints = _decode_pubkey(path)
            pub_int, n_j = ints[0], ints[-1]
            if n_j != nbits:
                sys.exit(f"verify: hpks-t public keys are {nbits}-bit; {path} is {n_j}-bit")
            if not gf_pub_is_valid(pub_int):
                sys.exit("verify: public key is the GF(2^n)* identity/zero element (rejected: degenerate key)")
            members.append(BitArray(nbits, pub_int))
        expect, _coeffs = hpkst_aggregate_pubkeys(members)
        if expect.uint != C_agg_val:
            print("verify: the signature's aggregate key is not the one --pubkey gives",
                  file=sys.stderr)
            print("Verification FAILED")
            sys.exit(1)
        msg   = BitArray(nbits, int.from_bytes(in_bytes[:nbits // 8].ljust(nbits // 8, b'\x00'), 'big'))
        C_agg = BitArray(nbits, C_agg_val)
        R     = BitArray(nbits, R_val)
        s     = BitArray(nbits, s_val)
        ok    = hpkst_verify(C_agg, R, s, msg)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    if algo == 'hpks-ring':
        if not getattr(args, 'ring', None):
            sys.exit("hpks-ring verify: --ring (comma-separated member public keys) required")
        ring_keys, n = _load_ring_pubkeys(args.ring)
        sig, sig_n, k, rounds = _unpack_ring_sig(sig_path)
        _require_rounds(rounds, _round_floor(args, 'verify', _MIN_STERN_ROUNDS),
                        'hpks-ring signature', 'verify', _MIN_STERN_ROUNDS)
        if sig_n != n:
            sys.exit(f"hpks-ring verify: signature n={sig_n} != ring n={n}")
        if k != len(ring_keys):
            sys.exit(f"hpks-ring verify: signature ring size {k} != "
                     f"{len(ring_keys)} provided members")
        ok = hpks_stern_ring_verify(_stern_msg(in_bytes, 256), sig, ring_keys, n, rounds)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    if not pubkey_path:
        sys.exit("verify: --pubkey required for this algorithm")
    their_algo, their_ints = _decode_pubkey(pubkey_path)

    if algo in ('hpks', 'hpks-nl'):
        pub_int, nbits = their_ints
        if not gf_pub_is_valid(pub_int):
            sys.exit("verify: public key is the GF(2^n)* identity/zero element (rejected: degenerate key)")
        poly = GF_POLY.get(nbits, GF_POLY[256])
        msg  = BitArray(nbits, int.from_bytes(in_bytes[:nbits // 8].ljust(nbits // 8, b'\x00'), 'big'))
        s_int, R_int, e_int, sig_nb = _decode_schnorr_sig(sig_path)
        if sig_nb != nbits:
            sys.exit(f"verify: signature n is {sig_nb}, public key n is {nbits}")
        R    = BitArray(nbits, R_int)
        e_v  = (fscx_revolve(R, msg, nbits // 4)
                if algo == 'hpks'
                else hpks_nl_challenge(R, msg))
        lhs  = gf_mul(gf_pow(GF_GEN, s_int, poly, nbits),
                      gf_pow(pub_int, e_v.uint, poly, nbits), poly, nbits)
        if lhs != R_int:
            print("Verification FAILED")
            sys.exit(1)
        # TODO #372: the stored challenge is part of the signature's bytes, so
        # one that is not the recomputed e is a second encoding of the same
        # signature -- refused, as every CLI does.  Checked only once the
        # algebra holds: a wrong message or key changes e too, and stays an
        # ordinary "Verification FAILED".
        if e_int != e_v.uint:
            sys.exit("verify: signature challenge e is not the recomputed one "
                     "(rejected: non-canonical signature)")
        # TODO #423: g^s depends on s mod ord(g), and g generates a proper
        # subgroup at n = 32 and 128, so s + ord(g) is a second encoding.
        if s_int >= gf_gen_order(nbits):
            sys.exit("verify: signature scalar s is not below the order of g "
                     "(rejected: non-canonical signature)")
        print("Signature OK")
        sys.exit(0)

    elif algo == 'hpks-stern':
        syn_int, seed_int, n = their_ints
        _stern_demo_warning(n)
        seed = _stern_seed(seed_int, n)
        msg  = _stern_msg(in_bytes, n)
        commits, challenges, responses, grind, _n = _unpack_stern_sig(sig_path)
        _require_rounds(len(commits), _round_floor(args, 'verify', _MIN_STERN_ROUNDS),
                        'hpks-stern signature', 'verify', _MIN_STERN_ROUNDS)
        # TODO #383 stage 2: another width failed inside _stern_hash
        if _n != n:
            sys.exit(f"verify: signature n is {_n}, public key n is {n}")
        sig  = (commits, challenges, responses, grind)
        if _stern_long(n):
            ok = _suite_mod.hpks_stern_l_verify(msg, sig, seed, syn_int, n)
        else:
            ok = hpks_stern_f_verify(msg, sig, seed, syn_int, n)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    elif algo == 'rnl-sigma':
        # Verify using an HKEX-RNL public key
        if their_algo != 'hkex-rnl':
            sys.exit(f"rnl-sigma verify: expected hkex-rnl pubkey, got {their_algo!r}")
        C_poly, m_poly, n, _ = _decode_rnl_pubkey(their_ints)
        sig_pem = _read_pem_text(sig_path)
        w, c, z, proof_n = decode_zkp_rnl_proof(sig_pem)
        if proof_n != n:
            raise ValueError(f"ring size mismatch (pubkey n={n}, proof n={proof_n})")
        # Pad/truncate to 32 bytes to match C/Go behavior (TODO #261).
        msg = (in_bytes + b'\x00' * 32)[:32]
        ok = rnl_sigma_verify(m_poly, C_poly, n, msg, w, c, z)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    elif algo == 'nl-zkboo':
        # Verify using a ZKP-NL public key
        if their_algo != 'hpks-zkp-nl':
            sys.exit(f"nl-zkboo verify: expected hpks-zkp-nl pubkey, got {their_algo!r}")
        B, y, n = their_ints
        sig_pem = _read_pem_text(sig_path)
        _zkp_proof_n_first(sig_pem, n)
        proof_rounds, proof_n = decode_zkp_nl_proof(sig_pem)
        # A proof carries its own width; one for a different n is not a proof
        # about this key.  C checked this; Python and Go did not (TODO #275).
        if proof_n != n:
            raise ValueError(f"proof n mismatch with pubkey n ({proof_n} vs {n})")
        rounds = len(proof_rounds)
        _require_rounds(rounds, _round_floor(args, 'verify'), 'nl-zkboo proof', 'verify')
        # Pad/truncate to 32 bytes to match C/Go behavior (TODO #261; see the
        # sign branch above for why this was missing).
        msg = (in_bytes + b'\x00' * 32)[:32]
        ok = zkp_nl_verify(B, y, n, rounds, msg, proof_rounds)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    elif algo == 'nl-zkbpp':
        # ZKB++ verify
        if their_algo != 'hpks-zkp-nl':
            sys.exit(f"nl-zkbpp verify: expected hpks-zkp-nl pubkey, got {their_algo!r}")
        B, y, n = their_ints
        sig_pem = _read_pem_text(sig_path)
        _zkp_proof_n_first(sig_pem, n)
        proof_rounds, _n = decode_zkp_nl_pp_proof(sig_pem)
        rounds = len(proof_rounds)
        _require_rounds(rounds, _round_floor(args, 'verify'), 'nl-zkbpp proof', 'verify')
        # Pad/truncate to 32 bytes to match C/Go behavior
        msg = (in_bytes + b'\x00' * 32)[:32]
        ok = zkp_nl_verify_pp(B, y, n, rounds, msg, proof_rounds)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    elif algo == 'hpks-xmss':
        root, h = _decode_xmss_pubkey(pubkey_path)
        sig = _unpack_xmss_sig(sig_path)
        ok  = hpks_xmss_verify(in_bytes, sig, root)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    elif algo == 'hpks-wots':
        pk  = _decode_wots_pubkey(pubkey_path)
        sig = _unpack_wots_sig(sig_path)
        ok  = hpks_wots_verify(in_bytes, sig, pk)
        if ok:
            print("Signature OK")
            sys.exit(0)
        else:
            print("Verification FAILED")
            sys.exit(1)

    else:
        sys.exit(f"verify: unsupported algorithm {algo!r}")


# ---------------------------------------------------------------------------
# Sub-command: encfile   (HSKE-NL-A1 CTR-mode AEAD for arbitrary-size files)
# ---------------------------------------------------------------------------
#
# Binary output format (.hkx):
#   [0:4]        Magic b'HKX1'
#   [4]          Algo byte: 0x01 = hske-nla1
#   [5:13]       Plaintext length (big-endian uint64)
#   [13:45]      Nonce N_nonce (32 bytes)
#   [45:45+m*32] Ciphertext blocks (m = ceil(len/32); last block zero-padded)
#   [45+m*32:]   Auth tag — HFSCX-256-MAC(mac_key, nonce||len||ciphertext)
#
# Keystream:  ks_i = nl_fscx_revolve_v1(seed, base XOR i, n/4)
# MAC key:    nl_fscx_revolve_v1(ROL(seed, n/4), base, n/4)  [domain-separated]

def cmd_encfile(args):
    algo = args.algo
    if algo != 'hske-nla1':
        sys.exit(f"encfile: unsupported algorithm {algo!r}")

    key_int, nbits = _load_key(args.key)
    if nbits != 256:
        sys.exit(f"encfile: key must be 256-bit; got {nbits}-bit")

    plaintext     = _read_file(getattr(args, 'in'))
    plaintext_len = len(plaintext)

    n        = 256
    blen     = _HKX_BLOCK          # 32 bytes
    steps    = 3 * n // 4          # 192 NL-FSCX v1 steps per block (TODO #347)
    iv_const = int.from_bytes(_HFSCX256_IV_BYTES, 'big')

    K       = BitArray(n, key_int)
    N_nonce = BitArray.random(n)
    base    = BitArray(n, K.uint ^ N_nonce.uint)
    seed    = rnl_kdf_seed(base)

    # Encrypt: ks_i = nl_fscx_revolve_v1(seed, base XOR i, 64); C_i = P_i XOR ks_i
    n_blocks  = (plaintext_len + blen - 1) // blen   # 0 for empty plaintext
    ct_blocks = bytearray()
    for i in range(n_blocks):
        chunk = plaintext[i * blen:(i + 1) * blen]
        p_blk = chunk + b'\x00' * (blen - len(chunk))   # zero-pad final block
        ks    = nl_fscx_revolve_v1(seed, BitArray(n, base.uint ^ i), steps)
        ct_blocks += bytes(p ^ k for p, k in zip(p_blk, ks.uint.to_bytes(blen, 'big')))

    # MAC key: domain-separated from encryption (second ROL shift)
    mac_key = nl_fscx_revolve_v1(seed.rotated(n // 4), base, steps)
    mac_iv  = BitArray(n, mac_key.uint ^ iv_const)

    # Auth tag: HFSCX-256-MAC over nonce || plaintext_len || ciphertext
    mac_data = (N_nonce.uint.to_bytes(blen, 'big')
                + plaintext_len.to_bytes(8, 'big')
                + bytes(ct_blocks))
    tag = hfscx_256(mac_data, iv=mac_iv)

    header = (_HKX_MAGIC
              + bytes([_HKX_ALGO_NLA1])
              + plaintext_len.to_bytes(8, 'big')
              + N_nonce.uint.to_bytes(blen, 'big'))
    _write_file(args.out, header + bytes(ct_blocks) + tag)


# ---------------------------------------------------------------------------
# Sub-command: decfile
# ---------------------------------------------------------------------------

def cmd_decfile(args):
    algo = args.algo
    if algo != 'hske-nla1':
        sys.exit(f"decfile: unsupported algorithm {algo!r}")

    key_int, nbits = _load_key(args.key)
    if nbits != 256:
        sys.exit(f"decfile: key must be 256-bit; got {nbits}-bit")

    raw = _read_file(getattr(args, 'in'))

    # Parse and validate header
    if len(raw) < 77:   # 4+1+8+32+32 minimum (empty plaintext + tag)
        sys.exit("decfile: file too short to be a valid .hkx container")
    if raw[:4] != _HKX_MAGIC:
        sys.exit(f"decfile: invalid magic {raw[:4]!r} (expected {_HKX_MAGIC!r})")
    if raw[4] != _HKX_ALGO_NLA1:
        sys.exit(f"decfile: unsupported algo byte 0x{raw[4]:02x}")

    plaintext_len = int.from_bytes(raw[5:13], 'big')
    nonce_bytes   = raw[13:45]
    n_blocks      = (plaintext_len + _HKX_BLOCK - 1) // _HKX_BLOCK
    ct_end        = 45 + n_blocks * _HKX_BLOCK

    if len(raw) < ct_end + 32:
        sys.exit("decfile: file truncated (ciphertext blocks or auth tag missing)")
    # TODO #368: exactly one encoding per file -- nothing after the tag.
    if len(raw) > ct_end + 32:
        sys.exit(f"decfile: {len(raw) - ct_end - 32} bytes after the auth tag")

    ct_bytes   = raw[45:ct_end]
    tag_stored = bytes(raw[ct_end:ct_end + 32])

    n        = 256
    blen     = _HKX_BLOCK
    steps    = 3 * n // 4          # 192 (TODO #347)
    iv_const = int.from_bytes(_HFSCX256_IV_BYTES, 'big')

    K       = BitArray(n, key_int)
    N_nonce = BitArray(n, int.from_bytes(nonce_bytes, 'big'))
    base    = BitArray(n, K.uint ^ N_nonce.uint)
    seed    = rnl_kdf_seed(base)

    # Recompute auth tag and compare before decrypting (verify-then-decrypt)
    mac_key = nl_fscx_revolve_v1(seed.rotated(n // 4), base, steps)
    mac_iv  = BitArray(n, mac_key.uint ^ iv_const)
    mac_data = (nonce_bytes
                + plaintext_len.to_bytes(8, 'big')
                + bytes(ct_bytes))
    tag_computed = hfscx_256(mac_data, iv=mac_iv)

    if not _hmac.compare_digest(tag_stored, tag_computed):
        sys.exit("decfile: authentication tag mismatch — file corrupt or wrong key")

    # Decrypt and trim to exact plaintext length
    plaintext = bytearray()
    for i in range(n_blocks):
        c_blk = ct_bytes[i * blen:(i + 1) * blen]
        ks    = nl_fscx_revolve_v1(seed, BitArray(n, base.uint ^ i), steps)
        plaintext += bytes(c ^ k for c, k in zip(c_blk, ks.uint.to_bytes(blen, 'big')))

    _write_file(args.out, bytes(plaintext[:plaintext_len]))


# ---------------------------------------------------------------------------
# Sub-command: dgst
# ---------------------------------------------------------------------------

def cmd_dgst(args):
    algo     = args.algo
    in_bytes = _read_file(getattr(args, 'in'))
    out_path = args.out

    if algo == 'hfscx-256':
        digest = hfscx_256(in_bytes)
    elif algo == 'hfscx-256-ds':
        digest = hfscx_256_ds(0x01, in_bytes)
    else:
        sys.exit(f"dgst: unsupported algorithm {algo!r}")

    digest_int = int.from_bytes(digest, 'big')

    if out_path == '-':
        sys.stdout.write(digest.hex() + '\n')
    else:
        der = der_seq(der_int(digest_int, 32))
        _write_file(out_path, pem_wrap(_LABEL_DIGEST, der))


# ---------------------------------------------------------------------------
# Sub-command: rand — HDRBG deterministic byte generation (TODO #119)
#
# Deterministic DRBG (NOT an OS entropy source): identical seed +
# personalization + byte count yield byte-identical output across the
# Python, C, and Go CLIs.  A DRBG state can be checkpointed to a
# 'HERRADURA HDRBG STATE' PEM (state[32], blocks) and resumed later.
# ---------------------------------------------------------------------------

def _encode_hdrbg_state(drbg):
    der = der_seq(der_int(drbg.state.uint, KEYBITS // 8),
                  der_int(drbg.blocks))
    return pem_wrap(_LABEL_HDRBG_STATE, der)


def _decode_hdrbg_state(path):
    label, ints = _read_pem_ints(path)
    if label != _LABEL_HDRBG_STATE:
        raise ValueError(f"Expected HDRBG STATE PEM, got {label!r}")
    state_int, blocks = ints
    return HDrbg(BitArray(KEYBITS, state_int), blocks)


def cmd_rand(args):
    # Obtain the DRBG: fresh from --seed, or resumed from --state.
    if args.seed:
        pers = (args.personalization or '').encode()
        drbg = drbg_seed(_read_file(args.seed), pers)
    elif args.state:
        drbg = _decode_hdrbg_state(args.state)
    else:
        sys.exit("rand: one of --seed or --state is required")

    if getattr(args, 'reseed', None):
        drbg_reseed(drbg, _read_file(args.reseed))

    if args.bytes is not None:
        try:
            out = drbg_generate(drbg, args.bytes)
        except RuntimeError as e:
            sys.exit(f"rand: {e}")
        if args.hex:
            data = (out.hex() + '\n').encode()
        else:
            data = out
        if args.out == '-':
            sys.stdout.buffer.write(data)
        else:
            _write_file(args.out, data)
    elif not getattr(args, 'reseed', None):
        sys.exit("rand: nothing to do (specify --bytes and/or --reseed)")

    # Persist the (advanced/reseeded) state if a state file was given.
    if args.state:
        _write_file(args.state, _encode_hdrbg_state(drbg))


# ---------------------------------------------------------------------------
# Sub-command: fpe (78.A)
# ---------------------------------------------------------------------------

def _block32_in(path, cmd):
    """TODO #377: fpe / twk map exactly one 32-byte block.  Longer input used to
    be cut to its first 32 bytes (exit 0, nothing round-tripped) and shorter
    input zero-padded -- on the right here, C and Java, on the LEFT in Go -- so
    any other length is refused rather than reshaped."""
    data = _read_file(path)
    if len(data) != 32:
        sys.exit(f'{cmd}: --in must be exactly 32 bytes (one block), got {len(data)}')
    return data


# TODO #443: `fpe` was never format-preserving encryption -- no radix, no
# domain, 32 bytes to 32 raw bytes -- so it is renamed, not reimplemented.  The
# construction and its tags (0x20, 0x22 under --v3) are unchanged and now live
# under `twk --context`, so every ciphertext `fpe` ever wrote still decrypts.
# Refused rather than silently aliased: a script that keeps calling `fpe` would
# otherwise never learn the name it should be using.
_FPE_RENAMED = (
    "fpe: renamed to `twk --context STR` in v22.0.0 (TODO #443): it was never "
    "format-preserving encryption in the SP 800-38G sense -- no radix, no domain, "
    "32 bytes in and 32 raw bytes out.  The construction is unchanged, so "
    "`twk --context STR` reproduces and decrypts every ciphertext `fpe` wrote "
    "(pass --v3 if the original did); `fpe` with no --context is `twk --context \"\"`.")


def _fpe_renamed(argv):
    """Answer the retired `fpe` name before argparse does.  It runs ahead of
    parse_args() on purpose: `fpe --key k --encrypt ...` would otherwise die as
    an argparse usage error naming a flag, which says nothing about where the
    subcommand went."""
    if len(argv) > 1 and argv[1] == 'fpe':
        sys.exit(_FPE_RENAMED)


# ---------------------------------------------------------------------------
# Sub-command: twk (78.B)
# ---------------------------------------------------------------------------

def cmd_twk(args):
    ctx = getattr(args, 'context', None)
    if ctx is not None:
        # TODO #443: the context tweak, formerly the `fpe` subcommand.  Its own
        # tag (0x20, 0x22 under --v3) and its own derivation, so it is a
        # DIFFERENT permutation from the (sector, bidx) tweak below -- which is
        # why the two tweak forms are refused together rather than merged.
        if args.sector is not None or args.bidx is not None:
            sys.exit('twk: --context takes neither --sector nor --bidx (TODO #443): '
                     'they are separate tweak forms under separate tags, so no one '
                     'value of the tweak could serve both')
        ctx_bytes = ctx.encode()
        in_bytes  = _block32_in(getattr(args, 'in'), 'twk')
        key_int, nbits = _load_key(args.key)
        _sym256_ok(nbits, 'twk')
        key_bytes = _fit(key_int, nbits // 8, 'key', 'pem')
        P = BitArray(KEYBITS, int.from_bytes(in_bytes, 'big'))
        v3 = getattr(args, 'v3', False)
        if args.encrypt:
            R = fpe_v3_encrypt(P, key_bytes, ctx_bytes) if v3 else \
                fpe_encrypt(P, key_bytes, ctx_bytes)
        else:
            R = fpe_v3_decrypt(P, key_bytes, ctx_bytes) if v3 else \
                fpe_decrypt(P, key_bytes, ctx_bytes)
        out_bytes = R.uint.to_bytes(KEYBITS // 8, 'big')
        if args.out == '-':
            sys.stdout.buffer.write(out_bytes)
        else:
            with _open_out(args.out, 'wb') as f:
                f.write(out_bytes)
        return
    # TODO #375: the tweak is sector_be64 || bidx_be32.  argparse int took
    # -1 and 2^32 here and the suite then died with an OverflowError traceback.
    sector = _dec_range_arg(args.sector if args.sector is not None else '0',
                            0, 2**64 - 1, 'twk', '--sector')
    bidx = _dec_range_arg(args.bidx if args.bidx is not None else '0',
                          0, 2**32 - 1, 'twk', '--bidx')
    key_int, nbits = _load_key(args.key)
    _sym256_ok(nbits, 'twk')
    key_bytes = _fit(key_int, nbits // 8, 'key', 'pem')
    in_bytes  = _block32_in(getattr(args, 'in'), 'twk')
    P = BitArray(KEYBITS, int.from_bytes(in_bytes, 'big'))
    v3 = getattr(args, 'v3', False)
    if args.encrypt:
        R = twk_v3_encrypt(P, key_bytes, sector, bidx) if v3 else \
            twk_encrypt(P, key_bytes, sector, bidx)
    else:
        R = twk_v3_decrypt(P, key_bytes, sector, bidx) if v3 else \
            twk_decrypt(P, key_bytes, sector, bidx)
    out_bytes = R.uint.to_bytes(KEYBITS // 8, 'big')
    if args.out == '-':
        sys.stdout.buffer.write(out_bytes)
    else:
        with _open_out(args.out, 'wb') as f:
            f.write(out_bytes)


# ---------------------------------------------------------------------------
# Sub-commands: oprf-blind, oprf-eval, oprf-unblind  (TODO #80)
# ---------------------------------------------------------------------------

def _load_oprf_key(path):
    """Return (k_int, nbits) from an OPRF PRIVATE KEY PEM."""
    label, ints = _read_pem_ints(path)
    if label != _PRIV_ALGOS['oprf']:
        sys.exit(f"Expected OPRF PRIVATE KEY PEM, got {label!r}")
    k_int, nbits = ints
    # TODO #385: n is 32, 64, 128 or 256, checked with the key's other fields
    # by _der_items (_WIRE_FIELDS); it was KEYBITS only (TODO #367).
    return k_int, nbits


# TODO #385: the OPRF's three artifacts carry n, and a pair from different
# widths is refused by name, as the other GF-family operations refuse one.
_OPRF_WIDTHS = (32, 64, 128, 256)


def cmd_oprf_blind(args):
    """Client step 1: hash input and blind with random scalar r.
    Writes OPRF CLIENT STATE PEM (r + alpha) to --out; alpha is sent to server."""
    in_bytes = _read_file(getattr(args, 'in'))
    nbits    = args.bits
    if nbits not in _OPRF_WIDTHS:
        sys.exit(f"oprf-blind: --bits must be 32, 64, 128 or 256, got {nbits}")
    r, alpha = oprf_blind(in_bytes, nbits)
    der      = der_seq(der_int(r,     nbits // 8),
                       der_int(alpha, nbits // 8),
                       der_int(nbits))
    pem_out  = pem_wrap(_LABEL_OPRF_STATE, der)
    _write_file(args.out, pem_out)


def cmd_oprf_eval(args):
    """Server step: evaluate alpha^k and write OPRF EVALUATION PEM to --out."""
    k_int, nbits = _load_oprf_key(args.key)
    label, ints  = _read_pem_ints(getattr(args, 'in'))
    if label != _LABEL_OPRF_STATE:
        sys.exit(f"Expected OPRF CLIENT STATE PEM, got {label!r}")
    _r, alpha, state_n = ints
    if state_n != nbits:
        sys.exit(f"oprf-eval: client state n is {state_n}, key n is {nbits}")
    beta  = oprf_eval(alpha, k_int, nbits)
    der   = der_seq(der_int(beta, nbits // 8), der_int(nbits))
    _write_file(args.out, pem_wrap(_LABEL_OPRF_EVAL, der))


def cmd_oprf_unblind(args):
    """Client step 2: recover F(k, x) = H(x)^k and print hex to stdout (or --out)."""
    label_s, ints_s = _read_pem_ints(args.state)
    if label_s != _LABEL_OPRF_STATE:
        sys.exit(f"Expected OPRF CLIENT STATE PEM, got {label_s!r}")
    r, alpha, nbits = ints_s

    label_e, ints_e = _read_pem_ints(getattr(args, 'eval'))
    if label_e != _LABEL_OPRF_EVAL:
        sys.exit(f"Expected OPRF EVALUATION PEM, got {label_e!r}")
    beta, eval_n = ints_e
    if eval_n != nbits:
        sys.exit(f"oprf-unblind: evaluation n is {eval_n}, client state n is {nbits}")

    F      = oprf_unblind(beta, r, nbits)
    F_hex  = F.to_bytes(nbits // 8, 'big').hex()
    _write_file(args.out, F_hex + '\n')


# ---------------------------------------------------------------------------
# Sub-commands: pake-register, pake-demo  (TODO #80 Batch 4)
# ---------------------------------------------------------------------------

def cmd_pake_register(args):
    """Register a new user for aPAKE.  Outputs HERRADURA PAKE RECORD PEM."""
    # TODO #396: resolved before --key is read, so `-` twice is refused first.
    args.password = _secret_arg('pake-register', 'password', args.password,
                                args.password_file, stdin_taken=(args.key == '-'),
                                confirm=True)
    oprf_key, nbits = _load_oprf_key(args.key)
    username = args.username or "user"
    # TODO #376: a record is never written under a password nobody chose.  An
    # omitted --password prompts only when there is a terminal to prompt on;
    # '' (given or typed) is refused, as in the other three CLIs.  TODO #467:
    # the prompt asks twice, since a mistyped password is registered for good.
    if args.password is not None:
        password = args.password
    elif sys.stdin.isatty():
        password = _prompt_secret('pake-register', 'password', True)
    else:
        sys.exit(_shell_msg()['secret_required'] % ('pake-register', '--password'))
    if password == '':
        sys.exit("pake-register: --password must not be empty")
    password = password.encode()
    record  = hpake_register(username, password, oprf_key, nbits)
    salt_b  = record['salt']
    B_int   = record['B']
    y_int   = record['y']
    # Encode: SEQUENCE(INTEGER(salt), INTEGER(B), INTEGER(y))
    # salt as 32-byte big-endian integer; B and y as 4-byte (32-bit demo params)
    der = der_seq(
        der_int(int.from_bytes(salt_b, 'big'), 32),
        der_int(B_int, 4),
        der_int(y_int, 4),
    )
    _write_file(args.out, pem_wrap(_LABEL_PAKE_RECORD, der))


def _load_pake_record(path):
    """Return a record dict {'username', 'salt', 'B', 'y'} from PAKE RECORD PEM."""
    label, ints = _read_pem_ints(path)
    if label != _LABEL_PAKE_RECORD:
        sys.exit(f"Expected PAKE RECORD PEM, got {label!r}")
    salt_int, B_int, y_int = ints
    return {
        'username': '',            # not stored in the PEM for simplicity
        'salt':     _fit(salt_int, 32, 'salt', 'pem'),
        'B':        B_int,
        'y':        y_int,
    }


def cmd_pake_demo(args):
    """aPAKE demo: run full registration + login on both sides and show session key."""
    # TODO #396: resolved before --key is read, so `-` twice is refused first.
    args.password = _secret_arg('pake-demo', 'password', args.password,
                                args.password_file, stdin_taken=(args.key == '-'))
    oprf_key, nbits = _load_oprf_key(args.key)
    username  = args.username or "demo-user"
    if args.password is None:
        args.password = 'demo-password'
    # TODO #376: omitted, the demo uses "demo-password"; given, it must be one.
    if args.password == '':
        sys.exit("pake-demo: --password must not be empty")
    password  = args.password.encode()
    record    = hpake_register(username, password, oprf_key, nbits)
    sk        = hpake_login_demo(record, password, oprf_key, nbits)
    if sk is not None:
        print(f"- aPAKE login succeeded; session key: {sk.hex()}")
    else:
        print("+ aPAKE login failed!")
        sys.exit(1)
    # Also test wrong password
    wrong_sk  = hpake_login_demo(record, b"wrong-password", oprf_key, nbits)
    if wrong_sk is None:
        print("- aPAKE correctly rejects wrong password")
    else:
        print("+ aPAKE accepted wrong password! (security failure)")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Sub-commands: cred-issue, cred-prove, cred-verify (TODO #128 Batch 5)
# ---------------------------------------------------------------------------

_HCRED_SIGN_ROUNDS = 206   # Stern-F rounds for issuer credential: 128 bits with the 8-bit grinding (TODO #500)


def _load_hcred_pubkey(path):
    """Return (C_poly, m_poly, seed_H_BitArray, syndr_int, n) from HCRED PUBLIC KEY PEM."""
    raw = _read_pem_text(path)
    label, _ = pem_unwrap(raw)
    if label == _LABEL_HCRED_PRIV:
        s, C, m, seed_H_int, syndr, n = decode_hcred_privkey(raw)
        return C, m, BitArray(n, seed_H_int), syndr, n
    if label != _LABEL_HCRED_PUB:
        sys.exit(f"Expected HCRED PUBLIC KEY (or PRIVATE KEY), got {label!r}")
    C, m, seed_H_int, syndr, n = decode_hcred_pubkey(raw)
    return C, m, BitArray(n, seed_H_int), syndr, n


def cmd_cred_issue(args):
    """Issue an HCRED credential: Stern-F signature over (m, C, seed_H, y)."""
    # Load user's HCRED public key
    C, m, seed_H, syndr, n = _load_hcred_pubkey(getattr(args, 'in'))
    # Load issuer's hpks-stern private key
    our_algo, ints = _decode_privkey(args.our)
    if our_algo not in ('hpks-stern', 'hpke-stern'):
        sys.exit(f"cred-issue: --our must be an hpks-stern private key, got {our_algo!r}")
    e_int, seed_int, issuer_n = ints
    issuer_seed = _stern_seed(seed_int, issuer_n)
    issuer_syn  = _stern_syn(seed_int, e_int, issuer_n)

    rounds = args.rounds if args.rounds is not None else _HCRED_SIGN_ROUNDS
    _stern_demo_warning(issuer_n)
    cred_sig = hcred_issue(m, C, seed_H, syndr, n,
                           e_int, issuer_seed, issuer_syn,
                           issuer_n=issuer_n, rounds=rounds)
    pem_out = encode_hcred_credential(cred_sig, issuer_n)
    _write_file(args.out or '-', pem_out)


def cmd_cred_prove(args):
    """Generate an HCRED presentation proof (ZKBoo MPCitH)."""
    raw = _read_pem_text(getattr(args, 'in'))
    label, _ = pem_unwrap(raw)
    if label != _LABEL_HCRED_PRIV:
        sys.exit(f"cred-prove: --in must be an HCRED PRIVATE KEY PEM, got {label!r}")
    s, C, m, seed_H_int, syndr, n = decode_hcred_privkey(raw)
    seed_H  = BitArray(n, seed_H_int)
    msg     = (args.msg or '').encode()
    rounds  = args.rounds if args.rounds is not None else _HCRED_CLI_ROUNDS
    try:
        proof = hcred_prove(s, m, C, seed_H, syndr, n=n, rounds=rounds,
                            msg_bytes=msg)
    except ValueError as exc:
        sys.exit(f"cred-prove: {exc}")
    pem_out = encode_hcred_proof(proof, n)
    _write_file(args.out or '-', pem_out)


def cmd_cred_verify(args):
    """Verify an HCRED presentation proof and optionally the issuer credential."""
    # Load proof
    raw_proof = _read_pem_text(args.proof)
    proof, proof_n = decode_hcred_proof(raw_proof)

    # Load user's public key
    C, m, seed_H, syndr, pub_n = _load_hcred_pubkey(args.pubkey)
    if proof_n != pub_n:   # same text in all CLIs (TODO #383 stage 3)
        sys.exit(f"cred-verify: proof n is {proof_n}, public key n is {pub_n}")

    msg    = (args.msg or '').encode()
    rounds = len(proof['rounds'])
    floor  = _round_floor(args, 'cred-verify')
    _require_rounds(rounds, floor, 'HCRED proof', 'cred-verify')

    ok_proof = hcred_verify(m, C, seed_H, syndr, proof, n=pub_n,
                            rounds=rounds, msg_bytes=msg)
    if not ok_proof:
        print("Verification FAILED (proof)")
        sys.exit(1)

    # Optional issuer credential check
    if args.cred:
        raw_cred = _read_pem_text(args.cred)
        commits_raw, challenges, responses, grind, issuer_n = decode_hcred_credential(raw_cred)
        _require_rounds(len(challenges), _round_floor(args, 'cred-verify', _MIN_STERN_ROUNDS),
                        'HCRED credential', 'cred-verify', _MIN_STERN_ROUNDS)
        # Wrap commit integers as BitArrays for hpks_stern_f_verify
        cw = min(issuer_n, 256)    # commitments: 256 bits above N = 256 (TODO #382)
        commits = [(BitArray(cw, c0), BitArray(cw, c1), BitArray(cw, c2))
                   for c0, c1, c2 in commits_raw]
        responses2 = []
        for i, (v0, v1) in enumerate(responses):
            b = challenges[i]
            responses2.append((v0 if b == 0 or _stern_long(issuer_n)
                               else BitArray(issuer_n, v0), v1))
        cred_sig = (commits, challenges, responses2, grind)

        # Load issuer's public key (hpks-stern pub)
        issuer_algo, issuer_ints = _decode_pubkey(args.issuer)
        if issuer_algo not in ('hpks-stern', 'hpke-stern'):
            sys.exit(f"cred-verify: --issuer must be an hpks-stern public key, got {issuer_algo!r}")
        issuer_syn_int, issuer_seed_int, issuer_key_n = issuer_ints
        # A credential at another width than its issuer key's failed as a forgery;
        # it is refused by name, as verify does (TODO #383 stages 2 and 3).
        if issuer_n != issuer_key_n:
            sys.exit(f"cred-verify: credential n is {issuer_n}, issuer key n is {issuer_key_n}")
        issuer_seed = _stern_seed(issuer_seed_int, issuer_n)

        ok_cred = hcred_cred_verify(m, C, seed_H, syndr, pub_n,
                                    cred_sig, issuer_seed, issuer_syn_int,
                                    issuer_n=issuer_n)
        if not ok_cred:
            print("Verification FAILED (credential)")
            sys.exit(1)
        print("Credential OK")

    print("Proof OK")


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def _retired_hpke_stern(algo):
    """argparse type for enc/dec --algo: refuse hpke-stern with the reason
    (TODO #413, v20.0.0).  The demo ciphertext carried the error vector e', and
    K = hash(seed, e') needs only the PUBLIC seed, so anyone holding the
    ciphertext and the public key decrypted it."""
    if algo == 'hpke-stern':
        raise argparse.ArgumentTypeError(
            "--algo hpke-stern was removed in v20.0.0 (TODO #413): its ciphertext "
            "carried the error vector, so anyone could decrypt it; use --algo hpke-stern-kem")
    return algo


def build_parser():
    p = argparse.ArgumentParser(
        prog='herradura_py',
        description='Herradura Cryptographic Suite CLI.  Run with no arguments on a '
                    'terminal, or as `herradura shell` / `herradura -i`, for the '
                    'interactive shell (TODO #467).',
    )
    sub = p.add_subparsers(dest='cmd', required=True)

    # shell (TODO #467): the interactive layer; every action it takes is one
    # main(argv) call, so it adds no flag, format or output path of its own.
    sh = sub.add_parser('shell', help='Interactive shell: guided prompts, completion, '
                                      'session defaults (TODO #467)')

    # genpkey
    gp = sub.add_parser('genpkey', help='Generate a private key')
    gp.add_argument('--algo', required=True, choices=list(_PRIV_ALGOS) + ['hcred'])
    gp.add_argument('--bits', default=None,
                    help='Key size in bits: the key width, the HKEX-RNL ring dimension or '
                         'the Stern-F code length N, from the algorithm\'s listed values '
                         '(TODO #379); kept for compatibility -- prefer --level')
    gp.add_argument('--level', default=None,
                    help='Parameter set by the strength it is sized for: demo, 128 '
                         '(192 and 256 reserved).  Not every algorithm has every level')
    gp.add_argument('--xmss-height', type=_dec_type('genpkey', '--xmss-height', 1, _XMSS_MAX_H), default=10, dest='xmss_height',
                    help='XMSS tree height (default 10 → 1024 leaves)')
    gp.add_argument('--out', default='-')
    gp.add_argument('--passphrase', default=None, nargs='?', const=_PROMPT,
                    help='Encrypt the exported private key PEM under this passphrase '
                         '(TODO #166; PBKDF2-HFSCX256 + HSKE-NL-AEAD). Omit for the '
                         'existing cleartext behavior; give it without a value to '
                         'be prompted twice, echo off (TODO #467).')
    gp.add_argument('--passphrase-file', default=None, dest='passphrase_file',
                    help='Read the passphrase from FILE (- = stdin) instead of the '
                         'command line, where other local users can see it (TODO #396)')
    gp.add_argument('--kdf-iterations', type=_dec_type('genpkey', '--kdf-iterations', 1, _PBKDF2_HFSCX256_ITER_MAX), default=None,
                    help=f'PBKDF2-HFSCX256 iteration count for --passphrase (default '
                         f'{_PBKDF2_HFSCX256_ITER_DEMO}, demo-speed, with a warning; the C, '
                         f'Go and Java CLIs default to {_PBKDF2_HFSCX256_ITER_COMPILED}.  '
                         f'NIST SP 800-132 recommends >={_PBKDF2_HFSCX256_ITER_PROD}, '
                         f'which takes several minutes in this pure-Python CLI).')

    # pkey
    pk = sub.add_parser('pkey', help='Display or extract a key')
    pk.add_argument('--in', required=True, dest='in')
    pk.add_argument('--pubout', action='store_true')
    pk.add_argument('--text',   action='store_true')
    pk.add_argument('--decrypt', action='store_true',
                    help='Decrypt a --passphrase-protected private key PEM (TODO #166) '
                         'back to cleartext; requires --passphrase.')
    pk.add_argument('--encrypt', action='store_true',
                    help='Encrypt a cleartext private key PEM under --passphrase, as '
                         'genpkey --passphrase would have written it (TODO #487); '
                         'pkey --decrypt returns the input unchanged.')
    pk.add_argument('--passphrase', default=None, nargs='?', const=_PROMPT,
                    help='Passphrase for --decrypt or --encrypt; give it without a '
                         'value to be prompted, echo off (twice for --encrypt).')
    pk.add_argument('--passphrase-file', default=None, dest='passphrase_file',
                    help='Read the passphrase from FILE (- = stdin) instead '
                         'of the command line (TODO #396)')
    pk.add_argument('--kdf-iterations', type=_dec_type('pkey', '--kdf-iterations', 1, _PBKDF2_HFSCX256_ITER_MAX), default=None,
                    help=f'PBKDF2-HFSCX256 iteration count for --encrypt (default '
                         f'{_PBKDF2_HFSCX256_ITER_DEMO}, with a warning, as genpkey).')
    pk.add_argument('--out', default='-')

    # kex
    kx = sub.add_parser('kex', help='Key exchange')
    kx.add_argument('--algo', required=True,
                    choices=['hkex-gf', 'hkex-rnl', 'hybrid-rnl-stern'])
    kx.add_argument('--our', default=None,
                    help='Our own private key.  Required for --algo hkex-gf and '
                         'for the initiator\'s completing step; REFUSED on the '
                         'responder step, whose RNL private key is sampled per '
                         'handshake (TODO #456).')
    kx.add_argument('--their', required=True)
    kx.add_argument('--out',   required=True)
    kx.add_argument('--kdf', default='none',
                    choices=['none', 'hfscx-256', 'sp800227'],
                    help='Post-hash raw shared secret (default: none). "hfscx-256" '
                         'plain-hashes the raw key; "sp800227" (hkex-rnl only) '
                         'additionally binds the full public transcript (both '
                         'parties\' public polynomials and reconciliation hint) per '
                         'SP 800-227 Sec 4.5-4.6 (TODO #165). Both sides must use '
                         'the same --kdf flag.')
    kx.add_argument('--their-kem', default=None,
                    help='hybrid-rnl-stern only: Bob step — Alice\'s HPKE-Stern-KEM '
                         'public key (--their remains her HKEX-RNL public key).')
    kx.add_argument('--our-kem', default=None,
                    help='hybrid-rnl-stern only: Alice step — her own HPKE-Stern-KEM '
                         'private key (--our remains her HKEX-RNL private key).')

    # enc
    en = sub.add_parser('enc', help='Encrypt', epilog=_no_integrity_epilog(),
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    en.add_argument('--algo', required=True,
                    choices=['hske', 'hske-otp', 'hske-nla1', 'hske-nla2', 'hske-nla3',
                             'hske-duplex', 'hske-duplex3',
                             'hpke', 'hpke-nl', 'hpke-nl3', 'hpke-stern-kem',
                             'hpke-rnl-kem'],
                    type=_retired_hpke_stern)
    en.add_argument('--key',    default=None)
    en.add_argument('--pubkey', default=None)
    en.add_argument('--in',  required=True, dest='in')
    en.add_argument('--out', required=True)
    en.add_argument('--aead', action='store_true',
                    help='authenticated encryption (hske-nla1: HSKE-NL-AEAD; '
                         'hske-nla3: HSKE-NL-A3-AEAD, TODO #430)')
    en.add_argument('--ad', default=None,
                    help='associated data bound into the AEAD tag (hske-duplex, '
                         'hske-duplex3, or hske-nla1/hske-nla3 with --aead; refused elsewhere)')

    # dec
    de = sub.add_parser('dec', help='Decrypt', epilog=_no_integrity_epilog(),
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    de.add_argument('--algo', required=True,
                    choices=['hske', 'hske-otp', 'hske-nla1', 'hske-nla2', 'hske-nla3',
                             'hske-duplex', 'hske-duplex3',
                             'hpke', 'hpke-nl', 'hpke-nl3', 'hpke-stern-kem',
                             'hpke-rnl-kem'],
                    type=_retired_hpke_stern)
    de.add_argument('--key',    default=None)
    de.add_argument('--in',  required=True, dest='in')
    de.add_argument('--out', required=True)
    de.add_argument('--ad', default=None,
                    help='associated data for AEAD ciphertexts (must match enc --ad; '
                         'refused on algos without AEAD)')

    # sign
    sg = sub.add_parser('sign', help='Sign a message or generate a ZKP')
    sg.add_argument('--algo', required=True,
                    choices=['hpks', 'hpks-nl', 'hpks-stern', 'rnl-sigma', 'nl-zkboo',
                             'nl-zkbpp', 'hpks-xmss', 'hpks-wots', 'hpks-ring'])
    sg.add_argument('--key',  required=True)
    sg.add_argument('--ring', default=None,
                    help='hpks-ring: comma-separated member public-key PEM paths')
    sg.add_argument('--in',  required=True, dest='in')
    sg.add_argument('--out', required=True)
    sg.add_argument('--digest', default='hfscx-256', choices=['none', 'hfscx-256'],
                    help='Pre-hash: hfscx-256=hash full input then sign the 32-byte '
                         'digest (default; TODO #365), none=pad/truncate input to '
                         'the block size, so only its first bytes are signed')
    sg.add_argument('--rounds', type=_dec_type('sign', '--rounds', 1, _SDF_MAX_ROUNDS), default=None,
                    help='ZKP/Stern-F rounds (nl-zkboo, hpks-stern, hpks-ring; '
                         'default: the 128-bit count every verifier requires '
                         'unless it passes --min-rounds: 219 for nl-zkboo, 206 for '
                         'hpks-stern/hpks-ring, which grind 8 bits; TODO #364, #500)')

    # verify
    vf = sub.add_parser('verify', help='Verify a signature or ZKP proof')
    vf.add_argument('--algo', required=True,
                    choices=['hpks', 'hpks-nl', 'hpks-stern', 'rnl-sigma', 'nl-zkboo',
                             'nl-zkbpp', 'hpks-xmss', 'hpks-wots', 'hpks-ring', 'hpks-t'])
    vf.add_argument('--pubkey', default=None)
    vf.add_argument('--ring', default=None,
                    help='hpks-ring: comma-separated member public-key PEM paths')
    vf.add_argument('--in',  required=True, dest='in')
    vf.add_argument('--sig', required=True)
    vf.add_argument('--digest', default='hfscx-256', choices=['none', 'hfscx-256'],
                    help='Pre-hash: must match the value used during signing '
                         '(default: hfscx-256; none = pad/truncate to 32 bytes)')
    vf.add_argument('--min-rounds', type=_dec_type('verify', '--min-rounds', 1, _SDF_MAX_ROUNDS), default=None, dest='min_rounds',
                    help='Refuse hpks-stern/hpks-ring/nl-zkboo/nl-zkbpp artifacts declaring fewer Fiat-Shamir rounds '
                         '(default: the 128-bit count, 219 for nl-zkboo/nl-zkbpp and 206 for '
                         'hpks-stern/hpks-ring, which grind 8 bits; TODO #364, #500)')

    # threshold-commit
    tc = sub.add_parser('threshold-commit',
                        help='HPKS-T phase 1: generate nonce and commitment PEMs')
    tc.add_argument('--key',        required=True, help='hpks or hpks-nl private key PEM')
    tc.add_argument('--commit-out', required=True, dest='commit_out',
                    help='Output commitment PEM (share with coordinator)')
    tc.add_argument('--nonce-out',  required=True, dest='nonce_out',
                    help='Output nonce PEM (keep secret; threshold-respond consumes it, TODO #461)')

    # threshold-aggregate
    ta = sub.add_parser('threshold-aggregate',
                        help='HPKS-T phase 2 (coordinator): build aggregate PEM from commitments')
    ta.add_argument('--commits', action='append', nargs='+', default=[],
                    help='One or more commitment PEM files (one per signer)')
    ta.add_argument('--commit', action='append', nargs='+', default=[],
                    help='Synonym for --commits, repeatable (TODO #270): both names '
                         'and both syntaxes work in all four CLIs')
    ta.add_argument('--in',  required=True, dest='in', help='Message file to sign')
    ta.add_argument('--out', required=True, help='Output aggregate PEM (broadcast to all signers)')
    ta.add_argument('--digest', default='hfscx-256', choices=['none', 'hfscx-256'],
                    help='Pre-hash: must match the value used during combine/verify '
                         '(default: hfscx-256)')

    # threshold-respond
    tr = sub.add_parser('threshold-respond',
                        help='HPKS-T phase 3: produce partial signature PEM')
    tr.add_argument('--key',       required=True, help='hpks or hpks-nl private key PEM')
    tr.add_argument('--commits', action='append', nargs='+', default=[],
                    help='All commitment PEMs (same list used in threshold-aggregate)')
    tr.add_argument('--commit', action='append', nargs='+', default=[],
                    help='Synonym for --commits, repeatable (TODO #270)')
    tr.add_argument('--aggregate', required=True, help='Aggregate PEM from coordinator')
    tr.add_argument('--nonce',     required=True, help='Nonce PEM from threshold-commit; a regular file, overwritten with a consumed marker when used (TODO #461)')
    tr.add_argument('--out',       required=True, help='Output partial signature PEM')
    tr.add_argument('--in',        required=True, dest='in',
                    help='The message being signed: respond recomputes e = H(R, message) and '
                         'refuses an aggregate that signs anything else (TODO #462)')
    tr.add_argument('--digest', default='hfscx-256', choices=['none', 'hfscx-256'],
                    help='Pre-hash: must match threshold-aggregate (default: hfscx-256)')

    # threshold-combine
    tb = sub.add_parser('threshold-combine',
                        help='HPKS-T phase 4 (coordinator): combine partial sigs into final sig')
    tb.add_argument('--aggregate', required=True, help='Aggregate PEM from threshold-aggregate')
    tb.add_argument('--partials', action='append', nargs='+', default=[],
                    help='One or more partial signature PEM files (one per signer)')
    tb.add_argument('--partial', action='append', nargs='+', default=[],
                    help='Synonym for --partials, repeatable (TODO #270)')
    tb.add_argument('--out', required=True, help='Output HPKST SIGNATURE PEM')

    # encfile
    ef = sub.add_parser('encfile',
                        help='Encrypt a file of any size (AEAD, binary .hkx output)')
    ef.add_argument('--algo', default='hske-nla1', choices=['hske-nla1'],
                    help='Encryption algorithm (default: hske-nla1 CTR-mode AEAD)')
    ef.add_argument('--key',  required=True,
                    help='Session key PEM (from kex) or hex key file')
    ef.add_argument('--in',  required=True, dest='in',
                    help='Plaintext file to encrypt')
    ef.add_argument('--out', required=True,
                    help='Output .hkx file')

    # decfile
    df = sub.add_parser('decfile',
                        help='Decrypt and authenticate a .hkx file')
    df.add_argument('--algo', default='hske-nla1', choices=['hske-nla1'],
                    help='Encryption algorithm (default: hske-nla1)')
    df.add_argument('--key',  required=True,
                    help='Session key PEM (from kex) or hex key file')
    df.add_argument('--in',  required=True, dest='in',
                    help='Encrypted .hkx file')
    df.add_argument('--out', required=True,
                    help='Output plaintext file')

    # dgst
    dg = sub.add_parser('dgst', help='Compute a digest (default: HFSCX-256, hex to stdout)')
    dg.add_argument('--algo', default='hfscx-256', choices=['hfscx-256', 'hfscx-256-ds'],
                    help='Hash algorithm (default: hfscx-256)')
    dg.add_argument('--in',  required=True, dest='in',
                    help='Input file (use - for stdin)')
    dg.add_argument('--out', default='-',
                    help='Output: - prints hex to stdout (default); file path writes PEM digest')

    # rand (HDRBG — deterministic byte generation, TODO #119)
    rd = sub.add_parser('rand',
                        help='Generate deterministic bytes from an HDRBG seed/state')
    rd.add_argument('--seed', default=None,
                    help='Seed/entropy file to instantiate the DRBG')
    rd.add_argument('--state', default=None,
                    help='HDRBG STATE PEM to resume from and/or update (checkpoint)')
    rd.add_argument('--personalization', default=None,
                    help='Personalization string (with --seed only)')
    rd.add_argument('--reseed', default=None,
                    help='Entropy file to fold into the state before generating')
    rd.add_argument('--bytes', type=_dec_type('rand', '--bytes', 0, DRBG_MAX_BLOCKS * 32), default=None,
                    help='Number of output bytes to generate')
    rd.add_argument('--hex', action='store_true',
                    help='Hex-encode the output instead of raw bytes')
    rd.add_argument('--out', default='-',
                    help='Output file (default: - = stdout)')

    # fpe (78.A) is no longer a subcommand: renamed to `twk --context` in
    # v22.0.0 (TODO #443) and answered by _fpe_renamed() in main(), before
    # argparse, so the old flags cannot turn the rename into a usage error.

    # twk (78.B)
    tw = sub.add_parser('twk',
                        help='Tweakable wide-block encrypt/decrypt a 256-bit block (78.B). The tweak is either --context STR (the former `fpe`, tag 0x20) or --sector/--bidx (tag 0x21), never both.')
    tw.add_argument('--key',    required=True,
                    help='256-bit session key: a SESSION KEY PEM or a 0x hex file')
    tw.add_argument('--context', default=None,
                    help='Context/tweak string of any length — the former `fpe` tweak '
                         '(TODO #443). Refused together with --sector/--bidx. Given '
                         'empty it is the former `fpe` with no --context.')
    tw.add_argument('--sector', default=None,
                    help='Sector number, decimal 0 to 2^64-1 (default 0)')
    tw.add_argument('--bidx',   default=None,
                    help='Block index within sector, decimal 0 to 2^32-1 (default 0)')
    tw.add_argument('--in',    required=True, dest='in',
                    help='Input file (exactly 32 bytes)')
    tw.add_argument('--out',   default='-',
                    help='Output file (raw 32 bytes); - for stdout')
    tw.add_argument('--v3', action='store_true',
                    help='Use the NL-FSCX v3 round (TODO #255) instead of v2. '
                         'Separate subkey domain, so v3 output is not v2 output; '
                         'decrypt with --v3 too.')
    tw_mode = tw.add_mutually_exclusive_group(required=True)
    tw_mode.add_argument('--encrypt', action='store_true')
    tw_mode.add_argument('--decrypt', action='store_true')

    # oprf-blind (80)
    ob = sub.add_parser('oprf-blind',
                        help='OPRF client step 1: hash input and blind (TODO #80)')
    ob.add_argument('--in',  required=True, dest='in',
                    help='Input bytes to blind (file or - for stdin)')
    ob.add_argument('--bits', type=_dec_type('oprf-blind', '--bits', 1, 1 << 16),
                    default=KEYBITS,
                    help='GF(2^n) width: 32, 64, 128 or 256 (default 256); must be '
                         'the server key\'s n (TODO #385)')
    ob.add_argument('--out', default='-',
                    help='OPRF CLIENT STATE PEM output (keep secret; contains r + alpha)')

    # oprf-eval (80)
    oe = sub.add_parser('oprf-eval',
                        help='OPRF server step: evaluate blinded input with OPRF key (TODO #80)')
    oe.add_argument('--key', required=True,
                    help='OPRF PRIVATE KEY PEM (server key)')
    oe.add_argument('--in',  required=True, dest='in',
                    help='OPRF CLIENT STATE PEM (from oprf-blind)')
    oe.add_argument('--out', default='-',
                    help='OPRF EVALUATION PEM output')

    # oprf-unblind (80)
    ou = sub.add_parser('oprf-unblind',
                        help='OPRF client step 2: unblind server response to get PRF output (TODO #80)')
    ou.add_argument('--state', required=True,
                    help='OPRF CLIENT STATE PEM (from oprf-blind)')
    ou.add_argument('--eval',  required=True,
                    help='OPRF EVALUATION PEM (from oprf-eval)')
    ou.add_argument('--out', default='-',
                    help='PRF output as hex (default: stdout)')

    # pake-register (80)
    pr = sub.add_parser('pake-register',
                        help='aPAKE: register user and output server record PEM (TODO #80 Batch 4)')
    pr.add_argument('--key',      required=True,
                    help='OPRF PRIVATE KEY PEM (server OPRF key)')
    pr.add_argument('--username', default='user',
                    help='Username to register (default: "user")')
    pr.add_argument('--password', default=None, nargs='?', const=_PROMPT,
                    help='Password (omit, or give without a value, to be prompted '
                         'twice, echo off)')
    pr.add_argument('--password-file', default=None, dest='password_file',
                    help='Read the password from FILE (- = stdin) instead of the '
                         'command line, where other local users can see it (TODO #396)')
    pr.add_argument('--out', default='-',
                    help='PAKE RECORD PEM output')

    # pake-demo (80)
    pd = sub.add_parser('pake-demo',
                        help='aPAKE: run full register+login demo (both sides) (TODO #80 Batch 4)')
    pd.add_argument('--key',      required=True,
                    help='OPRF PRIVATE KEY PEM')
    pd.add_argument('--username', default='demo-user',
                    help='Demo username (default: "demo-user")')
    pd.add_argument('--password', default=None, nargs='?', const=_PROMPT,
                    help='Demo password (default: "demo-password"); give it without '
                         'a value to be prompted, echo off (TODO #467)')
    pd.add_argument('--password-file', default=None, dest='password_file',
                    help='Read the password from FILE (- = stdin) instead of the '
                         'command line, where other local users can see it (TODO #396)')

    # cred-issue (128)
    ci = sub.add_parser('cred-issue',
                        help='HCRED: issue a credential (Stern-F sig over user public key) (TODO #128 Batch 5)')
    ci.add_argument('--our',    required=True,
                    help='Issuer hpks-stern PRIVATE KEY PEM')
    ci.add_argument('--in',     required=True, dest='in',
                    help='User HCRED PUBLIC KEY (or PRIVATE KEY) PEM')
    ci.add_argument('--rounds', type=_dec_type('cred-issue', '--rounds', 1, _SDF_MAX_ROUNDS), default=None,
                    help=f'Stern-F rounds (default: {_HCRED_SIGN_ROUNDS} for 128-bit soundness)')
    ci.add_argument('--out',    default='-',
                    help='HCRED CREDENTIAL PEM output')

    # cred-prove (128)
    cp = sub.add_parser('cred-prove',
                        help='HCRED: generate a presentation proof (ZKBoo MPCitH) (TODO #128 Batch 5)')
    cp.add_argument('--in',     required=True, dest='in',
                    help='User HCRED PRIVATE KEY PEM')
    cp.add_argument('--msg',    default='',
                    help='Presentation nonce / message (default: empty)')
    cp.add_argument('--rounds', type=_dec_type('cred-prove', '--rounds', 1, _SDF_MAX_ROUNDS), default=None,
                    help=f'ZKBoo rounds (default: {_HCRED_CLI_ROUNDS} for 128-bit soundness)')
    cp.add_argument('--out',    default='-',
                    help='HCRED PROOF PEM output')

    # cred-verify (128)
    cv = sub.add_parser('cred-verify',
                        help='HCRED: verify a presentation proof (and optional credential) (TODO #128 Batch 5)')
    cv.add_argument('--proof',   required=True,
                    help='HCRED PROOF PEM')
    cv.add_argument('--pubkey',  required=True,
                    help='User HCRED PUBLIC KEY (or PRIVATE KEY) PEM')
    cv.add_argument('--cred',    default=None,
                    help='HCRED CREDENTIAL PEM (optional; verify issuer binding)')
    cv.add_argument('--issuer',  default=None,
                    help='Issuer hpks-stern PUBLIC KEY PEM (required with --cred)')
    cv.add_argument('--msg',     default='',
                    help='Presentation nonce / message (must match cred-prove --msg)')
    cv.add_argument('--min-rounds', type=_dec_type('cred-verify', '--min-rounds', 1, _SDF_MAX_ROUNDS), default=None, dest='min_rounds',
                    help='Refuse a proof or credential declaring fewer Fiat-Shamir rounds '
                         '(default: the 128-bit count, 219 for the proof and 206 for the '
                         'credential, which grinds 8 bits; TODO #364, #500)')

    return p


_DISPATCH = {
    'genpkey': cmd_genpkey,
    'pkey':    cmd_pkey,
    'kex':     cmd_kex,
    'enc':     cmd_enc,
    'dec':     cmd_dec,
    'sign':    cmd_sign,
    'verify':  cmd_verify,
    'encfile': cmd_encfile,
    'decfile': cmd_decfile,
    'dgst':    cmd_dgst,
    'rand':         cmd_rand,
    'twk':          cmd_twk,
    'oprf-blind':     cmd_oprf_blind,
    'oprf-eval':      cmd_oprf_eval,
    'oprf-unblind':   cmd_oprf_unblind,
    'pake-register':  cmd_pake_register,
    'pake-demo':      cmd_pake_demo,
    'threshold-commit':    cmd_threshold_commit,
    'threshold-aggregate': cmd_threshold_aggregate,
    'threshold-respond':   cmd_threshold_respond,
    'threshold-combine':   cmd_threshold_combine,
    'cred-issue':  cmd_cred_issue,
    'cred-prove':  cmd_cred_prove,
    'cred-verify': cmd_cred_verify,
    'shell':       lambda args: _run_shell(),
}

# TODO #467: True while the interactive shell runs, so it cannot nest.
_IN_SHELL = False


def _run_shell():
    """Start the interactive shell (src/python/herradura_shell.py).  It refuses unless
    stdin and stdout are both terminals."""
    import herradura_shell as shell
    sys.exit(shell.run(sys.modules[__name__]))


def main(argv=None):
    """One CLI invocation.  *argv* is the argument list without the program
    name; None reads sys.argv.  The interactive shell calls main(argv) once per
    action, so a shell action and the one-shot command are the same code."""
    full = sys.argv if argv is None else ['herradura'] + list(argv)
    _fpe_renamed(full)              # TODO #443, before argparse
    # TODO #467: a bare `herradura` starts the shell only when stdin AND stdout
    # are terminals; from a pipe, a redirect, CI or the MCP server it still
    # prints usage and exits 2.  `-i` / `--interactive` alone asks for it.
    if argv is None and (full[1:] in (['-i'], ['--interactive']) or
                         (len(full) == 1 and sys.stdin.isatty() and sys.stdout.isatty())):
        _run_shell()
    parser = build_parser()
    args   = parser.parse_args(full[1:])
    # TODO #422: HPKS-Ring is forgeable with no secret key (#415); sign and
    # verify refuse it before any file is read, until the redesign.
    # TODO #366: every key flag's label, against the generated table.
    _check_key_labels(args.cmd, getattr(args, 'algo', '') or '',
                      {'--' + k.replace('_', '-'): v for k, v in vars(args).items()
                       if isinstance(v, str)})
    try:
        _DISPATCH[args.cmd](args)
    except ValueError as e:
        # ValueError is the codec's declared "this artifact is malformed"
        # signal.  A rejection has to reach the user as a one-line diagnostic,
        # not a traceback (TODO #275 / tests/cli/lib_malformed.sh).  Deliberately
        # narrow: every other exception still surfaces with its traceback, so
        # this cannot tidy away a genuine bug.
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        # A missing or unreadable input file is the user's mistake, not a bug:
        # one line, like the other three CLIs (TODO #367).
        print(f"error: {e.filename or ''}: {e.strerror or e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
