# HerraduraCli/primitives.py — loads the Herradura suite and re-exports symbols (v1.9.15)
# Uses importlib.util to load a file with spaces in its name without renaming it.
import importlib.util
import os

_SUITE_PATH = os.path.normpath(
    os.path.join(os.path.dirname(__file__), '..', 'Herradura cryptographic suite.py')
)


def _load_suite():
    spec = importlib.util.spec_from_file_location('herradura_suite', _SUITE_PATH)
    mod  = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_s = _load_suite()

# ── Primitive functions ──────────────────────────────────────────────────────
BitArray               = _s.BitArray
fscx_revolve           = _s.fscx_revolve
nl_fscx_revolve_v1     = _s.nl_fscx_revolve_v1
nl_fscx_revolve_v2     = _s.nl_fscx_revolve_v2
nl_fscx_revolve_v2_inv = _s.nl_fscx_revolve_v2_inv
nl_v2_key_is_valid     = _s.nl_v2_key_is_valid
nl_fscx_revolve_v3     = _s.nl_fscx_revolve_v3      # TODO #255
nl_fscx_revolve_v3_inv = _s.nl_fscx_revolve_v3_inv
v3_rows                = _s.v3_rows
gf_mul                 = _s.gf_mul
gf_pow                 = _s.gf_pow
hfscx_256              = _s.hfscx_256
hfscx_256_ds           = _s.hfscx_256_ds
hmac_hfscx_256         = _s.hmac_hfscx_256
hpks_nl_challenge      = _s.hpks_nl_challenge     # TODO #348
rnl_kdf_seed           = _s.rnl_kdf_seed
hske_nla1_encrypt      = _s.hske_nla1_encrypt
hske_otp_encrypt       = _s.hske_otp_encrypt       # TODO #444
hske_otp_decrypt       = _s.hske_otp_decrypt
hske_nla1_decrypt      = _s.hske_nla1_decrypt
hske_nl_aead_encrypt   = _s.hske_nl_aead_encrypt
hske_nl_aead_decrypt   = _s.hske_nl_aead_decrypt
hske_nla3_aead_encrypt = _s.hske_nla3_aead_encrypt
hske_nla3_aead_decrypt = _s.hske_nla3_aead_decrypt
hske_nl_v2_duplex_encrypt = _s.hske_nl_v2_duplex_encrypt
hske_nl_v3_duplex_encrypt = _s.hske_nl_v3_duplex_encrypt
hske_nl_v3_duplex_decrypt = _s.hske_nl_v3_duplex_decrypt
hske_nl_v2_duplex_decrypt = _s.hske_nl_v2_duplex_decrypt
HDrbg                  = _s.HDrbg
drbg_seed              = _s.drbg_seed
drbg_generate          = _s.drbg_generate
drbg_reseed            = _s.drbg_reseed
DRBG_MAX_BLOCKS        = _s.DRBG_MAX_BLOCKS
_HFSCX256_IV_BYTES     = _s._HFSCX256_IV_BYTES
_RNL_KDF_DC_256        = _s._RNL_KDF_DC_256

# ── Ring-LWR / HKEX-RNL ─────────────────────────────────────────────────────
_rnl_keygen         = _s._rnl_keygen
_rnl_agree          = _s._rnl_agree
_rnl_hint           = _s._rnl_hint
_rnl_reconcile_bits = _s._rnl_reconcile_bits
_rnl_m_poly         = _s._rnl_m_poly
_rnl_rand_poly      = _s._rnl_rand_poly
_rnl_poly_add       = _s._rnl_poly_add
_rnl_lift           = _s._rnl_lift
_rnl_poly_mul       = _s._rnl_poly_mul
# TODO #261: the peer-m_blind substitution guard.  C/Go/Java carried it in the
# suite; Python had only a private copy in the CLI, so it is re-exported here
# rather than reimplemented there.
rnl_validate_m_blind = _s.rnl_validate_m_blind
rnl_validate_pub     = _s.rnl_validate_pub       # TODO #371
gf_pub_is_valid      = _s.gf_pub_is_valid        # TODO #371
# TODO #261 (v6.1.0): the HKEX-RNL session KDF, the same placement asymmetry one
# release later — C and Java had it in the suite, Go and Python only in their CLIs.
rnl_contributory_kdf = _s.rnl_contributory_kdf

# ── HPKS / HPKS-NL Schnorr signing (TODO #308) ───────────────────────────────
hpks_sign                 = _s.hpks_sign
hpks_nl_sign              = _s.hpks_nl_sign

# ── Stern-F (code-based PQC) ─────────────────────────────────────────────────
stern_f_keygen            = _s.stern_f_keygen
hpks_stern_f_sign         = _s.hpks_stern_f_sign
hpks_stern_f_verify       = _s.hpks_stern_f_verify
hpks_stern_ring_sign      = _s.hpks_stern_ring_sign
hpks_stern_ring_verify    = _s.hpks_stern_ring_verify
hpke_stern_f_encap_with_e = _s.hpke_stern_f_encap_with_e
hpke_stern_f_decap        = _s.hpke_stern_f_decap

# ── ZKP-RNL: Ring-LWR Σ-protocol ─────────────────────────────────────────────
rnl_sigma_sign   = _s.rnl_sigma_sign
rnl_sigma_verify = _s.rnl_sigma_verify

# ── ZKP-NL: NL-FSCX ZKBoo ────────────────────────────────────────────────────
zkp_nl_keygen    = _s.zkp_nl_keygen
zkp_nl_prove     = _s.zkp_nl_prove
zkp_nl_verify    = _s.zkp_nl_verify
zkp_nl_prove_pp  = _s.zkp_nl_prove_pp
zkp_nl_verify_pp = _s.zkp_nl_verify_pp

# ── Module-level constants ───────────────────────────────────────────────────
KEYBITS = _s.KEYBITS          # default key width (256)
GF_POLY = _s.GF_POLY          # irreducible poly dict keyed by bit width
GF_GEN  = _s.GF_GEN           # DH generator (3)
gf_gen_order = _s.gf_gen_order  # ord(g) per width (TODO #423)
ORD     = _s.ORD               # group order = 2^KEYBITS − 1
RNLN   = _s.RNLN              # Ring-LWR ring dimension (1024; NOT the key width)
RNLQ   = _s.RNLQ              # Ring-LWR prime modulus (65537)
RNLP   = _s.RNLP              # Ring-LWR public-key rounding modulus (4096)
RNLPP  = _s.RNLPP             # Ring-LWR reconciliation modulus (2)
RNLB   = _s.RNLB              # Ring-LWR CBD eta (1)
I_VALUE = _s.I_VALUE          # FSCX encrypt steps (KEYBITS/4 = 64)
R_VALUE = _s.R_VALUE          # FSCX decrypt steps (3*KEYBITS/4 = 192)
R3_VALUE = _s.R3_VALUE        # NL-FSCX v3 rounds (5*KEYBITS/8 = 160)
I3_VALUE = _s.I3_VALUE        # NL-FSCX v3 duplex sponge rounds (5*KEYBITS/16 = 80)
SDFT   = _s.SDFT              # Stern-F error weight t
SDFNR  = _s.SDFNR             # Stern-F parity-check rows
SDFR   = _s.SDFR              # Stern-F Fiat-Shamir rounds
_ZKP_NL_DEFAULT_N   = _s._ZKP_NL_DEFAULT_N    # ZKBoo CLI default bit width (8)
_ZKP_NL_PROD_ROUNDS = _s._ZKP_NL_PROD_ROUNDS  # ZKBoo production rounds (219)
_ZKP_NL_MAX_N       = _s._ZKP_NL_MAX_N        # ZKP-NL WIRE width cap (64), TODO #283

# ── 78.A FPE / 78.B Tweakable / 78.J Accumulator ───────────────────────────
fpe_encrypt   = _s.fpe_encrypt
fpe_v3_encrypt = _s.fpe_v3_encrypt
fpe_v3_decrypt = _s.fpe_v3_decrypt
twk_v3_encrypt = _s.twk_v3_encrypt
twk_v3_decrypt = _s.twk_v3_decrypt
fpe_decrypt   = _s.fpe_decrypt
twk_encrypt   = _s.twk_encrypt
twk_decrypt   = _s.twk_decrypt
haccum_leaf   = _s.haccum_leaf
haccum_node   = _s.haccum_node
haccum_root   = _s.haccum_root
haccum_prove  = _s.haccum_prove
haccum_verify = _s.haccum_verify

# ── 78.H Masking / 78.C Ratchet ─────────────────────────────────────────────
fscx_revolve_masked  = _s.fscx_revolve_masked
hske_encrypt_masked  = _s.hske_encrypt_masked
hske_decrypt_masked  = _s.hske_decrypt_masked
ratchet_init         = _s.ratchet_init
ratchet_advance      = _s.ratchet_advance

# ── 80 OPRF ──────────────────────────────────────────────────────────────────
oprf_keygen          = _s.oprf_keygen
oprf_blind           = _s.oprf_blind
oprf_eval            = _s.oprf_eval
oprf_unblind         = _s.oprf_unblind
oprf_direct          = _s.oprf_direct

# ── 80 aPAKE ─────────────────────────────────────────────────────────────────
hpake_register       = _s.hpake_register
hpake_login_demo     = _s.hpake_login_demo

# ── 98 HPKS-T threshold Schnorr ──────────────────────────────────────────────
hpkst_aggregate_pubkeys = _s.hpkst_aggregate_pubkeys
hpkst_nonce_coeff       = _s.hpkst_nonce_coeff      # TODO #466
hpkst_sign              = _s.hpkst_sign
hpkst_verify            = _s.hpkst_verify

# ── 97 HPKS-XMSS-F ───────────────────────────────────────────────────────────
hpks_wots_keygen     = _s.hpks_wots_keygen
hpks_wots_sign       = _s.hpks_wots_sign
hpks_wots_verify     = _s.hpks_wots_verify
hpks_wots_recover_pk = _s.hpks_wots_recover_pk
hpks_xmss_keygen     = _s.hpks_xmss_keygen
hpks_xmss_sign       = _s.hpks_xmss_sign
hpks_xmss_verify     = _s.hpks_xmss_verify
_WOTS_L              = _s._WOTS_L
_wots_pk_bytes       = _s._wots_pk_bytes

# ── 128 HCRED hybrid credential ───────────────────────────────────────────────
hcred_phi            = _s.hcred_phi
hcred_user_keygen    = _s.hcred_user_keygen
hcred_syndrome       = _s.hcred_syndrome
hcred_prove          = _s.hcred_prove
hcred_verify         = _s.hcred_verify
hcred_issue          = _s.hcred_issue
hcred_cred_verify    = _s.hcred_cred_verify
_HCRED_DEFAULT_N     = _s._HCRED_DEFAULT_N
_HCRED_DEMO_ROUNDS   = _s._HCRED_DEMO_ROUNDS

# ── HPKE-RNL-KEM: LWR KEM on HKEX-RNL's ring (TODO #455) ───────────────────
rnl_kem_keygen       = _s.rnl_kem_keygen
rnl_kem_encap        = _s.rnl_kem_encap
rnl_kem_decap        = _s.rnl_kem_decap
RNL_KEM_P            = _s.RNL_KEM_P
RNL_KEM_T            = _s.RNL_KEM_T
RNL_KEM_PKBYTES      = _s.RNL_KEM_PKBYTES
RNL_KEM_CTBYTES      = _s.RNL_KEM_CTBYTES
RNL_KEM_SEEDBYTES    = _s.RNL_KEM_SEEDBYTES

# ── QC-MDPC Niederreiter KEM + BGF decoder (TODO #126, Batch 2) ──────────────
qcmdpc_keygen        = _s.qcmdpc_keygen
qcmdpc_encap         = _s.qcmdpc_encap
qcmdpc_bgf_decode    = _s.qcmdpc_bgf_decode
qcmdpc_decap_bgf     = _s.qcmdpc_decap_bgf
_QCMDPC_R            = _s._QCMDPC_R
_QCMDPC_D            = _s._QCMDPC_D
_QCMDPC_T            = _s._QCMDPC_T
_QCMDPC_MBYTES       = _s._QCMDPC_MBYTES
_qcp_inv             = _s._qcp_inv
_qcp_mul             = _s._qcp_mul
