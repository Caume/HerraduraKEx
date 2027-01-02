'''
    Herradura Cryptographic Suite

    Copyright (C) 2024-2026 Omar Alejandro Herrera Reyna

    This program is free software: you can redistribute it and/or modify
    it under the terms of the MIT License or the GNU General Public License
    as published by the Free Software Foundation, either version 3 of the License,
    or (at your option) any later version.

    Under the terms of the GNU General Public License, please also consider that:

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.

    --- v1.9.77: HCRED commit binds statement hash — deterministic replay rejection (TODO #128 Batch 4a) ---
    --- v1.9.76: HCRED-KKW — preprocessing-model MPCitH transcript, ~11x smaller (TODO #128 Batch 3) ---
    --- v1.9.75: HCRED unified circuit — in-circuit Ring-LWR check, same-s linkage (TODO #128 Batch 2) ---
    --- v1.9.74: HCRED — hybrid Ring-LWR + Stern-F credential, Batch 1 (TODO #128) ---
    --- v1.9.16: HPKS-Stern-Ring — OR-composed Stern ring signature (TODO #78.I) ---
    --- v1.8.0: KDF domain constant — seed = ROL(K,n/8) XOR _RNL_KDF_DC_256 for HSKE-NL-A1 and HKEX-RNL (TODO #38) ---
    --- v1.7.3: NumPy NTT acceleration — ~10× speedup on _rnl_poly_mul (TODO #40) ---
    --- v1.5.41: rnl_lift centered rounding across all targets (TODO #37) ---
    --- v1.5.40: Constant-time audit — branchless stern_apply_perm + non-CT docs (TODO #41) ---
    --- v1.5.23: HerraduraCli — OpenSSL-style Python CLI (TODO #25); tests/cli shell test suite ---
    --- v1.5.20: HPKE-Stern-F N=256 known-e' demo; multi-size standardization ---
    --- v1.5.18: HPKS-Stern-F / HPKE-Stern-F — code-based PQC (SD + NL-FSCX v1 PRF) ---

    Adds HPKS-Stern-F (Stern identification + Fiat-Shamir, §11.8.4) and HPKE-Stern-F
    (Niederreiter KEM). Security of HPKS-Stern-F reduces to SD(N,t) [NP-complete,
    BMvT 1978] plus NL-FSCX v1 PRF — the only complete chain to a studied hard
    problem in the suite (Theorem 17, SecurityProofs-5.md §11.8.4).
    Replaces the GF(2^n)* discrete-log base that Shor's algorithm breaks in HPKS-NL
    and HPKE-NL.  Parameters: N=n, n_rows=n/2, t=n/16 (16 at n=256), SDFR=32 rounds
    (demo; production requires ≥206 for 128-bit soundness, with 8 bits of grinding).

    --- v1.5.13: HSKE-NL-A1 seed fix — ROL(base, n/8) breaks counter=0 step-1 degeneracy ---

    HSKE-NL-A1 keystream: seed = base.rotated(n/8); ks = nl_fscx_revolve_v1(seed, base^ctr, n/4).
    When A=B=base (counter=0), fscx(base,base)=0 so step 1 was a pure rotation (linear).
    ROL(base,n/8) ensures seed!=base, activating full carry non-linearity from step 1.
    Same degeneracy pattern fixed for HKEX-RNL KDF in v1.5.10; now applied consistently.

    --- v1.5.10: HKEX-RNL KDF seed fix — ROL(K, n/8) breaks step-1 degeneracy ---

    HKEX-RNL KDF now derives the initial state as seed = ROL(K, n/8) instead of
    using K directly:
      seed = ROL(K, n/8)
      sk   = nl_fscx_revolve_v1(seed, K, n/4)
    When A0 = B = K, fscx(K,K) = 0, making step 1 a pure rotation (linear in K).
    ROL(K, n/8) ensures seed != K, so fscx(seed, K) != 0 and full non-linear carry
    mixing is active from the very first step.

    --- v1.5.9: HSKE-NL-A1 per-session nonce; nl_fscx_revolve_v2_inv delta precompute ---

    HSKE-NL-A1 now generates a random per-session nonce N and derives the session
    key base as K XOR N (transmitted alongside ciphertext).  Eliminates keystream
    reuse when the same long-term key K is used across sessions.

    nl_fscx_revolve_v2_inv precomputes delta(B) once before the loop; loop body:
    z = y - delta; y = B XOR _m_inv(z).  Eliminates per-step multiply-and-rotate.

    --- v1.5.7: precomputed M^{-1} for nl_fscx_v2_inv ---

    _m_inv now computes the rotation table for M^{-1} = M^{n/2-1} once on first call
    (bootstrapping from fscx_revolve(1, 0, n/2-1)), caches it per bit-size, then applies
    M^{-1}(X) as XOR of ROL(X,k) for each k in the table.  Reduces each inverse step
    from n/2-1 FSCX iterations to ~2n/3 XOR-rotation pairs.

    --- v1.5.6: rnl_rand_poly bias fix — 3-byte rejection sampling ---

    _rnl_rand_poly now uses 24-bit rejection sampling (threshold = (1<<24) - (1<<24)%q)
    to eliminate the ~1/2^32 modular bias introduced by the previous 4-byte draw.

    --- v1.5.4: NTT-based negacyclic polynomial multiplication (O(n log n)) ---

    _rnl_poly_mul now uses a Cooley-Tukey NTT over Z_{65537} (a Fermat prime, 2^16+1)
    with a negacyclic twist (ψ = 3^((q-1)/(2n)), primitive 2n-th root of unity).
    Replaces the O(n²) schoolbook multiply: ~32× speedup at n=256.

    --- v1.5.3: HKEX-RNL secret sampler upgraded to CBD(eta=1) ---

    HKEX-RNL secret polynomial now uses a centered binomial distribution CBD(eta=1)
    instead of the previous uniform {0,1} sampler.  CBD(1) produces coefficients in
    {-1, 0, 1} with zero mean and probabilities {1/4, 1/2, 1/4}, matching the Kyber
    baseline for proper Ring-LWR hardness.  The max coefficient magnitude is unchanged
    (1), so the noise budget and parameter set are unaffected.

    --- v1.5.0: NL-FSCX non-linear extension and PQC protocols ---

    Adds two NL-FSCX primitives and five PQC-hardened protocol variants
    alongside the existing classical (non-PQC) algorithms (kept for reference).

    NL-FSCX v1:  nl_fscx_v1(A,B) = fscx(A,B) XOR ROL((A+B) mod 2^n, n/4)
      Injects integer-carry non-linearity.  Not bijective in A — for one-way
      use only (counter-mode HSKE, HKEX KDF, HPKS challenge hash).

    NL-FSCX v2:  nl_fscx_v2(A,B) = (fscx(A,B) + ROL(B*(B+1)//2, n/4)) mod 2^n
      B-only additive offset; bijective in A with closed-form inverse.
      Used for revolve-mode HSKE and HPKE where decryption is required.

    PQC protocol variants (C3 hybrid assignment):
      HSKE-NL-A1  — counter-mode HSKE with NL-FSCX v1 keystream
      HSKE-NL-A2  — revolve-mode HSKE with NL-FSCX v2 (invertible)
      HKEX-RNL    — Ring-LWR key exchange (conjectured quantum-resistant; n=1024)
      HPKS-NL     — Schnorr with HFSCX-256-DS challenge (linear preimage hardened)
      HPKE-NL     — El Gamal with NL-FSCX v2 encryption/decryption

    Classical protocols (not PQC — kept for reference and comparison):
      HKEX-GF     — Diffie-Hellman over GF(2^n)* (broken by Shor's algorithm)
      HSKE        — fscx_revolve symmetric encryption (linear key recovery)
      HPKS        — Schnorr with fscx_revolve challenge (linear challenge)
      HPKE        — El Gamal + fscx_revolve (linear encryption)

    --- v1.4.0: HKEX-GF (Diffie-Hellman over GF(2^n)*) ---

    The broken fscx_revolve_n-based HKEX is replaced with HKEX-GF: a correct
    Diffie-Hellman key exchange over the multiplicative group GF(2^n)*.

    HKEX-GF protocol:
    - Pre-agreed: generator g=3 (polynomial x+1), irreducible poly p(x)
    - Alice: private scalar a -> public C = g^a in GF(2^n)*
    - Bob:   private scalar b -> public C2 = g^b
    - Shared key: sk = C2^a = C^b = g^{ab}  (DH commutativity in GF(2^n)*)
    Security rests on the hardness of DLP in GF(2^n)*, not on orbit structure.
    NOTE: DLP in GF(2^n)* is vulnerable to Shor's algorithm on quantum computers.

    --- v1.3.2: performance and readability ---
    --- v1.3: BitArray (multi-byte parameter support) ---

    Library usage
    ─────────────
    This file is importable as a Python module.  Because the filename contains
    spaces, use importlib to load it:

        import importlib.util, pathlib
        _spec = importlib.util.spec_from_file_location(
            "herradura",
            pathlib.Path(__file__).parent / "src/python/herradura_suite.py")
        h = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(h)

    Public API (no underscore prefix):
        BitArray, fscx, fscx_revolve
        gf_mul, gf_pow
        nl_fscx_v1, nl_fscx_revolve_v1
        nl_fscx_v2, nl_fscx_v2_inv, nl_fscx_revolve_v2, nl_fscx_revolve_v2_inv
        nl_fscx_v3, nl_fscx_v3_inv, nl_fscx_revolve_v3, nl_fscx_revolve_v3_inv
        hfscx_256
        hske_nl_aead_encrypt, hske_nl_aead_decrypt  (HSKE-NL-AEAD, TODO #95)
        hske_nl_v2_duplex_encrypt, hske_nl_v2_duplex_decrypt  (HSKE-NL-V2-Duplex, TODO #95 Option 2)
        hske_nl_v3_duplex_encrypt, hske_nl_v3_duplex_decrypt  (HSKE-NL-V3-Duplex, TODO #255)
        fpe_encrypt, fpe_decrypt, twk_encrypt, twk_decrypt  (TODO #78.A/#78.B)
        fpe_v3_encrypt, fpe_v3_decrypt, twk_v3_encrypt, twk_v3_decrypt  (TODO #255)
        drbg_seed, drbg_generate, drbg_reseed  (HDRBG forward-secure DRBG, TODO #96)
        stern_f_keygen, hpks_stern_f_sign, hpks_stern_f_verify
        hpke_stern_f_encap, hpke_stern_f_decap
        hkex_rnl_keygen, hkex_rnl_agree  (public aliases added in v1.7.4)
        rnl_sigma_sign, rnl_sigma_verify  (ZKP-RNL: Ring-LWR Σ-protocol)
        zkp_nl_keygen, zkp_nl_prove, zkp_nl_verify  (ZKP-NL: NL-FSCX ZKBoo)
        hcred_phi, hcred_user_keygen, hcred_syndrome, hcred_issue,
        hcred_cred_verify, hcred_prove, hcred_verify  (HCRED hybrid credential, TODO #128)
        oprf_keygen, oprf_blind, oprf_eval, oprf_unblind, oprf_direct  (OPRF: 2HashDH over GF(2^n)*)
        hpake_register, hpake_login_demo  (aPAKE: HKEX-RNL + ZKBoo + OPRF augmented PAKE)

    Key module constants: KEYBITS, I_VALUE, R_VALUE, R3_VALUE, I3_VALUE,
        GF_POLY, GF_GEN, ORD,
        RNLN, RNLQ, RNLP, RNLPP, RNLB, SDFNR, SDFT, SDFR.

    See docs/TUTORIAL.md for complete per-protocol code examples.
'''

import hmac
import itertools
import math
import os
import random
import secrets
import sys
import warnings

# --- Failure aggregation (TODO #259) ----------------------------------------
# CI has run this demo since TODO #258 (v5.2.5) and gated on its exit status,
# which catches a crash but not a wrong verdict: the demo's "+"/"-" prefix
# convention marks both genuine failures and, in the Eve bypass sections, a
# correct negative result ("Eve could not forge" is a PASS) -- and several
# 78.x/80 feature demos below print the pair inverted ("-" for pass, "+" for
# fail).  A text gate on that prefix would either miss failures or
# false-positive on expected ones.
#
# The fix mirrors tests/suite/herradura_tests.py (TODO #233): print() is
# shadowed to scan every line for an explicit "[FAIL]" marker, which every
# genuine-failure branch below now carries, so this demo exits non-zero on a
# wrong verdict, not only on a crash.  One branch is deliberately NOT tagged
# even though its prefix already reads as a failure: the HKEX-RNL "session
# key disagrees" note, a nonzero-DFR Ring-LWR reconciliation event this demo
# does not retry, not a bug -- see the site itself.
g_failures = 0
g_fail_lines = []
_emit = print


def print(*args, **kwargs):      # noqa: A001 -- deliberate builtin shadow
    """print() that also counts the failure markers passing through it."""
    global g_failures
    text = kwargs.get("sep", " ").join(str(a) for a in args)
    if "[FAIL]" in text:
        g_failures += 1
        g_fail_lines.append(text.strip())
    _emit(*args, **kwargs)


try:
    import numpy as _np
    _NUMPY = True
    _NTT_CACHE = {}   # (q, n) -> (rev, fwd_tw, inv_tw, inv_n, psi_pows, psi_inv_pows)

    def _ntt_tables(q, n):
        key = (q, n)
        if key in _NTT_CACHE:
            return _NTT_CACHE[key]
        bits = n.bit_length() - 1
        tmp = _np.arange(n, dtype=_np.int32)
        rev = _np.zeros(n, dtype=_np.int32)
        for _ in range(bits):
            rev = (rev << 1) | (tmp & 1)
            tmp >>= 1
        def _twiddles(invert):
            tables, length = [], 2
            while length <= n:
                w = pow(3, (q - 1) // length, q)
                if invert:
                    w = pow(w, q - 2, q)
                half = length >> 1
                tw = _np.empty(half, dtype=_np.int64)
                wn = 1
                for k in range(half):
                    tw[k] = wn
                    wn = wn * w % q
                tables.append(tw)
                length <<= 1
            return tables
        fwd_tw = _twiddles(False)
        inv_tw = _twiddles(True)
        inv_n  = pow(n, q - 2, q)
        psi     = pow(3, (q - 1) // (2 * n), q)
        psi_inv = pow(psi, q - 2, q)
        pw, pw_inv = 1, 1
        psi_pows     = _np.empty(n, dtype=_np.int64)
        psi_inv_pows = _np.empty(n, dtype=_np.int64)
        for i in range(n):
            psi_pows[i]     = pw
            psi_inv_pows[i] = pw_inv
            pw     = pw     * psi     % q
            pw_inv = pw_inv * psi_inv % q
        _NTT_CACHE[key] = (rev, fwd_tw, inv_tw, inv_n, psi_pows, psi_inv_pows)
        return _NTT_CACHE[key]

    def _ntt_np(arr, q, invert):
        n = len(arr)
        rev, fwd_tw, inv_tw, inv_n, _, _ = _ntt_tables(q, n)
        tables = inv_tw if invert else fwd_tw
        arr[:] = arr[rev]
        stage, length = 0, 2
        while length <= n:
            half = length >> 1
            A = arr.reshape(n // length, length)
            U = A[:, :half].copy()
            V = A[:, half:] * tables[stage] % q
            A[:, :half] = (U + V) % q
            A[:, half:] = (U - V + q) % q
            length <<= 1
            stage += 1
        if invert:
            arr *= inv_n
            arr %= q

except ImportError:
    _NUMPY = False


# ---------------------------------------------------------------------------
# Global parameters
# ---------------------------------------------------------------------------

# Key size in bits — must be a positive multiple of 8.
# Change to use a different parameter width; I_VALUE and R_VALUE scale automatically.
KEYBITS = 256
I_VALUE = KEYBITS // 4       # 64  for 256-bit
R_VALUE = 3 * KEYBITS // 4   # 192 for 256-bit
ORD     = (1 << KEYBITS) - 1  # order of GF(2^n)* (for Schnorr integer arithmetic)

# HKEX-RNL Ring-LWR parameters (see SecurityProofs-4.md §11.4)
# q=65537 (Fermat prime, fast arithmetic) gives lower noise-to-margin ratio than
# q=3329 (Kyber), ensuring reliable single-block agreement at the cost of larger
# keys.  2-bit Peikert reconciliation doubles extracted bits per coefficient.
RNLN  = 1024   # ring dimension for HKEX-RNL (TODO #223).  Distinct from KEYBITS:
               # the ring is 1024 but the derived session key stays 256 bits.
               # n=256 gives only ~32 Core-SVP bits and n=512 only ~87 (TODO #216);
               # n=768 is unsound because x^768+1 factors over Z (TODO #223).
               # x^1024+1 is the 2048th cyclotomic, irreducible over Q.
RNLQ  = 65537  # prime modulus (2^16 + 1)
RNLP  = 4096   # public-key rounding modulus.  Held at 4096 deliberately: lowering
               # it buys security bits but costs DFR (p=1024 -> ~1 failure in 1500),
               # and at n=1024 security is no longer the binding constraint.
RNLPP = 4      # reconciliation modulus (2 bits extracted per ring coefficient)
RNLB  = 1      # centered-binomial eta=1: secret coefficients drawn from CBD(1) in {-1,0,1}

# HPKS-Stern-F / HPKE-Stern-F code-based PQC parameters (SecurityProofs-5.md §11.8.4)
SDFNR = KEYBITS // 2           # parity-check rows (syndrome bits; [N, N/2, t] code, N=KEYBITS)
SDFT  = max(2, KEYBITS // 16)  # error weight t (= 16 at n=256; ≥ 2 at all widths)
SDFR  = 32                     # ⚠ DEMO ONLY: Fiat-Shamir rounds (~27-bit soundness).
                               # Production deployments MUST use rounds ≥ 206 for
                               # 128-bit soundness (⌈(λ - w) / log2(3/2)⌉ at λ=128,
                               # w = 8 grinding bits, TODO #500).
                               # Signing emits a RuntimeWarning when called below
                               # the production threshold.

# ZKP-RNL (Ring-LWR Σ-protocol) parameters (SecurityProofs-7.md §11.10.2)
_SIGMA_GAMMA        = {32: 4096, 64: 8192, 128: 8192, 256: 8192}  # mask bound γ per n
_SIGMA_T            = {32: 4,    64: 8,    128: 12,   256: 16}     # challenge weight t per n
_SIGMA_MAX_ATTEMPTS = 1000   # rejection-sampling attempts before RuntimeError

# ZKBoo (NL-FSCX MPC-in-the-head) parameters (SecurityProofs-7.md §11.10.3)
_ZKP_NL_DEFAULT_N   = 8    # default bit-width for CLI (proof ≈35 KB at R=219)
_ZKP_NL_DEMO_ROUNDS = 4    # illustration only: soundness ≈ (2/3)^4 ≈ 20%
# Upper bounds on the two ZKP-NL header fields that arrive off the wire.
# _ZKP_NL_MAX_N matches C's ZKP_NL_MAX_N, Go's ZkpNlMaxN and Java's ZkpNl.MAX_N
# (TODO #275).  Go's was 32 until TODO #279 — its shares were uint32, so 33..64
# was a width only C, Python and Java read; they are uint64 now.
_ZKP_NL_MAX_N       = 64
_ZKP_NL_MAX_ROUNDS  = 4096
_ZKP_NL_PROD_ROUNDS = 219  # ⌈128 / log₂(3/2)⌉ — required for 128-bit soundness


# ---------------------------------------------------------------------------
# BitArray — variable width, big-endian octets (TODO #314 pass 4)
#
# BITARRAY.md is the normative specification; this is its Python port, and
# KAT/bitarray.json is the conformance oracle all three converted ports are
# held to (C pass 2, Go pass 3, Python pass 4).
#
# The width is carried WITH the value and is never passed alongside it.  That
# is the whole point of the type: TODO #313's four-way divergence begins with
# two ports that were handed a declared width and ignored it, which is only
# possible when the width and the value can be separated.
#
# THE STORED FORM IS OCTETS (§1), and the reason is §1.1: an integer normalises
# away leading zero octets — precisely the information nbits exists to carry —
# and then needs a re-widening step on the way out, which is where Go's
# Bytes() went wrong before pass 3.  A bytes object has no normalisation step
# to get wrong, so `bytes` is a slice and not a reconstruction.
#
# PYTHON'S LIMB IS THE INTERPRETER'S INT, which §1 explicitly allows: "A port
# MAY operate on 32- or 64-bit limbs internally for speed, provided it
# reproduces KAT/bitarray.json octet for octet."  Python's limb simply has no
# fixed width.  That choice was MEASURED, not assumed: a pure byte-loop
# rotation at n = 256 costs 7.60 us against 0.35 us for the int form, 21x, and
# this suite already runs for half an hour.  Storing octets costs NOTHING when
# a composite primitive converts once at its boundary and iterates in the limb
# domain — fscx_revolve(256, 64) measures 100.9 us either way — and 32% when
# converted per step, which is why the revolve loops below convert once.
# ---------------------------------------------------------------------------

BA_MAX_BITS = 256          # this port's capacity (BITARRAY.md §2: at least 256)

# BITARRAY.md §5 — a closed set, spelled identically in every port.
BA_OK            = 'BA_OK'
BA_E_WIDTH       = 'E_WIDTH'
BA_E_MIXED_WIDTH = 'E_MIXED_WIDTH'
BA_E_LENGTH      = 'E_LENGTH'
BA_E_RANGE       = 'E_RANGE'
BA_E_LOSSY       = 'E_LOSSY'
BA_E_HEXDIGIT    = 'E_HEXDIGIT'
BA_E_NO_POLY     = 'E_NO_POLY'
BA_E_ENTROPY     = 'E_ENTROPY'


class BaError(Exception):
    """One of BITARRAY.md §5's eight codes, plus the operation that raised it.

    Python reports by exception where C returns a status and Go returns an
    error; the SET is what has to match, not the mechanism.
    """

    __slots__ = ('code', 'op')

    def __init__(self, code: str, op: str):
        super().__init__(f'{code} in {op}')
        self.code = code
        self.op = op


def _ba_check_width(n: int, op: str) -> None:
    """BITARRAY.md §2: a positive multiple of 8, at least 16, at most capacity.

    The floor is not arbitrary: fscx reads the octet on both sides of every
    position and degenerates below two octets, which is why C has carried
    `#if KEYBYTES < 2 / #error` since v1.3.
    """
    if not isinstance(n, int) or n <= 0 or n % 8 or n < 16 or n > BA_MAX_BITS:
        raise BaError(BA_E_WIDTH, op)


class BitArray:
    """Variable-width bit string: nbits/8 big-endian octets, b[0] most significant.

    The octet string is the canonical form and is also the suite's wire
    encoding, so no endianness conversion happens at any I/O boundary.
    """

    __slots__ = ('_nbits', '_b')

    def __init__(self, size: int, value: int = 0):
        """Build a `size`-bit array from an integer, MASKED to the width.

        The masking is deliberate and is this port's half of the bignum
        boundary — the counterpart of Go's NewBitArray, which masks for the
        same reason.  `BitArray.from_uint` is the SPECIFIED constructor and
        REJECTS an out-of-range value with E_RANGE (BITARRAY.md §4.1); the two
        are spelled differently so that "take the low bits of this integer" and
        "this value fits" cannot be the same call.
        """
        _ba_check_width(size, 'zero')
        self._nbits = size
        self._b = (int(value) & ((1 << size) - 1)).to_bytes(size // 8, 'big')

    # ── identity and the width ─────────────────────────────────────────────

    @property
    def size(self) -> int:
        """The width in bits, carried with the value."""
        return self._nbits

    # `nbits` is the name BITARRAY.md uses; `size` is the name this port has
    # used since v1.3.  Both are kept, one spelling of one field.
    nbits = size

    @property
    def nbytes(self) -> int:
        return self._nbits // 8

    @property
    def _mask(self) -> int:
        """The limb mask.  Derived, never stored: a stored mask is a second
        copy of the width and so a second thing that can disagree with it."""
        return (1 << self._nbits) - 1

    # ── construction and conversion (BITARRAY.md §4.1) ─────────────────────

    @classmethod
    def zero(cls, n: int) -> 'BitArray':
        return cls(n, 0)

    @classmethod
    def from_bytes(cls, data: bytes, n: int) -> 'BitArray':
        """Requires len(data) == n/8 EXACTLY: a length that does not match the
        declared width is E_LENGTH, not a re-interpretation."""
        _ba_check_width(n, 'from_bytes')
        if len(data) != n // 8:
            raise BaError(BA_E_LENGTH, 'from_bytes')
        ba = cls.__new__(cls)
        ba._nbits = n
        ba._b = bytes(data)
        return ba

    @classmethod
    def from_uint(cls, v: int, n: int) -> 'BitArray':
        """Rejects v >= 2^n rather than masking (BITARRAY.md §4.1): masking is
        how an out-of-range intermediate becomes a plausible in-range value
        with nothing recording that it happened."""
        _ba_check_width(n, 'from_uint')
        if not isinstance(v, int) or v < 0 or v >= (1 << n):
            raise BaError(BA_E_RANGE, 'from_uint')
        return cls.from_bytes(v.to_bytes(n // 8, 'big'), n)

    @classmethod
    def from_hex(cls, s: str, n: int) -> 'BitArray':
        _ba_check_width(n, 'from_hex')
        if len(s) != n // 4:
            raise BaError(BA_E_LENGTH, 'from_hex')
        try:
            raw = bytes.fromhex(s)
        except ValueError:
            raise BaError(BA_E_HEXDIGIT, 'from_hex') from None
        return cls.from_bytes(raw, n)

    def to_uint(self) -> int:
        """BITARRAY.md §4.1: defined for n <= 64 ONLY.

        That bound was found by pass 2 and is a correction to the
        specification, not a concession to C.  An earlier draft specified it at
        every width, which THIS port satisfies trivially because its integers
        are arbitrary-precision — and that is exactly the property the type
        exists to stop depending on.  `uint` below is the unbounded accessor
        and is named differently on purpose.
        """
        if self._nbits > 64:
            raise BaError(BA_E_RANGE, 'to_uint')
        return int.from_bytes(self._b, 'big')

    def to_bytes(self) -> bytes:
        return self._b

    def to_hex(self) -> str:
        return self._b.hex()

    def copy(self) -> 'BitArray':
        return BitArray.from_bytes(self._b, self._nbits)

    @classmethod
    def random(cls, size: int) -> 'BitArray':
        """`size` bits from os.urandom.  A short read raises rather than
        proceeding with partial entropy (BITARRAY.md §4.1)."""
        _ba_check_width(size, 'random')
        raw = os.urandom(size // 8)
        if len(raw) != size // 8:
            raise BaError(BA_E_ENTROPY, 'random')
        return cls.from_bytes(raw, size)

    # ── the bignum boundary ────────────────────────────────────────────────
    #
    # `uint` is NOT BITARRAY.md's to_uint.  It is this port's named crossing
    # between the octet string and the objects the specification does not
    # govern — Z_q coefficients, QC-MDPC dense polynomials, Stern and HCRED
    # syndromes, OPRF and threshold scalars, DER INTEGERs — which Python
    # represents as plain ints, as Go represents them as *big.Int and crosses
    # at NewBitArray / BigInt.  Keeping the two spellings apart is what makes
    # "the value fits in a machine word" and "give me the integer" different
    # questions.

    @property
    def uint(self) -> int:
        return int.from_bytes(self._b, 'big')

    @uint.setter
    def uint(self, value: int) -> None:
        self._b = (int(value) & self._mask).to_bytes(self.nbytes, 'big')

    @property
    def bytes(self) -> bytes:
        """The canonical octets.  A slice, not a reconstruction (§1.1)."""
        return self._b

    @bytes.setter
    def bytes(self, data: bytes) -> None:
        if len(data) != self.nbytes:
            raise BaError(BA_E_LENGTH, 'bytes')
        self._b = bytes(data)

    @property
    def hex(self) -> str:
        return self._b.hex()

    # ── bitwise (BITARRAY.md §4.2) ─────────────────────────────────────────

    def _same_width(self, other: 'BitArray', op: str) -> None:
        """BITARRAY.md §3: a binary operation REQUIRES equal widths.  A
        mismatch is E_MIXED_WIDTH and is NEVER coerced.

        This is the clause this port got wrong: `__xor__` returned
        `BitArray(self._size, self._val ^ other._val)` and the constructor
        masked to `self._size`, so the expression silently returned the LEFT
        operand with the right one discarded entirely (BITARRAY.md §6.2).
        """
        if not isinstance(other, BitArray):
            raise BaError(BA_E_WIDTH, op)
        if self._nbits != other._nbits:
            raise BaError(BA_E_MIXED_WIDTH, op)

    def _binop(self, other: 'BitArray', op: str, f) -> 'BitArray':
        self._same_width(other, op)
        return BitArray.from_bytes(
            f(self.uint, other.uint).to_bytes(self.nbytes, 'big'), self._nbits)

    def __xor__(self, other: 'BitArray') -> 'BitArray':
        return self._binop(other, 'xor', lambda x, y: x ^ y)

    def __and__(self, other: 'BitArray') -> 'BitArray':
        return self._binop(other, 'and', lambda x, y: x & y)

    def __or__(self, other: 'BitArray') -> 'BitArray':
        return self._binop(other, 'or', lambda x, y: x | y)

    def __invert__(self) -> 'BitArray':
        return BitArray(self._nbits, ~self.uint & self._mask)

    def __ixor__(self, other: 'BitArray') -> 'BitArray':
        self._same_width(other, 'xor')
        self._b = bytes(x ^ y for x, y in zip(self._b, other._b))
        return self

    # ── rotation and shift (BITARRAY.md §4.3) ──────────────────────────────

    def rotated(self, n: int) -> 'BitArray':
        """Rotate left by n bits, right if n < 0.  n is reduced modulo the
        width MATHEMATICALLY; Python's % already returns a non-negative
        remainder, which is the behaviour the specification requires and which
        C and Go have to correct for by hand."""
        s = n % self._nbits
        if s == 0:
            return self.copy()
        v = self.uint
        return BitArray(self._nbits, (v << s) | (v >> (self._nbits - s)))

    def rot_left(self, n: int) -> 'BitArray':
        return self.rotated(n)

    def rot_right(self, n: int) -> 'BitArray':
        return self.rotated(-n)

    def rol(self, n: int) -> None:
        """Rotate left in place."""
        self._b = self.rotated(n)._b

    def ror(self, n: int) -> None:
        """Rotate right in place."""
        self._b = self.rotated(-n)._b

    def shl(self, k: int) -> 'BitArray':
        """Numeric left shift within the width: bits past the top are
        DISCARDED, vacated positions are ZERO, and k >= n yields zero.  That
        last clause is stated rather than assumed because the expression is
        undefined behaviour in C, a panic in Go, 0 here and a ROTATION in Java
        (`<<` uses k & 63)."""
        if not isinstance(k, int) or k < 0:
            raise BaError(BA_E_RANGE, 'shl')
        if k >= self._nbits:
            return BitArray(self._nbits, 0)
        return BitArray(self._nbits, (self.uint << k) & self._mask)

    def shr(self, k: int) -> 'BitArray':
        if not isinstance(k, int) or k < 0:
            raise BaError(BA_E_RANGE, 'shr')
        if k >= self._nbits:
            return BitArray(self._nbits, 0)
        return BitArray(self._nbits, self.uint >> k)

    # ── width change (BITARRAY.md §4.4) ────────────────────────────────────

    def truncate(self, m: int) -> 'BitArray':
        """Keep the HIGH m bits — the big-endian PREFIX.

        A SLICE, which is the whole argument for the rule: truncating a
        big-endian octet string is slicing, where low-bit truncation is
        arithmetic, and arithmetic is where the four ports diverged (TODO
        #313).  This port already took the high bits, by `DC >> (256 - n)`;
        what changes is that it is now one named operation instead of an
        expression written at the call site.
        """
        _ba_check_width(m, 'truncate')
        if m > self._nbits:
            raise BaError(BA_E_WIDTH, 'truncate')
        return BitArray.from_bytes(self._b[:m // 8], m)

    def extend(self, m: int) -> 'BitArray':
        """Append (m - n)/8 zero octets on the LOW side."""
        _ba_check_width(m, 'extend')
        if m < self._nbits:
            raise BaError(BA_E_WIDTH, 'extend')
        return BitArray.from_bytes(self._b + bytes((m - self._nbits) // 8), m)

    def resize_exact(self, m: int) -> 'BitArray':
        """The operation protocol code should reach for: a narrowing that would
        discard a set bit is E_LOSSY, not a result."""
        _ba_check_width(m, 'resize_exact')
        if m >= self._nbits:
            return self.extend(m)
        if any(self._b[m // 8:]):
            raise BaError(BA_E_LOSSY, 'resize_exact')
        return self.truncate(m)

    # ── comparison and inspection (BITARRAY.md §4.5) ───────────────────────

    def __eq__(self, other: object) -> bool:
        """Width AND value.  A width mismatch is False rather than an error: an
        equality test is a question, not an operation on a shared width."""
        if isinstance(other, BitArray):
            return self._nbits == other._nbits and self._b == other._b
        return NotImplemented

    def __hash__(self):
        return hash((self._nbits, self._b))

    def compare(self, other: 'BitArray') -> int:
        """-1 / 0 / +1, unsigned big-endian lexicographic."""
        self._same_width(other, 'compare')
        a, b = self.uint, other.uint
        return (a > b) - (a < b)

    # CONSTANT TIME, and what it does and does not mean here.  BITARRAY.md §4
    # marks equal / compare / is_zero / popcount / bit CT, meaning branch-free
    # in the operands' VALUES.  C and Go implement that literally (accumulate
    # every octet, no early exit).  Python cannot: its arbitrary-precision int
    # is not constant-time and neither is `bytes.__eq__`, which short-circuits.
    # That is why the suite reaches for hmac.compare_digest at the places where
    # constant time is load-bearing — the AEAD tag check — rather than relying
    # on this type, and the marking is kept here as a statement about the
    # SPECIFIED operation rather than a claim about this port.

    def is_zero(self) -> bool:
        return not any(self._b)

    def popcount(self) -> int:
        return bin(int.from_bytes(self._b, 'big')).count('1')

    def bit(self, i: int) -> int:
        """Bit i counted from the LSB: i = 0 is the low bit of the last octet."""
        if not isinstance(i, int) or i < 0 or i >= self._nbits:
            raise BaError(BA_E_RANGE, 'bit')
        return (self._b[self.nbytes - 1 - i // 8] >> (i % 8)) & 1

    def __str__(self) -> str:
        return f'0x{self.hex}'

    def __repr__(self) -> str:
        return f'BitArray({self._nbits}, 0x{self.hex})'

# ---------------------------------------------------------------------------
# FSCX functions (classical — linear map M = I + ROL + ROR over GF(2))
# ---------------------------------------------------------------------------

def fscx(A: BitArray, B: BitArray) -> BitArray:
    """Full Surroundings Cyclic XOR: A ^ B ^ ROL(A) ^ ROL(B) ^ ROR(A) ^ ROR(B).

    Does not mutate its inputs.  Written over the limb rather than as six
    BitArray operations: the octet form is canonical (BITARRAY.md §1) but a
    COMPOSITE primitive converts once at its boundary and iterates in the limb
    domain, which is what makes storing octets cost nothing — measured at
    fscx_revolve(256, 64), 100.9 us either way, against +32% when the
    conversion is paid per step.  A width mismatch is E_MIXED_WIDTH (§3).
    """
    A._same_width(B, 'fscx')
    n    = A.size
    mask = (1 << n) - 1
    a, b = A.uint, B.uint
    rot  = lambda v, s: ((v << s) | (v >> (n - s))) & mask
    return BitArray(n, a ^ b ^ rot(a, 1) ^ rot(b, 1) ^ rot(a, n - 1) ^ rot(b, n - 1))


# --- Closed-form FSCX_REVOLVE (TODO #213) -----------------------------------
#
# FSCX and FSCX_REVOLVE keep their definitions exactly; what follows is an
# evaluation strategy, not a redefinition.  Identify an n-bit BitArray with a
# polynomial in GF(2)[x]/(x^n + 1), bit j <-> coefficient of x^j, so that
# ROL(v, s) = x^s * v and ROR(v, s) = x^-s * v.  Then
#
#     FSCX(A, B) = M * (A + B),      M = 1 + x + x^(n-1)
#
# and iterating it with B held constant telescopes to
#
#     FSCX_REVOLVE(A, B, i) = M^i * A + T_i * B,   T_i = M * S_i
#
# The saving comes from a fact specific to characteristic 2: squaring is the
# Frobenius endomorphism, so
#
#     M^(2^u) = 1 + x^(2^u) + x^-(2^u)
#
# stays a THREE-term polynomial no matter how large u is.  Multiplying by it is
# two rotations and two XORs — the same shape as one FSCX step, just with a
# stride of 2^u instead of 1.  So no dense polynomial multiplication is needed
# anywhere: M^i costs one sparse step per set bit of i, and S_i =
# sum_{j=0..i-1} M^j costs one sparse step per bit of i plus one more per set
# bit.  At the deployed n=256 that is 10 sparse steps for i = n/4 = 64
# (encrypt) and 13 for r = 3n/4 = 192 (decrypt), against 64 and 192 FSCX
# rounds.  Total O(log i) rotate-XOR steps instead of O(i).
#
# S_i and T_i are named as in SecurityProofsCode/fscx_revolve_corank.py.
#
# This applies only to classical FSCX_REVOLVE.  The NL-FSCX variants are
# non-linear by construction — no such telescoping exists for them — and stay
# iterative, which is where the cost gap between the classical and NL protocols
# comes from.


def _m_pow2_mul(v: int, s: int, n: int, mask: int) -> int:
    """M^(2^u) * v in GF(2)[x]/(x^n + 1) = v ^ ROL(v, s) ^ ROR(v, s).

    s = 2^u mod n is passed in already reduced.  s == 0 means M^(2^u) collapses
    to 1 + 1 + 1 = 1, the identity, so v is returned unchanged.
    """
    if s == 0:
        return v
    return (v ^ (v << s) ^ (v >> (n - s)) ^ (v >> s) ^ (v << (n - s))) & mask


def _one_plus_m_pow2_mul(v: int, s: int, n: int, mask: int) -> int:
    """(1 + M^(2^u)) * v = ROL(v, s) ^ ROR(v, s).

    The constant terms cancel, so this is even sparser than _m_pow2_mul: two
    rotations and one XOR.  s == 0 makes 1 + M^(2^u) = 1 + 1 = 0.
    """
    if s == 0:
        return 0
    return ((v << s) ^ (v >> (n - s)) ^ (v >> s) ^ (v << (n - s))) & mask


def fscx_revolve(A: BitArray, B: BitArray, steps: int, verbose: bool = False) -> BitArray:
    """Iterate fscx(A, B) `steps` times with B held constant.

    Evaluated in closed form, O(log steps) rotate-XOR steps rather than
    O(steps) — bit-identical to the loop (TODO #213).  `verbose` still walks the
    loop, since it prints every intermediate state.
    """
    if verbose:
        result = A.copy()
        for step in range(steps):
            result = fscx(result, B)
            print(f"Step {step + 1}: {result.hex}")
        return result

    if steps <= 0:
        return A.copy()

    n = A.size
    mask = (1 << n) - 1

    # M^steps * A, and the stride table 2^u mod n built by doubling alongside
    # it so nothing has to be reduced from a huge shift.
    a = A.uint
    strides = []
    s = 1 % n
    rem = steps
    while rem:
        strides.append(s)
        if rem & 1:
            a = _m_pow2_mul(a, s, n, mask)
        rem >>= 1
        s = (s * 2) % n

    # S_steps * B, from the recurrence
    #     S_k(Y) = (1 + Y) * S_{k//2}(Y^2) + [k odd] * (Y^2)^(k//2)
    # walked from the deepest level up.  With Y = M^(2^u) at level u, both
    # multipliers are sparse, and k at level u is just steps >> u.  `acc` carries
    # S_k(Y) * B; `q` carries the correction term (Y^2)^(k//2) * B = M^(2^u k) * B.
    acc, q = 0, B.uint
    for u in range(len(strides) - 1, -1, -1):
        s = strides[u]
        acc = _one_plus_m_pow2_mul(acc, s, n, mask)
        if (steps >> u) & 1:
            acc ^= q
            q = _m_pow2_mul(q, s, n, mask)

    # T_steps * B = M * (S_steps * B)
    return BitArray(n, a ^ _m_pow2_mul(acc, strides[0], n, mask))


# ---------------------------------------------------------------------------
# GF(2^n) field arithmetic — XOR + left-shift only (classical)
# ---------------------------------------------------------------------------
# Primitive polynomials (lower n bits; the x^n coefficient is implicit).
GF_POLY = {32: 0x00400007, 64: 0x0000001B, 128: 0x00000087, 256: 0x00000425}
GF_GEN  = 3   # g = x+1 in GF(2^n)[x]; DH correctness holds for any non-zero g
# TODO #423: g generates all of GF(2^n)* at n = 64 and 256, but only a subgroup of
# index 15 at n = 32 and index 3 at n = 128 (under GF_POLY).  g^s depends on s
# mod ord(g) only, so an HPKS scalar is reduced mod ord(g) when signed and must
# lie below it when verified; otherwise s + ord(g) was a second encoding.
GF_GEN_INDEX = {32: 15, 64: 1, 128: 3, 256: 1}


def gf_gen_order(n: int) -> int:
    """ord(g) in GF(2^n)*: (2^n - 1) / GF_GEN_INDEX[n] (TODO #423)."""
    return ((1 << n) - 1) // GF_GEN_INDEX[n]

def gf_mul(a: int, b: int, poly: int, n: int) -> int:
    """Carryless polynomial multiply mod p(x) in GF(2^n). O(n) XOR+shift ops."""
    result = 0; mask = (1 << n) - 1; hb = 1 << (n - 1)
    for _ in range(n):
        if b & 1: result ^= a
        carry = bool(a & hb)
        a = (a << 1) & mask
        if carry: a ^= poly
        b >>= 1
    return result

def gf_pow(base: int, exp: int, poly: int, n: int) -> int:
    """base^exp in GF(2^n)* via repeated squaring.
    SA-02/06: iterates exactly n times — no early exit on leading zero bits of
    exp so loop count does not leak exp's bit-length. Residual per-bit branch
    is a known Python/arbitrary-precision int limitation."""
    result = 1; base &= (1 << n) - 1
    for _ in range(n):               # fixed n iterations
        if exp & 1: result = gf_mul(result, base, poly, n)
        base = gf_mul(base, base, poly, n)
        exp >>= 1
    return result


# --- BitArray-level GF (BITARRAY.md §4.6, TODO #314 pass 4) -----------------
#
# The width SELECTS the polynomial, so a caller cannot hand in one that does
# not match the operands — which is what `poly` as a parameter allows, and what
# the Go CLI was doing silently at five read paths until pass 3.  A width with
# no entry is E_NO_POLY, never a default.  The int-level gf_mul/gf_pow above
# stay: this port's OPRF, threshold and Stern layers work on plain ints by
# their own protocol definitions, and these wrap the same one implementation
# rather than adding a second.

def ba_gf_poly(n: int) -> BitArray:
    """The primitive polynomial for width n, or E_NO_POLY."""
    if n not in GF_POLY:
        raise BaError(BA_E_NO_POLY, 'gf_poly')
    return BitArray.from_uint(GF_POLY[n], n)


def ba_gf_mul(a: BitArray, b: BitArray) -> BitArray:
    """a·b in GF(2^n) at the operands' common width."""
    a._same_width(b, 'gf_mul')
    n = a.size
    return BitArray(n, gf_mul(a.uint, b.uint, ba_gf_poly(n).uint, n))


def ba_gf_pow(base: BitArray, e: int) -> BitArray:
    """base^e in GF(2^n) for a machine-word exponent (BITARRAY.md §4.6)."""
    n = base.size
    poly = ba_gf_poly(n).uint
    if not isinstance(e, int) or e < 0:
        raise BaError(BA_E_RANGE, 'gf_pow')
    r, bb = 1, base.uint
    while e:
        if e & 1:
            r = gf_mul(r, bb, poly, n)
        bb = gf_mul(bb, bb, poly, n)
        e >>= 1
    return BitArray(n, r)


# ---------------------------------------------------------------------------
# Guarded classical protocol API (TODO #144; mirrors herradura.h's
# gf_pub_is_valid + hkex_gf_agree/hpks_verify/hpke_encrypt/hpke_decrypt,
# TODO #131). Downstream callers should use these instead of the raw
# gf_pow/fscx_revolve math directly, since they reject a degenerate
# GF(2^n)* public element (additive zero or the multiplicative identity
# g^0=1) that would otherwise let an attacker trivially forge Schnorr
# signatures or decrypt/exchange keys.
# ---------------------------------------------------------------------------

def gf_pub_is_valid(pub: int) -> bool:
    """Rejects the additive zero and the multiplicative identity (g^0=1):
    a degenerate GF(2^n)* public element that collapses HKEX-GF/HPKS/HPKE
    to trivially forgeable/decryptable cases."""
    return pub not in (0, 1)


def hkex_gf_agree(my_priv: int, their_pub: int, poly: int, n: int):
    """Computes the HKEX-GF shared secret their_pub^my_priv, rejecting a
    degenerate peer public key before agreement. Returns the shared secret
    int, or None if their_pub is degenerate."""
    if not gf_pub_is_valid(their_pub):
        return None
    return gf_pow(their_pub, my_priv, poly, n)


def hpks_verify(msg: 'BitArray', pub: int, R: 'BitArray', s: int,
                 poly: int, n: int) -> bool:
    """Verifies an HPKS Schnorr signature (R, s) on msg under pub, rejecting
    a degenerate pub before evaluating the raw Schnorr equation (pub=1
    would make pub^e == 1 for any e, letting an attacker-chosen (s,
    R=g^s) pair verify trivially against any message)."""
    if not gf_pub_is_valid(pub):
        return False
    if not 0 <= s < gf_gen_order(n):     # TODO #423: s + ord(g) is the same g^s
        return False
    e = fscx_revolve(R, msg, n // 4).uint
    lhs = gf_mul(gf_pow(GF_GEN, s, poly, n), gf_pow(pub, e, poly, n), poly, n)
    return lhs == R.uint


def hpks_sign(msg: 'BitArray', priv: int, poly: int, n: int):
    """Produces an HPKS Schnorr signature on msg under the private key priv,
    drawing its own nonce k: R = g^k, e = fscx_revolve(R, msg, n//4),
    s = (k - priv*e) mod (2^n - 1).  Returns (R, s) with R a BitArray and s an
    int, matching hpks_verify's argument types.

    TODO #308 added this so HerraduraCli's `sign --algo hpks` calls a named
    suite operation instead of transcribing the signer -- and its nonce draw --
    inline.  e is not returned: the CLI recomputes it for the signature PEM,
    which is the shape the Java port has always used."""
    k = BitArray.random(n).uint
    R = BitArray(n, gf_pow(GF_GEN, k, poly, n))
    e = fscx_revolve(R, msg, n // 4)
    return R, (k - priv * e.uint) % gf_gen_order(n)    # TODO #423: below ord(g)


def hpks_nl_sign(msg: 'BitArray', priv: int, poly: int, n: int):
    """NL counterpart of hpks_sign: the challenge hash is hpks_nl_challenge
    (nl_fscx_revolve_v1 until v11.x, TODO #348) in place of fscx_revolve, and the Schnorr arithmetic is identical (TODO
    #308).  Returns (R, s)."""
    k = BitArray.random(n).uint
    R = BitArray(n, gf_pow(GF_GEN, k, poly, n))
    e = hpks_nl_challenge(R, msg)
    return R, (k - priv * e.uint) % gf_gen_order(n)    # TODO #423: below ord(g)


def hpke_encrypt(pt: 'BitArray', pub: int, poly: int, n: int):
    """Performs HPKE (El Gamal + fscx_revolve) encryption of pt under the
    recipient's public key pub, rejecting a degenerate pub rather than
    silently producing ciphertext whose enc_key = pub^r would be a
    constant independent of r. Returns (R, ct) as BitArrays, or None."""
    if not gf_pub_is_valid(pub):
        return None
    r = BitArray.random(n).uint
    R = gf_pow(GF_GEN, r, poly, n)
    enc_key = gf_pow(pub, r, poly, n)
    ct = fscx_revolve(pt, BitArray(n, enc_key), n // 4)
    return BitArray(n, R), ct


def hpke_decrypt(ct: 'BitArray', R: 'BitArray', priv: int, poly: int, n: int):
    """Performs HPKE decryption of ct using the ephemeral R and the
    recipient's private key priv, rejecting a degenerate R rather than
    deriving a dec_key = R^priv that is a constant independent of priv.
    Returns the plaintext BitArray, or None."""
    if not gf_pub_is_valid(R.uint):
        return None
    dec_key = gf_pow(R.uint, priv, poly, n)
    return fscx_revolve(ct, BitArray(n, dec_key), 3 * n // 4)


# ---------------------------------------------------------------------------
# NL-FSCX primitives (v1.5.0 — non-linear; for PQC-hardened protocols)
# ---------------------------------------------------------------------------

# Rotation-table cache: maps bit-size n to tuple of rotation offsets k such that
# M^{-1}(X) = XOR of ROL(X, k) for k in the tuple.  Populated lazily on first call.
_m_inv_rotations: dict[int, tuple[int, ...]] = {}

def _m_inv(X: BitArray) -> BitArray:
    """M^{-1}(X): apply precomputed rotation table for M^{n/2-1}.
    Table is bootstrapped once from fscx_revolve(1, 0, n/2-1) and cached per bit-size."""
    n = X.size
    if n not in _m_inv_rotations:
        unit = BitArray(n, 1)
        zero = BitArray(n, 0)
        v = fscx_revolve(unit, zero, n // 2 - 1)
        # M^(n/2-1) is M^-1 only where ord(M) divides n/2, i.e. at powers of two;
        # at n = 224 it is not, and at n divisible by 3 M has no inverse at all.
        # Check M(v) = 1 instead of assuming it (TODO #356).
        if fscx_revolve(v, zero, 1).uint != 1:
            raise ValueError(f"NL-FSCX v2: M = I + ROL + ROR has no inverse of the "
                             f"form M^(n/2-1) at n = {n} (powers of two only)")
        _m_inv_rotations[n] = tuple(k for k in range(n) if (v.uint >> k) & 1)
    result = BitArray(n, 0)
    for k in _m_inv_rotations[n]:
        result = result ^ X.rotated(k)
    return result


def nl_fscx_v1(A: BitArray, B: BitArray) -> BitArray:
    """NL-FSCX v1: injects integer-carry non-linearity from A+B into FSCX.

    nl_fscx_v1(A,B) = fscx(A,B) XOR ROL((A+B) mod 2^n, n/4)

    Properties: non-linear over GF(2); NOT bijective in A (collisions exist).
    Use for: HSKE counter-mode keystream, HKEX-RNL KDF, HPKS-NL challenge hash.
    """
    n   = A.size
    mix = BitArray(n, (A.uint + B.uint) & A._mask)
    return fscx(A, B) ^ mix.rotated(n // 4)


def nl_fscx_revolve_v1(A: BitArray, B: BitArray, steps: int) -> BitArray:
    """Iterate nl_fscx_v1 *steps* times (B held constant)."""
    result = A.copy()
    for _ in range(steps):
        result = nl_fscx_v1(result, B)
    return result


def nl_fscx_v2(A: BitArray, B: BitArray) -> BitArray:
    """NL-FSCX v2: B-only additive offset; bijective in A with closed-form inverse.

    delta(B) = ROL(B * floor((B+1)/2) mod 2^n, n/4)
    nl_fscx_v2(A,B) = (fscx(A,B) + delta(B)) mod 2^n

    B + 1 is taken mod 2^n BEFORE the shift (SPEC.md 8.2, "all arithmetic mod
    2^n"), as the C, Go and Java ports do: at B = 2^n - 1 it wraps to 0, so
    delta = 0.  An unbounded B + 1 gave delta = 2^(n/4 - 1) there (TODO #357).

    Properties: non-linear over GF(2); bijective in A for all B; exact inverse.
    Use for: HSKE revolve-mode encryption/decryption, HPKE-NL encryption.
    """
    n     = A.size
    mask  = A._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    return BitArray(n, (fscx(A, B).uint + delta.uint) & mask)


def nl_fscx_v2_inv(Y: BitArray, B: BitArray) -> BitArray:
    """Exact inverse of one nl_fscx_v2 step: A = B XOR M^{-1}((Y - delta(B)) mod 2^n).

    Derivation: Y = M(A XOR B) + delta(B)  =>  A XOR B = M^{-1}(Y - delta(B))
    Applying M^{-1} = M^{n/2-1} recovers A XOR B, then XOR with B gives A.
    """
    n     = Y.size
    mask  = Y._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    Z     = BitArray(n, (Y.uint - delta.uint) & mask)
    return B ^ _m_inv(Z)


def nl_fscx_revolve_v2(A: BitArray, B: BitArray, steps: int) -> BitArray:
    """Iterate nl_fscx_v2 *steps* times (B held constant).

    delta(B) is precomputed once before the loop (mirrors nl_fscx_revolve_v2_inv);
    the inner step body becomes one fscx + one integer add. Saves one bigint
    multiply and one rotation per iteration vs. calling nl_fscx_v2 in the loop.
    """
    n     = A.size
    mask  = A._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    result = A.copy()
    for i in range(1, steps + 1):
        # Round constant (TODO #245): XOR the 1-based round index into the state
        # before the linear map.  Without it every round is the identical map
        # F_B and the cipher is F_B^steps, which is what SecurityProofs-7.md
        # §11.25/§11.26 found against -- a slide structure the round count
        # cannot improve, and for some (n, steps) a key class where F_B^steps is
        # the identity.  An XOR constant leaves xdp+ EXACTLY invariant (the
        # constant cancels in the XOR difference entering M, and M is a
        # bijection so the value distribution is unchanged), so TODO #214's
        # trail bounds carry over verbatim.
        result = BitArray(n, (fscx(BitArray(n, result.uint ^ i), B).uint
                              + delta.uint) & mask)
    return result


def nl_v2_key_is_valid(B: BitArray) -> bool:
    """Refuses NL-FSCX v2 keys whose delta(B) has a short arc (TODO #354, v14.0.0):

        valid  <=>  arc(delta(B)) > n/4

    arc(d) is the shortest cyclic window holding every set bit of d
    (nl_v2_delta_arc).  The screen contains the affine class TODO #168 refused until
    v14.0.0: delta(B) in {0, 2^(n-1)} has arc 0 or 1, and for exactly those keys

        pi_B(A) = (fscx(A,B) + delta(B)) mod 2^n

    is GF(2)-affine (adding c is XOR iff c == 0 or c == 2^(n-1)), so HSKE-NL-A2 and
    HPKE-NL collapse to a map a handful of known plaintexts recover.

    The wider cut is the weak class TODO #257 measured: keys whose delta has its set
    bits in a short cyclic arc fail the per-round bar about half the time at
    n = 19-23, longer arcs 0-3% (SecurityProofs-10.md §11.63, §11.78-§11.81).  A
    uniformly drawn key has arc <= n/4 with probability about 2^-(3n/8), 2^-96 at
    n = 256, so the screen never refuses a generated key in practice; what it
    refuses is a key chosen by hand (a SESSION KEY PEM or a hex key, which anyone
    can write), e.g. B = 1 (delta = 2^64, arc 1) or B = 2^95 (delta = 2^253).

    SCOPE.  Long-arc weak keys remain (§11.81.1: 0-2.4% of keys at n = 19-23 fail
    with long arcs), and so do keys with tz(delta) >= 4 whose arc is long (the
    zero-weight 3-round trails of SecurityProofs-7.md §11.28.3: a random key loses
    at most 3 rounds with probability 1/16).  Neither has a cheap signature.

    See SecurityProofs-7.md §11.19.2 and §11.28, SecurityProofs-10.md §11.81,
    SecurityProofsCode/nl_fscx_carry_degeneracy_2026.py,
    SecurityProofsCode/nl_fscx_v2_fixed_key.py and
    SecurityProofsCode/v2_arc_screen.py (TODO #159, #168, #253, #354).
    """
    n     = B.size
    delta = BitArray(n, (B.uint * (((B.uint + 1) & B._mask) >> 1)) & B._mask).rotated(n // 4).uint
    return nl_v2_delta_arc(delta, n) > n // 4


def nl_v2_delta_arc(d: int, n: int) -> int:
    """arc(d) = n - (longest cyclic run of zero bits in d); arc(0) = 0 (TODO #354).

    Erosion: z = ~d, and each pass z &= ROL(z, 1) shortens every cyclic run of ones
    in z by one, so the number of passes to reach 0 is the longest zero run of d."""
    if d == 0:
        return 0
    mask = (1 << n) - 1
    z, run = ~d & mask, 0
    while z:
        z &= ((z << 1) | (z >> (n - 1))) & mask
        run += 1
    return n - run


def nl_fscx_revolve_v2_inv(Y: BitArray, B: BitArray, steps: int) -> BitArray:
    """Invert nl_fscx_revolve_v2: apply nl_fscx_v2_inv *steps* times.
    delta(B) is precomputed once — B is constant throughout the revolve."""
    n     = Y.size
    mask  = Y._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    result = Y.copy()
    for i in range(steps, 0, -1):
        z      = BitArray(n, (result.uint - delta.uint) & mask)
        result = BitArray(n, (B ^ _m_inv(z)).uint ^ i)   # undo the round constant
    return result


# ---------------------------------------------------------------------------
# NL-FSCX v3 (TODO #255) — the v2 round followed by a Keccak-chi layer
# ---------------------------------------------------------------------------
#
# v3 is an ADDITION, not a replacement: v2 is untouched and every stored v2
# artifact keeps working.  The round is
#
#     x -> chi( M(x ^ i ^ B) + delta(B)  mod 2^n )
#
# i.e. exactly nl_fscx_v2 followed by chi over a partition of the state into
# short odd rows.  chi is bijective on a row of odd length, so the layer is a
# bijection on the whole state and the round stays invertible.
#
# THE PARTITION at n=256 is 256 = 47*5 + 3*7, the 5-rows first, so the LSB is in
# a 5-row.  v3_rows() derives it, and the same rule at any other width.
#
# MINIMUM ROW LENGTH 5 IS A HARD CONSTRAINT, not a preference.  Oddness alone is
# NOT sufficient and 3 is odd: a 3-bit row admits a correlation-1 one-round
# linear approximation — exhaustive over all 8 row-deltas and both carry-ins —
# which is a complete break at any round count.  At L=5 the worst is 0.875 and
# at L=7 it is 0.71875, for every key at every width.  v3_rows() emits only 5s
# and 7s, so the constraint holds by construction.  See SecurityProofs-7.md
# §11.33.4 and §11.34.2.
#
# ROUND COUNT: R3_VALUE = 5n/8 = 160, DERIVED, not inherited from v2's 3n/4.
# chi gives the round an unconditional per-round differential trail floor of
# 4 - log2(5) = 1.6781 bits — the lowest active row of a pair always shares its
# carry-in, so it always pays the same-carry cost — and §11.30.1's criterion
# s_diff * r >= n then needs r >= 153.  v2 has no such floor at all.  See
# SecurityProofs-7.md §11.33, §11.34 and SecurityProofsCode/
# nl_fscx_v3_round_count.py, nl_fscx_v3_weak_keys.py.
#
# NO KEY CHECK.  There is deliberately no nl_v3_key_is_valid.  v2's two weak
# classes are both artefacts of its round being linear-then-add-constant and
# both dissolve under chi: no key makes the v3 round affine, and v3 has no
# zero-weight round for any key.  See §11.34.4 and §11.34.7.
#
# Ratings: DEMO-ONLY, exactly like v2.

R3_VALUE = 5 * KEYBITS // 8   # 160 for 256-bit

# Sponge round count for HSKE-NL-V3-Duplex.  DERIVED, and it is the first
# duplex round count in this suite that is: the sponge's capacity is 128 bits,
# so 128 bits is the target, and chi's proven per-round floors put the
# requirement at r >= 128 / 1.6781 = 77 differential and r >= 64 linear.
# I3_VALUE = 5n/16 = 80 clears both, and is exactly half of R3_VALUE for a
# half-width target.  Note this is NOT hske-duplex's I_VALUE = n/4 = 64, which
# was inherited rather than derived and which 1.6781 bits/round would leave at
# 107 bits — see SecurityProofs-8.md §11.34.8.
I3_VALUE = 5 * KEYBITS // 16  # 80 for 256-bit

# NL-FSCX v1's step count in its three n/4-round modes until v10.0.0: the
# HFSCX-256 compression function, HSKE-NL-A1's keystream and MAC key, and the
# WOTS chain step (TODO #347).  v1 costs at most 2 bits per round (an exact
# 1/4-per-round core, TODO #346), so n/4 = 64 rounds sat exactly at the 128-bit
# collision bar; 3n/4 puts the proven trail floor at 384, 3x that bar
# (SecurityProofs-10.md §11.70-§11.72).  Width-variable callers use 3 * n // 4.
V1_MODE_STEPS = 3 * KEYBITS // 4  # 192 for 256-bit


def v3_rows(n: int = KEYBITS) -> tuple[int, ...]:
    """chi row partition for width *n*: 5-bit rows then 7-bit rows.

    The unique such partition with the fewest 7-rows.  Both lengths are odd and
    >= 5, so the minimum-row-5 constraint holds by construction.  At n = 256
    this is 47 fives then 3 sevens.

    Raises ValueError if *n* admits no such partition (n < 5, or n in
    {6, 8, 9, 11, 13}); the deployed widths all do.
    """
    for k in range(n // 7 + 1):
        rest = n - 7 * k
        if rest % 5 == 0:
            return (5,) * (rest // 5) + (7,) * k
    raise ValueError(
        f"NL-FSCX v3: width {n} admits no all-odd row partition with every row >= 5")


def _chi_row(v: int, L: int) -> int:
    """Keccak chi on one row of length L held in the low bits of v:
    out_i = b_i XOR ((NOT b_{i+1}) AND b_{i+2}), indices cyclic within the row."""
    out = 0
    for i in range(L):
        bi = (v >> i) & 1
        b1 = (v >> ((i + 1) % L)) & 1
        b2 = (v >> ((i + 2) % L)) & 1
        out |= (bi ^ ((1 - b1) & b2)) << i
    return out


def _chi_row_inv_table(L: int) -> tuple[int, ...]:
    """Invert chi on a row of length L by table (32 entries at L=5, 128 at L=7).
    Building it also asserts chi is a bijection there — the property the whole
    layer rests on."""
    inv = [0] * (1 << L)
    seen = [False] * (1 << L)
    for x in range(1 << L):
        y = _chi_row(x, L)
        if seen[y]:
            raise AssertionError(f"NL-FSCX v3: chi is not a bijection on a {L}-bit row")
        seen[y] = True
        inv[y] = x
    return tuple(inv)


_CHI_INV = {5: _chi_row_inv_table(5), 7: _chi_row_inv_table(7)}


def nl_chi_v3(X: BitArray) -> BitArray:
    """Apply the chi layer to a BitArray, row by row."""
    n = X.size
    x = X.uint
    out = 0
    off = 0
    for L in v3_rows(n):
        out |= _chi_row((x >> off) & ((1 << L) - 1), L) << off
        off += L
    return BitArray(n, out)


def nl_chi_v3_inv(Y: BitArray) -> BitArray:
    """Invert the chi layer."""
    n = Y.size
    y = Y.uint
    out = 0
    off = 0
    for L in v3_rows(n):
        tbl = _CHI_INV.get(L) or _chi_row_inv_table(L)
        out |= tbl[(y >> off) & ((1 << L) - 1)] << off
        off += L
    return BitArray(n, out)


def nl_fscx_v3(A: BitArray, B: BitArray) -> BitArray:
    """NL-FSCX v3: chi(nl_fscx_v2(A, B)).  Bijective in A for all B."""
    return nl_chi_v3(nl_fscx_v2(A, B))


def nl_fscx_v3_inv(Y: BitArray, B: BitArray) -> BitArray:
    """Exact inverse of one nl_fscx_v3 step."""
    return nl_fscx_v2_inv(nl_chi_v3_inv(Y), B)


def nl_fscx_revolve_v3(A: BitArray, B: BitArray, steps: int) -> BitArray:
    """Iterate nl_fscx_v3 *steps* times (B held constant).

    The round constant is v2's, unchanged: an XOR constant leaves xdp+ exactly
    invariant (TODO #245), and chi does not interact with that argument."""
    n     = A.size
    mask  = A._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    rows  = v3_rows(n)
    result = A.copy()
    for i in range(1, steps + 1):
        t = (fscx(BitArray(n, result.uint ^ i), B).uint + delta.uint) & mask
        out, off = 0, 0
        for L in rows:
            out |= _chi_row((t >> off) & ((1 << L) - 1), L) << off
            off += L
        result = BitArray(n, out)
    return result


def nl_fscx_revolve_v3_inv(Y: BitArray, B: BitArray, steps: int) -> BitArray:
    """Invert nl_fscx_revolve_v3: apply nl_fscx_v3_inv *steps* times."""
    n     = Y.size
    mask  = Y._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    rows  = v3_rows(n)
    result = Y.copy()
    for i in range(steps, 0, -1):
        y, out, off = result.uint, 0, 0
        for L in rows:
            tbl = _CHI_INV.get(L) or _chi_row_inv_table(L)
            out |= tbl[(y >> off) & ((1 << L) - 1)] << off
            off += L
        z      = BitArray(n, (out - delta.uint) & mask)
        result = BitArray(n, (B ^ _m_inv(z)).uint ^ i)   # undo the round constant
    return result


# ---------------------------------------------------------------------------
# HFSCX-256: Merkle-Damgård hash over NL-FSCX v1, Matyas-Meyer-Oseas compression
# (v11.0.0, TODO #351; Davies-Meyer from v1.9.0 to v10.x)
# ---------------------------------------------------------------------------

# 32-byte ASCII domain constant for the default IV.
_HFSCX256_IV_BYTES = b'HFSCX-256/HERRADURA-SUITE\x00\x00\x00\x00\x00\x00\x00'

# NUMS constant for KDF domain separation (SHA-256 initial hash values H0..H7
# concatenated as big-endian 32-bit words).  For n<256 use top n bits.
# Prevents KDF degeneracy when K is rotation-periodic (TODO #38, v1.8.0).
_RNL_KDF_DC_256 = 0x6A09E667BB67AE853C6EF372A54FF53A510E527F9B05688C1F83D9AB5BE0CD19


def hfscx_256(data: bytes, *, iv: BitArray | None = None) -> bytes:
    """HFSCX-256: 256-bit Merkle-Damgård hash built on NL-FSCX v1, Matyas-Meyer-Oseas compression.

    Compression function (Matyas-Meyer-Oseas, TODO #351):
        state_{i+1} = nl_fscx_revolve_v1(block_i, state_i, 192) ⊕ block_i

    The chaining value is v1's B input, so the message cannot choose it.  Until
    v11.0.0 the compression was Davies-Meyer, nl_fscx_revolve_v1(state, block,
    192) ⊕ state, which let a block choose B: for B in {0, 2^255} the round is
    affine with a nilpotent linear part, v1 is constant past n/2 rounds, and a
    zero block was the identity, so H(b || 0^32) == H(0^32 || b)
    (SecurityProofs-10.md §11.75).

    Padding (ISO 7816-4 + Merkle-Damgård strengthening):
        1. Append 0x80 to the message.
        2. Zero-fill until total length is a multiple of 32 bytes.
        3. Append a final 32-byte block: (bit_length_64bit XOR init_state)
           where init_state is the initial chaining value (IV or key^IV).
           XORing the initial state into the length block binds the key into
           the last block's content, preventing fixed-point collapse when the
           message compresses all initial chaining states to a single value
           (which occurs for empty input with B=0 in the length block).

    Bare hash:  iv=None  — initial state is the domain IV constant.
    Keyed MAC:  pass iv = BitArray(256, key.uint ^
                                   int.from_bytes(_HFSCX256_IV_BYTES,'big'))
                The key is incorporated into both the initial chaining state
                and the final length block, so different keys always produce
                different outputs even for empty input.

    Returns 32 bytes (256-bit digest).
    """
    n    = 256
    blen = 32  # bytes per block
    iv_int   = int.from_bytes(_HFSCX256_IV_BYTES, 'big')
    init_int = iv_int if iv is None else iv.uint
    state    = BitArray(n, init_int)

    # Padding: 0x80, then zeros to reach a multiple of 32 bytes
    padded = bytearray(data) + b'\x80'
    rem = len(padded) % blen
    if rem:
        padded += b'\x00' * (blen - rem)

    # MD-strengthening: length block XOR'd with the initial state to bind the
    # key into the final block and prevent fixed-point collapse on short inputs.
    len_raw  = int.from_bytes(b'\x00' * (blen - 8) + (len(data) * 8).to_bytes(8, 'big'), 'big')
    padded  += (len_raw ^ init_int).to_bytes(blen, 'big')

    # Chain blocks: C(s, m) = F_s^{192}(m) ⊕ m (Matyas-Meyer-Oseas, TODO #351)
    steps = V1_MODE_STEPS  # 192 (TODO #347; n/4 = 64 until v10.0.0)
    # TODO #369: the chaining runs on plain ints (_hfscx256_compress) rather
    # than through BitArray, whose per-op construction and width checks made
    # HFSCX-256 nearly all of an HCRED proof's time.  Bit-exact with
    # nl_fscx_revolve_v1(block, state, steps) ^ block; the HFSCX-256 KAT
    # vectors and tests/cli/test_digest_matrix.sh hold it to the other ports.
    st = state.uint
    for off in range(0, len(padded), blen):
        st = _hfscx256_compress(st, int.from_bytes(padded[off:off + blen], 'big'), steps)

    return st.to_bytes(blen, 'big')


_U256 = (1 << 256) - 1


def _hfscx256_compress(s: int, m: int, steps: int) -> int:
    """One MMO step on 256-bit ints: F_s^steps(m) xor m, v1's A = m, B = s.

    nl_fscx_v1(a, b) = fscx(a, b) ^ ROL((a + b) mod 2^256, 64).  The B-side
    terms of fscx (b ^ ROL(b,1) ^ ROR(b,1)) are constant across the revolve,
    so they are computed once."""
    M = _U256
    sb = (s ^ ((s << 1) | (s >> 255)) ^ ((s >> 1) | (s << 255))) & M
    a = m
    for _ in range(steps):
        t = (a + s) & M
        a = (a ^ ((a << 1) | (a >> 255)) ^ ((a >> 1) | (a << 255)) ^ sb
             ^ (t << 64) ^ (t >> 192)) & M
    return a ^ m


def hfscx_256_ds(ds: int, data: bytes, *, iv: 'BitArray | None' = None) -> bytes:
    """HFSCX-256-DS: domain-separated variant — prepends a 1-byte tag before hashing.

    ds=0x01 for generic digest, 0x02 for sign pre-hash, 0x03 for AEAD-MAC.
    Wire-format option (§11.9.7 future hardening, TODO #93).
    """
    return hfscx_256(bytes([ds & 0xFF]) + data, iv=iv)


# hfscx_256_ds tags for the two sites TODO #348's second pass moved onto the
# hash (v12.0.0).  0x01-0x03, 0x05, 0x06, 0x10-0x12, 0x20 and 0x21 are taken.
_HPKS_NL_DS_CHALLENGE = 0x30   # HPKS-NL / HPKS-T Schnorr challenge
_STERN_DS_HASH        = 0x31   # Stern-F chain hash (one ds byte follows)
_HPKST_DS_NONCE_COEFF = 0x34   # HPKS-T MuSig2 nonce coefficient b (TODO #466)


def hpks_nl_challenge(R: 'BitArray', msg: 'BitArray') -> 'BitArray':
    """HPKS-NL / HPKS-T Schnorr challenge (TODO #348, v12.0.0):
    e = HFSCX-256-DS(0x30, R || msg), truncated to R's width (its high bits).

    Until v11.x it was nl_fscx_revolve_v1(R, msg, n/4), which put the signer's
    msg in v1's B.  For B in {0, 2^(n-1)} v1's round is affine with a nilpotent
    linear part, so at >= n/2 rounds e would not depend on R at all
    (SecurityProofs-10.md §11.75).  Here msg reaches only HFSCX-256's message
    input, whose v1 B is the MMO chaining value."""
    n = R.size
    if msg.size != n:
        raise ValueError(f"hpks_nl_challenge: E_MIXED_WIDTH ({n} vs {msg.size})")
    digest = hfscx_256_ds(_HPKS_NL_DS_CHALLENGE, R.bytes + msg.bytes)
    return BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))


def hpkst_nonce_coeff(C_agg: 'BitArray', R1: 'BitArray', R2: 'BitArray',
                      msg: 'BitArray') -> 'BitArray':
    """HPKS-T's MuSig2 nonce coefficient (TODO #466, v24.0.0):
    b = HFSCX-256-DS(0x34, C_agg || R1 || R2 || msg), truncated to the width
    (its high bits).  The session's nonce is R = R1 * R2^b and signer j answers
    with k_j1 + b*k_j2.  Because b hashes every signer's two commitments, a
    co-signer who commits last cannot fix what an honest signer's effective
    nonce R_j1 * R_j2^b will be, which is what the concurrent-session ROS
    attack on one-nonce two-round Schnorr needs (Nick, Ruffing, Seurin 2021)."""
    n = C_agg.size
    for v in (R1, R2, msg):
        if v.size != n:
            raise ValueError(f"hpkst_nonce_coeff: E_MIXED_WIDTH ({n} vs {v.size})")
    digest = hfscx_256_ds(_HPKST_DS_NONCE_COEFF, C_agg.bytes + R1.bytes + R2.bytes + msg.bytes)
    return BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))


def hmac_hfscx_256(key: bytes, data: bytes) -> bytes:
    """HMAC-HFSCX-256-DM: HMAC construction over HFSCX-256-DM (§11.9.6).

    Recommended for cross-protocol key reuse.
    HMAC(K, D) = HFSCX-256((K^opad) || HFSCX-256((K^ipad) || D))
    ipad = 0x36 * 32, opad = 0x5C * 32.  Key must be exactly 32 bytes.
    """
    if len(key) != 32:
        raise ValueError("hmac_hfscx_256: key must be 32 bytes")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    inner = hfscx_256(ipad + data)
    return hfscx_256(opad + inner)


# ---------------------------------------------------------------------------
# HKEX-RNL ring-arithmetic helpers (negacyclic Z_q[x]/(x^n+1))
# ---------------------------------------------------------------------------

def _ntt_inplace(a, q, invert):
    """Cooley-Tukey iterative NTT over Z_q (in-place). len(a) must be a power of 2.
    Uses primitive root 3; works for q=65537 (Fermat prime, ord(3)=2^16=q-1)."""
    n = len(a)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    length = 2
    while length <= n:
        w = pow(3, (q - 1) // length, q)
        if invert:
            w = pow(w, q - 2, q)
        for i in range(0, n, length):
            wn = 1
            for k in range(length >> 1):
                u = a[i + k]
                v = a[i + k + (length >> 1)] * wn % q
                a[i + k]              = (u + v) % q
                a[i + k + (length >> 1)] = (u - v) % q
                wn = wn * w % q
        length <<= 1
    if invert:
        inv_n = pow(n, q - 2, q)
        for i in range(n):
            a[i] = a[i] * inv_n % q


def _rnl_poly_mul(f, g, q, n):
    """Multiply f*g in Z_q[x]/(x^n+1) via negacyclic NTT. O(n log n).
    ψ = 3^((q-1)/(2n)) is a primitive 2n-th root of unity; ψ^n ≡ -1 (mod q)
    encodes the negacyclic wrap without explicit branch logic."""
    if _NUMPY:
        _, _, _, _, psi_pows, psi_inv_pows = _ntt_tables(q, n)
        fa = _np.array(f, dtype=_np.int64) * psi_pows % q
        ga = _np.array(g, dtype=_np.int64) * psi_pows % q
        _ntt_np(fa, q, False)
        _ntt_np(ga, q, False)
        ha = fa * ga % q
        _ntt_np(ha, q, True)
        return (ha * psi_inv_pows % q).tolist()
    psi     = pow(3, (q - 1) // (2 * n), q)
    psi_inv = pow(psi, q - 2, q)
    fa, ga  = list(f), list(g)
    pw = 1
    for i in range(n):
        fa[i] = fa[i] * pw % q
        ga[i] = ga[i] * pw % q
        pw = pw * psi % q
    _ntt_inplace(fa, q, False)
    _ntt_inplace(ga, q, False)
    ha = [fa[i] * ga[i] % q for i in range(n)]
    _ntt_inplace(ha, q, True)
    pw_inv = 1
    for i in range(n):
        ha[i]  = ha[i] * pw_inv % q
        pw_inv = pw_inv * psi_inv % q
    return ha

def _rnl_poly_add(f, g, q):
    return [(a + b) % q for a, b in zip(f, g)]

def _rnl_round(poly, from_q, to_p):
    """Round each coefficient from Z_{from_q} to Z_{to_p} (nearest integer)."""
    return [(c * to_p + from_q // 2) // from_q % to_p for c in poly]

def _rnl_lift(poly, from_p, to_q):
    """Lift from Z_{from_p} to Z_{to_q} with centered rounding (c -> (c*to_q + from_p//2) // from_p)."""
    return [(c * to_q + from_p // 2) // from_p % to_q for c in poly]

def _rnl_m_poly(n):
    """FSCX polynomial m(x) = 1 + x + x^{n-1} as a coefficient list in Z_q."""
    p = [0] * n
    p[0] = p[1] = p[n - 1] = 1
    return p

def _rnl_rand_poly(n, q):
    """Uniform random polynomial in Z_q^n (bias-free: 3-byte rejection sampling).

    The 24-bit draws come from one buffer rather than an os.urandom(3) per draw
    (TODO #293).  Read pattern only: same source, same threshold, same
    reduction, so neither the coefficient distribution nor the order in which
    the stream is consumed changes -- KAT/hkex_rnl.json pins the latter.
    Measured at the deployed n = 1024: 1.002 ms per-draw against 0.459 ms
    buffered.  The 0.54 ms saved is a comparable ABSOLUTE amount to Go's, but
    here it is a small fraction of a handshake, and only because the NTT is the
    pure-Python one -- the fraction is a property of which _rnl_poly_mul path is
    live, so do not quote it without that label.
    """
    threshold = (1 << 24) - (1 << 24) % q
    # n draws plus ~1.6% slack; rejection is (2^24 mod q)/2^24, 0.39% at
    # q = 65537.  A long run of rejections refills, so correctness never
    # depends on the margin -- only the number of reads does.
    out = []
    buf = b''
    pos = 0
    while len(out) < n:
        if pos + 3 > len(buf):
            buf = os.urandom(3 * (n - len(out) + (n >> 6) + 8))
            pos = 0
        v = int.from_bytes(buf[pos:pos + 3], 'big')
        pos += 3
        if v < threshold:
            out.append(v % q)
    return out

def rnl_validate_m_blind(poly, q=None):
    """Return True if poly plausibly came from a uniform-random draw over Z_q^n.

    Two checks, either failing -> reject:
      (1) non-zero coefficient count >= n/4  — catches sparse/zero-polynomial
          substitution, where a degenerate m_blind makes C = round_p(m_blind*s)
          leak s directly;
      (2) coefficient range (max-min) >= q/4 — catches clustered/small-value
          substitution, which collapses the rounding noise the security argument
          depends on.
    A uniform poly over Z_65537 has ~n non-zero coefficients and range ~q, so
    both bounds are loose by design: this is a substitution guard, not a
    randomness test.

    Call it on a PEER-supplied m_blind before using it.  m_blind's uniformity
    rests entirely on the initiator's RNG (TODO #89), so the responder has no
    way to verify the draw and this is the cheapest check that rules out the
    degenerate cases.

    TODO #261: C (`rnl_validate_m_blind`, herradura.h), Go (`RnlValidateMBlind`)
    and Java (`HerraduraNl.rnlValidateMBlind`) all carried this in the SUITE,
    where any caller reaches it; Python had it only as a private copy inside
    `src/python/herradura_cli.py`, so a Python caller using the suite directly
    -- the pedagogical reference path, and what docs/examples/hello_herradura.py
    demonstrates -- had no access to it.  The CLI now calls this one, so the
    thresholds live in a single place per language rather than two in Python.
    """
    if q is None:
        q = RNLQ
    n = len(poly)
    if n == 0:
        return False
    if sum(1 for c in poly if c != 0) < n // 4:
        return False
    return (max(poly) - min(poly)) >= q // 4


def rnl_validate_pub(poly):
    """The peer PUBLIC-VALUE guard (TODO #371): rnl_validate_m_blind's two tests
    over Z_p, applied to a peer's C (Alice's public key, or C_B in Bob's
    response).  An all-zero C makes s*C = 0 for every s, so K_raw is a constant
    and the session key depends only on the two public nonces.  Honest values
    clear both bounds by a wide margin (>= 1022 of 1024 non-zero, range >= 4056
    over 300 genuine keys and responses)."""
    return rnl_validate_m_blind(poly, RNLP)

def rnl_contributory_kdf(k_raw_int, n_bits, n_a, n_b):
    """Derive the HKEX-RNL session key: HFSCX-256(K_raw || n_A || n_B).

    `k_raw_int` is the raw agreed value, serialised big-endian and left-padded
    to `n_bits // 8` bytes; `n_a` and `n_b` are the per-session nonces
    contributed by Alice and Bob, each exactly 32 bytes (pass `bytes(32)` for
    an old-format peer that sends none).  Returns an int; the result is always
    a whole 256-bit HFSCX-256 digest regardless of `n_bits`.

    Binding K_raw to nonces from BOTH parties is TODO #89's RNG hardening: the
    raw Ring-LWR agreement is a function of the two key draws alone, so a party
    with a weak RNG would otherwise contribute a predictable session key on its
    own.

    TODO #261 (v6.1.0): this is the second instance of the placement asymmetry
    v5.8.7 found for `rnl_validate_m_blind` above, and the more consequential
    one -- it derives the session key rather than screening an input.  C
    (`rnl_contributory_kdf`, herradura.h) and Java
    (`HerraduraNl.rnlContributoryKdf`) kept it in the SUITE; Go and Python kept
    private copies inside `src/go/cli/herradura_cli.go` and
    `src/python/herradura_cli.py`, so in two of the four languages a caller using
    the suite directly -- docs/examples/hello_herradura.py's path -- could
    complete an HKEX-RNL exchange and then derive the session key some other
    way, with nothing to point at the divergence.  Both CLIs now call this.
    """
    k_bytes = int(k_raw_int).to_bytes(n_bits // 8, 'big')
    return int.from_bytes(hfscx_256(k_bytes + n_a + n_b), 'big')

def _rnl_cbd_poly(n, eta, q):
    """Centered binomial distribution CBD(eta): each coefficient = a - b (mod q).
    For eta=1: 4 coefficients per byte, bit-pairs (0-1),(2-3),(4-5),(6-7).
    For eta>1: general path — popcount of eta bits each side."""
    if eta == 1:
        raw = os.urandom((n + 3) // 4)
        out = []
        for i in range(n):
            shift = (i & 3) * 2
            a = (raw[i >> 2] >> shift) & 1
            b = (raw[i >> 2] >> (shift + 1)) & 1
            out.append((a - b) % q)
        return out
    mask = (1 << eta) - 1
    byte_count = (2 * eta + 7) // 8
    out = []
    for _ in range(n):
        raw = int.from_bytes(os.urandom(byte_count), 'big')
        a   = bin(raw & mask).count('1')
        b   = bin((raw >> eta) & mask).count('1')
        out.append((a - b) % q)
    return out

def _rnl_bits_to_bitarray(poly, pp, size):
    """Extract 1 bit per coefficient (coeff >= pp//2 → bit=1) and pack into BitArray."""
    val = 0
    threshold = pp // 2
    for i, c in enumerate(poly[:size]):
        if c >= threshold:
            val |= (1 << i)
    return BitArray(size, val)

def _rnl_hint(K_poly, q):
    """2-bit Peikert cross-rounding hint per coefficient.
    h[i] = floor((8*c + q/4) / q) % 4  (eighth-bucket index with 1/8-cycle bias)"""
    return [((8 * c + q // 4) // q) % 4 for c in K_poly]

def _rnl_reconcile_bits(K_poly, hint, q, pp, key_bits):
    """Extract key_bits key bits: 2 bits per coefficient from key_bits//2 coefficients.
    Both parties call with the same hint and their own K_poly to guarantee agreement."""
    val = 0
    qq = q // 4
    for i, (c, h) in enumerate(zip(K_poly[:key_bits // 2], hint[:key_bits // 2])):
        b = ((4 * c + (2 * h + 1) * qq) // q) % pp  # pp=4 → b ∈ {0,1,2,3}
        val |= (b << (2 * i))
    return val

def _rnl_keygen(m_blind, n, q, p, b):
    """Generate one party's (s, C) key pair for HKEX-RNL.
    s: private CBD(b) polynomial; C: public rounded polynomial."""
    s  = _rnl_cbd_poly(n, b, q)
    ms = _rnl_poly_mul(m_blind, s, q, n)
    C  = _rnl_round(ms, q, p)
    return s, C

def _rnl_agree(s, C_other, q, p, pp, n, key_bits, hint=None):
    """Compute raw key bits with Peikert cross-rounding reconciliation.
    Reconciler path (hint=None): generate hint, return (K_raw, hint).
    Receiver path (hint provided): use hint, return K_raw.

    SECURITY: the hint vector is transmitted unauthenticated. An active
    adversary who tampers with the hint can steer the reconciled key.
    HKEX-RNL provides key agreement only; the caller must authenticate the
    transcript (e.g. via HPKS-NL or a MAC over b_pub||hint) before use."""
    C_lifted = _rnl_lift(C_other, p, q)
    K_poly   = _rnl_poly_mul(s, C_lifted, q, n)
    if hint is None:
        hint = _rnl_hint(K_poly, q)
        return BitArray(key_bits, _rnl_reconcile_bits(K_poly, hint, q, pp, key_bits)), hint
    return BitArray(key_bits, _rnl_reconcile_bits(K_poly, hint, q, pp, key_bits))


# ---------------------------------------------------------------------------
# HPKE-RNL-KEM -- a Saber-style LWR KEM on HKEX-RNL's ring (TODO #455, v22.1.0)
#
# SecurityProofs-10.md §11.99 is the analysis; SPEC.md §9.5 the normative text.
# Ring R_q = Z_q[x]/(x^n + 1), n = RNLN, q = RNLQ, CBD(1) secrets, as HKEX-RNL.
# The KEM rounds HARDER than the key exchange (p = 1024, not 4096): it encrypts
# one bit per coefficient against a q/4 threshold instead of reconciling two
# against q/8, so its failure rate is bounded below 2^-307 per ciphertext
# (rnl_kem_lwr.py §3), and the lower p is also more lattice work (~241 / 219
# Core-SVP bits).
#
#   KeyGen(d, z):  seed_a = X1(0x02 || d), sigma = X1(0x03 || d)
#                  a = Uniform(seed_a), s = CBD1(sigma), b = round_p(a s)
#                  pk = seed_a || pack10(b)            1312 bytes
#                  sk = d || z                         64 bytes (pk is re-derived)
#   Encaps(pk, m): (Kbar, r) = G(m, H(pk)),  s' = CBD1(r)
#                  u = round_p(a s'),  v_i = round_T(lift(b) s' + m_i (q+1)/2)_i, i < 256
#                  ct = pack10(u) || pack3(v)          1376 bytes
#                  K  = KDF(Kbar, H(ct))
#   Decaps(sk, ct): m' = decode(lift(v) - lift(u) s);  re-encrypt under m';
#                  K = KDF(Kbar', H(ct)) if the ciphertexts match, else KDF(z, H(ct))
#                  (implicit rejection: no failure is ever reported).
#
# Hashes are HFSCX-256-DS under tags no other site uses (TODO #450's rule):
#   0x16  G:   Kbar = H16(0x00 || m || H(pk)),  r = H16(0x01 || m || H(pk))
#   0x17  H:   public values (pk, ct)
#   0x18  KDF: K = H18(x || H(ct)),  x = Kbar or z
#   0x19  X:   the expander -- block_i = H19(dom || seed || i_be32), dom 0x00 for
#              a, 0x01 for CBD(1) secrets; single blocks 0x02 / 0x03 split d.
# ---------------------------------------------------------------------------

RNL_KEM_P      = 1024        # rounding modulus for b and u (10 bits)
RNL_KEM_T      = 8           # rounding modulus for v (3 bits)
RNL_KEM_MBITS  = KEYBITS     # message bits, one per coefficient of v
_RNL_KEM_PBITS = 10
_RNL_KEM_TBITS = 3
RNL_KEM_SEEDBYTES = 32
RNL_KEM_PKBYTES = RNL_KEM_SEEDBYTES + RNLN * _RNL_KEM_PBITS // 8           # 1312
RNL_KEM_CTBYTES = (RNLN * _RNL_KEM_PBITS + RNL_KEM_MBITS * _RNL_KEM_TBITS) // 8  # 1376
RNL_KEM_SKBYTES = 64

_RNL_KEM_DS_G = 0x16
_RNL_KEM_DS_H = 0x17
_RNL_KEM_DS_K = 0x18
_RNL_KEM_DS_X = 0x19


def _rnl_kem_stream(dom: int, seed: bytes):
    """X(dom, seed): HFSCX-256-DS(0x19, dom || seed || i_be32), i = 0, 1, ...,
    yielded one 32-byte block at a time."""
    i = 0
    while True:
        yield hfscx_256_ds(_RNL_KEM_DS_X, bytes([dom]) + seed + i.to_bytes(4, 'big'))
        i += 1


def _rnl_kem_uniform(seed_a: bytes):
    """a in R_q from seed_a: 17-bit big-endian windows, 3 bytes each, 10 per
    32-byte block (the last 2 bytes of a block are skipped), kept when < q --
    _HcredTape's rule, under the KEM's own tag."""
    q, out = RNLQ, []
    for blk in _rnl_kem_stream(0x00, seed_a):
        for j in range(0, 30, 3):
            v = int.from_bytes(blk[j:j + 3], 'big') & 0x1FFFF
            if v < q:
                out.append(v)
                if len(out) == RNLN:
                    return out


def _rnl_kem_cbd1(seed: bytes):
    """CBD(1) secret from seed: n/4 stream bytes, coefficient i = bit 2k - bit 2k+1
    of byte i >> 2 with k = i & 3 -- _rnl_cbd_poly's layout."""
    q, raw = RNLQ, b''
    for blk in _rnl_kem_stream(0x01, seed):
        raw += blk
        if len(raw) >= RNLN // 4:
            break
    out = []
    for i in range(RNLN):
        sh = (i & 3) * 2
        out.append((((raw[i >> 2] >> sh) & 1) - ((raw[i >> 2] >> (sh + 1)) & 1)) % q)
    return out


def _rnl_kem_pack(poly, bits: int) -> bytes:
    """Little-endian bit packing: coefficient i occupies bits [i*bits, (i+1)*bits)."""
    acc = 0
    for i, c in enumerate(poly):
        acc |= int(c) << (i * bits)
    return acc.to_bytes(len(poly) * bits // 8, 'little')


def _rnl_kem_unpack(data: bytes, count: int, bits: int):
    acc, mask = int.from_bytes(data, 'little'), (1 << bits) - 1
    return [(acc >> (i * bits)) & mask for i in range(count)]


def _rnl_kem_h(data: bytes) -> bytes:
    return hfscx_256_ds(_RNL_KEM_DS_H, data)


def _rnl_kem_kdf(x: bytes, ct: bytes) -> bytes:
    return hfscx_256_ds(_RNL_KEM_DS_K, x + _rnl_kem_h(ct))


def _rnl_kem_derive(d: bytes):
    """-> (pk bytes, s poly) from the 32-byte key seed d."""
    seed_a = hfscx_256_ds(_RNL_KEM_DS_X, b'\x02' + d)
    sigma  = hfscx_256_ds(_RNL_KEM_DS_X, b'\x03' + d)
    s = _rnl_kem_cbd1(sigma)
    b = _rnl_round(_rnl_poly_mul(_rnl_kem_uniform(seed_a), s, RNLQ, RNLN), RNLQ, RNL_KEM_P)
    return seed_a + _rnl_kem_pack(b, _RNL_KEM_PBITS), s


def _rnl_kem_encrypt(pk: bytes, m: bytes, r: bytes) -> bytes:
    """The deterministic PKE encryption of m under coins r -- what Decaps re-runs."""
    q, n = RNLQ, RNLN
    seed_a = pk[:RNL_KEM_SEEDBYTES]
    b = _rnl_kem_unpack(pk[RNL_KEM_SEEDBYTES:], n, _RNL_KEM_PBITS)
    s2 = _rnl_kem_cbd1(r)
    u = _rnl_round(_rnl_poly_mul(_rnl_kem_uniform(seed_a), s2, q, n), q, RNL_KEM_P)
    w = _rnl_poly_mul(_rnl_lift(b, RNL_KEM_P, q), s2, q, n)
    half = (q + 1) // 2
    v = [((w[i] + (half if (m[i >> 3] >> (i & 7)) & 1 else 0)) % q * RNL_KEM_T + q // 2)
         // q % RNL_KEM_T for i in range(RNL_KEM_MBITS)]
    return _rnl_kem_pack(u, _RNL_KEM_PBITS) + _rnl_kem_pack(v, _RNL_KEM_TBITS)


def _rnl_kem_g(m: bytes, hpk: bytes):
    return (hfscx_256_ds(_RNL_KEM_DS_G, b'\x00' + m + hpk),
            hfscx_256_ds(_RNL_KEM_DS_G, b'\x01' + m + hpk))


def rnl_kem_keygen(d: bytes = None, z: bytes = None):
    """HPKE-RNL-KEM key generation -> (pk 1312 bytes, sk 64 bytes).
    d and z are drawn from os.urandom unless given (KATs pass them)."""
    d = os.urandom(32) if d is None else bytes(d)
    z = os.urandom(32) if z is None else bytes(z)
    if len(d) != 32 or len(z) != 32:
        raise ValueError("rnl_kem_keygen: d and z are 32 bytes each")
    pk, _ = _rnl_kem_derive(d)
    return pk, d + z


def rnl_kem_encap(pk: bytes, m: bytes = None):
    """HPKE-RNL-KEM encapsulation -> (ct 1376 bytes, K 32 bytes)."""
    pk = bytes(pk)
    if len(pk) != RNL_KEM_PKBYTES:
        raise ValueError(f"rnl_kem_encap: public key is {len(pk)} bytes, expected {RNL_KEM_PKBYTES}")
    m = os.urandom(32) if m is None else bytes(m)
    if len(m) != 32:
        raise ValueError("rnl_kem_encap: m is 32 bytes")
    kbar, r = _rnl_kem_g(m, _rnl_kem_h(pk))
    ct = _rnl_kem_encrypt(pk, m, r)
    return ct, _rnl_kem_kdf(kbar, ct)


def rnl_kem_decap(sk: bytes, ct: bytes) -> bytes:
    """HPKE-RNL-KEM decapsulation with implicit rejection -> K (32 bytes).

    Always returns a key: a ciphertext that does not re-encrypt to itself --
    tampered, or one of the < 2^-307 decryption failures -- yields KDF(z, H(ct)),
    a pseudorandom function of the private key the caller cannot tell apart."""
    sk, ct = bytes(sk), bytes(ct)
    if len(sk) != RNL_KEM_SKBYTES:
        raise ValueError(f"rnl_kem_decap: private key is {len(sk)} bytes, expected {RNL_KEM_SKBYTES}")
    if len(ct) != RNL_KEM_CTBYTES:
        raise ValueError(f"rnl_kem_decap: ciphertext is {len(ct)} bytes, expected {RNL_KEM_CTBYTES}")
    q, n = RNLQ, RNLN
    d, z = sk[:32], sk[32:]
    pk, s = _rnl_kem_derive(d)
    nb = n * _RNL_KEM_PBITS // 8
    u = _rnl_kem_unpack(ct[:nb], n, _RNL_KEM_PBITS)
    v = _rnl_kem_unpack(ct[nb:], RNL_KEM_MBITS, _RNL_KEM_TBITS)
    w = _rnl_poly_mul(_rnl_lift(u, RNL_KEM_P, q), s, q, n)
    vl = _rnl_lift(v, RNL_KEM_T, q)
    m = bytearray(32)
    for i in range(RNL_KEM_MBITS):
        x = (vl[i] - w[i]) % q
        if x > q // 2:
            x -= q
        if abs(x) >= q // 4:
            m[i >> 3] |= 1 << (i & 7)
    kbar, r = _rnl_kem_g(bytes(m), _rnl_kem_h(pk))
    ok = _rnl_kem_encrypt(pk, bytes(m), r) == ct
    return _rnl_kem_kdf(kbar if ok else z, ct)


# ---------------------------------------------------------------------------
# HPKS-Stern-F / HPKE-Stern-F — Code-Based PQC (Syndrome Decoding + NL-FSCX PRF)
# Security reduces to SD(N,t) [NP-complete] + NL-FSCX v1 PRF.  See §11.8.4.
#
# TIMING NOTE — this Python implementation is a REFERENCE ONLY and is NOT
# constant-time.  _stern_apply_perm and _stern_syndrome_H branch on secret
# bit values, leaking Hamming-weight via timing.  Production deployments must
# use the C or assembly targets, which use branchless bit-mask operations.
# ---------------------------------------------------------------------------

# Stern-F soundness threshold: ⌈(λ − w) / log2(3/2)⌉ for λ = 128-bit security,
# with w = _STERN_GRIND_BITS bits of grinding (TODO #500, v26.0.0; was 219, w = 0).
_STERN_GRIND_BITS          = 8
_STERN_F_PRODUCTION_ROUNDS = 206

# Grinding the Fiat-Shamir challenge (TODO #500; SPEC.md §11, SecurityProofs-5.md
# §11.8.8).  The challenge seed S (the short form's n-bit ch_st, the long form's
# 256-bit state, the ring's D) is not used directly: the signer searches the
# smallest 32-bit counter g whose WORK hash has its top _STERN_GRIND_BITS bits
# zero, and the challenges come from the SEED hash of (S, g).  Both hashes take g,
# so a forger pays 2^w work hashes for every challenge vector it tries; a counter
# checked beside an unchanged challenge would add only 2^w in total
# (SecurityProofsCode/stern_grinding_model.py §3).
#   work(S, g) = HFSCX-256-DS(0x35, 0x00 || S || g_be32)
#   seed(S, g) = HFSCX-256-DS(0x35, 0x01 || S || g_be32)
_STERN_GRIND_DS  = 0x35
_STERN_GRIND_MAX = 1 << 32


def _stern_grind_ok(S: bytes, g: int) -> bool:
    """True iff g is a 32-bit counter whose work hash over S has w zero top bits."""
    if not (isinstance(g, int) and 0 <= g < _STERN_GRIND_MAX):
        return False
    d = hfscx_256_ds(_STERN_GRIND_DS, b'\x00' + bytes(S) + g.to_bytes(4, 'big'))
    return (int.from_bytes(d, 'big') >> (256 - _STERN_GRIND_BITS)) == 0


def _stern_grind_seed(S: bytes, g: int) -> bytes:
    """The 256-bit challenge seed for (S, g)."""
    return hfscx_256_ds(_STERN_GRIND_DS, b'\x01' + bytes(S) + g.to_bytes(4, 'big'))


def _stern_grind(S: bytes) -> int:
    """The signer's search: the smallest counter g with _stern_grind_ok(S, g)."""
    g = 0
    while not _stern_grind_ok(S, g):
        g += 1
        if g >= _STERN_GRIND_MAX:
            raise RuntimeError("Stern grinding: no counter below 2^32")
    return g


def _csprng_weight_t(n: int, t: int) -> int:
    """Sample a uniform weight-t bit vector on n positions using os.urandom.

    Replaces random.sample() (Mersenne Twister — predictable from observed
    outputs, unsuitable for sampling secret error vectors). Used for HPKS-Stern-F
    private keys, per-round Fiat-Shamir blinding, and HPKE-Stern-F encapsulated
    errors. 4-byte rejection sampling eliminates modular bias for any n ≤ 2^32.
    """
    chosen = set()
    threshold = (1 << 32) - (1 << 32) % n
    while len(chosen) < t:
        v = int.from_bytes(os.urandom(4), 'big')
        if v < threshold:
            chosen.add(v % n)
    return sum(1 << p for p in chosen)


def _stern_hash(n: int, *items: 'BitArray', ds: int = 0) -> 'BitArray':
    """Stern-F chain hash to n bits (TODO #348, v12.0.0):
    HFSCX-256-DS(0x31, ds || item_0 || ... || item_{k-1}), high n bits.
    ds: domain-separation tag (0=challenge/default, 1=c0, 2=c1, 3=c2, 4=KEM-key).
        Prevents cross-slot collisions (TODO #36).
    Until v11.x each item was absorbed as h = nl_fscx_revolve_v1(h ^ v, ROL(v, n/8), n/4)
    and the result finalized with HFSCX-256 (v1.6.0).  That put the item in v1's B,
    where a zero item made the round affine-nilpotent (SecurityProofs-10.md §11.75)."""
    mask = (1 << n) - 1
    data = bytes([ds & 0xFF])
    for item in items:
        v = item if isinstance(item, BitArray) else BitArray(n, int(item) & mask)
        if v.size != n:
            raise ValueError(f"_stern_hash: E_MIXED_WIDTH ({n} vs {v.size})")
        data += v.bytes
    digest = hfscx_256_ds(_STERN_DS_HASH, data)
    return BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))


def _stern_matrix_row(seed_int: int, row: int, n: int) -> 'BitArray':
    """Row *row* of public parity-check matrix H: F_seed(row) via NL-FSCX v1 PRF,
    finalized with HFSCX-256 to remove range compression (TODO #88, v1.9.35)."""
    seed = BitArray(n, seed_int)
    A0   = BitArray(n, seed_int ^ row).rotated(n // 8)
    raw  = nl_fscx_revolve_v1(A0, seed, n // 4)
    digest = hfscx_256(raw.bytes)
    return BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))


def _stern_build_H(seed_int: int, n: int, n_rows: int) -> list:
    """Build all n_rows of the public parity matrix once, returned as int row words.

    Hot paths (sign/verify/keygen/encap) call _stern_syndrome many times against
    the same seed; building H once and reusing it eliminates the rounds × n_rows
    per-call PRF evaluations the original implementation incurred.
    """
    return [_stern_matrix_row(seed_int, i, n).uint for i in range(n_rows)]


def _stern_syndrome_H(H_rows: list, e_int: int) -> int:
    """Compute syndrome H·e^T mod 2 from a precomputed matrix (list of row ints).

    NOT constant-time: bin().count() is variable-time over int size and the
    bit-test inside the loop branches on e_int bits.  Reference only.
    """
    s = 0
    for i, row in enumerate(H_rows):
        s |= (bin(row & e_int).count('1') & 1) << i
    return s


def _stern_syndrome(seed_int: int, e_int: int, n: int, n_rows: int) -> int:
    """Compute n_rows-bit syndrome s = H·e^T mod 2.

    Convenience wrapper that builds H on each call. Hot paths should instead call
    _stern_build_H once and reuse the result via _stern_syndrome_H.
    """
    return _stern_syndrome_H(_stern_build_H(seed_int, n, n_rows), e_int)


def _stern_gen_perm(pi_seed: 'BitArray', N: int) -> list:
    """Fisher-Yates shuffle of [0..N-1] driven by NL-FSCX v1 PRNG.

    Counter-mode extraction: all n/8 bytes of each state block are consumed as
    sequential 32-bit draws before advancing the state (no entropy wasted).
    CT-01 (TODO #129 Batch 3): draws exactly one 32-bit word per swap and maps
    it to [0, range) via Lemire's multiply-shift (k = (v * range) >> 32)
    instead of rejection sampling, so the loop/state-advance count no longer
    depends on pi_seed -- closes the timing leak dudect measured in the C
    implementation's prior rejection-sampling version (SecurityProofs-7.md
    S11.11). Relative modulo bias is < range/2^32, negligible at range <=
    KEYBITS. Must stay bit-identical with the C and Go implementations.
    """
    n       = pi_seed.size
    nb      = n // 8
    key     = pi_seed.rotated(n // 8)
    perm    = list(range(N))
    st      = pi_seed.copy()
    buf     = b'\x00' * nb
    cursor  = nb                               # force state advance on first draw
    for i in range(N - 1, 0, -1):
        range_ = i + 1
        if cursor + 4 > nb:
            st     = nl_fscx_v1(st, key)
            buf    = st.bytes
            cursor = 0
        v       = int.from_bytes(buf[cursor:cursor + 4], 'big')
        cursor += 4
        k = (v * range_) >> 32
        perm[i], perm[k] = perm[k], perm[i]
    return perm


def _stern_apply_perm(perm: list, v_int: int, N: int) -> int:
    """Apply permutation perm to N-bit integer v: result[perm[i]] = v[i].

    NOT constant-time: the inner `if` branches on each secret bit of v,
    leaking its Hamming weight via timing.  Reference only; C/asm targets
    use a branchless mask: result |= (-(bit) & (1 << perm[i])).
    """
    result = 0
    for i in range(N):
        if (v_int >> i) & 1:
            result |= 1 << perm[i]
    return result


def stern_f_keygen(n: int = None):
    """Stern-F key generation for HPKS-Stern-F and HPKE-Stern-F.

    Returns (seed, e_int, syndrome):
      seed     — n-bit public matrix seed (public)
      e_int    — N-bit weight-t error vector (private key)
      syndrome — n_rows-bit syndrome H·e^T mod 2 (public key component)
    """
    if n is None: n = KEYBITS
    n_rows = n // 2
    t      = max(2, n // 16)
    seed   = BitArray.random(n)
    e_int  = _csprng_weight_t(n, t)
    H_rows = _stern_build_H(seed.uint, n, n_rows)
    return seed, e_int, _stern_syndrome_H(H_rows, e_int)


def hpks_stern_f_sign(msg: 'BitArray', e_int: int, seed: 'BitArray',
                      syndrome: int, n: int = None, rounds: int = None):
    """HPKS-Stern-F: sign msg using Stern's 3-challenge protocol + Fiat-Shamir.

    Stern blinding: prover draws a UNIFORM r and sets y = e ⊕ r, so the b=0
    response binds wt(σ(y) ⊕ σ(r)) = wt(σ(e)) = wt(e) = t.

    Commits per round:
      c0 = H(σ_seed, H·r^T)   c1 = H(σ(r))   c2 = H(σ(y))
    Responses:
      b=0: (σ(r), σ(y))  → check c1, c2, wt(σ(r) ⊕ σ(y)) = t
      b=1: (σ_seed, r)   → check c0, c1
      b=2: (σ_seed, y)   → check c0 via H(σ_seed, H·y^T⊕s), check c2

    THE WEIGHT CHECK IS THE WHOLE SCHEME, and until v8.0.0 it was on the wrong
    vector (TODO #298).  r was drawn weight-t and b=0 checked wt(σ(r)) = t while
    b=1 checked wt(r) = t — so every weight check fell on the prover's own
    blinding value and NOTHING bound wt(e).  The statement proved was "I know
    some preimage of s under H", and H is n/2 × n, so a preimage is one Gaussian
    elimination away from the PUBLIC key: a weight-67 e′ with H·e′^T = s signs
    messages that verify, with no secret at all.  Universal forgery, demonstrated
    in SecurityProofsCode/stern_f_weight_binding.py §1.

    Soundness: (2/3)^rounds · 2^-_STERN_GRIND_BITS; production needs rounds ≥ 206
    for 128-bit soundness (TODO #500).
    """
    if n      is None: n      = KEYBITS
    if rounds is None: rounds = SDFR
    n_rows = n // 2
    t      = max(2, n // 16)

    if rounds < _STERN_F_PRODUCTION_ROUNDS:
        bits = rounds * math.log2(1.5) + _STERN_GRIND_BITS      # TODO #500
        warnings.warn(
            f"HPKS-Stern-F: rounds={rounds} gives ~{bits:.1f}-bit soundness; "
            f"production deployments require rounds ≥ {_STERN_F_PRODUCTION_ROUNDS} "
            f"for 128-bit soundness.",
            RuntimeWarning, stacklevel=2,
        )

    H_rows = _stern_build_H(seed.uint, n, n_rows)

    commits    = []
    round_data = []
    for _ in range(rounds):
        r_int   = int.from_bytes(os.urandom(n // 8), 'big') & ((1 << n) - 1)
        y_int   = (e_int ^ r_int) & ((1 << n) - 1)                # y = e ⊕ r
        pi_seed = BitArray.random(n)
        perm    = _stern_gen_perm(pi_seed, n)
        Hr  = _stern_syndrome_H(H_rows, r_int)
        sr  = _stern_apply_perm(perm, r_int, n)
        sy  = _stern_apply_perm(perm, y_int, n)
        commits.append((_stern_hash(n, pi_seed, BitArray(n, Hr), ds=1),
                        _stern_hash(n, BitArray(n, sr), ds=2),
                        _stern_hash(n, BitArray(n, sy), ds=3)))
        round_data.append((r_int, y_int, pi_seed, Hr, sr, sy))

    # Fiat-Shamir: all challenges from H(msg || all_commits)
    flat = [msg]
    for c0, c1, c2 in commits:
        flat += [c0, c1, c2]
    ch_st = _stern_hash(n, *flat)
    grind = _stern_grind(ch_st.bytes)                         # TODO #500
    ch_st = BitArray(n, int.from_bytes(_stern_grind_seed(ch_st.bytes, grind), 'big') >> (256 - n))
    challenges = []
    for i in range(rounds):
        ch_st = nl_fscx_v1(ch_st, BitArray(n, i))
        challenges.append((ch_st.uint & 0xFFFFFFFF) % 3)

    responses = []
    for i, (r_int, y_int, pi_seed, _Hr, sr, sy) in enumerate(round_data):
        b = challenges[i]
        if   b == 0: responses.append((sr, sy))             # reveal (σ(r), σ(y))
        elif b == 1: responses.append((pi_seed, r_int))     # reveal (σ_seed, r)
        else:        responses.append((pi_seed, y_int))     # reveal (σ_seed, y)
    return (commits, challenges, responses, grind)


def hpks_stern_f_verify(msg: 'BitArray', sig, seed: 'BitArray',
                        syndrome: int, n: int = None) -> bool:
    """HPKS-Stern-F: verify signature sig on msg against public (seed, syndrome)."""
    if n is None: n = KEYBITS
    n_rows = n // 2
    t      = max(2, n // 16)
    if len(sig) != 4:
        return False
    commits, challenges, responses, grind = sig

    # Re-derive and check Fiat-Shamir challenges: the grinding work first (TODO #500)
    flat = [msg]
    for c0, c1, c2 in commits:
        flat += [c0, c1, c2]
    ch_st = _stern_hash(n, *flat)
    if not _stern_grind_ok(ch_st.bytes, grind):
        return False
    ch_st = BitArray(n, int.from_bytes(_stern_grind_seed(ch_st.bytes, grind), 'big') >> (256 - n))
    for i, b in enumerate(challenges):
        ch_st = nl_fscx_v1(ch_st, BitArray(n, i))
        if (ch_st.uint & 0xFFFFFFFF) % 3 != b:
            return False

    # Build H once: only needed for b ∈ {1, 2} branches but the seed is fixed.
    H_rows = _stern_build_H(seed.uint, n, n_rows)

    for i, b in enumerate(challenges):
        c0, c1, c2 = commits[i]
        resp = responses[i]
        if b == 0:                                        # reveal (σ(r), σ(y))
            sr, sy = resp
            if _stern_hash(n, BitArray(n, sr), ds=2) != c1:          return False
            if _stern_hash(n, BitArray(n, sy), ds=3) != c2:          return False
            if bin(sr ^ sy).count('1') != t:                          return False
        elif b == 1:                                      # reveal (σ_seed, r)
            pi_seed, r_int = resp
            perm = _stern_gen_perm(pi_seed, n)
            Hr   = _stern_syndrome_H(H_rows, r_int)
            if _stern_hash(n, pi_seed, BitArray(n, Hr), ds=1) != c0: return False
            sr   = _stern_apply_perm(perm, r_int, n)
            if _stern_hash(n, BitArray(n, sr), ds=2) != c1:          return False
        else:                                             # reveal (σ_seed, y)
            pi_seed, y_int = resp
            perm = _stern_gen_perm(pi_seed, n)
            Hy   = _stern_syndrome_H(H_rows, y_int)
            if _stern_hash(n, pi_seed, BitArray(n, Hy ^ syndrome), ds=1) != c0: return False
            sy   = _stern_apply_perm(perm, y_int, n)
            if _stern_hash(n, BitArray(n, sy), ds=3) != c2:          return False
    return True


def hpke_stern_f_encap(seed: 'BitArray', n: int = None):
    """HPKE-Stern-F encapsulation (Niederreiter KEM).

    Returns (K, ciphertext):
      K          — n-bit session key (derived from fresh error e')
      ciphertext — n_rows-bit syndrome H·e'^T (public; hard to invert without decoder)
    """
    if n is None: n = KEYBITS
    n_rows = n // 2
    t      = max(2, n // 16)
    e_p    = _csprng_weight_t(n, t)
    H_rows = _stern_build_H(seed.uint, n, n_rows)
    ct     = _stern_syndrome_H(H_rows, e_p)
    K      = _stern_hash(n, seed, BitArray(n, e_p & ((1 << n) - 1)), ds=4)
    return K, ct


def hpke_stern_f_decap(ciphertext: int, e_int: int, seed: 'BitArray',
                       n: int = None):
    """HPKE-Stern-F decapsulation.

    Two paths:
    - Known-e' (e_int != 0): derive K directly from the encapsulation error.
      Use when the caller holds the plaintext error (test/demo) or a QC-MDPC
      decoder has already recovered it.
    - Brute-force (e_int == 0): enumerate all weight-t candidates.
      Refuses to enter the brute-force loop above 2^32 candidates; production
      deployments must supply a QC-MDPC decoder instead.
    Returns session key K or None if decode fails.
    """
    if n is None: n = KEYBITS
    n_rows = n // 2
    t      = max(2, n // 16)
    if e_int:
        return _stern_hash(n, seed, BitArray(n, e_int & ((1 << n) - 1)), ds=4)
    if math.comb(n, t) > (1 << 32):
        raise ValueError(
            f"hpke_stern_f_decap: brute-force search infeasible at n={n}, t={t} "
            f"(C(n,t)={math.comb(n, t):.2e} > 2^32). Provide e_int from a "
            f"QC-MDPC decoder or use hpke_stern_f_decap_known."
        )
    H_rows = _stern_build_H(seed.uint, n, n_rows)
    for pos in itertools.combinations(range(n), t):
        e_p = sum(1 << p for p in pos)
        if _stern_syndrome_H(H_rows, e_p) == ciphertext:
            return _stern_hash(n, seed, BitArray(n, e_p & ((1 << n) - 1)), ds=4)
    return None


def stern_f_first_preimage(ciphertext: int, seed: 'BitArray', n: int = None):
    """First weight-t preimage of ciphertext, in the order hpke_stern_f_decap
    scans.  Lets a caller tell "the decoder is wrong" from "this ciphertext
    has more than one weight-t preimage and brute force legitimately found a
    different one" — see hpke_stern_f_decap's docstring on small-code
    ambiguity (e.g. n=32, t=2 is not uniquely decodable)."""
    if n is None: n = KEYBITS
    n_rows = n // 2
    t      = max(2, n // 16)
    H_rows = _stern_build_H(seed.uint, n, n_rows)
    for pos in itertools.combinations(range(n), t):
        e_p = sum(1 << p for p in pos)
        if _stern_syndrome_H(H_rows, e_p) == ciphertext:
            return e_p
    return None


# ---------------------------------------------------------------------------
# QC-MDPC Niederreiter KEM + BGF decoder (TODO #126, Batch 2)
#
# Parameters: BIKE-128, r=12323, d=71, t=134 (TODO #276), replacing the toy set
# r=523, d=15, t=18 that shipped through v6.7.3.  Adopting the parameters means
# adopting the DECODER -- BIKE's threshold rule is affine in the SYNDROME WEIGHT
# where the old one was affine in d.  See herradura.h's note and §11.8.9.
# PRF: NL-FSCX v1 counter-mode XOF.
# Hardness: quasi-cyclic syndrome decoding (QCSD).
# ---------------------------------------------------------------------------

# BIKE-128, adopted verbatim (TODO #276).  These replace the toy set r=523,
# d=15, t=18 that shipped through v6.7.3 and was worth ~2^21 classical
# operations.  Adopting the parameters means adopting the DECODER: BIKE's
# threshold rule is affine in the SYNDROME WEIGHT where the old one was affine
# in d, and each fails outright at the other's d.  SecurityProofs-5.md §11.8.9.
_QCMDPC_R = 12323
_QCMDPC_D = 71
_QCMDPC_T = 134
_QCMDPC_NB_ITER = 5

# BIKE Level 1's threshold rule (BIKE spec §2.4.2), affine in the weight of the
# private syndrome with a floor.  The TRUNCATION is part of the rule: int() here,
# (int) in C and Java and int() in Go all truncate toward zero on a positive
# operand, so all four floor it identically.
_QCMDPC_TH_SLOPE = 0.0069722
_QCMDPC_TH_OFFSET = 13.530
_QCMDPC_TH_MIN = 36

# Gray band width.  BIKE's is 3; the toy set's decoder used 2.
_QCMDPC_TAU = 3
_QCMDPC_MASK = (1 << KEYBITS) - 1  # convenience alias
_QCPRF_BLOCK_BYTES = KEYBITS // 8   # one PRF block, 32 bytes
_QCPRF_MAX_IDX_BYTES = 4            # widest uniform draw the sampler serves


def _qcprf_refill(seed_int: int, ctr: int) -> bytes:
    """block_i = nl_fscx_revolve_v1(ROL(seed⊕ctr, n/8), seed⊕ctr, n/4)  (n=256)."""
    x = BitArray(KEYBITS, (seed_int ^ ctr) & _QCMDPC_MASK)
    rolx = x.rotated(KEYBITS // 8)
    block = nl_fscx_revolve_v1(rolx, x, KEYBITS // 4)
    return block.uint.to_bytes(_QCPRF_BLOCK_BYTES, "big")


def _qcprf_idx_bytes(m: int) -> int:
    """Bytes one uniform draw below m needs: the smallest w with 256**w >= m.

    Sizing the draw from the modulus rather than fixing it at two bytes is what
    lifts the sampler's ceiling (TODO #277).  It costs nothing where it matters:
    w is 2 for every modulus below 65537, so the old r = 523 / 2r = 1046, the deployed r = 12323 / 2r = 24646
    and BIKE-128's and BIKE-192's moduli all consume the keystream exactly as
    the 16-bit-only sampler did, and every pinned QC-MDPC artifact still holds.
    """
    w = 1
    while w < _QCPRF_MAX_IDX_BYTES and (m - 1) >> (8 * w):
        w += 1
    return w


class _QcMdpcPrf:
    def __init__(self, seed_int: int):
        self._seed = seed_int & _QCMDPC_MASK
        self._ctr = 0
        self._buf = b""
        self._pos = 0

    def _refill(self) -> bytes:
        return _qcprf_refill(self._seed, self._ctr)

    def word(self, nbytes: int) -> int:
        """The next nbytes of keystream, big-endian.

        A block that cannot serve a whole word is discarded rather than
        straddled, so a draw never depends on two blocks.  At the two-byte width
        every block divides evenly and nothing is discarded at all.
        """
        if self._pos + nbytes > len(self._buf):
            self._buf = self._refill()
            self._ctr += 1
            self._pos = 0
        w = int.from_bytes(self._buf[self._pos:self._pos + nbytes], "big")
        self._pos += nbytes
        return w

    def uniform_idx(self, m: int) -> int:
        """A uniform index in [0, m), by rejection sampling.

        The draw width is sized from m, so the acceptance limit is always at
        least m and the loop always terminates below the sampler's widest
        draw.  Past that width it refuses rather than looping: the old
        fixed-16-bit form had a zero acceptance limit above 65536 and spun
        forever with no diagnostic, which is the failure this replaces
        (TODO #277).
        """
        if m < 1:
            raise ValueError(f"qcprf uniform_idx: modulus must be >= 1, got {m}")
        if m > (1 << (8 * _QCPRF_MAX_IDX_BYTES)):
            raise ValueError(
                f"qcprf uniform_idx: modulus {m} exceeds the sampler's "
                f"{8 * _QCPRF_MAX_IDX_BYTES}-bit draw width; widen "
                f"_QCPRF_MAX_IDX_BYTES (and the index types of every consumer) "
                f"before using parameters this large")
        nb = _qcprf_idx_bytes(m)
        span = 1 << (8 * nb)
        lim = (span // m) * m
        while True:
            w = self.word(nb)
            if w < lim:
                return w % m

    def sparse_support(self, r: int, d: int, exclude=()):
        s = set()
        while len(s) < d:
            i = self.uniform_idx(r)
            if i not in exclude:
                s.add(i)
        return s


def _qcp_mul_sparse(dense: int, sup: set, r: int) -> int:
    """dense · Σ x^j (j in sup) mod (x^r − 1)."""
    full = (1 << r) - 1
    acc = 0
    for j in sup:
        acc ^= ((dense << j) | (dense >> (r - j))) & full
    return acc


def _qcp_mul(a: int, b: int, r: int) -> int:
    """a · b mod (x^r − 1).

    THE LOOP IS OVER THE LIGHTER OPERAND, AND SINCE TODO #334 THIS FUNCTION
    CHOOSES RATHER THAN THE CALL SITE.  Cyclic convolution over GF(2) commutes,
    so the two orders agree bit for bit and cost one rotate-and-XOR of a
    12323-bit integer per set bit of whichever one is walked.  TODO #332 found
    qcmdpc_encap calling it as _qcp_mul(e1, h_pub) — the SPARSE operand first
    — walking h_pub's ~r/2 set bits instead of e1's ~t/2, in all four ports.

    IT FIXED THE CALL SITE AND LEFT THE TRAP, and wrote a false reason past it:
    this docstring said the remaining callers compute h1 · h0^-1 "with two
    dense operands, where there is nothing to choose".  h1 IS THE PRIVATE KEY
    HALF, of weight exactly _QCMDPC_D = 71, so keygen and both CLI
    public-key derivations were transposed too, by a further ~87x.  Asking the
    caller is what has now been got wrong twice; two bin(...).count('1') calls are
    nothing against the work the choice saves.  It is also the better leak: the
    iteration count becomes min(wt(a), wt(b)), the PUBLIC constant _QCMDPC_D at
    every call site here rather than the ~r/2 weight of a secret-derived
    inverse."""
    full = (1 << r) - 1
    if bin(a).count('1') < bin(b).count('1'):
        a, b = b, a
    acc = 0
    while b:
        j = (b & -b).bit_length() - 1
        b &= b - 1
        acc ^= ((a << j) | (a >> (r - j))) & full
    return acc


def _qcp_inv(h: int, r: int) -> int:
    """h^{-1} mod (x^r − 1) via extended Euclid in GF(2)[x].
    Raises ValueError if not invertible."""
    mod = (1 << r) | 1
    a, b = mod, h
    u0, u1 = 0, 1
    while b:
        da, db = a.bit_length() - 1, b.bit_length() - 1
        if da < db:
            a, b = b, a
            u0, u1 = u1, u0
            da, db = db, da
        sh = da - db
        a ^= b << sh
        u0 ^= u1 << sh
    if a != 1:
        raise ValueError("h not invertible mod x^r − 1")
    # reduce u0 mod (x^r − 1)
    for i in range(r, u0.bit_length()):
        if (u0 >> i) & 1:
            u0 ^= (1 << i) ^ (1 << (i - r))
    return u0


# ── FO transform with implicit rejection + weak-key screen (TODO #235) ──
# Domain-separation tags in hfscx_256_ds's namespace (0x01/0x02/0x03 taken).
_QCMDPC_DS_ZSEED = 0x12   # z, derived from the private polynomials
# BIKE's FO transform (TODO #447), with the hashes TODO #450 fixed
# (SecurityProofs-5.md §11.8.12).  0x10 and 0x11, the pre-#447 session-key
# tags, are retired; qcmdpc_fo_hash.py fails any other use of 0x13-0x15.
_QCMDPC_DS_H     = 0x13   # H: m -> e, the sampler's keystream
_QCMDPC_DS_L     = 0x14   # L: e -> the 32-byte mask on m
_QCMDPC_DS_K     = 0x15   # K: (m or z, c0, c1) -> session key
_QCMDPC_MBYTES   = 32     # m, c1 and z are 32 bytes

# Weak-key screen bound.  5 was read off a MEASURED DFR cliff at the old r=523,
# d=15 (TODO #218 §4).  TODO #276 believed that measurement could not be
# repeated at these parameters — locating a cliff needs a measurable DFR and
# removing one is what the parameter change is for — and stated a surrogate in
# advance instead: keep the screen a tail cut costing under one keygen retry in
# 200, which gives 6 at d=71.  A retry-budget choice, not a cliff.
#
# TODO #285 measured the cliff anyway and the bound holds with room to spare.
# What is unmeasurable here is a DFR DIFFERENCE among ORDINARY keys; a weak key
# fails near 100% of the time, so no such resolution is needed.  The cliff has
# moved from 6->7 to 31->32, leaving this bound conservative by about
# 5x, and the tail it cuts decodes indistinguishably from an accepted key at
# this width (SecurityProofs-5.md §11.8.7, "Re-pointed at the deployed
# parameters").
_QCMDPC_MAX_MULT = 6


def _qcmdpc_max_multiplicity(sup, r: int) -> int:
    """Largest multiplicity in the multiset of cyclic distances within sup."""
    cnt: dict[int, int] = {}
    sl = sorted(sup)
    for i in range(len(sl)):
        for j in range(i + 1, len(sl)):
            dd = (sl[j] - sl[i]) % r
            dd = min(dd, r - dd)
            cnt[dd] = cnt.get(dd, 0) + 1
    return max(cnt.values()) if cnt else 0


def qcmdpc_key_is_strong(sup0, sup1) -> bool:
    """Weak-key screen (TODO #235 Part 1).  Exposed so an imported key can be
    screened too — qcmdpc_keygen is not the only way a private key arrives."""
    r = _QCMDPC_R
    return (_qcmdpc_max_multiplicity(sup0, r) <= _QCMDPC_MAX_MULT and
            _qcmdpc_max_multiplicity(sup1, r) <= _QCMDPC_MAX_MULT)


class _QcMdpcHStream(_QcMdpcPrf):
    """H's keystream (TODO #447): block_i = HFSCX-256-DS(0x13, m || i_be32).

    Only the refill differs from _QcMdpcPrf, so H is the shipped sampler --
    word, uniform_idx and sparse_support unchanged -- over a different stream."""

    def __init__(self, m: bytes):
        super().__init__(0)
        self._m = bytes(m)

    def _refill(self) -> bytes:
        return hfscx_256_ds(_QCMDPC_DS_H, self._m + self._ctr.to_bytes(4, 'big'))


def _qcmdpc_fo_h(m: bytes):
    """(e0, e1, e1's support) = H(m): weight exactly t over 2r positions."""
    r, t = _QCMDPC_R, _QCMDPC_T
    sup_e = _QcMdpcHStream(m).sparse_support(2 * r, t)
    e0 = sum(1 << j for j in sup_e if j < r)
    sup_e1 = {j - r for j in sup_e if j >= r}
    e1 = sum(1 << j for j in sup_e1)
    return e0, e1, sup_e1


def _qcmdpc_fo_l(e0: int, e1: int) -> bytes:
    """L(e0, e1) = HFSCX-256-DS(0x14, e0 || e1), r-bit little-endian each."""
    rb = (_QCMDPC_R + 7) // 8
    return hfscx_256_ds(_QCMDPC_DS_L, e0.to_bytes(rb, 'little') + e1.to_bytes(rb, 'little'))


def _qcmdpc_fo_k(x: bytes, c0: int, c1: bytes) -> int:
    """K(x, c0, c1) = HFSCX-256-DS(0x15, x || c0 || c1), x = m or z.

    Domain-separated because HFSCX-256 is Merkle-Damgard and FO re-encryption
    hashes attacker-influenced data; the whole ciphertext is bound in so a key
    is only ever valid for the ciphertext it came from."""
    rb = (_QCMDPC_R + 7) // 8
    return int.from_bytes(hfscx_256_ds(_QCMDPC_DS_K, x + c0.to_bytes(rb, 'little') + c1), 'big')


def _qcmdpc_z_seed(sup0, sup1) -> bytes:
    """z = HFSCX-256-DS(0x12, h0 || h1), the implicit-rejection secret.

    Derived rather than stored, so the private-key PEM is unchanged and an
    imported key gets the same z as the key that generated it.  Taken from the
    polynomials, which are canonical — support order is a sampling artefact and
    does not survive a PEM round-trip."""
    rb = (_QCMDPC_R + 7) // 8
    h0 = sum(1 << j for j in sup0)
    h1 = sum(1 << j for j in sup1)
    return hfscx_256_ds(_QCMDPC_DS_ZSEED,
                        h0.to_bytes(rb, 'little') + h1.to_bytes(rb, 'little'))


def qcmdpc_keygen(seed_int: int | None = None):
    """Generate QC-MDPC private/public key pair.

    Returns (sup0, sup1, h0, h1, h_pub) where sup0/sup1 are sets of positions
    in [0, r), h0/h1 are polynomial ints, and h_pub = h1·h0^{-1} mod (x^r−1).

    Keys failing the weak-key screen are rejected and redrawn (TODO #235).
    """
    import os
    if seed_int is None:
        seed_int = int.from_bytes(os.urandom(KEYBITS // 8), 'big') & _QCMDPC_MASK
    prf = _QcMdpcPrf(seed_int)
    r, d = _QCMDPC_R, _QCMDPC_D
    while True:
        sup0 = prf.sparse_support(r, d)
        sup1 = prf.sparse_support(r, d)
        # Weak-key screen — before the inversion, the expensive half of a draw.
        if not qcmdpc_key_is_strong(sup0, sup1):
            continue
        h0 = sum(1 << j for j in sup0)
        h1 = sum(1 << j for j in sup1)
        try:
            h0_inv = _qcp_inv(h0, r)
        except ValueError:
            continue
        h_pub = _qcp_mul(h1, h0_inv, r)
        return sup0, sup1, h0, h1, h_pub


def qcmdpc_encap(h_pub: int, seed_int: int | None = None):
    """Encapsulate with BIKE's transform (TODO #447): return (c0, c1, K).

    m = the PRF's first 32 bytes; (e0, e1) = H(m);
    c0 = e0 + e1·h_pub;  c1 = m XOR L(e0, e1);  K = K(m, c0, c1).
    The sender chooses m, not e, which is what lets decapsulation check
    H(m') = e' (TODO #445's finding).  No e' transmitted — BGF decodes it.
    """
    import os
    if seed_int is None:
        seed_int = int.from_bytes(os.urandom(KEYBITS // 8), 'big') & _QCMDPC_MASK
    prf = _QcMdpcPrf(seed_int)
    m = b''.join(prf.word(4).to_bytes(4, 'big') for _ in range(_QCMDPC_MBYTES // 4))
    e0, e1, sup_e1 = _qcmdpc_fo_h(m)
    # h_pub · e1 through the SPARSE helper.  _qcp_mul loops over its SECOND
    # argument, so _qcp_mul(e1, h_pub, r) walked the dense operand's ~r/2 set
    # bits where the support has ~t/2: measured 26.487 ms against 0.125 ms on
    # one draw, 212x, bit-identical (convolution commutes) (TODO #332).
    c0 = e0 ^ _qcp_mul_sparse(h_pub, sup_e1, _QCMDPC_R)
    c1 = bytes(a ^ b for a, b in zip(m, _qcmdpc_fo_l(e0, e1)))
    return c0, c1, _qcmdpc_fo_k(m, c0, c1)


def _qcmdpc_counters(s: int, sup, r: int, full: int, nb: int) -> list:
    """Unsatisfied-parity counts for all r positions at once, as nb bitplanes.

    Plane i holds bit i of every position's counter, so one carry-save add per
    support element replaces r interpreted popcounts.  nb is sized from d by
    the caller: four planes saturate at 15, which was the deployed QCMDPC_D
    when this was written and is silently wrong at any larger d (TODO #276).
    THAT SENTENCE WENT STALE IN ITS OWN ITEM: #276's adoption of BIKE-128 put
    the deployed d at 71 in the same release, so nb is 7, and C, Go and Java
    derive it the same way rather than hardcoding it (TODO #330)."""
    c = [0] * nb
    for k in sup:
        v = s if k == 0 else ((s >> k) | (s << (r - k))) & full
        for i in range(nb):
            cy = c[i] & v
            c[i] ^= v
            v = cy
            if v == 0:
                break
    return c


def _qcmdpc_mask_ge(c: list, full: int, th: int, nb: int) -> int:
    """Bit j set iff the counter at position j is >= th, compared MSB first.

    Total rather than merely correct over the reachable range (TODO #330): at
    BIKE-128 the threshold rule tops out at 99, but a th outside [1, 2**nb)
    would otherwise be read modulo 2**nb.  The same two guards are in all four
    ports so the representation cannot diverge on an unreachable input."""
    if th <= 0:
        return full
    if th >= (1 << nb):
        return 0
    gt, eq = 0, full
    for i in range(nb - 1, -1, -1):
        ci = c[i]
        if (th >> i) & 1:
            eq &= ci
        else:
            gt |= eq & ci
            eq &= ~ci & full
    return (gt | eq) & full


def qcmdpc_bgf_decode(syn_pub: int, h0: int, sup0: set, sup1: set) -> tuple | None:
    """Black-Gray-Flip decoder.  Returns (e0, e1) or None on failure.

    Bit-sliced (TODO #276), and bit-for-bit the same decoder as the per-position
    version it replaces: same threshold schedule, same two-wide gray band, same
    iteration-0 second pass.  Only the representation changed — the counters
    live in bitplanes over big integers (_qcmdpc_counters), so an iteration
    costs O(d) big-integer operations instead of O(r*d) interpreted ones.  That
    is what makes the decoder usable at a production r: a decapsulation that
    measured 14.8 ms at the old r = 523 and 5.6 SECONDS at the deployed
    r = 12323 costs 3.8 ms and 72 ms here.

    Flips within one group are batched into a single _qcp_mul_sparse rather than
    applied one position at a time.  This is not an approximation: every mask
    below is read off the syndrome before any flip in its group is applied, and
    _qcp_mul_sparse is linear in its dense argument, so the whole group's
    contribution to the syndrome is the multiply of the OR of its positions."""
    r, d, nb_iter = _QCMDPC_R, _QCMDPC_D, _QCMDPC_NB_ITER
    full = (1 << r) - 1
    nb = max(4, d.bit_length())
    s = _qcp_mul_sparse(syn_pub, sup0, r)
    e0 = e1 = 0
    th_floor = (d + 1) // 2 + 1   # = 37; BIKE's masked-pass floor

    # FIXED ITERATION COUNT (TODO #448): no early exit when s reaches 0.  The
    # early exit made the iteration count, and so the time, separate a decode
    # success from a failure -- the GJS reaction signal (TODO #330).  Removing
    # it changes no output: once s = 0 every counter is 0, below the floor of
    # _QCMDPC_TH_MIN = 36, so no later pass flips anything.
    for it in range(nb_iter):
        # BIKE L1: th = max(floor(slope*|s| + offset), _QCMDPC_TH_MIN).  The
        # threshold falls as the syndrome thins, which is the whole difference
        # from the rule this replaced: that one was a constant in d and stalled
        # once the remaining syndrome could no longer meet it.
        th = max(int(_QCMDPC_TH_SLOPE * bin(s).count('1') + _QCMDPC_TH_OFFSET),
                 _QCMDPC_TH_MIN)
        c0 = _qcmdpc_counters(s, sup0, r, full, nb)
        c1 = _qcmdpc_counters(s, sup1, r, full, nb)
        black = (_qcmdpc_mask_ge(c0, full, th, nb),
                 _qcmdpc_mask_ge(c1, full, th, nb))
        gray  = (_qcmdpc_mask_ge(c0, full, th - _QCMDPC_TAU, nb) & ~black[0] & full,
                 _qcmdpc_mask_ge(c1, full, th - _QCMDPC_TAU, nb) & ~black[1] & full)
        e0 ^= black[0]
        s  ^= _qcp_mul_sparse(black[0], sup0, r)
        e1 ^= black[1]
        s  ^= _qcp_mul_sparse(black[1], sup1, r)
        if it == 0:
            for group in (black, gray):
                f0 = _qcmdpc_mask_ge(_qcmdpc_counters(s, sup0, r, full, nb),
                                     full, th_floor, nb)
                f1 = _qcmdpc_mask_ge(_qcmdpc_counters(s, sup1, r, full, nb),
                                     full, th_floor, nb)
                k0, k1 = f0 & group[0], f1 & group[1]
                e0 ^= k0
                s  ^= _qcp_mul_sparse(k0, sup0, r)
                e1 ^= k1
                s  ^= _qcp_mul_sparse(k1, sup1, r)
    return (e0, e1) if s == 0 else None


def qcmdpc_decap_bgf(syn: int, c1: bytes, sup0: set, sup1: set, h0: int) -> int:
    """Decapsulate — BIKE's FO transform with implicit rejection (TODO #235
    Part 2; transform since TODO #447).

    Always returns a key.  The decoder recovers e' from c0 = syn,
    m' = c1 XOR L(e'), and the key is K(m', c0, c1) only if the decoder
    succeeded AND H(m') = e'; otherwise it is K(z, c0, c1), a pseudorandom
    function of the private key and the ciphertext.  The caller cannot tell
    the two apart, which is what removes the GJS reaction oracle of TODO #218
    §5.  A DFR event surfaces as a shared secret the peer disagrees with.

    Rigidity check.  Decoder success is the re-encryption identity on c0:
    qcmdpc_bgf_decode succeeds only when e0·h0 + e1·h1 == c0·h0, and h0 is
    invertible by construction, so that holds iff e0 + e1·h_pub == c0.
    H(m') = e' is the rest of FO's re-encryption: (c0, c1) is then exactly
    what an honest sender holding m' sends.  Before TODO #447 only wt(e') = t
    was checked, and a sender could pick any decodable e — including #445's,
    which never decodes.  H(m') has weight t, so the weight check is subsumed.

    Callers that genuinely need the failure signal — the analysis scripts and
    the DFR measurements — must call qcmdpc_bgf_decode directly."""
    c1 = bytes(c1)
    if len(c1) != _QCMDPC_MBYTES:
        raise ValueError(f"qcmdpc_decap_bgf: c1 is {len(c1)} bytes, expected {_QCMDPC_MBYTES}")
    result = qcmdpc_bgf_decode(syn, h0, sup0, sup1)
    if result is not None:
        e0, e1 = result
        m2 = bytes(a ^ b for a, b in zip(c1, _qcmdpc_fo_l(e0, e1)))
        g0, g1, _ = _qcmdpc_fo_h(m2)
        if g0 == e0 and g1 == e1:
            return _qcmdpc_fo_k(m2, syn, c1)
    return _qcmdpc_fo_k(_qcmdpc_z_seed(sup0, sup1), syn, c1)


def hpke_stern_f_encap_with_e(seed: 'BitArray', n: int = None):
    """Like hpke_stern_f_encap but also returns the plaintext error e_p."""
    if n is None: n = KEYBITS
    n_rows = n // 2
    t      = max(2, n // 16)
    e_p    = _csprng_weight_t(n, t)
    H_rows = _stern_build_H(seed.uint, n, n_rows)
    ct     = _stern_syndrome_H(H_rows, e_p)
    K      = _stern_hash(n, seed, BitArray(n, e_p & ((1 << n) - 1)), ds=4)
    return K, ct, e_p


# ---------------------------------------------------------------------------
# Stern-F long form: N > 256 (TODO #382 stage 2, v16.0.0)
#
# The 128-bit parameter set is N = 2304, k = N/2 = 1152, t = N/16 = 144
# (SecurityProofsCode/stern_f_parameter_selection.py: 2^137 by BJMM, 2^106 by
# Grover-over-Prange; stern_l_sieving_isd.py: 2^133.5 by depth-3 BJMM, TODO #429).  Its vectors are wider than BitArray's 256-bit capacity,
# so this path carries them as integers (N/8 big-endian bytes on the wire) and
# keeps BitArray for the 256-bit values only.  The protocol is the short form's
# (commit, Fiat-Shamir challenge, respond; same ds tags, same weight check);
# what changes is every place the short form leans on "N <= 256":
#
#   hash     H_ds(x...) = HFSCX-256-DS(0x31, ds || x...), all 256 bits (the
#            short form keeps the HIGH N bits).  Commitments are 256 bits.
#   matrix   sk = H_6(seed); row i = chunk(i, 0) || ... || chunk(i, N/256 - 1),
#            chunk(i, c) = HFSCX-256(i_hi || i_lo || c) with sk as the initial
#            chaining value.  (The short form's row is one digest truncated.)
#   perm     the short form's Fisher-Yates generator run over N positions on
#            the 256-bit k = H_5(pi_seed), not on pi_seed itself.
#   message  256 bits (the whole HFSCX-256 pre-hash); the Fiat-Shamir state is
#            256 bits and advances by nl_fscx_v1(st, i) at 256 bits.
#
# seed, e, r, y, pi_seed, sigma(r) and sigma(y) are N bits; the syndrome is an
# N/2-bit integer hashed as an N-bit item, as in the short form.  SPEC.md §11
# states the same rules; KAT/operation_replay.json pins keygen, sign and ring
# sign at N = 2304 in all four ports.
# ---------------------------------------------------------------------------

STERN_LONG_N = 2304            # the 128-bit Stern-F code length (TODO #382)
_STERN_W     = 256             # hash, commitment and message width above 256
_STERN_DS_PERM   = 5           # H_5(pi_seed): the permutation generator's key
_STERN_DS_MATRIX = 6           # H_6(seed): the matrix expander's chaining value


def stern_is_long(n: int) -> bool:
    """True for a Stern-F code length on the long path (N > 256)."""
    return n > KEYBITS


def _sternl_check(n: int) -> None:
    if n % 256 or n <= KEYBITS:
        raise ValueError(f"Stern-F long form: N = {n} (expected a multiple of 256 above 256)")


def _sternl_b(v: int, n: int) -> bytes:
    return int(v).to_bytes(n // 8, 'big')


def _sternl_hash(ds: int, *items: bytes) -> 'BitArray':
    """H_ds = HFSCX-256-DS(0x31, ds || items), all 256 bits."""
    return BitArray(_STERN_W, int.from_bytes(
        hfscx_256_ds(_STERN_DS_HASH, bytes([ds & 0xFF]) + b''.join(items)), 'big'))


def _sternl_build_H(seed_int: int, n: int) -> list:
    """The N/2 rows of H as N-bit ints (row i, bit j = H[i][j])."""
    _sternl_check(n)
    sk = _sternl_hash(_STERN_DS_MATRIX, _sternl_b(seed_int, n))
    chunks = n // 256
    rows = []
    for i in range(n // 2):
        row = b''.join(hfscx_256(bytes([(i >> 8) & 0xFF, i & 0xFF, c]), iv=sk)
                       for c in range(chunks))
        rows.append(int.from_bytes(row, 'big'))
    return rows


def _sternl_gen_perm(pi_seed: int, n: int) -> list:
    """sigma from pi_seed: the short form's generator on k = H_5(pi_seed)."""
    return _stern_gen_perm(_sternl_hash(_STERN_DS_PERM, _sternl_b(pi_seed, n)), n)


def _sternl_rand(n: int) -> int:
    raw = os.urandom(n // 8)
    if len(raw) != n // 8:
        raise BaError(BA_E_ENTROPY, 'stern long form')
    return int.from_bytes(raw, 'big')


def _sternl_msg(msg) -> bytes:
    if not isinstance(msg, BitArray) or msg.size != _STERN_W:
        raise ValueError("Stern-F long form: the message is 256 bits")
    return msg.bytes


def _sternl_round_commit(H_rows, e_int, r_int, pi_seed, n):
    """One prover round on the caller's uniform r and pi_seed (drawn in that
    order): (c0, c1, c2) and the round's secrets."""
    y_int   = e_int ^ r_int
    perm    = _sternl_gen_perm(pi_seed, n)
    Hr      = _stern_syndrome_H(H_rows, r_int)
    sr      = _stern_apply_perm(perm, r_int, n)
    sy      = _stern_apply_perm(perm, y_int, n)
    commit  = (_sternl_hash(1, _sternl_b(pi_seed, n), _sternl_b(Hr, n)),
               _sternl_hash(2, _sternl_b(sr, n)),
               _sternl_hash(3, _sternl_b(sy, n)))
    return commit, (r_int, y_int, pi_seed, sr, sy)


def _sternl_respond(b, data):
    r_int, y_int, pi_seed, sr, sy = data
    if b == 0: return (sr, sy)
    if b == 1: return (pi_seed, r_int)
    return (pi_seed, y_int)


def _sternl_fs_state(msg, flat_commits) -> 'BitArray':
    return _sternl_hash(0, _sternl_msg(msg), *[c.bytes for c in flat_commits])


def _sternl_check_round(b, commit, resp, H_rows, syndrome, n, t) -> bool:
    if b not in (0, 1, 2):                       # TODO #421: as C, Go and Java
        return False
    c0, c1, c2 = commit
    a, v = resp
    if not (0 <= a < (1 << n) and 0 <= v < (1 << n)):
        return False
    if b == 0:                                   # (sigma(r), sigma(y))
        return (_sternl_hash(2, _sternl_b(a, n)) == c1
                and _sternl_hash(3, _sternl_b(v, n)) == c2
                and bin(a ^ v).count('1') == t)
    perm = _sternl_gen_perm(a, n)
    Hv   = _stern_syndrome_H(H_rows, v)
    if b == 1:                                   # (pi_seed, r)
        return (_sternl_hash(1, _sternl_b(a, n), _sternl_b(Hv, n)) == c0
                and _sternl_hash(2, _sternl_b(_stern_apply_perm(perm, v, n), n)) == c1)
    return (_sternl_hash(1, _sternl_b(a, n), _sternl_b(Hv ^ syndrome, n)) == c0
            and _sternl_hash(3, _sternl_b(_stern_apply_perm(perm, v, n), n)) == c2)


def stern_l_keygen(n: int = STERN_LONG_N):
    """(seed_int, e_int, syndrome): an N-bit seed, then the weight-N/16 error."""
    _sternl_check(n)
    seed  = int.from_bytes(os.urandom(n // 8), 'big')
    e_int = _csprng_weight_t(n, n // 16)
    return seed, e_int, _stern_syndrome_H(_sternl_build_H(seed, n), e_int)


def stern_l_syndrome(seed_int: int, e_int: int, n: int = STERN_LONG_N) -> int:
    return _stern_syndrome_H(_sternl_build_H(seed_int, n), e_int)


def hpks_stern_l_sign(msg: 'BitArray', e_int: int, seed_int: int,
                      n: int = STERN_LONG_N, rounds: int = None):
    """Long-form HPKS-Stern-F signature on a 256-bit msg.  Returns the short
    form's shape: (commits [(c0, c1, c2) as 256-bit BitArrays], challenges,
    responses [(a, v) as N-bit ints])."""
    if rounds is None: rounds = _STERN_F_PRODUCTION_ROUNDS
    _sternl_msg(msg)
    H_rows = _sternl_build_H(seed_int, n)
    commits, data = [], []
    for _ in range(rounds):
        r_int = int.from_bytes(os.urandom(n // 8), 'big')
        pi_seed = int.from_bytes(os.urandom(n // 8), 'big')
        c, d = _sternl_round_commit(H_rows, e_int, r_int, pi_seed, n)
        commits.append(c); data.append(d)
    st = _sternl_fs_state(msg, [c for tr in commits for c in tr])
    grind = _stern_grind(st.bytes)                            # TODO #500
    st = BitArray(_STERN_W, int.from_bytes(_stern_grind_seed(st.bytes, grind), 'big'))
    challenges = []
    for i in range(rounds):
        st = nl_fscx_v1(st, BitArray(_STERN_W, i))
        challenges.append((st.uint & 0xFFFFFFFF) % 3)
    return (commits, challenges,
            [_sternl_respond(b, d) for b, d in zip(challenges, data)], grind)


def hpks_stern_l_verify(msg: 'BitArray', sig, seed_int: int, syndrome: int,
                        n: int = STERN_LONG_N) -> bool:
    if len(sig) != 4:
        return False
    commits, challenges, responses, grind = sig
    if not commits or len(commits) != len(challenges) or len(commits) != len(responses):
        return False
    st = _sternl_fs_state(msg, [c for tr in commits for c in tr])
    if not _stern_grind_ok(st.bytes, grind):                  # TODO #500
        return False
    st = BitArray(_STERN_W, int.from_bytes(_stern_grind_seed(st.bytes, grind), 'big'))
    for i, b in enumerate(challenges):
        st = nl_fscx_v1(st, BitArray(_STERN_W, i))
        if (st.uint & 0xFFFFFFFF) % 3 != b:
            return False
    H_rows = _sternl_build_H(seed_int, n)
    t = n // 16
    return all(_sternl_check_round(b, commits[i], responses[i], H_rows, syndrome, n, t)
               for i, b in enumerate(challenges))


# ---------------------------------------------------------------------------
# HPKS-Ring: ONE Stern proof over a block-diagonal statement (TODO #415, v20.0.0)
#
# Replaces the OR-composition of k Stern proofs (TODO #78.I), which was
# existentially forgeable with no member's key: it split each round's challenge
# across the members mod 3, and in Stern a party without the witness answers
# two of the three challenges, so two keyless members covered every residue.
# Here there is ONE challenge per round, for one statement that only a member's
# key satisfies; nothing is split.  SPEC.md section 11.2 is the normative text.
#
# Ring of k hpks-stern keys (seed_i, s_i), one width n (32..256, or the long
# form's 512..2304), t = max(2, n/16), sorted by their encoding (duplicates
# refused), so a signature does not depend on the order the ring is given in.
#
#   statement  H~ = diag([H_1 | s_1], ..., [H_k | s_k]),  H~ z = 0,
#              z = (x_1..x_k ; c) with c a k-bit indicator:
#              H_i x_i + c_i s_i = 0 for every i, and z in
#              S = { exactly one c_p = 1, wt(x_p) = t, x_q = 0 for q != p }.
#              The member at canonical index j proves with x_j = e_j, c = 1 << j.
#   group      Pi = (tau in S_k, pi_1..pi_k in S_n):
#              Pi(z) puts pi_i(x_i) at block tau(i), and c's bit i at tau(i).
#              S is one orbit of that group, so Pi(z) is uniform on S whoever
#              signed (anonymity), and anything in S is a member's key (soundness).
#   round      r uniform (k blocks, then the indicator), y = r + z, pi_seed,
#              salt1, salt2 (drawn in that order):
#                c0 = H_1(pi_seed || H~ r)      (H~ r = H~ y, since H~ z = 0)
#                c1 = H_2(salt1 || Pi(r))       c2 = H_3(salt2 || Pi(y))
#              b = 0 opens salt1, salt2, Pi(r), Pi(y): Pi(r) + Pi(y) must lie in S;
#              b = 1 opens pi_seed, salt1, r;   b = 2 opens pi_seed, salt2, y.
#   transcript D = H_0(0x02 || n || k || rounds || msg || ring || every c0 c1 c2);
#              the challenges are trits drawn from H_6(D || ctr) bytes, 255
#              rejected; the signature is D, then per round the ONE unopened
#              commitment and the opening.  The verifier rebuilds the two opened
#              commitments of every round and recomputes D.
#   hash       H_tag(x) = HFSCX-256-DS(0x32, tag || x), 256 bits at every width.
#
# Soundness: three valid openings of one commitment give r + y in S with
# H~ (r + y) = 0 -- a member's key -- or a hash collision; so a forger answers
# at most two of three challenges per round, (2/3)^219 < 2^-128 at the CLI's
# 219 rounds.  The salts keep c1 and c2 hiding from an adversary who holds
# every member's secret key (c0 is hidden by the unopened 256-bit pi_seed).
# Every vector is a big-endian byte string: an n-bit block is n/8 bytes, a
# syndrome n/16, the indicator ceil(k/8) (bits at or above k must be zero).
# ---------------------------------------------------------------------------

_RING_DS          = 0x32   # HFSCX-256-DS domain byte of the ring (TODO #415)
_RING_VERSION     = 2      # the transcript header's first byte
_RING_MAX_MEMBERS = 1024   # ring size bound, every port and every CLI
_RING_T_CH        = 0      # hash tags: the transcript digest D
_RING_T_C0        = 1      #   commitment c0
_RING_T_C1        = 2      #   commitment c1
_RING_T_C2        = 3      #   commitment c2
_RING_T_TAU       = 4      #   the member-shuffle key
_RING_T_PI        = 5      #   a block's permutation key
_RING_T_XOF       = 6      #   the challenge expander


def _ring_h(tag: int, *items: bytes) -> bytes:
    """H_tag = HFSCX-256-DS(0x32, tag || items): 32 bytes."""
    return hfscx_256_ds(_RING_DS, bytes([tag]) + b''.join(items))


def _ring_check_n(n: int) -> None:
    if n in (32, 64, 128, 256) or (n > KEYBITS and n % 256 == 0 and n <= STERN_LONG_N):
        return
    raise ValueError(f"HPKS-Ring: n = {n} is not a Stern-F width")


def _ring_build_H(seed_int: int, n: int) -> list:
    return _sternl_build_H(seed_int, n) if n > KEYBITS else _stern_build_H(seed_int, n, n // 2)


def _ring_gen_perm(key: bytes, N: int) -> list:
    """The Stern-F Fisher-Yates generator over N positions, keyed by 32 bytes."""
    return _stern_gen_perm(BitArray(256, int.from_bytes(key, 'big')), N)


class _Ring:
    """A ring in canonical order: (seed, syndrome) sorted by their encoding."""

    def __init__(self, ring_keys: list, n: int):
        _ring_check_n(n)
        k = len(ring_keys)
        if not 1 <= k <= _RING_MAX_MEMBERS:
            raise ValueError(f"HPKS-Ring: ring has {k} members (expected 1..{_RING_MAX_MEMBERS})")
        mem = []
        for sd, sy in ring_keys:
            sd = sd.uint if hasattr(sd, "uint") else int(sd)
            sy = int(sy)
            if not (0 <= sd < (1 << n) and 0 <= sy < (1 << (n // 2))):
                raise ValueError("HPKS-Ring: a ring member is not an n-bit Stern-F key")
            mem.append((sd.to_bytes(n // 8, 'big') + sy.to_bytes(n // 16, 'big'), sd, sy))
        order = sorted(range(k), key=lambda i: mem[i][0])
        if any(mem[order[i]][0] == mem[order[i + 1]][0] for i in range(k - 1)):
            raise ValueError("HPKS-Ring: the ring lists a member twice")
        self.n, self.k, self.kb = n, k, (k + 7) // 8
        self.position = {orig: pos for pos, orig in enumerate(order)}
        self.enc = b''.join(mem[i][0] for i in order)
        self.seeds = [mem[i][1] for i in order]
        self.syns = [mem[i][2] for i in order]
        self.H = [_ring_build_H(sd, n) for sd in self.seeds]

    def venc(self, v) -> bytes:
        blocks, ind = v
        nb = self.n // 8
        return b''.join(x.to_bytes(nb, 'big') for x in blocks) + ind.to_bytes(self.kb, 'big')

    def vdec(self, buf: bytes):
        nb = self.n // 8
        blocks = [int.from_bytes(buf[i * nb:(i + 1) * nb], 'big') for i in range(self.k)]
        ind = int.from_bytes(buf[self.k * nb:], 'big')
        return (blocks, ind) if ind >> self.k == 0 else None

    def vlen(self) -> int:
        return self.k * (self.n // 8) + self.kb

    def perms(self, pi_seed: bytes):
        tau = _ring_gen_perm(_ring_h(_RING_T_TAU, pi_seed), self.k)
        pis = [_ring_gen_perm(_ring_h(_RING_T_PI, pi_seed, i.to_bytes(2, 'big')), self.n)
               for i in range(self.k)]
        return tau, pis

    def apply(self, P, v):
        tau, pis = P
        blocks, ind = v
        out, oind = [0] * self.k, 0
        for i in range(self.k):
            out[tau[i]] = _stern_apply_perm(pis[i], blocks[i], self.n)
            if (ind >> i) & 1:
                oind |= 1 << tau[i]
        return (out, oind)

    def htilde(self, v) -> bytes:
        blocks, ind = v
        out = b''
        for i in range(self.k):
            s = _stern_syndrome_H(self.H[i], blocks[i])
            if (ind >> i) & 1:
                s ^= self.syns[i]
            out += s.to_bytes(self.n // 16, 'big')
        return out

    def in_S(self, v) -> bool:
        blocks, ind = v
        if ind == 0 or ind & (ind - 1):
            return False
        p = ind.bit_length() - 1
        t = max(2, self.n // 16)
        return all((bin(x).count('1') == t) if i == p else (x == 0)
                   for i, x in enumerate(blocks))


def _ring_msg(msg) -> bytes:
    if isinstance(msg, BitArray):
        if msg.size != 256:
            raise ValueError("HPKS-Ring: the message is a 256-bit digest")
        return msg.bytes
    if not isinstance(msg, (bytes, bytearray)) or len(msg) != 32:
        raise ValueError("HPKS-Ring: the message is a 256-bit digest")
    return bytes(msg)


def _ring_challenges(D: bytes, rounds: int) -> list:
    out, ctr = [], 0
    while len(out) < rounds:
        for byte in _ring_h(_RING_T_XOF, D, ctr.to_bytes(4, 'big')):
            if byte != 255:
                out.append(byte % 3)
                if len(out) == rounds:
                    break
        ctr += 1
    return out


def _ring_digest(ring: '_Ring', rounds: int, msg32: bytes, commits: list) -> bytes:
    header = bytes([_RING_VERSION]) + ring.n.to_bytes(2, 'big') + ring.k.to_bytes(2, 'big') \
        + rounds.to_bytes(2, 'big')
    return _ring_h(_RING_T_CH, header, msg32, ring.enc, *[b''.join(c) for c in commits])


def hpks_stern_ring_sig_len(D: bytes, grind: int, k: int, n: int, rounds: int) -> int:
    """The byte length of a ring signature with digest D and grinding counter
    grind (the challenges they derive decide it): D, the 4-byte counter, then
    per round the unopened commitment and the opening."""
    vlen = k * (n // 8) + (k + 7) // 8
    chs = _ring_challenges(_stern_grind_seed(D, grind), rounds)
    return 36 + sum(96 + (2 * vlen if b == 0 else vlen) for b in chs)


def hpks_stern_ring_sign(msg, e_int: int, j: int, ring_keys: list,
                         n: int = None, rounds: int = None) -> bytes:
    """Ring-sign the 256-bit digest msg as ring_keys[j] (secret e_int).

    ring_keys = [(seed, syndrome), ...] -- seed an int or an n-bit BitArray,
    syndrome the n/2-bit int stern_f_keygen / stern_l_keygen return.  Returns the
    signature bytes: D, the 4-byte grinding counter, then per round the unopened commitment and the opening.
    """
    if n is None: n = KEYBITS
    if rounds is None: rounds = _STERN_F_PRODUCTION_ROUNDS
    if not 1 <= rounds <= 0xFFFF:
        raise ValueError("HPKS-Ring: rounds out of range")
    msg32 = _ring_msg(msg)
    ring = _Ring(ring_keys, n)
    if not 0 <= j < ring.k:
        raise ValueError("HPKS-Ring: signer index out of range")
    jj = ring.position[j]
    if not (0 <= e_int < (1 << n) and bin(e_int).count('1') == max(2, n // 16)):
        raise ValueError("HPKS-Ring: the secret is not a weight-t n-bit vector")
    if _stern_syndrome_H(ring.H[jj], e_int) != ring.syns[jj]:
        raise ValueError("HPKS-Ring: the secret key is not ring member j's")
    zb = [0] * ring.k
    zb[jj] = e_int
    z = (zb, 1 << jj)
    nb, kmask = n // 8, (1 << ring.k) - 1
    commits, states = [], []
    for _ in range(rounds):
        rb = [_sternl_rand(n) for _ in range(ring.k)]
        rc = int.from_bytes(os.urandom(ring.kb), 'big') & kmask
        r = (rb, rc)
        y = ([a ^ b for a, b in zip(rb, z[0])], rc ^ z[1])
        pi_seed, s1, s2 = os.urandom(32), os.urandom(32), os.urandom(32)
        if len(pi_seed) != 32 or len(s1) != 32 or len(s2) != 32:
            raise BaError(BA_E_ENTROPY, 'hpks-ring')
        P = ring.perms(pi_seed)
        u, v = ring.apply(P, r), ring.apply(P, y)
        commits.append((_ring_h(_RING_T_C0, pi_seed, ring.htilde(r)),
                        _ring_h(_RING_T_C1, s1, ring.venc(u)),
                        _ring_h(_RING_T_C2, s2, ring.venc(v))))
        states.append((r, y, pi_seed, s1, s2, u, v))
    D = _ring_digest(ring, rounds, msg32, commits)
    grind = _stern_grind(D)                                   # TODO #500
    out = bytearray(D) + grind.to_bytes(4, 'big')
    for b, c, (r, y, pi_seed, s1, s2, u, v) in zip(
            _ring_challenges(_stern_grind_seed(D, grind), rounds), commits, states):
        if b == 0:
            out += c[0] + s1 + s2 + ring.venc(u) + ring.venc(v)
        elif b == 1:
            out += c[2] + pi_seed + s1 + ring.venc(r)
        else:
            out += c[1] + pi_seed + s2 + ring.venc(y)
    return bytes(out)


def hpks_stern_ring_verify(msg, sig: bytes, ring_keys: list, n: int = None,
                           rounds: int = None) -> bool:
    """Verify a ring signature over ring_keys (any order).  rounds is the count
    the signature was made with (the CLI's PEM carries it); False on any defect."""
    if n is None: n = KEYBITS
    if rounds is None: rounds = _STERN_F_PRODUCTION_ROUNDS
    try:
        msg32 = _ring_msg(msg)
        ring = _Ring(ring_keys, n)
    except ValueError:
        return False
    if not 1 <= rounds <= 0xFFFF or not isinstance(sig, (bytes, bytearray)) or len(sig) < 36:
        return False
    D = bytes(sig[:32])
    grind = int.from_bytes(sig[32:36], 'big')
    if not _stern_grind_ok(D, grind):                         # TODO #500: the work first
        return False
    if len(sig) != hpks_stern_ring_sig_len(D, grind, ring.k, n, rounds):
        return False
    vl, pos, commits = ring.vlen(), 36, []
    for b in _ring_challenges(_stern_grind_seed(D, grind), rounds):
        unopened = bytes(sig[pos:pos + 32])
        a, c = bytes(sig[pos + 32:pos + 64]), bytes(sig[pos + 64:pos + 96])
        pos += 96
        if b == 0:
            u, v = ring.vdec(sig[pos:pos + vl]), ring.vdec(sig[pos + vl:pos + 2 * vl])
            pos += 2 * vl
            if u is None or v is None:
                return False
            if not ring.in_S(([x ^ w for x, w in zip(u[0], v[0])], u[1] ^ v[1])):
                return False
            commits.append((unopened, _ring_h(_RING_T_C1, a, ring.venc(u)),
                            _ring_h(_RING_T_C2, c, ring.venc(v))))
        else:
            w = ring.vdec(sig[pos:pos + vl])
            pos += vl
            if w is None:
                return False
            c0 = _ring_h(_RING_T_C0, a, ring.htilde(w))
            cw = _ring_h(_RING_T_C1 if b == 1 else _RING_T_C2, c, ring.venc(ring.apply(ring.perms(a), w)))
            commits.append((c0, cw, unopened) if b == 1 else (c0, unopened, cw))
    return _ring_digest(ring, rounds, msg32, commits) == D

def hpke_stern_l_encap_with_e(seed_int: int, n: int = STERN_LONG_N):
    """Long-form HPKE-Stern-F demo KEM: (K, ct, e') with K = H_4(seed, e')
    (256 bits) and ct = H e'^T."""
    e_p = _csprng_weight_t(n, n // 16)
    ct  = _stern_syndrome_H(_sternl_build_H(seed_int, n), e_p)
    return hpke_stern_l_decap_known(e_p, seed_int, n), ct, e_p


def hpke_stern_l_decap_known(e_p: int, seed_int: int, n: int = STERN_LONG_N) -> 'BitArray':
    return _sternl_hash(4, _sternl_b(seed_int, n), _sternl_b(e_p, n))


# ---------------------------------------------------------------------------
# ZKP-RNL: Ring-LWR Σ-protocol (Lyubashevsky-style, Fiat-Shamir compiled)
# SecurityProofs-7.md §11.10.2
# ---------------------------------------------------------------------------
#
# Statement : (m, C) — blinding poly m ∈ Z_q^n, public key C ∈ Z_p^n
# Witness   : s ∈ {-1,0,1}^n satisfying C = round_p(m·s mod q) in Z_q[x]/(x^n+1)
# Message   : msg_bytes bound into challenge (Fiat-Shamir → signature)
#
# Sign  : y ← Unif[-γ,γ]^n;  w = m·y mod q (centered);
#         c = challenge(m,C,w,msg); z = y + c·s (centered integers);
#         reject and restart if ||z||∞ > γ − t.
# Verify: (1) ||z||∞ ≤ γ−t; (2) c = challenge(m,C,w,msg);
#         (3) ||m·z − w − c·lift(C)||∞ ≤ t·⌈q/(2p)⌉.
# ---------------------------------------------------------------------------

def _sigma_params(n):
    """Return (gamma, t) for the Ring-LWR Σ-protocol at bit-width n."""
    # The fallbacks must match C's sigma_params() and Go's ZkpRnlParams()
    # exactly, or the three produce different challenge weights and their proofs
    # stop verifying against each other.  The old `max(4, n // 16)` diverged for
    # n > 256 (t = 64 at n = 1024 where C and Go both use 16), which stayed
    # invisible until TODO #223 made n = 1024 the default ring dimension.  At
    # t = 64 the rejection-sampling acceptance rate collapses to ~3e-4 and
    # rnl_sigma_sign exhausts its 1000 attempts about 72% of the time.
    gamma = _SIGMA_GAMMA.get(n, 4096 if n <= 32 else 8192)
    t     = _SIGMA_T.get(n, 4 if n <= 32 else 8 if n <= 64 else 12 if n <= 128 else 16)
    return gamma, t


def _sigma_poly_bytes(poly):
    """Serialize a polynomial (possibly signed/Z_q) to bytes for hashing (4 B/coeff)."""
    return b''.join((c % (1 << 32)).to_bytes(4, 'big') for c in poly)


def _sigma_challenge(m_poly, C_poly, w_poly, n, q, t, msg_bytes):
    """Fiat-Shamir: derive sparse ternary challenge polynomial from (m, C, w, msg).

    Returns a list of n integers in {0, 1, q-1} with exactly t nonzero entries.
    Nonzero entries are either 1 (= +1) or q-1 (= -1 mod q).
    """
    seed = hfscx_256(
        n.to_bytes(4, 'big')
        + _sigma_poly_bytes(m_poly)
        + _sigma_poly_bytes(C_poly)
        + _sigma_poly_bytes(w_poly)
        + msg_bytes
    )
    # Expand seed to t distinct positions via counter extension
    positions = []
    idx = 0
    while len(positions) < t:
        h = hfscx_256(seed + b'pos' + idx.to_bytes(4, 'big'))
        v = int.from_bytes(h[:4], 'big') % n
        if v not in positions:
            positions.append(v)
        idx += 1
    # Assign ±1 signs (stored as Z_q: +1 or q-1)
    c = [0] * n
    for k, pos in enumerate(positions):
        h = hfscx_256(seed + b'sgn' + k.to_bytes(4, 'big'))
        c[pos] = 1 if (h[0] & 1) == 0 else q - 1
    return c


def rnl_sigma_sign(s_poly, m_poly, C_poly, n, msg_bytes):
    """ZKP-RNL: Ring-LWR Σ-protocol proof of knowledge of s s.t. C = round_p(m·s).

    s_poly: CBD(1) coefficients in Z_q (values in {0, 1, q-1}).
    m_poly, C_poly: from an HKEX-RNL keypair (_rnl_keygen).
    msg_bytes: message to bind (Fiat-Shamir → signature).

    Returns (w_poly, c_poly, z_poly) — the proof triple.
    w_poly: centered Z_q coefficients in (-q/2, q/2].
    c_poly: sparse ternary in Z_q — t entries of {1, q-1}, rest 0.
    z_poly: centered integer list with ||z||∞ ≤ γ − t.

    Raises RuntimeError if rejection limit is reached (extremely rare).
    """
    q     = RNLQ
    p     = RNLP
    gamma, t = _sigma_params(n)
    bound = gamma - t
    h     = q // 2  # centering threshold

    # TODO #294: rejection-sample y, using herradura.h's scheme verbatim --
    # 24-bit draws against (1 << 24) - (1 << 24) % range -- rather than a
    # fourth correct sampler.  Until v7.0.12 this was `% (2*gamma + 1)` over a
    # 32-bit draw, as Go's and Java's were: at gamma = 8192 that
    # over-represented 16 of 16385 residues by a relative 3.8e-06 (64 of 8193
    # and 1.9e-06 at gamma = 4096).  The bias is unobservable; the DIVERGENCE
    # is the finding, and nothing in the repo could see it either, because y is
    # local randomness that reaches no artifact -- no KAT pins an rnl-sigma
    # object and none could, a proof being randomised per signature.
    # Buffered per TODO #293 (n coefficients per attempt, up to
    # _SIGMA_MAX_ATTEMPTS attempts); the buffer refills when short, so
    # correctness never depends on the slack.
    _range = 2 * gamma + 1
    _thresh = (1 << 24) - (1 << 24) % _range

    for _ in range(_SIGMA_MAX_ATTEMPTS):
        # Sample mask y ← Unif[-γ, γ]^n
        y = []
        buf = b''
        pos = 0
        while len(y) < n:
            if pos + 3 > len(buf):
                buf = os.urandom(3 * (n - len(y) + (n >> 6) + 8))
                pos = 0
            v = int.from_bytes(buf[pos:pos + 3], 'big')
            pos += 3
            if v < _thresh:
                y.append(v % _range - gamma)

        y_q  = [yi % q for yi in y]
        my   = _rnl_poly_mul(m_poly, y_q, q, n)
        # Center w coefficients into (-q/2, q/2]
        w    = [c - q if c > h else c for c in my]

        c    = _sigma_challenge(m_poly, C_poly, w, n, q, t, msg_bytes)
        cs   = _rnl_poly_mul(c, s_poly, q, n)
        cs_c = [x - q if x > h else x for x in cs]
        z    = [y[i] + cs_c[i] for i in range(n)]

        if max(abs(zi) for zi in z) <= bound:
            return w, c, z

    raise RuntimeError(
        f"rnl_sigma_sign: rejection sampling limit ({_SIGMA_MAX_ATTEMPTS}) reached"
    )


def rnl_sigma_verify(m_poly, C_poly, n, msg_bytes, w_poly, c_poly, z_poly):
    """Verify a ZKP-RNL Ring-LWR Σ-protocol proof.

    Returns True iff (w, c, z) is an accepting transcript for (m, C, msg).
    """
    q = RNLQ
    p = RNLP
    gamma, t = _sigma_params(n)
    bound = gamma - t
    slack = t * (q // (2 * p) + 1)   # t × ⌈q/(2p)⌉ = e.g. 16 × 9 = 144 at n=256

    # (1) Infinity-norm bound on response
    if max(abs(zi) for zi in z_poly) > bound:
        return False

    # (2) Fiat-Shamir consistency
    if c_poly != _sigma_challenge(m_poly, C_poly, w_poly, n, q, t, msg_bytes):
        return False

    # (3) Rounding slack: ||m·z − w − c·lift(C)||∞ ≤ slack
    h    = q // 2
    z_q  = [zi % q for zi in z_poly]
    mz   = _rnl_poly_mul(m_poly, z_q, q, n)
    lift = _rnl_lift(C_poly, p, q)
    ct   = _rnl_poly_mul(c_poly, lift, q, n)
    w_q  = [wi % q for wi in w_poly]
    diff = [(mz[i] - ct[i] - w_q[i]) % q for i in range(n)]
    diff_c = [d - q if d > h else d for d in diff]
    return max(abs(d) for d in diff_c) <= slack


# ---------------------------------------------------------------------------
# ZKP-NL: NL-FSCX ZKBoo (MPC-in-the-head, 3-party Boolean circuit)
# SecurityProofs-7.md §11.10.3
# ---------------------------------------------------------------------------
#
# Statement : (B, y) — public; B, y ∈ {0,…,2^n-1}
# Witness   : A ∈ {0,…,2^n-1} with nl_fscx_v1(A, B) = y
# Circuit   : F1(A,B) = fscx(A,B) ⊕ ROL((A+B) mod 2^n, n/4)
#   Linear  : fscx(A,B) — free XOR-rotation (linear in A, B constant public)
#   Nonlinear: (A+B) mod 2^n — n−1 AND gates for carry chain (A_i AND c_i)
#
# ZKBoo 3-party AND gate: x,y secret-XOR-shared across parties 0,1,2.
#   z_i = x_i·y_i ⊕ x_i·y_{i+1} ⊕ x_{i+1}·y_i ⊕ r_i ⊕ r_{i+1}  (indices mod 3)
#   z_0 ⊕ z_1 ⊕ z_2 = x · y
#
# Soundness: (2/3)^R per proof; R=219 for 128-bit soundness.
# ---------------------------------------------------------------------------

def _zkp_nl_rol(x, r, n):
    """Cyclic left-rotate n-bit integer x by r positions."""
    m = (1 << n) - 1
    r = r % n
    return ((x << r) | (x >> (n - r))) & m


def _zkp_nl_h(*args):
    """Domain hash for ZKBoo commitments and challenges (HFSCX-256)."""
    buf = b''
    for a in args:
        if isinstance(a, bytes):
            buf += a
        elif isinstance(a, int):
            buf += a.to_bytes(max(1, (a.bit_length() + 7) // 8), 'big')
        else:
            buf += repr(a).encode()
    return hfscx_256(buf)


def _zkp_nl_prg_bit(tape_key, gate_id):
    """One pseudorandom bit from party tape + gate index."""
    h = _zkp_nl_h(tape_key, gate_id.to_bytes(4, 'big'))
    return h[0] & 1


def _zkp_nl_evaluate_circuit(shares, tapes, B, n):
    """Evaluate nl_fscx_v1(A, B) in 3-party ZKBoo decomposition.

    shares: list of 3 n-bit integers (XOR shares of A; A = s0^s1^s2)
    tapes : list of 3 × 32-byte random tapes (one per party)
    B     : public n-bit integer

    Returns (out_shares, gate_views) where:
      out_shares[p] = party p's output share (XOR of all three = nl_fscx_v1(A,B))
      gate_views[p] = list of (a_bit, c_bit, and_out) for each of the n-1 AND gates
    """
    mask = (1 << n) - 1
    carry = [[0, 0, 0]] * n   # carry[0] always 0 (no input carry)
    gate_views = [[], [], []]
    gate_id = 0

    for i in range(n - 1):
        ai = [(shares[p] >> i) & 1 for p in range(3)]
        ci = [carry[i][p] for p in range(3)]
        Bi = (B >> i) & 1

        # c_{i+1} = Bi*Ai XOR (Ai AND ci) XOR Bi*ci
        # Only (Ai AND ci) is a secret-secret AND gate.
        ri = [_zkp_nl_prg_bit(tapes[p], gate_id) for p in range(3)]
        gate_id += 1

        and_out = [0, 0, 0]
        for p in range(3):
            p1 = (p + 1) % 3
            and_out[p] = ((ai[p] & ci[p]) ^ (ai[p] & ci[p1])
                          ^ (ai[p1] & ci[p]) ^ ri[p] ^ ri[p1])
            gate_views[p].append((ai[p], ci[p], and_out[p]))

        c_next = [(Bi * ai[p]) ^ and_out[p] ^ (Bi * ci[p]) for p in range(3)]
        carry[i + 1] = c_next

    # Sum shares: bit i of (A+B) mod 2^n = A_i XOR B_i XOR carry_i (linear)
    sum_shares = [0, 0, 0]
    for i in range(n):
        for p in range(3):
            bit_i = ((shares[p] >> i) & 1) ^ ((B >> i) & 1) ^ carry[i][p]
            sum_shares[p] ^= bit_i << i

    # ROL_{n/4} is a bit-permutation (linear) — apply identically to each share
    rot_shares = [_zkp_nl_rol(sum_shares[p], n // 4, n) for p in range(3)]

    # Linear part L(A,B): fscx(A,B) with B constant
    B_const = (B ^ _zkp_nl_rol(B, 1, n) ^ _zkp_nl_rol(B, n - 1, n)) & mask
    lin_shares = [0, 0, 0]
    for p in range(3):
        A_terms = (shares[p] ^ _zkp_nl_rol(shares[p], 1, n)
                   ^ _zkp_nl_rol(shares[p], n - 1, n)) & mask
        lin_shares[p] = A_terms
    lin_shares[0] ^= B_const   # absorb public constant into party 0 only

    # F1(A,B) = linear XOR rotated-sum
    out_shares = [(lin_shares[p] ^ rot_shares[p]) & mask for p in range(3)]
    return out_shares, gate_views


def zkp_nl_f1(A: int, B: int, n: int) -> int:
    """nl_fscx_v1 at an arbitrary width n <= 64, over a machine word.

    The counterpart of herradura.h's zkp_nl_f1, Go's zkpNlF1 and Java's
    ZkpNl.nlFscxV1General, and new here in TODO #314 pass 4 for the reason Go
    needed its at pass 3: ZKP-NL's default width is 8, BITARRAY.md §2 puts the
    BitArray's floor at 16 — fscx reads the octet on both sides of every
    position and degenerates below two octets — and KAT/bitarray.json PINS
    nbits = 8 as E_WIDTH.  Building an 8-bit BitArray here is what the old
    representation allowed and the contract does not.

    At n >= 16 this and nl_fscx_v1 are the same function; below it, only this
    one is defined.
    """
    mask = (1 << n) - 1
    rot  = lambda v, s: ((v << s) | (v >> (n - s))) & mask
    lin  = (A ^ B ^ rot(A, 1) ^ rot(B, 1) ^ rot(A, n - 1) ^ rot(B, n - 1)) & mask
    return (lin ^ rot((A + B) & mask, n // 4)) & mask


def zkp_nl_keygen(n=_ZKP_NL_DEFAULT_N):
    """Generate ZKP-NL keypair: (A private, B public, y = nl_fscx_v1(A,B) public).

    n: bit-width; must be a positive multiple of 2. Default: 8 (demo).
    """
    mask = (1 << n) - 1
    nb   = (n + 7) // 8
    A = int.from_bytes(os.urandom(nb), 'big') & mask
    B = int.from_bytes(os.urandom(nb), 'big') & mask
    y = zkp_nl_f1(A, B, n)
    return A, B, y


def zkp_nl_prove(A, B, y, n, rounds, msg_bytes):
    """ZKBoo prover: prove knowledge of A s.t. nl_fscx_v1(A, B) = y.

    Returns a list of `rounds` dicts, each with keys:
      com_0, com_1, com_2  — 32-byte HFSCX-256 commitments
      e                    — hidden party index ∈ {0, 1, 2}
      view_p1, view_p2     — bytes encoding revealed parties' shares, tape, and gate views
    """
    mask = (1 << n) - 1
    nb   = (n + 7) // 8

    all_coms  = []
    all_views = []
    com_block = b''
    out_block = b''

    def _pack_view(p_idx, shares_l, tapes_l, out_shares_l, gate_views_l):
        view  = shares_l[p_idx].to_bytes(nb, 'big')
        view += tapes_l[p_idx]
        view += out_shares_l[p_idx].to_bytes(nb, 'big')
        for in0, in1, out in gate_views_l[p_idx]:
            view += bytes([in0 | (in1 << 1) | (out << 2)])
        return view

    for j in range(rounds):
        s0 = int.from_bytes(os.urandom(nb), 'big') & mask
        s1 = int.from_bytes(os.urandom(nb), 'big') & mask
        s2 = (A ^ s0 ^ s1) & mask
        shares = [s0, s1, s2]
        tapes  = [os.urandom(32) for _ in range(3)]

        out_shares, gate_views = _zkp_nl_evaluate_circuit(shares, tapes, B, n)

        views = [_pack_view(p, shares, tapes, out_shares, gate_views)
                 for p in range(3)]
        # Each commitment covers the party's WHOLE view (TODO #409).
        coms = [_zkp_nl_h(j.to_bytes(4, 'big'), bytes([p]), views[p])
                for p in range(3)]
        all_coms.append(coms)
        all_views.append(views)
        com_block += b''.join(coms)
        out_block += b''.join(o.to_bytes(nb, 'big') for o in out_shares)

    # Fiat-Shamir: bind all commitments, all three output shares of every
    # round (so the verifier's out_e = y ^ out_p1 ^ out_p2 is checked), B, y
    # and msg_bytes -- the ZKB++ transcript's order (TODO #409).
    ch_seed = _zkp_nl_h(
        com_block, out_block, B.to_bytes(nb, 'big'), y.to_bytes(nb, 'big'),
        msg_bytes
    )

    rounds_out = []
    for j in range(rounds):
        h = _zkp_nl_h(ch_seed, j.to_bytes(4, 'big'))
        e = h[0] % 3
        p1, p2 = (e + 1) % 3, (e + 2) % 3
        rounds_out.append({
            'com_0':   all_coms[j][0],
            'com_1':   all_coms[j][1],
            'com_2':   all_coms[j][2],
            'e':       e,
            'view_p1': all_views[j][p1],
            'view_p2': all_views[j][p2],
        })
    return rounds_out


def zkp_nl_verify(B, y, n, rounds, msg_bytes, proof_rounds):
    """ZKBoo verifier: verify proof that prover knows A s.t. nl_fscx_v1(A, B) = y.

    Returns True iff all rounds verify.
    """
    # rounds == 0 would make every loop below run zero times and fall through to
    # `return True` — accepting any message under any key (TODO #275).
    #
    # n is bounded only below: _ZKP_NL_MAX_N is a WIRE bound, enforced by
    # codec.py's decoders, not a limit on a library caller's own width.
    if (n <= 0 or rounds <= 0 or rounds > _ZKP_NL_MAX_ROUNDS
            or len(proof_rounds) != rounds):
        return False
    mask = (1 << n) - 1
    nb   = (n + 7) // 8
    view_size = nb + 32 + nb + (n - 1)   # share + tape + out + gate bytes

    # TODO #409: before v19.0.0 this checked only bit 2 of p1's gate bytes and
    # the two commitments, which covered the tape and output share alone; it
    # never related the output shares to y, so a proof made from ANY A
    # verified.  It now checks, per round: every gate byte of both revealed
    # views exactly (a_i | c_i << 1 | ao_i << 2, nothing above), both output
    # shares against the views, both commitments over the whole view; and
    # through the Fiat-Shamir hash, which binds all three output shares, that
    # the hidden party's share is y ^ out_p1 ^ out_p2.
    com_block = b''
    out_block = b''
    for j, resp in enumerate(proof_rounds):
        e = resp['e']
        if e not in (0, 1, 2):
            return False
        p1, p2 = (e + 1) % 3, (e + 2) % 3
        v1, v2 = resp['view_p1'], resp['view_p2']
        if len(v1) != view_size or len(v2) != view_size:
            return False
        share_p1 = int.from_bytes(v1[:nb], 'big')
        share_p2 = int.from_bytes(v2[:nb], 'big')
        tape_p1, tape_p2 = v1[nb:nb + 32], v2[nb:nb + 32]
        out_p1 = int.from_bytes(v1[nb + 32:2 * nb + 32], 'big')
        out_p2 = int.from_bytes(v2[nb + 32:2 * nb + 32], 'big')
        gv_p1, gv_p2 = v1[2 * nb + 32:], v2[2 * nb + 32:]
        if (share_p1 | share_p2 | out_p1 | out_p2) & ~mask:
            return False

        carries_1 = [0] * n
        carries_2 = [0] * n
        c1 = c2 = 0
        for i in range(n - 1):
            a1 = (share_p1 >> i) & 1
            a2 = (share_p2 >> i) & 1
            Bi = (B >> i) & 1
            r1 = _zkp_nl_prg_bit(tape_p1, i)
            r2 = _zkp_nl_prg_bit(tape_p2, i)
            and_p1 = (a1 & c1) ^ (a1 & c2) ^ (a2 & c1) ^ r1 ^ r2
            and_p2 = (gv_p2[i] >> 2) & 1
            if gv_p1[i] != (a1 | (c1 << 1) | (and_p1 << 2)):
                return False
            if gv_p2[i] != (a2 | (c2 << 1) | (and_p2 << 2)):
                return False
            c1 = (Bi * a1) ^ and_p1 ^ (Bi * c1)
            c2 = (Bi * a2) ^ and_p2 ^ (Bi * c2)
            carries_1[i + 1] = c1
            carries_2[i + 1] = c2

        if (_zkpp_out_share(p1, share_p1, carries_1, B, n) != out_p1
                or _zkpp_out_share(p2, share_p2, carries_2, B, n) != out_p2):
            return False
        out_e = (y ^ out_p1 ^ out_p2) & mask

        coms = [resp['com_0'], resp['com_1'], resp['com_2']]
        if (_zkp_nl_h(j.to_bytes(4, 'big'), bytes([p1]), v1) != coms[p1]
                or _zkp_nl_h(j.to_bytes(4, 'big'), bytes([p2]), v2) != coms[p2]):
            return False
        outs = [0, 0, 0]
        outs[e], outs[p1], outs[p2] = out_e, out_p1, out_p2
        com_block += b''.join(coms)
        out_block += b''.join(o.to_bytes(nb, 'big') for o in outs)

    ch_seed = _zkp_nl_h(com_block, out_block,
                        B.to_bytes(nb, 'big'), y.to_bytes(nb, 'big'), msg_bytes)
    for j, resp in enumerate(proof_rounds):
        if _zkp_nl_h(ch_seed, j.to_bytes(4, 'big'))[0] % 3 != resp['e']:
            return False
    return True


# ---------------------------------------------------------------------------
# ZKP-NL-PP: ZKB++ encoding of the NL-FSCX ZKBoo proof (TODO #122 Batch 2)
# Chase et al. 2017 (CCS) applied to the §11.10.3 circuit.
# ---------------------------------------------------------------------------

_ZKPP_SEED_BYTES = 16   # 128-bit per-party PRG seed


def _zkpp_derive(seed, nb, mask):
    """Derive (share, tape) for one party from its 16-byte seed."""
    share = int.from_bytes(_zkp_nl_h(seed, b'share')[:nb], 'big') & mask
    tape  = _zkp_nl_h(seed, b'tape')
    return share, tape


def _zkpp_pack_bits(bits):
    """Bit-pack a list of 0/1 ints, LSB-first within each byte."""
    out = bytearray((len(bits) + 7) // 8)
    for k, b in enumerate(bits):
        out[k >> 3] |= (b & 1) << (k & 7)
    return bytes(out)


def _zkpp_unpack_bits(data, count):
    """Inverse of _zkpp_pack_bits."""
    return [(data[k >> 3] >> (k & 7)) & 1 for k in range(count)]


def _zkpp_out_share(p, share, carries, B, n):
    """Recompute party p's circuit output share from its input share and
    per-position carry bits (the linear tail of _zkp_nl_evaluate_circuit)."""
    mask = (1 << n) - 1
    sum_share = 0
    for i in range(n):
        bit_i = ((share >> i) & 1) ^ ((B >> i) & 1) ^ carries[i]
        sum_share ^= bit_i << i
    rot = _zkp_nl_rol(sum_share, n // 4, n)
    lin = (share ^ _zkp_nl_rol(share, 1, n) ^ _zkp_nl_rol(share, n - 1, n)) & mask
    if p == 0:   # public constant absorbed into party 0 only
        lin ^= (B ^ _zkp_nl_rol(B, 1, n) ^ _zkp_nl_rol(B, n - 1, n)) & mask
    return (lin ^ rot) & mask


def _zkpp_commit(j, p, seed, share2_bytes, gate_bits, out_share, nb):
    """ZKB++ view commitment."""
    return _zkp_nl_h(j.to_bytes(4, 'big'), bytes([p]), seed,
                     share2_bytes, gate_bits, out_share.to_bytes(nb, 'big'))


def zkp_nl_prove_pp(A, B, y, n, rounds, msg_bytes):
    """ZKB++ prover: prove knowledge of A s.t. nl_fscx_v1(A, B) = y.

    Returns a list of `rounds` dicts with keys:
      com_e    — hidden party's 32-byte commitment
      e        — hidden party index in {0, 1, 2}
      out_e    — hidden party's output share (nb bytes)
      seed_p1, seed_p2 — 16-byte seeds of the two opened parties
      gates_p2 — bit-packed AND-gate outputs of party e+2
      share2   — party 2's explicit input share (b'' when party 2 is hidden)
    """
    mask = (1 << n) - 1
    nb   = (n + 7) // 8

    all_rounds = []
    com_block  = b''
    out_block  = b''

    for j in range(rounds):
        seeds = [os.urandom(_ZKPP_SEED_BYTES) for _ in range(3)]
        s0, t0 = _zkpp_derive(seeds[0], nb, mask)
        s1, t1 = _zkpp_derive(seeds[1], nb, mask)
        s2 = (A ^ s0 ^ s1) & mask
        t2 = _zkp_nl_h(seeds[2], b'tape')
        shares, tapes = [s0, s1, s2], [t0, t1, t2]

        out_shares, gate_views = _zkp_nl_evaluate_circuit(shares, tapes, B, n)
        gate_bits = [_zkpp_pack_bits([gv[2] for gv in gate_views[p]])
                     for p in range(3)]

        s2_bytes = s2.to_bytes(nb, 'big')
        coms = [_zkpp_commit(j, p, seeds[p], s2_bytes if p == 2 else b'',
                             gate_bits[p], out_shares[p], nb)
                for p in range(3)]

        com_block += b''.join(coms)
        out_block += b''.join(o.to_bytes(nb, 'big') for o in out_shares)
        all_rounds.append((seeds, s2_bytes, gate_bits, out_shares, coms))

    # Fiat-Shamir: bind commitments, output shares, B, y, msg
    ch_seed = _zkp_nl_h(com_block, out_block,
                        B.to_bytes(nb, 'big'), y.to_bytes(nb, 'big'), msg_bytes)

    proof_rounds = []
    for j in range(rounds):
        e = _zkp_nl_h(ch_seed, j.to_bytes(4, 'big'))[0] % 3
        p1, p2 = (e + 1) % 3, (e + 2) % 3
        seeds, s2_bytes, gate_bits, out_shares, coms = all_rounds[j]
        proof_rounds.append({
            'com_e':    coms[e],
            'e':        e,
            'out_e':    out_shares[e].to_bytes(nb, 'big'),
            'seed_p1':  seeds[p1],
            'seed_p2':  seeds[p2],
            'gates_p2': gate_bits[p2],
            'share2':   b'' if e == 2 else s2_bytes,
        })
    return proof_rounds


def zkp_nl_verify_pp(B, y, n, rounds, msg_bytes, proof_rounds):
    """ZKB++ verifier for zkp_nl_prove_pp proofs.  Returns True iff valid."""
    # The length check alone was vacuous at rounds == 0 (TODO #275).
    if (n <= 0 or rounds <= 0 or rounds > _ZKP_NL_MAX_ROUNDS
            or len(proof_rounds) != rounds):
        return False
    mask = (1 << n) - 1
    nb   = (n + 7) // 8

    com_block = b''
    out_block = b''

    for j, resp in enumerate(proof_rounds):
        e = resp['e']
        if e not in (0, 1, 2):
            return False
        p1, p2 = (e + 1) % 3, (e + 2) % 3

        share2_b = resp['share2']
        if e != 2 and len(share2_b) != nb:
            return False

        def _open(p, seed):
            if p == 2:
                return int.from_bytes(share2_b, 'big') & mask, \
                       _zkp_nl_h(seed, b'tape')
            return _zkpp_derive(seed, nb, mask)

        share_p1, tape_p1 = _open(p1, resp['seed_p1'])
        share_p2, tape_p2 = _open(p2, resp['seed_p2'])

        gates_p2 = _zkpp_unpack_bits(resp['gates_p2'], n - 1)
        if len(resp['gates_p2']) != (n - 1 + 7) // 8:
            return False

        gates_p1  = []
        carries_1 = [0] * n
        carries_2 = [0] * n
        c1 = c2 = 0
        for i in range(n - 1):
            a1 = (share_p1 >> i) & 1
            a2 = (share_p2 >> i) & 1
            Bi = (B >> i) & 1
            r1 = _zkp_nl_prg_bit(tape_p1, i)
            r2 = _zkp_nl_prg_bit(tape_p2, i)
            and_p1 = (a1 & c1) ^ (a1 & c2) ^ (a2 & c1) ^ r1 ^ r2
            gates_p1.append(and_p1)
            c1 = (Bi * a1) ^ and_p1 ^ (Bi * c1)
            c2 = (Bi * a2) ^ gates_p2[i] ^ (Bi * c2)
            carries_1[i + 1] = c1
            carries_2[i + 1] = c2

        out_p1 = _zkpp_out_share(p1, share_p1, carries_1, B, n)
        out_p2 = _zkpp_out_share(p2, share_p2, carries_2, B, n)
        out_e  = int.from_bytes(resp['out_e'], 'big') & mask
        if (out_e ^ out_p1 ^ out_p2) & mask != y:
            return False

        gb_p1 = _zkpp_pack_bits(gates_p1)
        com_p1 = _zkpp_commit(j, p1, resp['seed_p1'],
                              share2_b if p1 == 2 else b'', gb_p1, out_p1, nb)
        com_p2 = _zkpp_commit(j, p2, resp['seed_p2'],
                              share2_b if p2 == 2 else b'',
                              resp['gates_p2'], out_p2, nb)

        coms = [None, None, None]
        coms[e], coms[p1], coms[p2] = resp['com_e'], com_p1, com_p2
        outs = [None, None, None]
        outs[e], outs[p1], outs[p2] = out_e, out_p1, out_p2

        com_block += b''.join(coms)
        out_block += b''.join(o.to_bytes(nb, 'big') for o in outs)

    ch_seed = _zkp_nl_h(com_block, out_block,
                        B.to_bytes(nb, 'big'), y.to_bytes(nb, 'big'), msg_bytes)
    for j, resp in enumerate(proof_rounds):
        if _zkp_nl_h(ch_seed, j.to_bytes(4, 'big'))[0] % 3 != resp['e']:
            return False
    return True


# ---------------------------------------------------------------------------
# HCRED — Hybrid Ring-LWR + Stern-F credential (TODO #128 Batch 1)
# SecurityProofs-7.md §11.10.8 (design), §11.10.9 (binding map φ), §11.10.10
# (implementation notes).
# ---------------------------------------------------------------------------
#
# Statement : "I hold a Ring-LWR secret s matching public key C AND the
#              positive support of s hashes to the issued code syndrome y."
# Public    : (m, C) Ring-LWR pair; (seed_H, y) code statement; weight W.
# Witness   : s ∈ {-1,0,1}^n with C = round_p(m·s) and H·φ(s)^T = y,
#             where φ(s)_i = [s_i = +1] (§11.10.9 positive-support bitmap).
#
# Architecture (Batch 2, v1.9.75 — single unified MPCitH circuit):
#   ONE ZKBoo-(2,3) proof over Z_q covers the whole compound statement, so
#   both relations are proved for the SAME witness s by construction
#   (no cross-branch linkage problem).  The circuit, per coefficient:
#     s_i^3 = s_i                       (ternary membership; 2n mult gates)
#     e_i   = (s_i^2 + s_i)·2^{-1}      (support extraction — internal linear
#                                        wire; e = φ(s) is NEVER opened)
#     Σ_i e_i = W                       (revealed weight, 1 ≤ W ≤ w_max)
#     Σ_i H[r,i]·e_i = Σ_t 2^t·β_{r,t}  (integer syndrome row sums, < q)
#     β_{r,t}^2 = β_{r,t},  β_{r,0} = y_r   (mod-2 reduction via aux bits)
#     [m·s]_i − Σ_t 2^t·δ_{i,t} = lift(C)_i − 16   (Ring-LWR rounding check:
#                                        m·s is LINEAR in the s-wires since m
#                                        is public, so the entire Ring-LWR
#                                        relation costs only the 5 ε-range
#                                        bits δ per coefficient)
#     δ_{i,t}^2 = δ_{i,t}               (ε_i = Σ 2^t δ_{i,t} − 16 ∈ [−16, 15];
#                                        honest |ε_i| ≤ ⌈q/(2p)⌉ = 8)
#   Total multiplication gates: 2n + (n/2)·⌈log2(n+1)⌉ + 5n
#   (= 4224 at n = 256, 384 at n = 32).
#   Issuer — the credential is an HPKS-Stern-F signature over
#   H(m ‖ C ‖ seed_H ‖ y): forging a presentation for an issued pair
#   requires finding an s satisfying BOTH relations — the §11.10.9
#   many-solutions attack does not apply.
#
# Soundness note: the in-circuit rounding check is RELAXED — it proves
# ||m·s − lift(C)||∞ ≤ 15 rather than exact re-rounding (|ε| ≤ 8), the
# standard LWR-proof relaxation (cf. the ZKP-RNL slack t·⌈q/(2p)⌉).
# Per-round soundness is 2/3; production requires R = 219
# (_ZKP_NL_PROD_ROUNDS).  Demo default n = 32.  See SecurityProofs-7.md
# §11.10.10 for the design evolution (Batch 1 used a two-branch form).
# ---------------------------------------------------------------------------

_HCRED_DEFAULT_N      = 32   # demo bit-width (n=256 supported; slow in Python)
_HCRED_DEMO_ROUNDS    = 4    # demo MPCitH repetitions; production: 219
_HCRED_EPS_BITS       = 5    # range bits per rounding error ε_i
_HCRED_EPS_OFF        = 16   # ε_i = Σ 2^t δ_{i,t} − 16  →  ε ∈ [−16, 15]


def _hcred_params(n):
    """Return (rows, row_bits, w_max) for HCRED at bit-width n.

    rows     — syndrome rows (n/2, matching the Stern-F demo code rate)
    row_bits — bits to represent an integer row sum in [0, n]
    w_max    — weight acceptance bound: mean + 4σ of Binomial(n, 1/4)
    """
    rows     = n // 2
    row_bits = n.bit_length()          # ceil(log2(n+1)); 6 at n=32, 9 at n=256
    w_max    = int(n / 4 + 4 * math.sqrt(n * 3 / 16))
    return rows, row_bits, w_max


def hcred_phi(s_poly):
    """φ_A: positive-support bitmap of a ternary polynomial (§11.10.9).

    Bit i of the result is 1 iff s_poly[i] == 1 (coefficients stored mod q,
    so -1 is q-1 and never matches)."""
    e = 0
    for i, c in enumerate(s_poly):
        if c == 1:
            e |= 1 << i
    return e


def hcred_user_keygen(m_poly, n):
    """User enrolment keys: Ring-LWR pair (s, C) plus e = φ(s).

    Returns (s_poly, C_poly, e_int).

    SCREENS THE WEIGHT, because the VERIFIER does and no prover did (TODO #335).
    hcred_verify rejects unless 1 <= W <= w_max, where W = popcount(φ(s)) and
    w_max = int(n/4 + 4σ) is a one-sided 4σ bound on Binomial(n, 1/4) -- so an
    unscreened key whose weight landed in that tail produced an HONEST proof
    that its own verifier refused, with no error anywhere: numbered test [44]
    printed `verify=0/1  [FAIL]`.  The bound is a MODEL and the model is right
    (measured mean/sd 8.23/2.49 at n=32 and 64.54/7.01 at n=256 against the
    predicted 8.00/2.45 and 64.00/6.93), so the rate is exact arithmetic rather
    than a sample: 2.6e-4 at n=32 (1.6e-4 from W > w_max plus 1.0e-4 from
    W == 0, which fails the `1 <= W` half), 1.2e-4 at n=64, 6.5e-5 at n=256.
    All four ports enforced the same window and none screened for it, which is
    why no cross-port check could see it.

    Screening at KEYGEN rather than raising at prove time follows
    qcmdpc_keygen's weak-key screen: a credential key that cannot present is
    useless, so the right place to refuse it is where it is made, and the rate
    becomes ZERO rather than smaller.  It costs one extra draw in about 3 800 at
    n=32 and removes at most 2.6e-4 of the key space -- under 0.001 bits of
    min-entropy -- and no pinned key moves, every vector supplying its own."""
    _, _, w_max = _hcred_params(n)
    while True:
        s, C = _rnl_keygen(m_poly, n, RNLQ, RNLP, RNLB)
        e_int = hcred_phi(s)
        if 1 <= bin(e_int).count('1') <= w_max:
            return s, C, e_int


def hcred_syndrome(seed_H, e_int, n):
    """Code syndrome y = H·e^T mod 2 for the credential (rows = n/2).

    seed_H: BitArray public matrix seed (same PRF matrix as Stern-F)."""
    rows = n // 2
    H = _stern_build_H(seed_H.uint, n, rows)
    return _stern_syndrome_H(H, e_int)


def _hcred_ser(vec):
    """Serialize a Z_q coefficient vector for hashing (3 B/coeff)."""
    return b''.join((c % RNLQ).to_bytes(3, 'big') for c in vec)


class _HcredTape:
    """Counter-mode HFSCX-256 expander returning uniform Z_q draws
    (17-bit windows, rejection-sampled)."""

    def __init__(self, seed):
        self._seed = seed
        self._ctr  = 0
        self._buf  = b''
        self._pos  = 0

    def draw(self):
        while True:
            if self._pos + 3 > len(self._buf):
                self._buf = hfscx_256(b'HCRED-tape' + self._seed
                                      + self._ctr.to_bytes(4, 'big'))
                self._ctr += 1
                self._pos = 0
            v = int.from_bytes(self._buf[self._pos:self._pos + 3], 'big') & 0x1FFFF
            self._pos += 3
            if v < RNLQ:
                return v

    def draws(self, k):
        return [self.draw() for _ in range(k)]


def _hcred_mpc_round(s_poly, beta_bits, delta_bits, m_poly, H_rows,
                     n, rows, row_bits):
    """One MPCitH execution of the unified HCRED circuit.

    beta_bits : flat list of rows*row_bits syndrome aux bits (β values).
    delta_bits: flat list of n*_HCRED_EPS_BITS rounding-error bits (δ values).
    Returns (seeds, sh_s, sh_B, sh_D, a, b, g, h, outs)."""
    q    = RNLQ
    nb   = rows * row_bits
    nd   = n * _HCRED_EPS_BITS
    seeds = [os.urandom(32) for _ in range(3)]
    tp    = [_HcredTape(sd) for sd in seeds]
    sh_s  = [tp[0].draws(n), tp[1].draws(n), None]
    sh_s[2] = [(s_poly[i] - sh_s[0][i] - sh_s[1][i]) % q for i in range(n)]
    sh_B  = [tp[0].draws(nb), tp[1].draws(nb), None]
    sh_B[2] = [(beta_bits[i] - sh_B[0][i] - sh_B[1][i]) % q for i in range(nb)]
    sh_D  = [tp[0].draws(nd), tp[1].draws(nd), None]
    sh_D[2] = [(delta_bits[i] - sh_D[0][i] - sh_D[1][i]) % q for i in range(nd)]
    R1 = [t.draws(n) for t in tp]
    R2 = [t.draws(n) for t in tp]
    R3 = [t.draws(nb) for t in tp]
    R4 = [t.draws(nd) for t in tp]

    a = [[0] * n for _ in range(3)]
    b = [[0] * n for _ in range(3)]
    g = [[0] * nb for _ in range(3)]
    h = [[0] * nd for _ in range(3)]
    for j in range(3):
        k = (j + 1) % 3
        for i in range(n):
            a[j][i] = (sh_s[j][i] * sh_s[j][i] + sh_s[k][i] * sh_s[j][i]
                       + sh_s[j][i] * sh_s[k][i] + R1[j][i] - R1[k][i]) % q
    for j in range(3):
        k = (j + 1) % 3
        for i in range(n):
            b[j][i] = (a[j][i] * sh_s[j][i] + a[k][i] * sh_s[j][i]
                       + a[j][i] * sh_s[k][i] + R2[j][i] - R2[k][i]) % q
        for i in range(nb):
            g[j][i] = (sh_B[j][i] * sh_B[j][i] + sh_B[k][i] * sh_B[j][i]
                       + sh_B[j][i] * sh_B[k][i] + R3[j][i] - R3[k][i]) % q
        for i in range(nd):
            h[j][i] = (sh_D[j][i] * sh_D[j][i] + sh_D[k][i] * sh_D[j][i]
                       + sh_D[j][i] * sh_D[k][i] + R4[j][i] - R4[k][i]) % q

    outs = _hcred_outputs(sh_s, sh_B, sh_D, a, b, g, h, m_poly, H_rows,
                          n, rows, row_bits)
    return seeds, sh_s, sh_B, sh_D, a, b, g, h, outs


def _hcred_outputs(sh_s, sh_B, sh_D, a, b, g, h, m_poly, H_rows,
                   n, rows, row_bits):
    """Per-party linear output shares of the unified HCRED circuit."""
    q    = RNLQ
    inv2 = (q + 1) // 2
    eb   = _HCRED_EPS_BITS
    outs = {'ter': [], 'bit': [], 'del': [], 'W': [], 'S': [], 'y': [],
            'rnd': []}
    for j in range(3):
        e_j   = [((a[j][i] + sh_s[j][i]) * inv2) % q for i in range(n)]
        o_ter = [(b[j][i] - sh_s[j][i]) % q for i in range(n)]
        o_bit = [(g[j][i] - sh_B[j][i]) % q for i in range(rows * row_bits)]
        o_del = [(h[j][i] - sh_D[j][i]) % q for i in range(n * eb)]
        o_W   = sum(e_j) % q
        o_S, o_y = [], []
        for r in range(rows):
            acc = 0
            for i in range(n):
                if (H_rows[r] >> i) & 1:
                    acc += e_j[i]
            dec = 0
            for t in range(row_bits):
                dec += (1 << t) * sh_B[j][r * row_bits + t]
            o_S.append((acc - dec) % q)
            o_y.append(sh_B[j][r * row_bits] % q)
        # Ring-LWR rounding check: m·s is linear in the s-wires (m public).
        ms_j  = _rnl_poly_mul(m_poly, sh_s[j], q, n)
        o_rnd = []
        for i in range(n):
            dec = 0
            for t in range(eb):
                dec += (1 << t) * sh_D[j][i * eb + t]
            o_rnd.append((ms_j[i] - dec) % q)
        outs['ter'].append(o_ter)
        outs['bit'].append(o_bit)
        outs['del'].append(o_del)
        outs['W'].append(o_W)
        outs['S'].append(o_S)
        outs['y'].append(o_y)
        outs['rnd'].append(o_rnd)
    return outs


def _hcred_commit(j, seed, aux_s, aux_B, aux_D, a_j, b_j, g_j, h_j,
                  outs, r_idx, stmt):
    """Commitment to party j's view in round r_idx.

    The statement hash `stmt` is bound into every commitment so that a proof
    replayed against a different statement (nonce, key, or syndrome) fails
    deterministically when the verifier recomputes an opened party's
    commitment — replay resistance no longer depends on the (1/3)^R chance
    that the re-derived challenge coincides."""
    aux = ((_hcred_ser(aux_s) + _hcred_ser(aux_B) + _hcred_ser(aux_D))
           if j == 2 else b'')
    return hfscx_256(b'HCRED-com' + stmt + bytes([j]) + r_idx.to_bytes(2, 'big')
                     + seed + aux + _hcred_ser(a_j) + _hcred_ser(b_j)
                     + _hcred_ser(g_j) + _hcred_ser(h_j)
                     + _hcred_ser(outs['ter'][j]) + _hcred_ser(outs['bit'][j])
                     + _hcred_ser(outs['del'][j])
                     + _hcred_ser([outs['W'][j]]) + _hcred_ser(outs['S'][j])
                     + _hcred_ser(outs['y'][j]) + _hcred_ser(outs['rnd'][j]))


def _hcred_outputs_ser(outs):
    """Serialize all parties' cleartext output shares for FS hashing."""
    buf = b''
    for j in range(3):
        buf += (_hcred_ser(outs['ter'][j]) + _hcred_ser(outs['bit'][j])
                + _hcred_ser(outs['del'][j])
                + _hcred_ser([outs['W'][j]]) + _hcred_ser(outs['S'][j])
                + _hcred_ser(outs['y'][j]) + _hcred_ser(outs['rnd'][j]))
    return buf


def _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes):
    """Statement hash binding the full public context (+ presentation msg)."""
    rows = n // 2
    return hfscx_256(b'HCRED-stmt' + n.to_bytes(4, 'big')
                     + _hcred_ser(m_poly) + _hcred_ser(C_poly)
                     + seed_H.bytes + y_synd.to_bytes((rows + 7) // 8, 'big')
                     + msg_bytes)


def _hcred_challenges(stmt, coms_ser, outs_ser, rounds):
    """FS challenge trits, bound to the statement and every commitment and
    cleartext output share."""
    seed = hfscx_256(b'HCRED-ch' + stmt + coms_ser + outs_ser)
    out, ctr = [], 0
    while len(out) < rounds:
        blk = hfscx_256(b'HCRED-trit' + seed + ctr.to_bytes(4, 'big'))
        ctr += 1
        for byte in blk:
            if byte < 252 and len(out) < rounds:
                out.append(byte % 3)
    return out


def _hcred_witness(s_poly, m_poly, C_poly, H_rows, y_synd, n, rows, row_bits):
    """Prepare the full circuit witness: (W, beta_bits, delta_bits).

    Raises ValueError if s does not match the syndrome y or the key C."""
    q, hq = RNLQ, RNLQ // 2
    eb, off = _HCRED_EPS_BITS, _HCRED_EPS_OFF
    e_int = hcred_phi(s_poly)
    W     = bin(e_int).count('1')
    beta  = []
    for r in range(rows):
        S_r = bin(H_rows[r] & e_int).count('1')
        if (S_r & 1) != ((y_synd >> r) & 1):
            raise ValueError("hcred witness does not match syndrome y")
        for t in range(row_bits):
            beta.append((S_r >> t) & 1)
    # Rounding-error witness bits: ε = m·s − lift(C), centered; δ = ε + 16.
    ms   = _rnl_poly_mul(m_poly, s_poly, q, n)
    lift = _rnl_lift(C_poly, RNLP, q)
    delta = []
    for i in range(n):
        d = (ms[i] - lift[i]) % q
        d = d - q if d > hq else d
        v = d + off
        if not (0 <= v < (1 << eb)):
            raise ValueError("hcred witness does not match public key C")
        for t in range(eb):
            delta.append((v >> t) & 1)
    return W, beta, delta


def hcred_prove(s_poly, m_poly, C_poly, seed_H, y_synd, n=None,
                rounds=None, msg_bytes=b''):
    """Produce a credential-presentation proof (single unified MPCitH).

    Returns a dict: {'W', 'rounds': [round dicts]}.
    e = φ(s) is never revealed; only its weight W is public.  Both the
    Ring-LWR relation (C = round_p(m·s), relaxed to ||m·s − lift(C)||∞ ≤ 15)
    and the syndrome relation are proved for the SAME s inside one circuit.
    Production soundness requires rounds ≥ 219 (_ZKP_NL_PROD_ROUNDS)."""
    if n is None:      n = _HCRED_DEFAULT_N
    if rounds is None: rounds = _HCRED_DEMO_ROUNDS
    rows, row_bits, w_max = _hcred_params(n)

    H_rows = _stern_build_H(seed_H.uint, n, rows)
    W, beta, delta = _hcred_witness(s_poly, m_poly, C_poly, H_rows,
                                    y_synd, n, rows, row_bits)

    stmt  = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes)
    execs = [_hcred_mpc_round(s_poly, beta, delta, m_poly, H_rows,
                              n, rows, row_bits)
             for _ in range(rounds)]
    coms  = [[_hcred_commit(j, ex[0][j], ex[1][2], ex[2][2], ex[3][2],
                            ex[4][j], ex[5][j], ex[6][j], ex[7][j],
                            ex[8], ri, stmt)
              for j in range(3)] for ri, ex in enumerate(execs)]
    coms_ser = b''.join(b''.join(c) for c in coms)
    outs_ser = b''.join(_hcred_outputs_ser(ex[8]) for ex in execs)

    chals = _hcred_challenges(stmt, coms_ser, outs_ser, rounds)
    proof_rounds = []
    for ri, ex in enumerate(execs):
        seeds, sh_s, sh_B, sh_D, a, b, g, h, outs = ex
        c   = chals[ri]
        cp1 = (c + 1) % 3
        rd  = dict(coms=coms[ri], outs=outs,
                   seed_c=seeds[c], seed_c1=seeds[cp1],
                   a1=a[cp1], b1=b[cp1], g1=g[cp1], h1=h[cp1],
                   aux_s=sh_s[2] if 2 in (c, cp1) else None,
                   aux_B=sh_B[2] if 2 in (c, cp1) else None,
                   aux_D=sh_D[2] if 2 in (c, cp1) else None)
        proof_rounds.append(rd)
    return {'W': W, 'rounds': proof_rounds}


def hcred_verify(m_poly, C_poly, seed_H, y_synd, proof, n=None,
                 rounds=None, msg_bytes=b''):
    """Verify a credential-presentation proof (single unified MPCitH)."""
    if n is None:      n = _HCRED_DEFAULT_N
    if rounds is None: rounds = _HCRED_DEMO_ROUNDS
    rows, row_bits, w_max = _hcred_params(n)
    q    = RNLQ
    inv2 = (q + 1) // 2
    eb, off = _HCRED_EPS_BITS, _HCRED_EPS_OFF
    nb   = rows * row_bits
    nd   = n * eb

    W = proof['W']
    if not (1 <= W <= w_max):
        return False
    if len(proof['rounds']) != rounds:
        return False

    stmt = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes)
    coms_ser = b''.join(b''.join(rd['coms']) for rd in proof['rounds'])
    outs_ser = b''.join(_hcred_outputs_ser(rd['outs'])
                        for rd in proof['rounds'])

    H_rows = _stern_build_H(seed_H.uint, n, rows)
    lift   = _rnl_lift(C_poly, RNLP, q)
    chals  = _hcred_challenges(stmt, coms_ser, outs_ser, rounds)

    for ri, rd in enumerate(proof['rounds']):
        c    = chals[ri]
        cp1  = (c + 1) % 3
        outs = rd['outs']
        # 1. Public output sums.
        for i in range(n):
            if (outs['ter'][0][i] + outs['ter'][1][i] + outs['ter'][2][i]) % q:
                return False
        for i in range(nb):
            if (outs['bit'][0][i] + outs['bit'][1][i] + outs['bit'][2][i]) % q:
                return False
        for i in range(nd):
            if (outs['del'][0][i] + outs['del'][1][i] + outs['del'][2][i]) % q:
                return False
        if (outs['W'][0] + outs['W'][1] + outs['W'][2]) % q != W:
            return False
        for r in range(rows):
            if (outs['S'][0][r] + outs['S'][1][r] + outs['S'][2][r]) % q:
                return False
            if ((outs['y'][0][r] + outs['y'][1][r] + outs['y'][2][r]) % q
                    != ((y_synd >> r) & 1)):
                return False
        for i in range(n):
            if ((outs['rnd'][0][i] + outs['rnd'][1][i] + outs['rnd'][2][i])
                    % q != (lift[i] - off) % q):
                return False
        # 2. Rebuild the two opened parties' tapes and input shares.
        if 2 in (c, cp1) and (rd['aux_s'] is None or rd['aux_B'] is None
                              or rd['aux_D'] is None):
            return False
        # ... and only then: an aux block the challenge does not open would be a
        # second encoding of the same proof, unread (TODO #408).
        if 2 not in (c, cp1) and (rd['aux_s'] is not None or rd['aux_B'] is not None
                                  or rd['aux_D'] is not None):
            return False
        t_c, t_c1 = _HcredTape(rd['seed_c']), _HcredTape(rd['seed_c1'])
        sh_s_c  = t_c.draws(n)  if c   != 2 else list(rd['aux_s'])
        sh_B_c  = t_c.draws(nb) if c   != 2 else list(rd['aux_B'])
        sh_D_c  = t_c.draws(nd) if c   != 2 else list(rd['aux_D'])
        sh_s_c1 = t_c1.draws(n)  if cp1 != 2 else list(rd['aux_s'])
        sh_B_c1 = t_c1.draws(nb) if cp1 != 2 else list(rd['aux_B'])
        sh_D_c1 = t_c1.draws(nd) if cp1 != 2 else list(rd['aux_D'])
        R1_c,  R2_c  = t_c.draws(n),  t_c.draws(n)
        R3_c,  R4_c  = t_c.draws(nb), t_c.draws(nd)
        R1_c1, R2_c1 = t_c1.draws(n), t_c1.draws(n)
        R3_c1, R4_c1 = t_c1.draws(nb), t_c1.draws(nd)
        # 3. Recompute party c's gates using party c+1's wires.
        a_c = [(sh_s_c[i] * sh_s_c[i] + sh_s_c1[i] * sh_s_c[i]
                + sh_s_c[i] * sh_s_c1[i] + R1_c[i] - R1_c1[i]) % q
               for i in range(n)]
        b_c = [(a_c[i] * sh_s_c[i] + rd['a1'][i] * sh_s_c[i]
                + a_c[i] * sh_s_c1[i] + R2_c[i] - R2_c1[i]) % q
               for i in range(n)]
        g_c = [(sh_B_c[i] * sh_B_c[i] + sh_B_c1[i] * sh_B_c[i]
                + sh_B_c[i] * sh_B_c1[i] + R3_c[i] - R3_c1[i]) % q
               for i in range(nb)]
        h_c = [(sh_D_c[i] * sh_D_c[i] + sh_D_c1[i] * sh_D_c[i]
                + sh_D_c[i] * sh_D_c1[i] + R4_c[i] - R4_c1[i]) % q
               for i in range(nd)]
        sh_s3 = [None] * 3; sh_B3 = [None] * 3; sh_D3 = [None] * 3
        sh_s3[c], sh_s3[cp1] = sh_s_c, sh_s_c1
        sh_B3[c], sh_B3[cp1] = sh_B_c, sh_B_c1
        sh_D3[c], sh_D3[cp1] = sh_D_c, sh_D_c1
        a3 = [None] * 3; b3 = [None] * 3; g3 = [None] * 3; h3 = [None] * 3
        a3[c], a3[cp1] = a_c, rd['a1']
        b3[c], b3[cp1] = b_c, rd['b1']
        g3[c], g3[cp1] = g_c, rd['g1']
        h3[c], h3[cp1] = h_c, rd['h1']
        # 4. Recompute both opened parties' outputs and commitments.
        for j in (c, cp1):
            e_j   = [((a3[j][i] + sh_s3[j][i]) * inv2) % q for i in range(n)]
            o_ter = [(b3[j][i] - sh_s3[j][i]) % q for i in range(n)]
            o_bit = [(g3[j][i] - sh_B3[j][i]) % q for i in range(nb)]
            o_del = [(h3[j][i] - sh_D3[j][i]) % q for i in range(nd)]
            o_W   = sum(e_j) % q
            if o_ter != outs['ter'][j] or o_bit != outs['bit'][j] \
                    or o_del != outs['del'][j] or o_W != outs['W'][j]:
                return False
            for r in range(rows):
                acc = 0
                for i in range(n):
                    if (H_rows[r] >> i) & 1:
                        acc += e_j[i]
                dec = 0
                for t in range(row_bits):
                    dec += (1 << t) * sh_B3[j][r * row_bits + t]
                if (acc - dec) % q != outs['S'][j][r]:
                    return False
                if sh_B3[j][r * row_bits] % q != outs['y'][j][r]:
                    return False
            ms_j = _rnl_poly_mul(m_poly, sh_s3[j], q, n)
            for i in range(n):
                dec = 0
                for t in range(eb):
                    dec += (1 << t) * sh_D3[j][i * eb + t]
                if (ms_j[i] - dec) % q != outs['rnd'][j][i]:
                    return False
            aux = ((_hcred_ser(rd['aux_s']) + _hcred_ser(rd['aux_B'])
                    + _hcred_ser(rd['aux_D'])) if j == 2 else b'')
            seed_j = rd['seed_c'] if j == c else rd['seed_c1']
            com = hfscx_256(b'HCRED-com' + stmt + bytes([j])
                            + ri.to_bytes(2, 'big')
                            + seed_j + aux + _hcred_ser(a3[j])
                            + _hcred_ser(b3[j]) + _hcred_ser(g3[j])
                            + _hcred_ser(h3[j])
                            + _hcred_ser(outs['ter'][j])
                            + _hcred_ser(outs['bit'][j])
                            + _hcred_ser(outs['del'][j])
                            + _hcred_ser([outs['W'][j]])
                            + _hcred_ser(outs['S'][j])
                            + _hcred_ser(outs['y'][j])
                            + _hcred_ser(outs['rnd'][j]))
            if com != rd['coms'][j]:
                return False
    return True


# ── HCRED-KKW: preprocessing-model MPCitH transcript (TODO #128 Batch 3) ────
#
# Same circuit and statement as hcred_prove/hcred_verify, encoded with the
# KKW (Katz-Kolesnikov-Wang 2018) N-party preprocessing paradigm instead of
# ZKBoo-(2,3):
#   * Preprocessing: every wire w carries a mask λ_w additively shared by N
#     parties; for each mult gate z = x·y the parties also share λ_x·λ_y.
#     All of party i's shares derive from a seed (binary seed tree per
#     emulation) except party N−1's product-share corrections ("aux").
#   * Cut-and-choose: M emulations are committed; a Fiat-Shamir challenge
#     opens M−τ of them completely (root seed only — the verifier recomputes
#     aux and all commitments), which is what forces aux to be honest.
#   * Online (τ emulations): masked inputs ẑ_w = w + λ_w are published; per
#     mult gate each party broadcasts
#       t_i = −ẑ_x·[λ_y]_i − ẑ_y·[λ_x]_i + [λ_xy]_i + [λ_z]_i  (+ ẑ_x·ẑ_y
#     for party 0), and ẑ_z = Σ t_i.  A second challenge hides ONE party per
#     emulation; the proof ships the N−1 other seeds (log2 N tree nodes),
#     the hidden party's broadcasts, and aux when the aux party is opened.
#   * Batched output check: all K output wires are folded into one random
#     linear combination (FS-derived ρ ∈ Z_q^K after the broadcasts are
#     bound), so each party broadcasts a single combined mask share u_i —
#     the per-exec escape probability gains only 1/q ≈ 2^-16, negligible
#     against the 1/N party-hiding term.
#   * Soundness: a prover cheating in k preprocessing emulations survives
#     with probability C(M−k, M−τ)/C(M, M−τ) · (1/N)^(τ−k); production
#     parameters N=64, M=343, τ=27 give 2^-128 (Picnic2 parameter set).
#     Demo defaults N=4, M=8, τ=4 (illustration only).
#
# Size note: at n=256 the unified circuit has 4224 mult gates, so KKW at
# production parameters is ≈ 0.9 MB — an ≈ 11× cut over the ZKBoo path
# (≈ 9.9 MB at R=219), not the 20× projected in TODO #123 for the original
# 512-gate φ-only gadget (§11.10.10).
# ----------------------------------------------------------------------------

_HCRED_KKW_DEMO_N   = 4    # demo parties;      production: 64
_HCRED_KKW_DEMO_M   = 8    # demo emulations;   production: 343
_HCRED_KKW_DEMO_TAU = 4    # demo online execs; production: 27


def _hcred_kkw_gates(n, nb, nd):
    """Mult-gate wiring: (x_kind, x_idx, y_kind, y_idx, z_idx) per gate.
    Input wires: [0,n) = s, [n,n+nb) = β, [n+nb,n+nb+nd) = δ.
    Z wires:     [0,n) = a, [n,2n) = b, [2n,2n+nb) = g, then h."""
    gates = []
    for i in range(n):
        gates.append(('in', i, 'in', i, i))                       # a = s²
    for i in range(n):
        gates.append(('z', i, 'in', i, n + i))                    # b = a·s
    for i in range(nb):
        gates.append(('in', n + i, 'in', n + i, 2 * n + i))       # g = β²
    for i in range(nd):
        gates.append(('in', n + nb + i, 'in', n + nb + i,
                      2 * n + nb + i))                            # h = δ²
    return gates


def _hcred_kkw_tree(root, N):
    """Expand a binary seed tree; returns (leaves list, nodes dict)."""
    levels = N.bit_length() - 1
    nodes = {(0, 0): root}
    for l in range(levels):
        for i in range(1 << l):
            par = nodes[(l, i)]
            nodes[(l + 1, 2 * i)]     = hfscx_256(b'HCRED-tree0' + par)
            nodes[(l + 1, 2 * i + 1)] = hfscx_256(b'HCRED-tree1' + par)
    return [nodes[(levels, i)] for i in range(N)], nodes


def _hcred_kkw_tree_open(nodes, N, hide):
    """Sibling path revealing every leaf except `hide` (log2 N nodes)."""
    levels = N.bit_length() - 1
    out, idx = [], hide
    for l in range(levels, 0, -1):
        out.append(((l, idx ^ 1), nodes[(l, idx ^ 1)]))
        idx >>= 1
    return out


def _hcred_kkw_tree_recover(path, N):
    """Rebuild all leaves covered by a sibling path (all except the hidden)."""
    levels = N.bit_length() - 1
    leaves = {}
    for (l, i), node in path:
        cur = {i: node}
        for _ in range(l, levels):
            nxt = {}
            for ii, nd in cur.items():
                nxt[2 * ii]     = hfscx_256(b'HCRED-tree0' + nd)
                nxt[2 * ii + 1] = hfscx_256(b'HCRED-tree1' + nd)
            cur = nxt
        leaves.update(cur)
    return leaves


def _hcred_kkw_party(seed, I, G):
    """Derive one party's preprocessing shares from its seed.
    Draw order: λ_in (I), λ_z (G), λ_xy (G)."""
    tp = _HcredTape(seed)
    return tp.draws(I), tp.draws(G), tp.draws(G)


def _hcred_kkw_pre(root, N, I, G, gates):
    """One preprocessing emulation from its root seed.
    Returns (nodes, lam_in, lam_z, lam_xy, aux) — lam_xy[N−1] already
    corrected by aux so that Σ_i [λ_xy]_i = λ_x·λ_y per gate."""
    q = RNLQ
    leaves, nodes = _hcred_kkw_tree(root, N)
    lam_in, lam_z, lam_xy = [], [], []
    for i in range(N):
        li, lz, lxy = _hcred_kkw_party(leaves[i], I, G)
        lam_in.append(li); lam_z.append(lz); lam_xy.append(lxy)
    tin = [sum(lam_in[i][w] for i in range(N)) % q for w in range(I)]
    tz  = [sum(lam_z[i][w] for i in range(N)) % q for w in range(G)]
    aux = []
    for gidx, (xk, xi, yk, yi, _) in enumerate(gates):
        lx = tin[xi] if xk == 'in' else tz[xi]
        ly = tin[yi] if yk == 'in' else tz[yi]
        cor = (lx * ly - sum(lam_xy[i][gidx] for i in range(N))) % q
        aux.append(cor)
        lam_xy[N - 1][gidx] = (lam_xy[N - 1][gidx] + cor) % q
    return nodes, lam_in, lam_z, lam_xy, aux


def _hcred_kkw_state_com(e, j, seed, aux):
    """Commitment to party j's preprocessing state in emulation e."""
    return hfscx_256(b'HCRED-kkwst' + e.to_bytes(2, 'big') + bytes([j])
                     + seed + (_hcred_ser(aux) if aux is not None else b''))


def _hcred_kkw_outmap(vec_in, vec_z, m_poly, H_rows, n, rows, row_bits):
    """Apply the (linear) output map of the unified circuit to a wire
    valuation — used both for masked values ẑ and per-party mask shares."""
    q    = RNLQ
    inv2 = (q + 1) // 2
    eb   = _HCRED_EPS_BITS
    nb   = rows * row_bits
    s_ = vec_in[:n]; B_ = vec_in[n:n + nb]; D_ = vec_in[n + nb:]
    a_ = vec_z[:n];  b_ = vec_z[n:2 * n]
    g_ = vec_z[2 * n:2 * n + nb]; h_ = vec_z[2 * n + nb:]
    out = []
    out += [(b_[i] - s_[i]) % q for i in range(n)]
    out += [(g_[i] - B_[i]) % q for i in range(nb)]
    out += [(h_[i] - D_[i]) % q for i in range(len(D_))]
    out.append(sum((a_[i] + s_[i]) * inv2 for i in range(n)) % q)
    for r in range(rows):
        acc = sum((a_[i] + s_[i]) * inv2 for i in range(n)
                  if (H_rows[r] >> i) & 1)
        dec = sum((1 << t) * B_[r * row_bits + t] for t in range(row_bits))
        out.append((acc - dec) % q)
    out += [B_[r * row_bits] % q for r in range(rows)]
    ms = _rnl_poly_mul(m_poly, [x % q for x in s_], q, n)
    for i in range(n):
        dec = sum((1 << t) * D_[i * eb + t] for t in range(eb))
        out.append((ms[i] - dec) % q)
    return out


def _hcred_kkw_targets(W, y_synd, C_poly, n, rows, row_bits):
    """Public output values v_o, in _hcred_kkw_outmap order."""
    q   = RNLQ
    off = _HCRED_EPS_OFF
    nb  = rows * row_bits
    nd  = n * _HCRED_EPS_BITS
    lift = _rnl_lift(C_poly, RNLP, q)
    v = [0] * (n + nb + nd) + [W % q] + [0] * rows
    v += [(y_synd >> r) & 1 for r in range(rows)]
    v += [(lift[i] - off) % q for i in range(n)]
    return v


def _hcred_kkw_fs_ints(tag, material, count, modulus, distinct=False):
    """FS integers in [0, modulus) via rejection from an HFSCX stream.
    Uses 1-byte windows for modulus ≤ 256, 2-byte windows above."""
    width = 1 if modulus <= 256 else 2
    space = 1 << (8 * width)
    lim   = (space // modulus) * modulus
    out, ctr = [], 0
    while len(out) < count:
        blk = hfscx_256(b'HCRED-kkw' + tag + material
                        + ctr.to_bytes(4, 'big'))
        ctr += 1
        for w in range(0, 32 - width + 1, width):
            v = int.from_bytes(blk[w:w + width], 'big')
            if v < lim and len(out) < count:
                v %= modulus
                if distinct and v in out:
                    continue
                out.append(v)
    return out


def hcred_prove_kkw(s_poly, m_poly, C_poly, seed_H, y_synd, n=None,
                    N_par=None, M=None, tau=None, msg_bytes=b''):
    """KKW-encoded credential-presentation proof (same statement/circuit as
    hcred_prove).  Returns {'W', 'params', 'pre', 'online'}.
    Production soundness needs (N, M, τ) = (64, 343, 27) for 2^-128."""
    if n is None:     n = _HCRED_DEFAULT_N
    if N_par is None: N_par = _HCRED_KKW_DEMO_N
    if M is None:     M = _HCRED_KKW_DEMO_M
    if tau is None:   tau = _HCRED_KKW_DEMO_TAU
    if N_par & (N_par - 1):
        raise ValueError("N_par must be a power of two")
    rows, row_bits, w_max = _hcred_params(n)
    q  = RNLQ
    nb = rows * row_bits
    nd = n * _HCRED_EPS_BITS
    I, G = n + nb + nd, 2 * n + nb + nd
    gates = _hcred_kkw_gates(n, nb, nd)

    H_rows = _stern_build_H(seed_H.uint, n, rows)
    W, beta, delta = _hcred_witness(s_poly, m_poly, C_poly, H_rows,
                                    y_synd, n, rows, row_bits)
    w_in = [x % q for x in s_poly] + beta + delta
    stmt = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes)

    # ── Preprocessing: M emulations, commit ─────────────────────────────────
    roots, pre, h_es = [], [], []
    for e in range(M):
        root = os.urandom(32)
        nodes, lam_in, lam_z, lam_xy, aux = _hcred_kkw_pre(
            root, N_par, I, G, gates)
        coms = [_hcred_kkw_state_com(
                    e, j, nodes[(N_par.bit_length() - 1, j)],
                    aux if j == N_par - 1 else None)
                for j in range(N_par)]
        h_es.append(hfscx_256(b'HCRED-kkwem' + e.to_bytes(2, 'big')
                              + b''.join(coms)))
        roots.append(root)
        pre.append((nodes, lam_in, lam_z, lam_xy, aux, coms))
    h_pre = hfscx_256(b'HCRED-kkwpre' + stmt + b''.join(h_es))

    # ── Challenge 1: cut-and-choose subset ──────────────────────────────────
    subset = sorted(_hcred_kkw_fs_ints(b'c1', h_pre, tau, M, distinct=True))

    # ── Online phase for the τ selected emulations ──────────────────────────
    online = {}
    for e in subset:
        nodes, lam_in, lam_z, lam_xy, aux, coms = pre[e]
        tin = [sum(lam_in[i][w] for i in range(N_par)) % q for w in range(I)]
        zin = [(w_in[w] + tin[w]) % q for w in range(I)]
        tvec = [[0] * len(gates) for _ in range(N_par)]
        zz   = [0] * G
        for gidx, (xk, xi, yk, yi, zi) in enumerate(gates):
            zx = zin[xi] if xk == 'in' else zz[xi]
            zy = zin[yi] if yk == 'in' else zz[yi]
            acc = 0
            for j in range(N_par):
                lx = lam_in[j][xi] if xk == 'in' else lam_z[j][xi]
                ly = lam_in[j][yi] if yk == 'in' else lam_z[j][yi]
                t = (-zx * ly - zy * lx + lam_xy[j][gidx]
                     + lam_z[j][zi]) % q
                if j == 0:
                    t = (t + zx * zy) % q
                tvec[j][gidx] = t
                acc += t
            zz[zi] = acc % q
        online[e] = dict(zin=zin, tvec=tvec, zz=zz,
                         nodes=pre[e][0], lam_in=lam_in, lam_z=lam_z,
                         aux=aux, coms=coms)

    # ── Batched output check ─────────────────────────────────────────────────
    msk_parts = []
    for e in subset:
        msk_parts.append(_hcred_ser(online[e]['zin']))
        for j in range(N_par):
            msk_parts.append(_hcred_ser(online[e]['tvec'][j]))
    h_msk = hfscx_256(b'HCRED-kkwmsk' + b''.join(msk_parts))
    K = I + 1 + 2 * rows + n                    # number of output wires
    rho_tp = _HcredTape(hfscx_256(b'HCRED-kkwrho' + stmt + h_pre + h_msk))
    rho = rho_tp.draws(K)
    com_ons = []
    for e in subset:
        us = []
        for j in range(N_par):
            lo = _hcred_kkw_outmap(online[e]['lam_in'][j],
                                   online[e]['lam_z'][j],
                                   m_poly, H_rows, n, rows, row_bits)
            us.append(sum(rho[k] * lo[k] for k in range(K)) % q)
        online[e]['us'] = us
        for j in range(N_par):
            com_ons.append(hfscx_256(
                b'HCRED-kkwon' + e.to_bytes(2, 'big') + bytes([j])
                + _hcred_ser(online[e]['tvec'][j])
                + _hcred_ser([us[j]])))
    h_on = hfscx_256(b'HCRED-kkwhon' + b''.join(com_ons))

    # ── Challenge 2: hidden party per online emulation ──────────────────────
    pbars = _hcred_kkw_fs_ints(b'c2', h_pre + h_msk + h_on, tau, N_par)

    # ── Assemble proof ───────────────────────────────────────────────────────
    proof_pre = {e: roots[e] for e in range(M) if e not in subset}
    proof_on  = {}
    for k, e in enumerate(subset):
        pb = pbars[k]
        od = online[e]
        proof_on[e] = dict(
            path=_hcred_kkw_tree_open(od['nodes'], N_par, pb),
            com_h=od['coms'][pb], pbar=pb,
            aux=od['aux'] if pb != N_par - 1 else None,
            zin=od['zin'], t=od['tvec'][pb], u=od['us'][pb])
    return {'W': W, 'params': (N_par, M, tau),
            'pre': proof_pre, 'online': proof_on}


def hcred_verify_kkw(m_poly, C_poly, seed_H, y_synd, proof, n=None,
                     msg_bytes=b''):
    """Verify a KKW-encoded credential-presentation proof."""
    if n is None: n = _HCRED_DEFAULT_N
    rows, row_bits, w_max = _hcred_params(n)
    q  = RNLQ
    nb = rows * row_bits
    nd = n * _HCRED_EPS_BITS
    I, G = n + nb + nd, 2 * n + nb + nd
    N_par, M, tau = proof['params']
    if N_par & (N_par - 1) or not (1 <= tau <= M):
        return False
    W = proof['W']
    if not (1 <= W <= w_max):
        return False
    if len(proof['pre']) != M - tau or len(proof['online']) != tau:
        return False
    gates  = _hcred_kkw_gates(n, nb, nd)
    H_rows = _stern_build_H(seed_H.uint, n, rows)
    stmt   = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes)
    lvl    = N_par.bit_length() - 1

    # ── Recompute every emulation hash ───────────────────────────────────────
    h_es = [None] * M
    on_leaves = {}
    for e, root in proof['pre'].items():
        nodes, lam_in, lam_z, lam_xy, aux = _hcred_kkw_pre(
            root, N_par, I, G, gates)
        coms = [_hcred_kkw_state_com(
                    e, j, nodes[(lvl, j)],
                    aux if j == N_par - 1 else None)
                for j in range(N_par)]
        h_es[e] = hfscx_256(b'HCRED-kkwem' + e.to_bytes(2, 'big')
                            + b''.join(coms))
    for e, od in proof['online'].items():
        pb = od['pbar']
        if not (0 <= pb < N_par):
            return False
        if pb != N_par - 1 and od['aux'] is None:
            return False
        leaves = _hcred_kkw_tree_recover(od['path'], N_par)
        if set(leaves) != set(range(N_par)) - {pb}:
            return False
        on_leaves[e] = leaves
        coms = []
        for j in range(N_par):
            if j == pb:
                coms.append(od['com_h'])
            else:
                coms.append(_hcred_kkw_state_com(
                    e, j, leaves[j],
                    od['aux'] if j == N_par - 1 else None))
        h_es[e] = hfscx_256(b'HCRED-kkwem' + e.to_bytes(2, 'big')
                            + b''.join(coms))
    if any(h is None for h in h_es):
        return False
    h_pre = hfscx_256(b'HCRED-kkwpre' + stmt + b''.join(h_es))

    # ── Challenge-1 consistency ──────────────────────────────────────────────
    subset = sorted(_hcred_kkw_fs_ints(b'c1', h_pre, tau, M, distinct=True))
    if subset != sorted(proof['online'].keys()):
        return False

    # ── Re-emulate opened parties online ─────────────────────────────────────
    emu = {}
    for e in subset:
        od = proof['online'][e]
        pb = od['pbar']
        zin = od['zin']
        if len(zin) != I or len(od['t']) != len(gates):
            return False
        shares = {}
        for j, seed in on_leaves[e].items():
            li, lz, lxy = _hcred_kkw_party(seed, I, G)
            if j == N_par - 1:
                lxy = [(lxy[g] + od['aux'][g]) % q for g in range(G)]
            shares[j] = (li, lz, lxy)
        tvec = {j: [0] * len(gates) for j in shares}
        zz   = [0] * G
        for gidx, (xk, xi, yk, yi, zi) in enumerate(gates):
            zx = zin[xi] if xk == 'in' else zz[xi]
            zy = zin[yi] if yk == 'in' else zz[yi]
            acc = od['t'][gidx]
            for j, (li, lz, lxy) in shares.items():
                lx = li[xi] if xk == 'in' else lz[xi]
                ly = li[yi] if yk == 'in' else lz[yi]
                t = (-zx * ly - zy * lx + lxy[gidx] + lz[zi]) % q
                if j == 0:
                    t = (t + zx * zy) % q
                tvec[j][gidx] = t
                acc += t
            zz[zi] = acc % q
        emu[e] = dict(shares=shares, tvec=tvec, zz=zz)

    # ── Batched output check + challenge-2 consistency ──────────────────────
    msk_parts = []
    for e in subset:
        od = proof['online'][e]
        msk_parts.append(_hcred_ser(od['zin']))
        for j in range(N_par):
            msk_parts.append(_hcred_ser(
                od['t'] if j == od['pbar'] else emu[e]['tvec'][j]))
    h_msk = hfscx_256(b'HCRED-kkwmsk' + b''.join(msk_parts))
    K = I + 1 + 2 * rows + n
    rho = _HcredTape(hfscx_256(b'HCRED-kkwrho' + stmt + h_pre
                               + h_msk)).draws(K)
    targets = _hcred_kkw_targets(W, y_synd, C_poly, n, rows, row_bits)
    com_ons = []
    for e in subset:
        od = proof['online'][e]
        pb = od['pbar']
        usum = od['u'] % q
        for j in sorted(emu[e]['shares']):
            li, lz, _ = emu[e]['shares'][j]
            lo = _hcred_kkw_outmap(li, lz, m_poly, H_rows,
                                   n, rows, row_bits)
            usum = (usum + sum(rho[k] * lo[k] for k in range(K))) % q
        # combined check: Σρ(ẑ_o − v_o) == Σ_j u_j
        zo = _hcred_kkw_outmap(od['zin'], emu[e]['zz'], m_poly, H_rows,
                               n, rows, row_bits)
        lhs = sum(rho[k] * ((zo[k] - targets[k]) % q) for k in range(K)) % q
        if lhs != usum:
            return False
        for j in range(N_par):
            tv = od['t'] if j == pb else emu[e]['tvec'][j]
            uj = od['u'] if j == pb else None
            if uj is None:
                li, lz, _ = emu[e]['shares'][j]
                lo = _hcred_kkw_outmap(li, lz, m_poly, H_rows,
                                       n, rows, row_bits)
                uj = sum(rho[k] * lo[k] for k in range(K)) % q
            com_ons.append(hfscx_256(
                b'HCRED-kkwon' + e.to_bytes(2, 'big') + bytes([j])
                + _hcred_ser(tv) + _hcred_ser([uj])))
    h_on = hfscx_256(b'HCRED-kkwhon' + b''.join(com_ons))
    pbars = _hcred_kkw_fs_ints(b'c2', h_pre + h_msk + h_on, tau, N_par)
    for k, e in enumerate(subset):
        if proof['online'][e]['pbar'] != pbars[k]:
            return False
    return True


def hcred_issue(m_poly, C_poly, seed_H, y_synd, n,
                issuer_e, issuer_seed, issuer_syn,
                issuer_n=None, rounds=None):
    """Issuer: sign the credential pair (m, C, seed_H, y) with HPKS-Stern-F.

    Binding the pair defeats the §11.10.9 self-registered-key forgery:
    a presentation is only accepted for an issuer-signed (C, y)."""
    if issuer_n is None: issuer_n = KEYBITS
    msg = _hcred_issue_msg(m_poly, C_poly, seed_H, y_synd, n, issuer_n)
    if stern_is_long(issuer_n):          # a long-form issuer key (TODO #382)
        return hpks_stern_l_sign(msg, issuer_e, issuer_seed, issuer_n, rounds)
    return hpks_stern_f_sign(msg, issuer_e, issuer_seed, issuer_syn,
                             issuer_n, rounds)


def hcred_cred_verify(m_poly, C_poly, seed_H, y_synd, n, cred_sig,
                      issuer_seed, issuer_syn, issuer_n=None):
    """Verify the issuer's HPKS-Stern-F signature over (m, C, seed_H, y)."""
    if issuer_n is None: issuer_n = KEYBITS
    msg = _hcred_issue_msg(m_poly, C_poly, seed_H, y_synd, n, issuer_n)
    if stern_is_long(issuer_n):
        return hpks_stern_l_verify(msg, cred_sig, issuer_seed, issuer_syn, issuer_n)
    return hpks_stern_f_verify(msg, cred_sig, issuer_seed, issuer_syn, issuer_n)


def _hcred_issue_msg(m_poly, C_poly, seed_H, y_synd, n, issuer_n):
    """The issuer signs the statement digest's high min(issuer_n, 256) bits."""
    digest = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, b'HCRED-issue')
    w = min(issuer_n, 256)
    return BitArray(w, int.from_bytes(digest, 'big') >> (256 - w))


# ---------------------------------------------------------------------------
# 78.J — Cryptographic Accumulator (Merkle tree on HFSCX-256) (TODO #78.J)
# Domain separation: 0x00 prefix for leaves, 0x01 for interior nodes (RFC 6962).
# ---------------------------------------------------------------------------

def haccum_leaf(data: bytes) -> bytes:
    """HFSCX-256(0x00 || data) — leaf hash."""
    return hfscx_256(b'\x00' + data)

def haccum_node(left: bytes, right: bytes) -> bytes:
    """HFSCX-256(0x01 || left || right) — interior node hash."""
    return hfscx_256(b'\x01' + left + right)

def haccum_root(leaf_hashes: list) -> bytes:
    """Merkle root of leaf_hashes (each 32 bytes). Pads to next power of 2."""
    n = len(leaf_hashes)
    if n == 0:
        return b'\x00' * 32
    sz = 1
    while sz < n:
        sz <<= 1
    nodes = [leaf_hashes[i] if i < n else b'\x00' * 32 for i in range(sz)]
    while sz > 1:
        nodes = [haccum_node(nodes[2*i], nodes[2*i+1]) for i in range(sz // 2)]
        sz //= 2
    return nodes[0]

def haccum_prove(leaf_hashes: list, idx: int) -> list:
    """Return sibling-hash proof path for leaf at idx."""
    n = len(leaf_hashes)
    sz = 1
    while sz < n:
        sz <<= 1
    nodes = [leaf_hashes[i] if i < n else b'\x00' * 32 for i in range(sz)]
    proof = []
    cur = idx
    while sz > 1:
        proof.append(nodes[cur ^ 1])
        nodes = [haccum_node(nodes[2*i], nodes[2*i+1]) for i in range(sz // 2)]
        sz //= 2
        cur >>= 1
    return proof

def haccum_verify(root: bytes, leaf_hash: bytes, proof: list, idx: int) -> bool:
    """Verify a Merkle membership proof for leaf_hash at idx."""
    cur = leaf_hash
    for sib in proof:
        cur = haccum_node(cur, sib) if idx % 2 == 0 else haccum_node(sib, cur)
        idx >>= 1
    return cur == root


# ---------------------------------------------------------------------------
# 98 — HPKS-T: Threshold / Aggregate Schnorr over GF(2^n)* (TODO #98)
#
# n-of-n MuSig2 (two nonces per signer, TODO #466) with HFSCX-256-DS challenge.
# Rogue-key binding: μ_j = H(L || C_j) mod ord  where L = sorted pubkeys.
# Aggregate key:     C_agg = Π C_j^{μ_j}
# Sign:              R1 = Π g^{k_j1};  R2 = Π g^{k_j2};
#                    b = hpkst_nonce_coeff(C_agg, R1, R2, msg);  R = R1 · R2^b;
#                    e = hpks_nl_challenge(R, msg);
#                    s_j = (k_j1 + b·k_j2 − a_j·μ_j·e) mod ord;  s = Σ s_j
# Verify:            g^s · C_agg^e == R  (identical to single-party verify)
# ---------------------------------------------------------------------------

def _hpkst_mu_coeff(L_bytes: bytes, C_j: 'BitArray') -> int:
    """μ_j = HFSCX-256(L || C_j_bytes) as integer mod ord."""
    raw = hfscx_256(L_bytes + C_j.uint.to_bytes(KEYBITS // 8, 'big'))
    return int.from_bytes(raw, 'big') % ORD or 1


def hpkst_aggregate_pubkeys(pubkeys: 'list[BitArray]') -> 'tuple[BitArray, list[int]]':
    """
    Compute (C_agg, coefficients) with MuSig2 key-aggregation.
    L = sorted pubkeys byte-strings concatenated.
    C_agg = Π C_j^{μ_j}
    Returns (C_agg BitArray, [μ_j ints]).
    """
    _poly = GF_POLY[KEYBITS]
    L_bytes = b''.join(sorted(pk.uint.to_bytes(KEYBITS // 8, 'big') for pk in pubkeys))
    coeffs  = [_hpkst_mu_coeff(L_bytes, pk) for pk in pubkeys]
    agg_val = 1
    for C_j, mu_j in zip(pubkeys, coeffs):
        agg_val = gf_mul(agg_val,
                         gf_pow(C_j.uint, mu_j, _poly, KEYBITS),
                         _poly, KEYBITS)
    return BitArray(KEYBITS, agg_val), coeffs


def hpkst_sign(secrets: 'list[int]', pubkeys: 'list[BitArray]', msg: 'BitArray') -> 'tuple[BitArray, BitArray, BitArray]':
    """
    n-of-n threshold HPKS-NL sign.

    secrets: [a_j ints] — private scalars for each signer
    pubkeys: [C_j BitArrays] — public keys for each signer
    msg:     BitArray — message (used as second input to NL-FSCX challenge)

    Returns (C_agg, R, s) — the aggregate public key, nonce, and signature scalar.
    Challenge e is implicit (re-derived during verify from R and msg).
    """
    _poly   = GF_POLY[KEYBITS]
    C_agg, coeffs = hpkst_aggregate_pubkeys(pubkeys)
    # TODO #466: two nonces per signer (MuSig2), drawn k_j1 then k_j2.
    nonces  = [(BitArray.random(KEYBITS), BitArray.random(KEYBITS)) for _ in secrets]
    R1_val, R2_val = 1, 1
    for k1, k2 in nonces:
        R1_val = gf_mul(R1_val, gf_pow(GF_GEN, k1.uint, _poly, KEYBITS), _poly, KEYBITS)
        R2_val = gf_mul(R2_val, gf_pow(GF_GEN, k2.uint, _poly, KEYBITS), _poly, KEYBITS)
    b = hpkst_nonce_coeff(C_agg, BitArray(KEYBITS, R1_val), BitArray(KEYBITS, R2_val), msg)
    R = BitArray(KEYBITS, gf_mul(R1_val, gf_pow(R2_val, b.uint, _poly, KEYBITS), _poly, KEYBITS))
    e = hpks_nl_challenge(R, msg)
    s_val = 0
    for a_j, (k1, k2), mu_j in zip(secrets, nonces, coeffs):
        s_j = (k1.uint + b.uint * k2.uint - a_j * mu_j * e.uint) % ORD
        s_val = (s_val + s_j) % ORD
    return C_agg, R, BitArray(KEYBITS, s_val)


def hpkst_verify(C_agg: 'BitArray', R: 'BitArray', s: 'BitArray', msg: 'BitArray') -> bool:
    """
    Verify a threshold HPKS-NL signature.  Identical to single-party HPKS-NL verify:
    g^s · C_agg^e == R   where e = hpks_nl_challenge(R, msg).
    """
    _poly = GF_POLY[KEYBITS]
    e   = hpks_nl_challenge(R, msg)
    lhs = gf_mul(gf_pow(GF_GEN, s.uint, _poly, KEYBITS),
                 gf_pow(C_agg.uint, e.uint, _poly, KEYBITS),
                 _poly, KEYBITS)
    return lhs == R.uint


# ---------------------------------------------------------------------------
# 97 — HPKS-WOTS-F / HPKS-XMSS-F — Hash-based signatures (TODO #97)
#
# Hash chain:  h(x) = nl_fscx_revolve_v1(ROL(x, n/8), x, n/4)
#              (NL-FSCX v1 OWF, Theorem 16, SecurityProofs-5 §11.8.3)
#
# Winternitz parameter w=16 (4 bits per digit):
#   ℓ_msg = ceil(256/4) = 64   (message nibbles)
#   ℓ_cs  = 3                  (checksum in base-16; max = 64*15 = 960 < 16^3)
#   ℓ     = 67                 (total chain count)
#
# XMSS: 2^h Merkle leaves, each leaf is one WOTS keypair.
#   Default h=10 (1024 leaves).  Leaf seed = HFSCX-256(master_seed || idx_be4).
#   Leaf node  = haccum_leaf(pk_0 || pk_1 || ... || pk_{ℓ-1}).
#   XMSS pk    = Merkle root of 2^h leaf nodes.
# ---------------------------------------------------------------------------

_WOTS_W    = 16           # Winternitz width
_WOTS_LOG2W = 4           # log2(_WOTS_W)
_WOTS_L1   = KEYBITS // _WOTS_LOG2W   # 64 — message digits
_WOTS_L2   = 3                         # 3  — checksum digits (ceil(log16(64*15)))
_WOTS_L    = _WOTS_L1 + _WOTS_L2      # 67 — total chains
_XMSS_H    = 10           # default tree height (1024 leaves)


def _wots_h(x: BitArray) -> BitArray:
    """Single WOTS-F hash chain step: h(x) = nl_fscx_revolve_v1(ROL(x,n/8), x, 3n/4)."""
    n = x.size
    return nl_fscx_revolve_v1(x.rotated(n // 8), x, 3 * n // 4)


def _wots_chain(x: BitArray, steps: int) -> BitArray:
    """Apply h exactly `steps` times."""
    for _ in range(steps):
        x = _wots_h(x)
    return x


def _wots_msg_to_digits(msg_hash: bytes) -> list:
    """
    Encode 256-bit message hash as ℓ base-16 digits with checksum.
    Returns list of 67 integers in [0, 15].
    """
    val = int.from_bytes(msg_hash, 'big')
    digits = [(val >> (4 * ((_WOTS_L1 - 1) - i))) & 0xF for i in range(_WOTS_L1)]
    checksum = sum(_WOTS_W - 1 - d for d in digits)
    cs_digits = [(checksum >> (4 * ((_WOTS_L2 - 1) - i))) & 0xF for i in range(_WOTS_L2)]
    return digits + cs_digits


def _wots_leaf_seed(master_seed: bytes, leaf_idx: int, chain_idx: int) -> BitArray:
    """Derive WOTS SK_i for leaf leaf_idx, chain chain_idx from master_seed."""
    raw = hfscx_256(master_seed
                    + leaf_idx.to_bytes(4, 'big')
                    + chain_idx.to_bytes(2, 'big'))
    return BitArray(KEYBITS, int.from_bytes(raw, 'big'))


def hpks_wots_keygen(master_seed: bytes, leaf_idx: int) -> tuple:
    """
    WOTS-F keygen for one leaf.
    Returns (sk_list, pk_list) — each a list of ℓ=67 BitArrays.
    pk_i = h^(w-1)(sk_i).
    """
    sk = [_wots_leaf_seed(master_seed, leaf_idx, i) for i in range(_WOTS_L)]
    pk = [_wots_chain(sk[i], _WOTS_W - 1) for i in range(_WOTS_L)]
    return sk, pk


def hpks_wots_sign(msg: bytes, master_seed: bytes, leaf_idx: int) -> tuple:
    """
    WOTS-F sign.  Returns (sig_list, pk_list).
    sig_i = h^(w-1-d_i)(sk_i); verifier applies h^{d_i} to recover pk_i.
    """
    msg_hash = hfscx_256(msg)
    digits   = _wots_msg_to_digits(msg_hash)
    sk, pk   = hpks_wots_keygen(master_seed, leaf_idx)
    sig      = [_wots_chain(sk[i], _WOTS_W - 1 - digits[i]) for i in range(_WOTS_L)]
    return sig, pk


def hpks_wots_recover_pk(msg: bytes, sig: list) -> list:
    """Apply h^{d_i}(sig_i) to recover the WOTS public key from a signature."""
    msg_hash = hfscx_256(msg)
    digits   = _wots_msg_to_digits(msg_hash)
    return [_wots_chain(sig[i], digits[i]) for i in range(_WOTS_L)]


def hpks_wots_verify(msg: bytes, sig: list, pk: list) -> bool:
    """WOTS-F verify.  Accept iff h^{d_i}(sig_i) == pk_i for all i."""
    recovered = hpks_wots_recover_pk(msg, sig)
    return all(recovered[i].uint == pk[i].uint for i in range(_WOTS_L))


def _wots_pk_bytes(pk: list) -> bytes:
    """Serialise a WOTS public key (list of ℓ BitArrays) to bytes."""
    return b''.join(v.uint.to_bytes(KEYBITS // 8, 'big') for v in pk)


def hpks_xmss_keygen(master_seed: bytes, h: int = _XMSS_H) -> tuple:
    """
    XMSS-F keygen.  Builds a 2^h-leaf Merkle tree of WOTS public keys.
    Returns (master_seed, root_hash, auth_tree) where:
      master_seed — bytes, passed to sign
      root_hash   — 32-byte XMSS public key (Merkle root)
      auth_tree   — list of 2^h leaf hashes (for fast proof generation)
    Caution: slow for large h; demo uses h≤4; production uses h=10.
    """
    num_leaves = 1 << h
    leaf_hashes = []
    for idx in range(num_leaves):
        _, pk = hpks_wots_keygen(master_seed, idx)
        leaf_hashes.append(haccum_leaf(_wots_pk_bytes(pk)))
    root = haccum_root(leaf_hashes)
    return master_seed, root, leaf_hashes


def hpks_xmss_sign(msg: bytes, master_seed: bytes, leaf_hashes: list,
                   leaf_idx: int) -> dict:
    """
    XMSS-F sign at leaf_idx.  Returns signature dict containing:
      leaf_idx  — int
      wots_sig  — list of ℓ BitArrays
      auth_path — list of 32-byte sibling hashes (Merkle proof)
    The WOTS public key is NOT stored in the sig; it is recovered during verify
    by applying the chain h^{d_i}(sig_i).
    """
    wots_sig, _ = hpks_wots_sign(msg, master_seed, leaf_idx)
    auth_path   = haccum_prove(leaf_hashes, leaf_idx)
    return {
        'leaf_idx':  leaf_idx,
        'wots_sig':  wots_sig,
        'auth_path': auth_path,
    }


def hpks_xmss_verify(msg: bytes, sig: dict, root: bytes) -> bool:
    """
    XMSS-F verify.
    1. Recover WOTS pk by applying h^{d_i}(sig_i) for each chain i.
    2. Hash recovered pk bytes into a leaf hash.
    3. Verify Merkle proof against root.
    No stored pk needed — pk is fully determined by (msg, sig).
    """
    recovered_pk = hpks_wots_recover_pk(msg, sig['wots_sig'])
    leaf_hash    = haccum_leaf(_wots_pk_bytes(recovered_pk))
    return haccum_verify(root, leaf_hash, sig['auth_path'], sig['leaf_idx'])


# ---------------------------------------------------------------------------
# 78.A / 78.B — subkey derivation shared by FPE and the tweakable wide-block
# cipher (TODO #242).
#
# Both primitives are nl_fscx_revolve_v2 under a subkey derived from the key and
# a tweak.  Until v4.0.0 both derived it as the bare HFSCX-256(key || tweak),
# which had two defects that TODO #241 (SecurityProofs-7.md §11.24) measured:
#
#   * No domain separation between the two.  A 12-byte fpe `ctx` equal to twk's
#     sector_be64 || bidx_be32 produced the identical subkey, so the two
#     subcommands computed the same function and each decrypted the other's
#     output.  Reproduced byte-identically across the C, Go and Python CLIs.
#   * An unencoded concatenation boundary.  `key || tweak` does not record where
#     the key ends, so (key=AB, ctx=C) and (key=A, ctx=BC) collided, and the CLI
#     takes key width from the session-key PEM rather than fixing it.
#
# Both are fixed here: a per-primitive domain-separation tag in hfscx_256_ds's
# namespace (0x01-0x03 and 0x10-0x12 were already allocated), and an 8-byte
# big-endian key length before the key — the pattern drbg_seed and TODO #235's
# KEM code already use.
#
# The step count moved with them, from I_VALUE (64) to R_VALUE (192).  #241
# §11.24.4 found these running HSKE-NL-A2's permutation at one third of A2's
# rounds, which TODO #214's trail projection puts at 2^-119 against the 137
# rounds it estimates for 2^-256.  Folded into the same wire-format break rather
# than spent as a second one.
#
# Both are wire-format breaking; see MIGRATING.md §8.

_FPE_DS = 0x20   # domain-separation tag: FPE subkey
_TWK_DS = 0x21   # domain-separation tag: tweakable wide-block subkey
_FPE_V3_DS = 0x22   # ... same, over NL-FSCX v3 (TODO #255)
_TWK_V3_DS = 0x23


def _fpe_twk_derive_b(ds: int, key: bytes, tweak: bytes) -> BitArray:
    """B = HFSCX-256-DS(ds, len(key)_be8 || key || tweak), rejected to a
    non-degenerate NL-FSCX v2 subkey.

    The rejection loop is defence in depth and effectively never taken: v2
    degenerates to a GF(2)-affine permutation for keys with delta(B) in
    {0, 2^(n-1)}, about 2^-129 of the space, and B is a hash output that an
    attacker cannot steer without the key.  Deriving B is what makes the class
    unreachable in the first place — HSKE-NL-A2, which takes B from the caller,
    needs nl_v2_key_is_valid as a real check rather than a backstop.  Rehashing
    keeps the derivation deterministic and total."""
    h = hfscx_256_ds(ds, len(key).to_bytes(8, 'big') + key + tweak)
    B = BitArray(KEYBITS, int.from_bytes(h, 'big'))
    while not nl_v2_key_is_valid(B):
        h = hfscx_256_ds(ds, h)
        B = BitArray(KEYBITS, int.from_bytes(h, 'big'))
    return B


# ---------------------------------------------------------------------------
# 78.A — Format-Preserving Encryption (FPE) (TODO #78.A)
# B = HFSCX-256-DS(0x20, len(key) || key || ctx); C = nl_fscx_revolve_v2(P, B, R_VALUE).
# Deterministic: same (key, ctx, plaintext) → same ciphertext.
# For IND-CPA include a per-record nonce in ctx.
#
# NOTE: despite the name this is NOT format-preserving encryption in the
# SP 800-38G (FF1/FF3-1) sense — there is no radix and no domain, only a
# 256-bit block.  See SECURITY.md's FPE row and SecurityProofs-7.md §11.24.2.
# ---------------------------------------------------------------------------

def fpe_encrypt(pt: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    """Format-preserving encrypt pt using nl_fscx_revolve_v2 with key+ctx tweak."""
    return nl_fscx_revolve_v2(pt, _fpe_twk_derive_b(_FPE_DS, key, ctx), R_VALUE)

def fpe_decrypt(ct: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    """Format-preserving decrypt ct — inverse of fpe_encrypt."""
    return nl_fscx_revolve_v2_inv(ct, _fpe_twk_derive_b(_FPE_DS, key, ctx), R_VALUE)


# ---------------------------------------------------------------------------
# 78.B — Tweakable Wide-Block Cipher (TODO #78.B)
# B = HFSCX-256-DS(0x21, len(key) || key || sector_be64 || bidx_be32);
# each block gets a unique tweak.
# Resolves HSKE-NL-A2 determinism limitation (TODO #12).
# ---------------------------------------------------------------------------

def _twk_tweak(sector: int, bidx: int) -> bytes:
    return sector.to_bytes(8, 'big') + bidx.to_bytes(4, 'big')

def twk_encrypt(block: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    """Tweakable block-cipher encrypt with per-(sector, block-index) tweak."""
    B = _fpe_twk_derive_b(_TWK_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v2(block, B, R_VALUE)

def twk_decrypt(ct: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    """Tweakable block-cipher decrypt — inverse of twk_encrypt."""
    B = _fpe_twk_derive_b(_TWK_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v2_inv(ct, B, R_VALUE)


# ---------------------------------------------------------------------------
# 78.A/78.B over NL-FSCX v3  (TODO #255)
#
# Same constructions, same wire shape, v3 in place of v2:
#   fpe_v3: B = HFSCX-256-DS(0x22, len(key)_be8 || key || ctx)
#   twk_v3: B = HFSCX-256-DS(0x23, len(key)_be8 || key || sector_be64 || bidx_be32)
#   C = nl_fscx_revolve_v3(P, B, R3_VALUE)
#
# NO REJECTION LOOP, deliberately.  _fpe_twk_derive_b rehashes past v2's
# affine-degenerate subkeys; v3 has no such class at all (SecurityProofs-8.md
# §11.34.4), so a loop here would reject ~2^-129 of subkeys for a degeneracy
# the primitive does not have, while implying the rest had been screened for
# one that it does.  The derivation is therefore a single hash.
#
# The tags are distinct from 0x20/0x21, so the same (key, ctx) never produces
# the same subkey for the v2 and v3 variants — the separation TODO #242 had to
# retrofit is built in here from the start.
# ---------------------------------------------------------------------------

def _fpe_twk_v3_derive_b(ds: int, key: bytes, tweak: bytes) -> BitArray:
    """B = HFSCX-256-DS(ds, len(key)_be8 || key || tweak).  No rejection."""
    h = hfscx_256_ds(ds, len(key).to_bytes(8, 'big') + key + tweak)
    return BitArray(KEYBITS, int.from_bytes(h, 'big'))


def fpe_v3_encrypt(pt: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    """fpe_encrypt over NL-FSCX v3.  Not FPE in the SP 800-38G sense; see
    fpe_encrypt's note."""
    return nl_fscx_revolve_v3(pt, _fpe_twk_v3_derive_b(_FPE_V3_DS, key, ctx),
                              R3_VALUE)

def fpe_v3_decrypt(ct: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    """Inverse of fpe_v3_encrypt."""
    return nl_fscx_revolve_v3_inv(ct, _fpe_twk_v3_derive_b(_FPE_V3_DS, key, ctx),
                                  R3_VALUE)


def twk_v3_encrypt(block: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    """twk_encrypt over NL-FSCX v3."""
    B = _fpe_twk_v3_derive_b(_TWK_V3_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v3(block, B, R3_VALUE)

def twk_v3_decrypt(ct: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    """Inverse of twk_v3_encrypt."""
    B = _fpe_twk_v3_derive_b(_TWK_V3_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v3_inv(ct, B, R3_VALUE)


# ---------------------------------------------------------------------------
# 78.H — Masking-Friendly FSCX (Boolean masking via GF(2) linearity)
#
# FSCX(A⊕r, B, steps) ⊕ FSCX(r, 0, steps) = FSCX(A, B, steps)
# because M = I⊕ROL⊕ROR is GF(2)-linear.  No secret bits of A appear in
# any intermediate value when mask r is uniform random.
# ---------------------------------------------------------------------------

def fscx_revolve_masked(A: BitArray, B: BitArray, mask: BitArray, steps: int) -> BitArray:
    """Masked FSCX revolve: computes fscx_revolve(A, B, steps) without exposing A."""
    zero = BitArray(KEYBITS, 0)
    am   = BitArray(KEYBITS, A.uint ^ mask.uint)
    fm   = fscx_revolve(am,   B,    steps)
    fz   = fscx_revolve(mask, zero, steps)
    return BitArray(KEYBITS, fm.uint ^ fz.uint)


def hske_otp_encrypt(pt: BitArray, key: BitArray) -> BitArray:
    """HSKE-OTP (TODO #444): HSKE at the odd step split (n/4 + 1, 3n/4 - 1),
    (65, 191) at n = 256.  The key map has full rank, so one-time use is
    Shannon-perfect (SecurityProofs-1.md 1.3.2); still affine in the key, so a
    known plaintext or a reused key breaks it.  DEMO-ONLY."""
    return fscx_revolve(pt, key, pt.size // 4 + 1)


def hske_otp_decrypt(ct: BitArray, key: BitArray) -> BitArray:
    """Inverse of hske_otp_encrypt."""
    return fscx_revolve(ct, key, 3 * ct.size // 4 - 1)


def hske_encrypt_masked(pt: BitArray, key: BitArray) -> tuple:
    """HSKE encrypt with masking.  Returns (ciphertext, mask)."""
    mask = BitArray.random(KEYBITS)
    ct   = fscx_revolve_masked(pt, key, mask, I_VALUE)
    return ct, mask


def hske_decrypt_masked(ct: BitArray, key: BitArray) -> tuple:
    """HSKE decrypt with masking.  Returns (plaintext, mask)."""
    mask = BitArray.random(KEYBITS)
    pt   = fscx_revolve_masked(ct, key, mask, R_VALUE)
    return pt, mask


# ---------------------------------------------------------------------------
# 78.C — Forward-Secret Unidirectional Ratchet
#
# state_{i+1} = nl_fscx_revolve_v1(state_i, RATCHET_DOMAIN, 1)
# msg_key_i   = hfscx_256(state_i.bytes || 0x01)
# ---------------------------------------------------------------------------

_RATCHET_DOMAIN = BitArray(
    KEYBITS,
    int.from_bytes(b'NL-FSCX-RATCHET-V1\x00NL-FSCX-RATCHET-V'[:KEYBITS // 8], 'big')
)


def ratchet_init(seed: bytes) -> BitArray:
    """Derive initial ratchet state from seed via hfscx_256(seed || 0x02)."""
    return BitArray(KEYBITS, int.from_bytes(hfscx_256(seed + b'\x02'), 'big'))


def ratchet_advance(state: BitArray) -> tuple:
    """Advance ratchet by one step.  Returns (new_state, msg_key_bytes).
    Caller MUST discard/zero the old state immediately."""
    msg_key   = hfscx_256(state.bytes + b'\x01')
    new_state = nl_fscx_revolve_v1(state, _RATCHET_DOMAIN, 1)
    return new_state, msg_key


# ---------------------------------------------------------------------------
# 96 — HDRBG: forward-secure deterministic random bit generator (TODO #96)
#
# Fast-key-erasure pattern (Bernstein 2017) over the NL-FSCX v1 OWF:
#   state_0     = HFSCX-256(b'DRBG-INIT' || len(entropy)_be8 || entropy || pers)
#   output_i    = HFSCX-256(state_i || i_be8 || b'DRBG-OUT')
#   state_{i+1} = nl_fscx_revolve_v1(state_i, DRBG_DOMAIN, n/4)
#   reseed      : state = HFSCX-256(b'DRBG-RESEED' || state || len(entropy)_be8 || entropy)
#
# Backtracking resistance rests on the same OWF conjecture as the #78.C ratchet
# (Theorem 16, SecurityProofs-5 §11.8.3): erasing state_i makes output_i
# irrecoverable from state_{i+1}.  The caller must discard old state objects;
# Python cannot guarantee erasure of immutable ints — for hard erasure
# guarantees use the C implementation.
#
# State-walk collision risk (nl_fscx_v1 is non-bijective) is characterised in
# SecurityProofsCode/nl_fscx_v1_ratchet_collision.py; the per-seed output limit
# DRBG_MAX_BLOCKS keeps walks far below the measured collision distances.
#
# NON-GOALS: this is not a NIST SP 800-90A validated DRBG — no health tests,
# no prediction-resistance requests, no entropy-source assessment.  It is a
# deterministic expander for seeds that are already full-entropy.
# ---------------------------------------------------------------------------

_DRBG_DOMAIN = BitArray(
    KEYBITS,
    int.from_bytes(b'NL-FSCX-DRBG-V1\x00'.ljust(KEYBITS // 8, b'\x00'), 'big')
)
DRBG_MAX_BLOCKS = 1 << 20   # output blocks per seed/reseed (32 MiB) before reseed required


class HDrbg:
    """Forward-secure DRBG state: 256-bit state + output-block counter."""
    __slots__ = ('state', 'blocks')

    def __init__(self, state: BitArray, blocks: int = 0):
        self.state = state
        self.blocks = blocks


def drbg_seed(entropy: bytes, personalization: bytes = b'') -> HDrbg:
    """Instantiate from full-entropy seed material (>= 32 bytes recommended)."""
    h = hfscx_256(b'DRBG-INIT' + len(entropy).to_bytes(8, 'big')
                  + entropy + personalization)
    return HDrbg(BitArray(KEYBITS, int.from_bytes(h, 'big')))


def drbg_generate(drbg: HDrbg, n_bytes: int) -> bytes:
    """Generate n_bytes of output, ratcheting the state once per 32-byte block.
    Raises RuntimeError once DRBG_MAX_BLOCKS is exhausted (reseed required)."""
    n_blocks = (n_bytes + KEYBITS // 8 - 1) // (KEYBITS // 8)
    if drbg.blocks + n_blocks > DRBG_MAX_BLOCKS:
        raise RuntimeError("drbg_generate: output limit reached — call drbg_reseed")
    out = bytearray()
    while len(out) < n_bytes:
        out += hfscx_256(drbg.state.bytes + drbg.blocks.to_bytes(8, 'big')
                         + b'DRBG-OUT')
        drbg.state = nl_fscx_revolve_v1(drbg.state, _DRBG_DOMAIN, I_VALUE)
        drbg.blocks += 1
    return bytes(out[:n_bytes])


def drbg_reseed(drbg: HDrbg, entropy: bytes) -> None:
    """Mix fresh entropy into the state and reset the output-block counter."""
    h = hfscx_256(b'DRBG-RESEED' + drbg.state.bytes
                  + len(entropy).to_bytes(8, 'big') + entropy)
    drbg.state = BitArray(KEYBITS, int.from_bytes(h, 'big'))
    drbg.blocks = 0


# ---------------------------------------------------------------------------
# 38/312 — RNL KDF seed, and HSKE-NL-A1 in counter mode
#
# rnl_kdf_seed is the KDF degeneracy guard of TODO #38: seed = ROL(k, n/8) XOR
# RNL_KDF_DC.  C has had ba_rnl_kdf_seed and Go RnlKdfSeed since v1.8.0; Python
# wrote the expression out at each use, three times in this file and four in
# src/python/herradura_cli.py, which is the second-copy-of-a-derivation class
# TODO #312 closed.
#
# hske_nla1_encrypt is HSKE-NL-A1's plain (unauthenticated) counter mode:
#   base = K XOR nonce;  seed = rnl_kdf_seed(base)
#   ks   = nl_fscx_revolve_v1(seed, base, n/4);  E = P XOR ks
# Java's HerraduraNl.hskeNlA1Encrypt has always been a suite function; C, Go and
# Python transcribed it in their CLIs (enc AND dec) until TODO #312, while
# calling the suite for its AEAD sibling in the same branch of the same command.
# Argument order and the its-own-inverse decrypt follow Java verbatim.
#
# WIDTH: the ports DISAGREE below 256 bits and this function preserves Python's
# rule rather than settling it — see TODO #313.  At n = 256, where every port
# agrees and every test runs, all four are byte-identical.
# ---------------------------------------------------------------------------


def rnl_kdf_seed(k: BitArray) -> BitArray:
    """ROL(k, n/8) XOR truncate(RNL_KDF_DC_256, n), the TODO #38 KDF guard.

    The domain constant is defined at 256 bits and the truncation is
    BITARRAY.md §4.4's — the HIGH bits, the big-endian PREFIX.  This port
    already took the high bits, by the expression `_RNL_KDF_DC_256 >> (256 - n)`
    written here at the call site; TODO #314 pass 4 routes it through the ONE
    named truncation instead, so the rule lives in the type rather than in an
    arithmetic idiom repeated per port.  That is #314's reason 1 realised: Go
    took the LOW octets until pass 3 and the two now agree by construction.
    """
    dc = BitArray.from_uint(_RNL_KDF_DC_256, 256).truncate(k.size)
    return k.rotated(k.size // 8) ^ dc


def hske_nla1_encrypt(pt: BitArray, key: BitArray, nonce: BitArray) -> BitArray:
    """HSKE-NL-A1 counter-mode encrypt: E = P XOR nl_fscx_revolve_v1(seed, base, 3n/4)."""
    n    = key.size
    base = BitArray(n, key.uint ^ nonce.uint)
    ks   = nl_fscx_revolve_v1(rnl_kdf_seed(base), base, 3 * n // 4)
    return BitArray(n, pt.uint ^ ks.uint)


def hske_nla1_decrypt(ct: BitArray, key: BitArray, nonce: BitArray) -> BitArray:
    """Inverse of hske_nla1_encrypt — a XOR keystream is its own inverse."""
    return hske_nla1_encrypt(ct, key, nonce)


# ---------------------------------------------------------------------------
# 95 — HSKE-NL-AEAD: authenticated encryption with associated data (TODO #95)
#
# Encrypt-then-MAC over the HSKE-NL-A1 CTR keystream:
#   base    = K XOR nonce
#   seed    = ROL(base, n/8) XOR RNL_KDF_DC          (KDF degeneracy guard, #38)
#   ks_i    = nl_fscx_revolve_v1(seed, base XOR i, n/4)
#   ct      = pt XOR ks                              (keystream truncated to len(pt))
#   mac_key = nl_fscx_revolve_v1(ROL(seed, n/4), base, n/4)   (domain-separated)
#   tag     = HFSCX-256-MAC(mac_key XOR IV,
#                 DS || nonce || len(ad)_be8 || ad || len(ct)_be8 || ct)
#
# Key-committing: the tag binds mac_key (hence K and nonce) through the
# collision-resistant keyed HFSCX-256-DM, so a ciphertext cannot verify under
# two different keys — a property AES-GCM lacks.  The DS prefix domain-separates
# the tag from the encfile/decfile .hkx MAC, which shares the mac_key schedule.
# Decryption is verify-then-decrypt with a constant-time tag comparison.
# ---------------------------------------------------------------------------

_AEAD_DS = b'HSKE-NL-AEAD-v1'


def _hske_nl_aead_streams(key: BitArray, nonce: BitArray) -> tuple:
    """Derive (base, seed, mac_iv) for one (key, nonce) pair."""
    base    = BitArray(KEYBITS, key.uint ^ nonce.uint)
    seed    = rnl_kdf_seed(base)
    mac_key = nl_fscx_revolve_v1(seed.rotated(KEYBITS // 4), base, V1_MODE_STEPS)
    mac_iv  = BitArray(KEYBITS, mac_key.uint ^ int.from_bytes(_HFSCX256_IV_BYTES, 'big'))
    return base, seed, mac_iv


def _hske_nl_aead_xor_keystream(seed: BitArray, base: BitArray, data: bytes) -> bytes:
    """XOR data with the HSKE-NL-A1 CTR keystream (truncated to len(data))."""
    blen = KEYBITS // 8
    out  = bytearray()
    for i in range((len(data) + blen - 1) // blen):
        chunk = data[i * blen:(i + 1) * blen]
        ks    = nl_fscx_revolve_v1(seed, BitArray(KEYBITS, base.uint ^ i), V1_MODE_STEPS)
        out  += bytes(d ^ k for d, k in zip(chunk, ks.uint.to_bytes(blen, 'big')))
    return bytes(out)


def _hske_nl_aead_tag(mac_iv: BitArray, nonce: BitArray, ad: bytes, ct: bytes) -> bytes:
    """Auth tag over DS || nonce || len(ad) || ad || len(ct) || ct."""
    data = (_AEAD_DS + nonce.uint.to_bytes(KEYBITS // 8, 'big')
            + len(ad).to_bytes(8, 'big') + ad
            + len(ct).to_bytes(8, 'big') + ct)
    return hfscx_256(data, iv=mac_iv)


def hske_nl_aead_encrypt(key: BitArray, pt: bytes, ad: bytes = b'',
                         nonce: 'BitArray | None' = None) -> tuple:
    """AEAD-encrypt pt under key with associated data ad.

    Returns (nonce, ct, tag): nonce is a fresh random 256-bit BitArray unless
    supplied (never reuse a (key, nonce) pair), ct is len(pt) bytes, tag is
    32 bytes."""
    if nonce is None:
        nonce = BitArray.random(KEYBITS)
    base, seed, mac_iv = _hske_nl_aead_streams(key, nonce)
    ct  = _hske_nl_aead_xor_keystream(seed, base, pt)
    tag = _hske_nl_aead_tag(mac_iv, nonce, ad, ct)
    return nonce, ct, tag


def hske_nl_aead_decrypt(key: BitArray, nonce: BitArray, ct: bytes, tag: bytes,
                         ad: bytes = b'') -> 'bytes | None':
    """Verify-then-decrypt.  Returns the plaintext, or None if the tag does not
    authenticate (ct, ad) under (key, nonce).  Tag comparison is constant-time."""
    base, seed, mac_iv = _hske_nl_aead_streams(key, nonce)
    expected = _hske_nl_aead_tag(mac_iv, nonce, ad, ct)
    if not hmac.compare_digest(bytes(tag), expected):
        return None
    return _hske_nl_aead_xor_keystream(seed, base, ct)


# ---------------------------------------------------------------------------
# 430 — HSKE-NL-A3-AEAD: integrity for HSKE-NL-A3 (TODO #430)
#
# Encrypt-then-MAC over a counter keystream from the NL-FSCX v3 permutation
# (HSKE-NL-A3's block function), 256-bit keys only:
#   K_enc = HFSCX-256-DS(0x33, 0x01 || K)
#   K_mac = HFSCX-256-DS(0x33, 0x02 || K)
#   ks_i  = nl_fscx_revolve_v3(nonce XOR i, K_enc, R3_VALUE)
#   ct    = pt XOR ks                              (keystream truncated to len(pt))
#   tag   = HMAC-HFSCX-256(K_mac,
#               DS || nonce || len(ad)_be8 || ad || len(ct)_be8 || ct)
# DS = "HSKE-NL-A3-AEAD-v1" differs from HSKE-NL-AEAD's, and the two subkeys
# are hash outputs rather than K, so an A1 --aead tag never verifies here.
# Confidentiality needs v3 only as a PRF in the forward direction, on the
# same footing as the HSKE-NL-A3 rating (TODO #345, #257).  Never reuse a
# (key, nonce) pair: as in A1, a repeat is a two-time pad.
# ---------------------------------------------------------------------------

_A3_AEAD_DS = b'HSKE-NL-A3-AEAD-v1'
_A3_AEAD_SUBKEY_DS = 0x33   # HFSCX-256-DS byte of the two A3-AEAD subkeys


def _hske_nla3_aead_subkeys(key: BitArray) -> tuple:
    """(K_enc as a BitArray, K_mac as 32 bytes) for one 256-bit key."""
    if key.nbits != KEYBITS:
        raise ValueError("HSKE-NL-A3-AEAD needs a %d-bit key, got %d"
                         % (KEYBITS, key.nbits))
    kb    = key.uint.to_bytes(KEYBITS // 8, 'big')
    k_enc = hfscx_256_ds(_A3_AEAD_SUBKEY_DS, b'\x01' + kb)
    k_mac = hfscx_256_ds(_A3_AEAD_SUBKEY_DS, b'\x02' + kb)
    return BitArray(KEYBITS, int.from_bytes(k_enc, 'big')), k_mac


def _hske_nla3_aead_xor_keystream(k_enc: BitArray, nonce: BitArray,
                                  data: bytes) -> bytes:
    """XOR data with the v3 counter keystream (truncated to len(data))."""
    blen = KEYBITS // 8
    out  = bytearray()
    for i in range((len(data) + blen - 1) // blen):
        chunk = data[i * blen:(i + 1) * blen]
        ks    = nl_fscx_revolve_v3(BitArray(KEYBITS, nonce.uint ^ i), k_enc, R3_VALUE)
        out  += bytes(d ^ k for d, k in zip(chunk, ks.uint.to_bytes(blen, 'big')))
    return bytes(out)


def _hske_nla3_aead_tag(k_mac: bytes, nonce: BitArray, ad: bytes, ct: bytes) -> bytes:
    """HMAC-HFSCX-256 tag over DS || nonce || len(ad) || ad || len(ct) || ct."""
    data = (_A3_AEAD_DS + nonce.uint.to_bytes(KEYBITS // 8, 'big')
            + len(ad).to_bytes(8, 'big') + ad
            + len(ct).to_bytes(8, 'big') + ct)
    return hmac_hfscx_256(k_mac, data)


def hske_nla3_aead_encrypt(key: BitArray, pt: bytes, ad: bytes = b'',
                           nonce: 'BitArray | None' = None) -> tuple:
    """HSKE-NL-A3-AEAD encrypt (TODO #430).  Returns (nonce, ct, tag): nonce is
    a fresh random 256-bit BitArray unless supplied (never reuse a (key, nonce)
    pair), ct is len(pt) bytes, tag is 32 bytes."""
    if nonce is None:
        nonce = BitArray.random(KEYBITS)
    k_enc, k_mac = _hske_nla3_aead_subkeys(key)
    ct  = _hske_nla3_aead_xor_keystream(k_enc, nonce, pt)
    tag = _hske_nla3_aead_tag(k_mac, nonce, ad, ct)
    return nonce, ct, tag


def hske_nla3_aead_decrypt(key: BitArray, nonce: BitArray, ct: bytes, tag: bytes,
                           ad: bytes = b'') -> 'bytes | None':
    """Verify-then-decrypt.  Returns the plaintext, or None if the tag does not
    authenticate (ct, ad) under (key, nonce).  Tag comparison is constant-time."""
    k_enc, k_mac = _hske_nla3_aead_subkeys(key)
    expected = _hske_nla3_aead_tag(k_mac, nonce, ad, ct)
    if not hmac.compare_digest(bytes(tag), expected):
        return None
    return _hske_nla3_aead_xor_keystream(k_enc, nonce, ct)


# ─────────────────────────────────────────────────────────────────────────────
# 95 Option 2 — HSKE-NL-V2-Duplex: MonkeyDuplex-style single-pass AEAD
#
# Sponge permutation: nl_fscx_revolve_v2(state, tweak, I_VALUE)
#   state: 256-bit, rate=128 bits (first 16 bytes), capacity=128 bits (last 16 bytes)
#   tweak: HFSCX-256("NL-V2-DUPLEX-TWEAK" || key || nonce) — fixed per (key,nonce)
#
# RESEARCH CONSTRUCTION — not for production use without further cryptanalysis.
# Security relies on bijectivity of nl_fscx_revolve_v2 (proven) and the
# branch-number analysis Bn(M^k)>=36 at n=64 (SecurityProofs-2.md §3.4).
# The differential/linear profile of nl_fscx_v2 as a standalone sponge
# permutation has not yet been rigorously analysed (see TODO #95/#99).
# ─────────────────────────────────────────────────────────────────────────────

_V2DPLEX_DS_INIT  = b'NL-V2-DUPLEX-INIT'
_V2DPLEX_DS_TWEAK = b'NL-V2-DUPLEX-TWEAK'
_V2DPLEX_DS_TAG   = b'NL-V2-DUPLEX-TAG'
_V2DPLEX_RATE     = 16   # bytes = 128 bits

# HSKE-NL-V3-Duplex (TODO #255): the same construction over the v3 permutation.
# Separate domain-separation strings, so a v2 and a v3 session under the same
# (key, nonce) share no state, tweak or tag input.
_V3DPLEX_DS_INIT  = b'NL-V3-DUPLEX-INIT'
_V3DPLEX_DS_TWEAK = b'NL-V3-DUPLEX-TWEAK'
_V3DPLEX_DS_TAG   = b'NL-V3-DUPLEX-TAG'


def _v2_dplex_perm_bytes(state_b: bytearray, tweak_ba: 'BitArray',
                          v3: bool = False) -> bytearray:
    """One permutation call: nl_fscx_revolve_v2(state, tweak, I_VALUE), or the
    v3 permutation at I3_VALUE when *v3*."""
    sa = BitArray(KEYBITS, int.from_bytes(state_b, 'big'))
    if v3:
        r = nl_fscx_revolve_v3(sa, tweak_ba, I3_VALUE)
    else:
        r = nl_fscx_revolve_v2(sa, tweak_ba, I_VALUE)
    return bytearray(r.uint.to_bytes(KEYBITS // 8, 'big'))


def _v2_dplex_init(key: 'BitArray', nonce: 'BitArray',
                    v3: bool = False) -> tuple:
    """Returns (state: bytearray, tweak: BitArray)."""
    kb = key.uint.to_bytes(KEYBITS // 8, 'big')
    nb = nonce.uint.to_bytes(KEYBITS // 8, 'big')
    ds_init  = _V3DPLEX_DS_INIT  if v3 else _V2DPLEX_DS_INIT
    ds_tweak = _V3DPLEX_DS_TWEAK if v3 else _V2DPLEX_DS_TWEAK
    state_b = bytearray(hfscx_256(ds_init + kb + nb))
    tweak_b = hfscx_256(ds_tweak + kb + nb)
    tweak_ba = BitArray(KEYBITS, int.from_bytes(tweak_b, 'big'))
    state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
    state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
    return state_b, tweak_ba


def _v2_dplex_absorb_ad(state_b: bytearray, tweak_ba: 'BitArray',
                         ad: bytes, v3: bool = False) -> bytearray:
    """Absorb associated data (length-prefixed, padded) + domain separator."""
    R = _V2DPLEX_RATE
    ad_prefixed = len(ad).to_bytes(8, 'big') + ad
    # Pad to next multiple of R using 0x80 || 0x00...
    rem = len(ad_prefixed) % R
    if rem != 0:
        ad_prefixed += bytes([0x80]) + bytes(R - 1 - rem)
    else:
        ad_prefixed += bytes([0x80]) + bytes(R - 1)
    for i in range(0, len(ad_prefixed), R):
        block = ad_prefixed[i:i + R]
        for j in range(R):
            state_b[j] ^= block[j]
        state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
    state_b[R] ^= 0x01          # domain separator: end of AD
    state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
    return state_b


def _v2_dplex_enc(state_b: bytearray, tweak_ba: 'BitArray',
                   pt: bytes, v3: bool = False) -> tuple:
    """Duplex-encrypt pt.  Returns (ct: bytes, state_b: bytearray)."""
    R, ct = _V2DPLEX_RATE, bytearray()
    if not pt:
        state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
        return bytes(ct), state_b
    for off in range(0, len(pt), R):
        block = pt[off:off + R]
        L = len(block)
        ct += bytes(state_b[j] ^ block[j] for j in range(L))
        for j in range(L):
            state_b[j] ^= block[j]
        if L < R:
            state_b[L] ^= 0x80
        state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
    return bytes(ct), state_b


def _v2_dplex_dec(state_b: bytearray, tweak_ba: 'BitArray',
                   ct: bytes, v3: bool = False) -> tuple:
    """Duplex-decrypt ct.  Returns (pt: bytes, state_b: bytearray)."""
    R, pt = _V2DPLEX_RATE, bytearray()
    if not ct:
        state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
        return bytes(pt), state_b
    for off in range(0, len(ct), R):
        block = ct[off:off + R]
        L = len(block)
        pt_block = bytes(state_b[j] ^ block[j] for j in range(L))
        pt += pt_block
        for j in range(L):
            state_b[j] ^= pt_block[j]
        if L < R:
            state_b[L] ^= 0x80
        state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
    return bytes(pt), state_b


def _v2_dplex_finalize(state_b: bytearray, tweak_ba: 'BitArray',
                        v3: bool = False) -> bytes:
    """Apply PT domain separator, final permutation, squeeze 32-byte tag."""
    state_b[_V2DPLEX_RATE] ^= 0x02
    state_b = _v2_dplex_perm_bytes(state_b, tweak_ba, v3)
    ds_tag = _V3DPLEX_DS_TAG if v3 else _V2DPLEX_DS_TAG
    return hfscx_256(bytes(state_b) + ds_tag)


def _dplex_encrypt(key: 'BitArray', pt: bytes, ad: bytes,
                    nonce: 'BitArray | None', v3: bool) -> tuple:
    if nonce is None:
        nonce = BitArray.random(KEYBITS)
    state_b, tweak_ba = _v2_dplex_init(key, nonce, v3)
    state_b = _v2_dplex_absorb_ad(state_b, tweak_ba, ad, v3)
    ct, state_b = _v2_dplex_enc(state_b, tweak_ba, pt, v3)
    tag = _v2_dplex_finalize(state_b, tweak_ba, v3)
    return nonce, ct, tag


def _dplex_decrypt(key: 'BitArray', nonce: 'BitArray', ct: bytes,
                    tag: bytes, ad: bytes, v3: bool) -> 'bytes | None':
    state_b, tweak_ba = _v2_dplex_init(key, nonce, v3)
    state_b = _v2_dplex_absorb_ad(state_b, tweak_ba, ad, v3)
    pt, state_b = _v2_dplex_dec(state_b, tweak_ba, ct, v3)
    expected = _v2_dplex_finalize(state_b, tweak_ba, v3)
    if not hmac.compare_digest(bytes(tag), expected):
        return None
    return pt


def hske_nl_v2_duplex_encrypt(key: 'BitArray', pt: bytes, ad: bytes = b'',
                               nonce: 'BitArray | None' = None) -> tuple:
    """HSKE-NL-V2-Duplex AEAD encrypt (RESEARCH CONSTRUCTION).

    Returns (nonce, ct, tag).  Never reuse (key, nonce)."""
    return _dplex_encrypt(key, pt, ad, nonce, False)


def hske_nl_v2_duplex_decrypt(key: 'BitArray', nonce: 'BitArray', ct: bytes,
                               tag: bytes, ad: bytes = b'') -> 'bytes | None':
    """HSKE-NL-V2-Duplex AEAD decrypt (RESEARCH CONSTRUCTION).

    Returns plaintext or None if tag authentication fails."""
    return _dplex_decrypt(key, nonce, ct, tag, ad, False)


def hske_nl_v3_duplex_encrypt(key: 'BitArray', pt: bytes, ad: bytes = b'',
                               nonce: 'BitArray | None' = None) -> tuple:
    """HSKE-NL-V3-Duplex AEAD encrypt (RESEARCH CONSTRUCTION, TODO #255).

    Identical to the v2 duplex but over nl_fscx_revolve_v3 at I3_VALUE = 80,
    with its own domain-separation strings.  Returns (nonce, ct, tag).
    Never reuse (key, nonce)."""
    return _dplex_encrypt(key, pt, ad, nonce, True)


def hske_nl_v3_duplex_decrypt(key: 'BitArray', nonce: 'BitArray', ct: bytes,
                               tag: bytes, ad: bytes = b'') -> 'bytes | None':
    """HSKE-NL-V3-Duplex AEAD decrypt (RESEARCH CONSTRUCTION, TODO #255).

    Returns plaintext or None if tag authentication fails."""
    return _dplex_decrypt(key, nonce, ct, tag, ad, True)


# ---------------------------------------------------------------------------
# 80 — Oblivious PRF (OPRF) over GF(2^n)*  (TODO #80)
#
# F(k, x) = gf_pow(H(x), k)  where  H = HFSCX-256 hash-to-field.
# Oblivious under CDH in GF(2^n)*: the blinded value alpha = H(x)^r
# is computationally indistinguishable from random without knowing x or r.
#
# Protocol: client calls oprf_blind(x) → (r, alpha); sends alpha to server.
#           server calls oprf_eval(alpha, k) → beta; returns beta to client.
#           client calls oprf_unblind(beta, r) → F = H(x)^k = oprf_direct(x, k).
# ---------------------------------------------------------------------------

def oprf_keygen(n: int = KEYBITS) -> int:
    """Random OPRF server key k in [2, 2^n − 2]."""
    ordn = ((1 << n) - 1)
    while True:
        k = int.from_bytes(os.urandom(n // 8), 'big') & ordn
        if 1 < k < ordn:
            return k


def _oprf_hash_to_field(data: bytes, n: int = KEYBITS) -> int:
    """HFSCX-256(data) → non-zero element of GF(2^n).  Below 256 bits the
    element is the digest's HIGH n bits (BITARRAY.md 4.4's truncation, the
    rule the Stern-F hash and HCRED's issuer message follow; TODO #385)."""
    val = int.from_bytes(hfscx_256(data), 'big') >> (256 - n)
    return val if val != 0 else 1


def oprf_blind(x: bytes, n: int = KEYBITS) -> tuple:
    """Client: hash x and blind with random scalar r.
    Returns (r, alpha) where alpha = H(x)^r in GF(2^n)*.
    r is secret (kept by client); alpha is sent to the server."""
    ordn = ((1 << n) - 1)
    while True:
        r = int.from_bytes(os.urandom(n // 8), 'big') & ordn
        if r > 1 and math.gcd(r, ordn) == 1:
            break
    alpha = gf_pow(_oprf_hash_to_field(x, n), r, GF_POLY[n], n)
    return r, alpha


def oprf_eval(alpha: int, k: int, n: int = KEYBITS) -> int:
    """Server: evaluate alpha^k in GF(2^n)*."""
    ordn = ((1 << n) - 1)
    return gf_pow(alpha & ordn, k & ordn, GF_POLY[n], n)


def oprf_unblind(beta: int, r: int, n: int = KEYBITS) -> int:
    """Client: recover F(k, x) = H(x)^k from beta = H(x)^{kr}.
    Computes beta^{r^{-1} mod (2^n - 1)}."""
    ordn = ((1 << n) - 1)
    r_inv = pow(r, -1, ordn)
    return gf_pow(beta & ordn, r_inv, GF_POLY[n], n)


def oprf_direct(x: bytes, k: int, n: int = KEYBITS) -> int:
    """Direct PRF evaluation F(k, x) = H(x)^k (server-side; not oblivious)."""
    return gf_pow(_oprf_hash_to_field(x, n), k & ((1 << n) - 1), GF_POLY[n], n)


# ---------------------------------------------------------------------------
# 80 — aPAKE (augmented PAKE) over HKEX-RNL + ZKBoo + OPRF  (TODO #80 Batch 4)
# OPRF upgrade: server record stores OPRF output F(oprf_key, password) instead
# of a plain password hash, preventing offline dictionary attacks even if the
# server database is compromised (attacker cannot evaluate F without oprf_key).
# ---------------------------------------------------------------------------

_HPAKE_ZKP_N       = 32     # ZKBoo witness width (demo; production: 256)
_HPAKE_ROUNDS      = 16     # ZKBoo rounds (soundness (2/3)^16 ≈ 0.15%; production: 219)
_HPAKE_ZKP_A_LABEL = b"ZKP-A"
_HPAKE_AUTH_LABEL  = b"PAKE-AUTH-v1"
_HPAKE_SESSION_LBL = b"PAKE-SESSION-v1"


def _hpake_derive_zkp_witness(pw_oprf_output: bytes) -> int:
    """Domain-separate a _HPAKE_ZKP_N-bit ZKBoo witness from the OPRF output."""
    mask = (1 << _HPAKE_ZKP_N) - 1
    return int.from_bytes(hfscx_256(pw_oprf_output + _HPAKE_ZKP_A_LABEL), 'big') & mask


def _hpake_rnl_kdf(K_raw: 'BitArray') -> bytes:
    """HKEX-RNL session KDF (matches suite demo pattern)."""
    sk = nl_fscx_revolve_v1(
        rnl_kdf_seed(K_raw),
        K_raw, KEYBITS // 4)
    return sk.bytes


def _hpake_contributory_kdf(k_raw_bytes: bytes, n_a: bytes, n_b: bytes) -> bytes:
    """Binds K_raw to per-session nonces contributed by both parties — the
    same TODO #89 hardening plain HKEX-RNL applies via
    src/python/herradura_cli.py's _rnl_contributory_kdf: even if one side's RNG
    is weak or backdoored (weakening its blinding polynomial and thus
    K_raw), the other side's nonce still contributes independent entropy to
    the derived key.  n_a and n_b must each be 32 bytes.
    final = HFSCX-256(K_raw || n_A || n_B)."""
    return hfscx_256(k_raw_bytes + n_a + n_b)


def hpake_register(username: str, password: bytes, oprf_key: int,
                   n: int = KEYBITS) -> dict:
    """
    aPAKE registration.  Returns a server record containing (username, salt, B, y).
    The OPRF output is used as the password hash — server cannot offline-attack
    passwords without the oprf_key.
    username: client identifier (stored in record for lookup).
    password: raw password bytes.
    oprf_key: server OPRF private key (integer from oprf_keygen()).
    n:        the OPRF key's width (TODO #385); the OPRF output enters the
              witness derivation as n/8 bytes.
    """
    salt           = os.urandom(32)
    pw_oprf_out    = oprf_direct(password, oprf_key, n)
    pw_oprf_bytes  = pw_oprf_out.to_bytes(n // 8, 'big')
    zkp_A          = _hpake_derive_zkp_witness(pw_oprf_bytes)
    mask           = (1 << _HPAKE_ZKP_N) - 1
    B              = int.from_bytes(os.urandom(_HPAKE_ZKP_N // 8), 'big') & mask
    y              = nl_fscx_v1(BitArray(_HPAKE_ZKP_N, zkp_A),
                                 BitArray(_HPAKE_ZKP_N, B)).uint
    return {'username': username, 'salt': salt, 'B': B, 'y': y}


def hpake_login_demo(record: dict, password: bytes, oprf_key: int,
                     n: int = KEYBITS) -> 'bytes | None':
    """
    aPAKE login (both-sides demo — client and server in one call).
    Performs the full 3-message HKEX-RNL + ZKBoo exchange and returns the
    shared session key on success, or None if the password is wrong.
    record:   server record from hpake_register().
    password: raw password bytes (client-side input).
    oprf_key: server OPRF private key (same key used during registration).
    """
    salt, B, y = record['salt'], record['B'], record['y']

    # Client: OPRF evaluation to derive pw_oprf_out
    pw_oprf_out   = oprf_direct(password, oprf_key, n)
    pw_oprf_bytes = pw_oprf_out.to_bytes(n // 8, 'big')
    zkp_A         = _hpake_derive_zkp_witness(pw_oprf_bytes)

    # Fast local verifier check (aborts before ZKBoo if wrong password)
    mask    = (1 << _HPAKE_ZKP_N) - 1
    y_check = nl_fscx_v1(BitArray(_HPAKE_ZKP_N, zkp_A),
                          BitArray(_HPAKE_ZKP_N, B)).uint
    if y_check != y:
        return None

    # Client: ephemeral HKEX-RNL keypair, with contributory nonces (n_A from
    # client, n_B from server) — TODO #89's RNG-hardening fix, applied here
    # the same way plain kex --algo hkex-rnl applies it.
    m_base  = _rnl_m_poly(KEYBITS)
    a_rand  = _rnl_rand_poly(KEYBITS, RNLQ)
    m_blind = _rnl_poly_add(m_base, a_rand, RNLQ)
    s_c, C_c = _rnl_keygen(m_blind, KEYBITS, RNLQ, RNLP, RNLB)

    # Server: ephemeral HKEX-RNL keypair (uses client's m_blind)
    s_s, C_s = _rnl_keygen(m_blind, KEYBITS, RNLQ, RNLP, RNLB)

    # Client: HKEX-RNL reconciliation (generates hint)
    K_raw_c, hint = _rnl_agree(s_c, C_s, RNLQ, RNLP, RNLPP, KEYBITS, KEYBITS)

    # Server: HKEX-RNL reconciliation (uses hint)
    K_raw_s = _rnl_agree(s_s, C_c, RNLQ, RNLP, RNLPP, KEYBITS, KEYBITS, hint)

    pake_n_a = os.urandom(32)
    pake_n_b = os.urandom(32)
    K_kdf_c = _hpake_contributory_kdf(K_raw_c.bytes, pake_n_a, pake_n_b)
    K_kdf_s = _hpake_contributory_kdf(K_raw_s.bytes, pake_n_a, pake_n_b)

    # Client: ZKBoo proof of knowledge of zkp_A bound to session channel
    auth_msg = K_kdf_c + _HPAKE_AUTH_LABEL
    proof    = zkp_nl_prove(zkp_A, B, y, _HPAKE_ZKP_N, _HPAKE_ROUNDS, auth_msg)

    # Server: ZKBoo verification
    auth_msg_s = K_kdf_s + _HPAKE_AUTH_LABEL
    if not zkp_nl_verify(B, y, _HPAKE_ZKP_N, _HPAKE_ROUNDS, auth_msg_s, proof):
        return None

    # Session key: hfscx_256(KDF(K_kdf_c) ‖ label)
    K_kdf_c_ba = BitArray(KEYBITS, int.from_bytes(K_kdf_c, 'big'))
    return hfscx_256(_hpake_rnl_kdf(K_kdf_c_ba) + _HPAKE_SESSION_LBL)


# ---------------------------------------------------------------------------
# Protocol documentation
# ---------------------------------------------------------------------------
'''
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
CLASSICAL PROTOCOLS (not PQC — broken by Shor's algorithm or linear attacks)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

HKEX-GF (key exchange over GF(2^n)*):
  Alice:  C  = g^a;   sk = C2^a = g^{ab}
  Bob:    C2 = g^b;   sk = C^b  = g^{ab}
  Break:  Shor's algorithm recovers a from C=g^a in O(n^2 log n) quantum time.

HSKE (symmetric key encryption, linear):
  Encrypt: E = fscx_revolve(P,  key, i)
  Decrypt: D = fscx_revolve(E,  key, r)  [i = n/4, r = 3n/4]
  Break:   One known-plaintext pair recovers key via GF(2) linear algebra.

HPKS (Schnorr-like signature, linear challenge):
  Sign:    k random; R=g^k; e=fscx_revolve(R,P,I); s=(k-a*e) mod ord
  Verify:  g^s * C^e == R;  C = g^a
  Break:   DLP recovers a; linear challenge is preimage-vulnerable.

HPKE (El Gamal + fscx_revolve, linear encryption):
  Bob:     r random; R=g^r; enc=C^r; E=fscx_revolve(P,enc,I)
  Alice:   dec=R^a=enc;     D=fscx_revolve(E,dec,R)
  Break:   DLP recovers a; HSKE sub-protocol has linear key recovery.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PQC-HARDENED PROTOCOLS (v1.5.0, C3 hybrid — see SecurityProofs-4.md §11)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

HSKE-NL-A1 (counter-mode HSKE with NL-FSCX v1):
  Nonce:    N = random(n bits)   [per-session; transmitted alongside ciphertext]
  base      = K XOR N            [session key base]
  keystream[i] = nl_fscx_revolve_v1(ROL(base, n/8), base XOR i, 3n/4)
  Encrypt:  C = (N, P XOR keystream[0])
  Decrypt:  base = K XOR N; P = C XOR keystream[0]
  Security: per-session nonce ensures distinct keystreams across sessions;
            NL non-linearity defeats linear key-recovery. Assumes NL-FSCX v1 as PRF.

HSKE-NL-A2 (revolve-mode HSKE with NL-FSCX v2):
  Encrypt:  E = nl_fscx_revolve_v2(P, K, r)
  Decrypt:  D = nl_fscx_revolve_v2_inv(E, K, r)  [closed-form inverse]
  Security: B-channel non-linearity defeats linear key-recovery on K.
            API-compatible with classical HSKE (same encrypt/decrypt shape).
  CAUTION:  Deterministic — same (P, K) always yields the same E. Not IND-CPA
            in the multi-message sense without a nonce in P. Prefer HSKE-NL-A1
            when multiple messages may be encrypted under the same key.

HKEX-RNL (Ring-LWR key exchange — conjectured quantum-resistant):
  Setup:    a_rand random; m_blind = m(x) + a_rand  [m(x)=1+x+x^{n-1}]
  Alice:    s_A small private; C_A = round_p(m_blind * s_A)
  Bob:      s_B small private; C_B = round_p(m_blind * s_B)
  Agree:    K_poly_A = s_A * lift(C_B);  hint_A = rnl_hint(K_poly_A)
            K_raw_A = reconcile(K_poly_A, hint_A)  [Alice: reconciler]
            K_raw_B = reconcile(K_poly_B, hint_A)  [Bob: uses Alice's hint]
  KDF:      seed = ROL(K_raw, n/8); sk = nl_fscx_revolve_v1(seed, K_raw, n/4)
  Security: Reduces to Ring-LWR on R_q = Z_q[x]/(x^n+1); no known quantum
            polynomial-time attack.  a_rand blinding = standard Ring-LWR hardness.
  Parameters: n=RNLN=1024, q=65537, p=4096, pp=4, eta=1 (CBD(1) secret).
            ~206 classical / ~187 quantum Core-SVP bits (TODO #223).  The ring
            dimension is separate from the 256-bit derived session key.
  MIGRATION: keys generated before v2.7.19 used n=256 and are worth only ~32/~29
            bits (TODO #216) — regenerate them; see MIGRATING.md section 4.

HPKS-NL (Schnorr + HFSCX-256-DS challenge):
  Sign:    k random; R=g^k; e=hpks_nl_challenge(R,P); s=(k-a*e) mod ord
  Verify:  g^s * C^e == R;  C = g^a
  Note:    GF(2^n)* DLP still applies (Shor's); NL challenge hardens the
           fscx-specific linear preimage attack on e.

HPKE-NL (El Gamal + NL-FSCX v2):
  Bob:     r random; R=g^r; enc=C^r; E=nl_fscx_revolve_v2(P,enc,I)
  Alice:   dec=R^a=enc;     D=nl_fscx_revolve_v2_inv(E,dec,R)
  Note:    GF(2^n)* DLP still applies; NL encryption hardens the HSKE
           sub-protocol linear key-recovery attack.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
CODE-BASED PQC PROTOCOLS (v1.5.18 — Theorem 17, SecurityProofs-5.md §11.8.4)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

HPKS-Stern-F (Stern syndrome-decoding signature — replaces HPKS-NL):
  KeyGen:  seed random; e ←{wt-t, len-N}; s = H·e^T  (H generated via NL-FSCX v1 PRF)
  Sign:    Stern 3-challenge ZKP of (e: H·e^T=s, wt(e)=t) + Fiat-Shamir in QROM
  Verify:  Re-derive Fiat-Shamir challenges; check one Stern response per round
  Security: EUF-CMA ≤ q_H/T_SD + ε_PRF (Theorem 17); SD(N,t) is NP-complete [BMvT 1978].
  Parameters: N=n=256, n_rows=128, t=16, rounds=32 (demo; production: ≥ 219 rounds).

HPKE-Stern-F (Niederreiter KEM — replaces HPKE-NL):
  KeyGen:  same as HPKS-Stern-F (seed, e, s=H·e^T)
  Encap:   e' ←{wt-t}; K = Hash(seed, e'); ciphertext c = H·e'^T
  Decap:   decode c to find e' (brute-force for demo; QC-MDPC for production); K = Hash(seed, e')
  Security: K indistinguishable from random given c, since finding e' from H·e'^T = c
            is SD(N,t) hardness.  Requires QC-MDPC decoder for production (N=256, t=16).
'''


def main():
    poly = GF_POLY.get(KEYBITS, 0x00000425)

    a         = BitArray.random(KEYBITS)   # Alice's private scalar (GF DH)
    b         = BitArray.random(KEYBITS)   # Bob's private scalar
    preshared = BitArray.random(KEYBITS)
    plaintext = BitArray.random(KEYBITS)
    decoy     = BitArray.random(KEYBITS)   # Eve's random value

    # HKEX-GF key exchange (classical)
    C  = BitArray(KEYBITS, gf_pow(GF_GEN, a.uint, poly, KEYBITS))
    C2 = BitArray(KEYBITS, gf_pow(GF_GEN, b.uint, poly, KEYBITS))
    sk_val = hkex_gf_agree(a.uint, C2.uint, poly, KEYBITS)
    sk_bob_val = hkex_gf_agree(b.uint, C.uint, poly, KEYBITS)
    if sk_val is None or sk_bob_val is None:
        print("[FAIL] HKEX-GF agreement refused a degenerate peer public key!")
    sk = BitArray(KEYBITS, sk_val)

    print(f"a         : {a.hex}")
    print(f"b         : {b.hex}")
    print(f"preshared : {preshared.hex}")
    print(f"plaintext : {plaintext.hex}")
    print(f"decoy     : {decoy.hex}")
    print(f"C         : {C.hex}")
    print(f"C2        : {C2.hex}")

    # ── CLASSICAL protocols ──────────────────────────────────────────────────
    print(f"\n--- HKEX-GF [CLASSICAL — not PQC; Shor's algorithm breaks DLP]")
    print(f"    (DH over GF(2^{KEYBITS})*)")
    print(f"sk (Alice): {sk.hex}")
    sk_bob = BitArray(KEYBITS, sk_bob_val)
    print(f"sk (Bob)  : {sk_bob.hex}")
    if sk == sk_bob:
        print("+ session keys agree!")
    else:
        print("[FAIL] session keys differ!")

    print("\n--- HSKE [CLASSICAL — not PQC; linear key recovery from 1 KPT pair]")
    print("    (fscx_revolve symmetric encryption)")
    E_hske = fscx_revolve(plaintext, preshared, I_VALUE)
    print(f"P (plain) : {plaintext.hex}")
    print(f"E (Alice) : {E_hske.hex}")
    D_hske = fscx_revolve(E_hske, preshared, R_VALUE)
    print(f"D (Bob)   : {D_hske.hex}")
    if D_hske == plaintext:
        print("+ plaintext correctly decrypted")
    else:
        print("[FAIL] decryption failed!")

    print("\n--- HPKS [CLASSICAL — not PQC; DLP + linear challenge]")
    print("    (Schnorr-like with fscx_revolve challenge)")
    k_s   = BitArray.random(KEYBITS)
    R_s   = BitArray(KEYBITS, gf_pow(GF_GEN, k_s.uint, poly, KEYBITS))
    e_s   = fscx_revolve(R_s, plaintext, I_VALUE)
    s_s   = (k_s.uint - a.uint * e_s.uint) % ORD
    verified = hpks_verify(plaintext, C.uint, R_s, s_s, poly, KEYBITS)
    print(f"P (msg)        : {plaintext.hex}")
    print(f"R [Alice,sign] : {R_s.hex}")
    print(f"e [Alice,sign] : {e_s.hex}")
    print(f"s [Alice,sign] : {s_s:0{KEYBITS//4}x}")
    if verified:
        print(f"  [Bob,verify] : + Schnorr verified: g^s · C^e == R")
    else:
        print(f"  [Bob,verify] : [FAIL] Schnorr verification failed!")

    print("\n--- HPKE [CLASSICAL — not PQC; DLP + linear HSKE sub-protocol]")
    print("    (El Gamal + fscx_revolve)")
    enc_result = hpke_encrypt(plaintext, C.uint, poly, KEYBITS)
    R_hpke, E_hpke = enc_result
    D_hpke = hpke_decrypt(E_hpke, R_hpke, a.uint, poly, KEYBITS)
    print(f"P (plain) : {plaintext.hex}")
    print(f"E (Bob)   : {E_hpke.hex}")
    print(f"D (Alice) : {D_hpke.hex}")
    if D_hpke is not None and D_hpke == plaintext:
        print("+ plaintext correctly decrypted")
    else:
        print("[FAIL] decryption failed!")

    # ── PQC-HARDENED protocols ───────────────────────────────────────────────
    print("\n--- HSKE-NL-A1 [PQC-HARDENED — counter-mode with NL-FSCX v1]")
    counter    = 0
    N_a1       = BitArray.random(KEYBITS)                         # per-session nonce
    base_a1    = BitArray(KEYBITS, preshared.uint ^ N_a1.uint)   # K XOR N
    ks_a1      = nl_fscx_revolve_v1(
                    rnl_kdf_seed(base_a1),
                    BitArray(KEYBITS, base_a1.uint ^ counter),
                    V1_MODE_STEPS)
    E_a1 = BitArray(KEYBITS, plaintext.uint ^ ks_a1.uint)
    D_a1 = BitArray(KEYBITS, E_a1.uint ^ ks_a1.uint)
    print(f"N (nonce) : {N_a1.hex}")
    print(f"P (plain) : {plaintext.hex}")
    print(f"E (Alice) : {E_a1.hex}")
    print(f"D (Bob)   : {D_a1.hex}")
    if D_a1 == plaintext:
        print("+ plaintext correctly decrypted")
    else:
        print("[FAIL] decryption failed!")

    print("\n--- HSKE-NL-A2 [PQC-HARDENED — revolve-mode with NL-FSCX v2]")
    E_a2 = nl_fscx_revolve_v2(plaintext, preshared, R_VALUE)
    D_a2 = nl_fscx_revolve_v2_inv(E_a2, preshared, R_VALUE)
    print(f"P (plain) : {plaintext.hex}")
    print(f"E (Alice) : {E_a2.hex}")
    print(f"D (Bob)   : {D_a2.hex}")
    if D_a2 == plaintext:
        print("+ plaintext correctly decrypted")
    else:
        print("[FAIL] decryption failed!")

    print("\n--- HKEX-RNL [PQC — Ring-LWR key exchange; conjectured quantum-resistant]")
    print("    (Ring-LWR, m(x)=1+x+x^{n-1}, n=256, q=65537 — may be slow)")
    n_rnl    = KEYBITS
    m_base   = _rnl_m_poly(n_rnl)
    a_rand   = _rnl_rand_poly(n_rnl, RNLQ)         # session random, public
    m_blind  = _rnl_poly_add(m_base, a_rand, RNLQ) # blinded polynomial
    s_A, C_A = _rnl_keygen(m_blind, n_rnl, RNLQ, RNLP, RNLB)
    s_B, C_B = _rnl_keygen(m_blind, n_rnl, RNLQ, RNLP, RNLB)
    n_A              = os.urandom(KEYBITS // 8)   # Alice's contributory nonce
    n_B              = os.urandom(KEYBITS // 8)   # Bob's contributory nonce
    K_raw_A, hint_A = _rnl_agree(s_A, C_B, RNLQ, RNLP, RNLPP, n_rnl, KEYBITS)
    K_raw_B          = _rnl_agree(s_B, C_A, RNLQ, RNLP, RNLPP, n_rnl, KEYBITS, hint_A)
    sk_rnl_A = BitArray(KEYBITS, int.from_bytes(
        hfscx_256(K_raw_A.uint.to_bytes(KEYBITS // 8, 'big') + n_A + n_B), 'big'))
    sk_rnl_B = BitArray(KEYBITS, int.from_bytes(
        hfscx_256(K_raw_B.uint.to_bytes(KEYBITS // 8, 'big') + n_A + n_B), 'big'))
    print(f"n_A       : {n_A.hex()}")
    print(f"n_B       : {n_B.hex()}")
    print(f"sk (Alice): {sk_rnl_A.hex}")
    print(f"sk (Bob)  : {sk_rnl_B.hex}")
    if sk_rnl_A == sk_rnl_B:
        print("+ contributory KDF session keys agree!")
    else:
        bits_diff = bin(sk_rnl_A.uint ^ sk_rnl_B.uint).count('1')
        print(f"- session key disagrees ({bits_diff} bit(s)) — reconciliation failed!")

    print("\n--- HPKS-NL [NL-hardened Schnorr — HFSCX-256-DS challenge]")
    print("    (GF DLP still present; NL hardens linear challenge preimage)")
    k_nl   = BitArray.random(KEYBITS)
    R_nl   = BitArray(KEYBITS, gf_pow(GF_GEN, k_nl.uint, poly, KEYBITS))
    e_nl   = hpks_nl_challenge(R_nl, plaintext)
    s_nl   = (k_nl.uint - a.uint * e_nl.uint) % ORD
    e_nl_v = hpks_nl_challenge(R_nl, plaintext)
    lhs_nl = gf_mul(gf_pow(GF_GEN, s_nl, poly, KEYBITS),
                    gf_pow(C.uint, e_nl_v.uint, poly, KEYBITS), poly, KEYBITS)
    print(f"P (msg)        : {plaintext.hex}")
    print(f"R [Alice,sign] : {R_nl.hex}")
    print(f"e [Alice,sign] : {e_nl.hex}")
    print(f"s [Alice,sign] : {s_nl:0{KEYBITS//4}x}")
    print(f"  [Bob,verify] : g^s·C^e = {lhs_nl:0{KEYBITS//4}x}")
    if lhs_nl == R_nl.uint:
        print(f"  [Bob,verify] : + HPKS-NL verified: g^s · C^e == R")
    else:
        print(f"  [Bob,verify] : [FAIL] HPKS-NL verification failed!")

    print("\n--- HPKS-T [THRESHOLD — n-of-n MuSig2-style aggregate Schnorr over GF(2^n)*]")
    _t_n = 3  # 3-of-3 demo
    _t_secrets = [BitArray.random(KEYBITS).uint for _ in range(_t_n)]
    _t_pubkeys  = [BitArray(KEYBITS, gf_pow(GF_GEN, a_j, poly, KEYBITS)) for a_j in _t_secrets]
    _t_cagg, _t_R, _t_s = hpkst_sign(_t_secrets, _t_pubkeys, plaintext)
    _t_ok   = hpkst_verify(_t_cagg, _t_R, _t_s, plaintext)
    _t_bad  = hpkst_verify(_t_cagg, _t_R, BitArray(KEYBITS, (_t_s.uint ^ 1)), plaintext)
    if _t_ok and not _t_bad:
        print(f"+ HPKS-T {_t_n}-of-{_t_n} sign/verify correct, tamper rejected")
    else:
        print(f"[FAIL] HPKS-T: ok={_t_ok} bad={_t_bad}")

    print("\n--- HPKE-NL [NL-hardened El Gamal — NL-FSCX v2 encryption]")
    print("    (GF DLP still present; NL hardens linear HSKE sub-protocol)")
    r_nl     = BitArray.random(KEYBITS)
    R_nl2    = BitArray(KEYBITS, gf_pow(GF_GEN, r_nl.uint, poly, KEYBITS))
    enc_nl   = BitArray(KEYBITS, gf_pow(C.uint, r_nl.uint, poly, KEYBITS))
    E_nl     = nl_fscx_revolve_v2(plaintext, enc_nl, I_VALUE)
    dec_nl   = BitArray(KEYBITS, gf_pow(R_nl2.uint, a.uint, poly, KEYBITS))
    D_nl     = nl_fscx_revolve_v2_inv(E_nl, dec_nl, I_VALUE)
    print(f"P (plain) : {plaintext.hex}")
    print(f"E (Bob)   : {E_nl.hex}")
    print(f"D (Alice) : {D_nl.hex}")
    if D_nl == plaintext:
        print("+ plaintext correctly decrypted")
    else:
        print("[FAIL] decryption failed!")

    print("\n--- HPKS-Stern-F [PQC — Stern SD signature; EUF-CMA ≤ SD(N,t) + NL-FSCX PRF]")
    print(f"    (n={KEYBITS}, N={KEYBITS}, t={SDFT}, rounds={SDFR}; soundness=(2/3)^{SDFR})")
    sf_seed, sf_e, sf_syn = stern_f_keygen(KEYBITS)
    sf_sig  = hpks_stern_f_sign(plaintext, sf_e, sf_seed, sf_syn)
    sf_ok   = hpks_stern_f_verify(plaintext, sf_sig, sf_seed, sf_syn)
    print(f"seed     : {sf_seed.hex[:32]}…")
    print(f"syndrome : {sf_syn:0{KEYBITS//4}x}"[:50] + "…")
    print(f"msg      : {plaintext.hex[:32]}…")
    print(f"sig      : {len(sf_sig[0])} rounds, challenge bits {sf_sig[1][:8]}…")
    if sf_ok:
        print("+ HPKS-Stern-F signature verified")
    else:
        print("[FAIL] HPKS-Stern-F verification failed")

    print("\n--- HPKE-Stern-F [PQC — Niederreiter KEM; brute-force demo at n=32]")
    print("    (N=32, t=2; C(32,2)=496 candidates; production requires QC-MDPC decoder)")
    sf32_seed, _sf32_e, _sf32_syn = stern_f_keygen(32)
    sf32_K_enc, sf32_ct, sf32_e_p = hpke_stern_f_encap_with_e(sf32_seed, 32)
    sf32_K_dec = hpke_stern_f_decap(sf32_ct, 0, sf32_seed, 32)  # e_int=0 → brute-force
    print(f"K (encap): {sf32_K_enc.hex}")
    print(f"K (decap): {sf32_K_dec.hex if sf32_K_dec else 'decode failed'}")
    if sf32_K_dec is not None and sf32_K_dec == sf32_K_enc:
        print("+ HPKE-Stern-F session keys agree (n=32, brute-force)")
    else:
        # A weight-2 code of length 32 with a 16-bit syndrome is not uniquely
        # decodable (see test [18]'s docstring): brute force can legitimately
        # land on a different weight-t preimage of the same syndrome. That is
        # the parameters being ambiguous, not the decoder being wrong.
        sf32_first = stern_f_first_preimage(sf32_ct, sf32_seed, 32)
        if sf32_first is not None and sf32_first != sf32_e_p:
            print("+ HPKE-Stern-F syndrome ambiguous at n=32 (not a failure — "
                  "brute force found a different weight-2 preimage)")
        else:
            print("[FAIL] HPKE-Stern-F key agreement failed (n=32)")

    print("\n--- HPKE-Stern-F [PQC — Niederreiter KEM; known-e' demo at n=256]")
    print(f"    (N={KEYBITS}, t={KEYBITS//16}; known e' passed to decap — production decoder not included)")
    sf256_seed, _sf256_e, _sf256_syn = stern_f_keygen(KEYBITS)
    sf256_K_enc, sf256_ct, sf256_ep = hpke_stern_f_encap_with_e(sf256_seed, KEYBITS)
    sf256_K_dec = hpke_stern_f_decap(sf256_ct, sf256_ep, sf256_seed, KEYBITS)
    print(f"K (encap): {sf256_K_enc.hex[:32]}…")
    print(f"K (decap): {sf256_K_dec.hex[:32] + '…' if sf256_K_dec else 'decode failed'}")
    if sf256_K_dec is not None and sf256_K_dec == sf256_K_enc:
        print("+ HPKE-Stern-F session keys agree (n=256, known-e')")
    else:
        print("[FAIL] HPKE-Stern-F key agreement failed (n=256)")

    print("\n--- HPKS-Stern-Ring [PQC — one Stern proof over the ring's block-diagonal statement; ring-anonymous]")
    _ring_k = 3
    _ring_rounds = SDFR
    print(f"    (n={KEYBITS}, N={KEYBITS}, t={SDFT}, rounds={_ring_rounds}, ring_size={_ring_k})")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        _ring_keys = [stern_f_keygen(KEYBITS) for _ in range(_ring_k)]
    _ring_pub = [(s, syn) for s, _, syn in _ring_keys]
    _ring_j   = 1                      # signer is ring member 1
    _ring_e   = _ring_keys[_ring_j][1]  # secret key of member 1
    _ring_sig = hpks_stern_ring_sign(plaintext, _ring_e, _ring_j, _ring_pub, KEYBITS, _ring_rounds)
    _ring_ok  = hpks_stern_ring_verify(plaintext, _ring_sig, _ring_pub, KEYBITS, _ring_rounds)
    print(f"signed as: member {_ring_j} (identity concealed from verifier)")
    print(f"sig: {len(_ring_sig)} bytes for {_ring_k} members × {_ring_rounds} rounds")
    if _ring_ok:
        print("+ HPKS-Stern-Ring signature verified")
    else:
        print("[FAIL] HPKS-Stern-Ring verification failed")

    # ── HPKS-XMSS-F (TODO #97, h=3 demo: 8 leaves) ──────────────────────────
    print("\n--- HPKS-XMSS-F [PQC — hash-based many-time sig; WOTS-F chains + Merkle tree]")
    _xmss_seed = secrets.token_bytes(32)
    _xmss_h    = 3   # 8 leaves — fast demo; production uses h=10
    _xmss_sk, _xmss_root, _xmss_leaves = hpks_xmss_keygen(_xmss_seed, _xmss_h)
    _xmss_msg  = b"HPKS-XMSS-F test message"
    _xmss_sig  = hpks_xmss_sign(_xmss_msg, _xmss_sk, _xmss_leaves, leaf_idx=0)
    _xmss_ok   = hpks_xmss_verify(_xmss_msg, _xmss_sig, _xmss_root)
    # tamper rejection: wrong message
    _xmss_bad  = hpks_xmss_verify(b"tampered", _xmss_sig, _xmss_root)
    # second leaf with same tree
    _xmss_sig2 = hpks_xmss_sign(_xmss_msg, _xmss_sk, _xmss_leaves, leaf_idx=1)
    _xmss_ok2  = hpks_xmss_verify(_xmss_msg, _xmss_sig2, _xmss_root)
    # one-time reuse: reusing leaf 0 signature on a different message should fail
    _xmss_reuse = hpks_xmss_verify(b"different message", _xmss_sig, _xmss_root)
    if _xmss_ok and not _xmss_bad and _xmss_ok2 and not _xmss_reuse:
        print(f"+ HPKS-XMSS-F sign/verify correct (h={_xmss_h}, 2 distinct leaves, "
              f"tamper rejected, OTS reuse rejected)")
    else:
        print(f"[FAIL] HPKS-XMSS-F: ok={_xmss_ok} bad={_xmss_bad} "
              f"ok2={_xmss_ok2} reuse={_xmss_reuse}")

    # ── HFSCX-256-DM ─────────────────────────────────────────────────────────
    print("\n--- HFSCX-256 [HASH — Merkle-Damgård over NL-FSCX v1, Matyas-Meyer-Oseas; 256-bit output]")
    _tv = b"HFSCX-256 test vector"
    _bare = hfscx_256(_tv)
    _mac_iv = BitArray(KEYBITS, preshared.uint ^ int.from_bytes(_HFSCX256_IV_BYTES, 'big'))
    _keyed  = hfscx_256(_tv, iv=_mac_iv)
    print(f"digest (bare)  : {_bare.hex()}")
    print(f"digest (keyed) : {_keyed.hex()}")
    print(f"+ hash length correct ({len(_bare)} bytes)")
    print("+ keyed ≠ bare (key influences output)" if _bare != _keyed
          else "[FAIL] keyed == bare (unexpected!)")

    # ── ZKP-RNL: Ring-LWR Σ-protocol ────────────────────────────────────────
    print(f"\n--- ZKP-RNL [PROOF — Ring-LWR Σ-protocol, Fiat-Shamir; n={KEYBITS}]")
    _zkprnl_n = KEYBITS
    _zkprnl_q = RNLQ
    _zkprnl_p = RNLP
    _zkprnl_m_base = _rnl_m_poly(_zkprnl_n)
    _zkprnl_a_rand = _rnl_rand_poly(_zkprnl_n, _zkprnl_q)
    _zkprnl_m      = _rnl_poly_add(_zkprnl_m_base, _zkprnl_a_rand, _zkprnl_q)
    _zkprnl_s, _zkprnl_C = _rnl_keygen(_zkprnl_m, _zkprnl_n, _zkprnl_q, _zkprnl_p, RNLB)
    _zkprnl_msg = b"ZKP-RNL test message"
    _zkprnl_w, _zkprnl_c, _zkprnl_z = rnl_sigma_sign(
        _zkprnl_s, _zkprnl_m, _zkprnl_C, _zkprnl_n, _zkprnl_msg)
    _zkprnl_ok = rnl_sigma_verify(
        _zkprnl_m, _zkprnl_C, _zkprnl_n, _zkprnl_msg,
        _zkprnl_w, _zkprnl_c, _zkprnl_z)
    print(f"proof (w[0]={_zkprnl_w[0]}, c-nonzero={sum(1 for x in _zkprnl_c if x)}, "
          f"z[0]={_zkprnl_z[0]})")
    print(f"+ ZKP-RNL proof verified" if _zkprnl_ok else "[FAIL] ZKP-RNL verify failed")

    # ── ZKP-NL: NL-FSCX ZKBoo ───────────────────────────────────────────────
    print(f"\n--- ZKP-NL [PROOF — NL-FSCX ZKBoo, MPC-in-the-head; n={_ZKP_NL_DEFAULT_N}, R={_ZKP_NL_DEMO_ROUNDS}]")
    _zkpnl_A, _zkpnl_B, _zkpnl_y = zkp_nl_keygen(_ZKP_NL_DEFAULT_N)
    _zkpnl_msg = b"ZKP-NL test message"
    _zkpnl_proof = zkp_nl_prove(
        _zkpnl_A, _zkpnl_B, _zkpnl_y,
        _ZKP_NL_DEFAULT_N, _ZKP_NL_DEMO_ROUNDS, _zkpnl_msg)
    _zkpnl_ok = zkp_nl_verify(
        _zkpnl_B, _zkpnl_y, _ZKP_NL_DEFAULT_N,
        _ZKP_NL_DEMO_ROUNDS, _zkpnl_msg, _zkpnl_proof)
    print(f"keypair: A=0x{_zkpnl_A:0{_ZKP_NL_DEFAULT_N//4}x}, "
          f"B=0x{_zkpnl_B:0{_ZKP_NL_DEFAULT_N//4}x}, "
          f"y=0x{_zkpnl_y:0{_ZKP_NL_DEFAULT_N//4}x}")
    print(f"proof rounds: {len(_zkpnl_proof)}, "
          f"view size: {len(_zkpnl_proof[0]['view_p1'])} bytes each")
    print(f"+ ZKP-NL proof verified" if _zkpnl_ok else "[FAIL] ZKP-NL verify failed")
    print(f"  (demo uses R={_ZKP_NL_DEMO_ROUNDS}; production requires R={_ZKP_NL_PROD_ROUNDS} for 128-bit soundness)")

    # ── HCRED: Hybrid Ring-LWR + Stern-F credential ─────────────────────────
    _hc_n = _HCRED_DEFAULT_N
    print(f"\n--- HCRED [CREDENTIAL — Ring-LWR + code syndrome via φ, MPCitH; "
          f"n={_hc_n}, R={_HCRED_DEMO_ROUNDS}]")
    _hc_m = _rnl_poly_add(_rnl_m_poly(_hc_n),
                          _rnl_rand_poly(_hc_n, RNLQ), RNLQ)
    _hc_seedH = BitArray.random(_hc_n)
    _hc_s, _hc_C, _hc_e = hcred_user_keygen(_hc_m, _hc_n)
    _hc_y = hcred_syndrome(_hc_seedH, _hc_e, _hc_n)
    _hc_iseed, _hc_ie, _hc_isyn = stern_f_keygen(_hc_n)
    _hc_cred = hcred_issue(_hc_m, _hc_C, _hc_seedH, _hc_y, _hc_n,
                           _hc_ie, _hc_iseed, _hc_isyn,
                           issuer_n=_hc_n, rounds=SDFR)
    _hc_cok = hcred_cred_verify(_hc_m, _hc_C, _hc_seedH, _hc_y, _hc_n,
                                _hc_cred, _hc_iseed, _hc_isyn,
                                issuer_n=_hc_n)
    _hc_proof = hcred_prove(_hc_s, _hc_m, _hc_C, _hc_seedH, _hc_y,
                            _hc_n, _HCRED_DEMO_ROUNDS, b"HCRED demo nonce")
    _hc_ok = hcred_verify(_hc_m, _hc_C, _hc_seedH, _hc_y, _hc_proof,
                          _hc_n, _HCRED_DEMO_ROUNDS, b"HCRED demo nonce")
    _hc_replay = hcred_verify(_hc_m, _hc_C, _hc_seedH, _hc_y, _hc_proof,
                              _hc_n, _HCRED_DEMO_ROUNDS, b"other nonce")
    print(f"enrolment: W={_hc_proof['W']} (weight of hidden e=φ(s)), "
          f"y=0x{_hc_y:0{_hc_n // 8}x}")
    print(f"+ issuer credential (Stern-F over (m,C,seed_H,y)) verified"
          if _hc_cok else "[FAIL] issuer credential verify failed")
    print(f"+ HCRED presentation proof verified (unified circuit: Ring-LWR "
          f"rounding + syndrome for the SAME s; e never revealed)"
          if _hc_ok else "[FAIL] HCRED presentation verify failed")
    print(f"+ HCRED replay under different nonce rejected"
          if not _hc_replay else "[FAIL] HCRED replay NOT rejected")
    print(f"  (demo uses R={_HCRED_DEMO_ROUNDS}; production requires "
          f"R={_ZKP_NL_PROD_ROUNDS}; rounding check is relaxed to "
          f"||m*s - lift(C)||inf <= 15 — see §11.10.10)")
    _hc_kkw = hcred_prove_kkw(_hc_s, _hc_m, _hc_C, _hc_seedH, _hc_y, _hc_n,
                              N_par=4, M=4, tau=2,
                              msg_bytes=b"HCRED demo nonce")
    _hc_kok = hcred_verify_kkw(_hc_m, _hc_C, _hc_seedH, _hc_y, _hc_kkw,
                               _hc_n, b"HCRED demo nonce")
    print(f"+ HCRED-KKW presentation proof verified (preprocessing MPCitH; "
          f"demo N=4, M=4, tau=2)"
          if _hc_kok else "[FAIL] HCRED-KKW verify failed")
    print(f"  (production KKW: N=64, M=343, tau=27 for 2^-128 — "
          f"~11x smaller than the ZKBoo transcript at R=219)")

    # ── Eve bypass tests ─────────────────────────────────────────────────────
    print(f"\n\n*** EVE bypass TESTS")

    print(f"*** HPKS-NL — Eve cannot forge Schnorr without knowing private key a")
    R_eve   = BitArray(KEYBITS, gf_pow(GF_GEN,
                                       BitArray.random(KEYBITS).uint, poly, KEYBITS))
    e_eve   = hpks_nl_challenge(R_eve, decoy)
    s_eve   = BitArray.random(KEYBITS).uint
    lhs_eve = gf_mul(gf_pow(GF_GEN, s_eve,     poly, KEYBITS),
                     gf_pow(C.uint,  e_eve.uint, poly, KEYBITS), poly, KEYBITS)
    if lhs_eve == R_eve.uint:
        print("[FAIL] Eve forged HPKS-NL signature (Eve wins)!")
    else:
        print("- Eve could not forge: g^s_eve · C^e_eve ≠ R_eve  (DLP protection)")

    print(f"*** HPKE-NL — Eve cannot decrypt without Alice's private key")
    eve_key = C ^ R_nl2
    D_eve   = nl_fscx_revolve_v2_inv(E_nl, eve_key, I_VALUE)
    if D_eve == plaintext:
        print("[FAIL] Eve decrypted plaintext (Eve wins)!")
    else:
        print("- Eve could not decrypt without Alice's private key (CDH + NL protection)")

    print(f"*** HKEX-RNL — Eve cannot derive shared key from public ring polynomials")
    # Eve knows (C_A, C_B, a_rand, m_blind) but not s_A or s_B.
    # Naive attack: lift C_A and try to invert m_blind to recover s_A.
    # The rounding noise amplification (||m_blind^{-1}||_1 >> q) defeats this.
    # For the bypass test we just show that a random BitArray guess does not match.
    eve_rnl_guess = BitArray.random(KEYBITS)
    if eve_rnl_guess == sk_rnl_A:
        print("[FAIL] Eve guessed HKEX-RNL shared key (astronomically unlikely)!")
    else:
        print("- Eve random guess does not match shared key (Ring-LWR protection)")

    print(f"*** HPKS-Stern-F — Eve cannot forge without solving SD(N,t)")
    # Eve constructs a fake signature with random responses; must fail verification.
    # (She cannot generate consistent Stern commitments without knowing e.)
    fake_rounds = SDFR
    fake_pi_seed = BitArray.random(KEYBITS)
    fake_y  = int.from_bytes(os.urandom(KEYBITS // 8), 'big') & ((1 << KEYBITS) - 1)
    fake_c1 = _stern_hash(KEYBITS, fake_pi_seed, BitArray(KEYBITS, 0))
    fake_c2 = _stern_hash(KEYBITS, BitArray(KEYBITS, fake_y))
    fake_c3 = _stern_hash(KEYBITS, BitArray(KEYBITS, fake_y ^ 1))
    fake_commits = [(fake_c1, fake_c2, fake_c3)] * fake_rounds
    fake_challenges = [0] * fake_rounds
    fake_responses  = [(fake_pi_seed, fake_y)] * fake_rounds
    # She can do the grinding work (TODO #500) -- it costs 2^8 hashes -- so the
    # refusal below comes from the challenges, not from the counter.
    _eve_st = _stern_hash(KEYBITS, decoy, *[c for tr in fake_commits for c in tr])
    eve_sf_sig = (fake_commits, fake_challenges, fake_responses, _stern_grind(_eve_st.bytes))
    if hpks_stern_f_verify(decoy, eve_sf_sig, sf_seed, sf_syn):
        print("[FAIL] Eve forged HPKS-Stern-F (Eve wins)!")
    else:
        print("- Eve could not forge: Fiat-Shamir challenges mismatch  (SD + PRF protection)")

    print(f"*** HPKE-Stern-F — Eve cannot derive session key from syndrome ciphertext")
    # Eve sees (sf32_seed, sf32_ct) but not sf32_e. She guesses K randomly.
    eve_K_guess = BitArray.random(32)
    if sf32_K_dec is not None and eve_K_guess == sf32_K_dec:
        print("[FAIL] Eve guessed HPKE-Stern-F session key (astronomically unlikely)!")
    else:
        print("- Eve random guess does not match session key (SD protection)")

    print("*** FPE (78.A) — format-preserving encrypt/decrypt round-trip")
    fpe_key = b"herradura-fpe-key-256bit-example"
    fpe_ctx = b"record:42"
    fpe_plain = BitArray.random(KEYBITS)
    fpe_ct  = fpe_encrypt(fpe_plain, fpe_key, fpe_ctx)
    fpe_rec = fpe_decrypt(fpe_ct,   fpe_key, fpe_ctx)
    if fpe_rec == fpe_plain:
        print("+ FPE round-trip correct")
    else:
        print("[FAIL] FPE round-trip failed!")

    print("*** Tweakable cipher (78.B) — sector-block encrypt/decrypt")
    twk_key   = b"herradura-twk-key-256bit-example"
    twk_plain = BitArray.random(KEYBITS)
    twk_ct  = twk_encrypt(twk_plain, twk_key, sector=7, bidx=3)
    twk_rec = twk_decrypt(twk_ct,   twk_key, sector=7, bidx=3)
    if twk_rec == twk_plain:
        print("+ Tweakable cipher round-trip correct")
    else:
        print("[FAIL] Tweakable cipher round-trip failed!")

    print("*** Accumulator (78.J) — Merkle root + proof/verify for 4 leaves")
    leaf_hashes = [haccum_leaf(f"leaf{i}".encode()) for i in range(4)]
    acc_root   = haccum_root(leaf_hashes)
    acc_proof  = haccum_prove(leaf_hashes, 2)
    ok         = haccum_verify(acc_root, leaf_hashes[2], acc_proof, 2)
    ok_wrong   = haccum_verify(acc_root, leaf_hashes[0], acc_proof, 2)
    if ok and not ok_wrong:
        print("+ Accumulator proof/verify correct")
    else:
        print("[FAIL] Accumulator proof/verify failed!")

    # 78.H — Masked HSKE demo
    hske_plain = BitArray.random(KEYBITS)
    hske_key   = BitArray.random(KEYBITS)
    hske_ct, _  = hske_encrypt_masked(hske_plain, hske_key)
    hske_rec, _ = hske_decrypt_masked(hske_ct,   hske_key)
    if hske_rec.uint == hske_plain.uint:
        print("+ Masked HSKE encrypt/decrypt correct")
    else:
        print("[FAIL] Masked HSKE encrypt/decrypt failed!")

    # 96 — HDRBG demo: determinism + reseed separation + forward ratchet
    d1 = drbg_seed(b'demo-entropy-96', b'pers')
    d2 = drbg_seed(b'demo-entropy-96', b'pers')
    out1 = drbg_generate(d1, 64)
    out2 = drbg_generate(d2, 64)
    drbg_reseed(d2, b'fresh-entropy')
    out3 = drbg_generate(d2, 64)
    if out1 == out2 and out3 != drbg_generate(d1, 64) and len(out1) == 64:
        print("+ HDRBG determinism + reseed separation correct")
    else:
        print("[FAIL] HDRBG failed!")

    # 95 — HSKE-NL-AEAD demo: round-trip + tamper rejection
    aead_key = BitArray.random(KEYBITS)
    aead_pt  = b"HSKE-NL-AEAD demo plaintext (arbitrary length, 47 B)"
    aead_ad  = b"header-v1"
    aead_nonce, aead_ct, aead_tag = hske_nl_aead_encrypt(aead_key, aead_pt, aead_ad)
    aead_dec = hske_nl_aead_decrypt(aead_key, aead_nonce, aead_ct, aead_tag, aead_ad)
    aead_bad = hske_nl_aead_decrypt(aead_key, aead_nonce,
                                    bytes([aead_ct[0] ^ 1]) + aead_ct[1:],
                                    aead_tag, aead_ad)
    aead_bad_ad = hske_nl_aead_decrypt(aead_key, aead_nonce, aead_ct, aead_tag, b"header-v2")
    if aead_dec == aead_pt and aead_bad is None and aead_bad_ad is None:
        print("+ HSKE-NL-AEAD round-trip + tamper/AD rejection correct")
    else:
        print("[FAIL] HSKE-NL-AEAD failed!")

    # 95 Option 2 — HSKE-NL-V2-Duplex demo (RESEARCH CONSTRUCTION)
    dplex_key   = BitArray.random(KEYBITS)
    dplex_pt    = b"HSKE-NL-V2-Duplex demo plaintext (47 B)"
    dplex_ad    = b"duplex-header-v1"
    dplex_nonce, dplex_ct, dplex_tag = hske_nl_v2_duplex_encrypt(
        dplex_key, dplex_pt, dplex_ad)
    dplex_dec = hske_nl_v2_duplex_decrypt(
        dplex_key, dplex_nonce, dplex_ct, dplex_tag, dplex_ad)
    dplex_bad = hske_nl_v2_duplex_decrypt(
        dplex_key, dplex_nonce,
        bytes([dplex_ct[0] ^ 1]) + dplex_ct[1:], dplex_tag, dplex_ad)
    dplex_bad_ad = hske_nl_v2_duplex_decrypt(
        dplex_key, dplex_nonce, dplex_ct, dplex_tag, b"duplex-header-v2")
    if dplex_dec == dplex_pt and dplex_bad is None and dplex_bad_ad is None:
        print("+ HSKE-NL-V2-Duplex round-trip + tamper/AD rejection correct [RESEARCH]")
    else:
        print("[FAIL] HSKE-NL-V2-Duplex round-trip / tamper / AD rejection")

    # 78.C — Ratchet demo (5 steps)
    ratchet_seed = b"demo-seed-78c"
    state = ratchet_init(ratchet_seed)
    keys  = []
    for _ in range(5):
        state, mk = ratchet_advance(state)
        keys.append(mk)
    if len(set(keys)) == 5:
        print("+ Ratchet: 5 distinct message keys")
    else:
        print("[FAIL] Ratchet: duplicate message keys!")

    print("*** Ring signature — Eve cannot forge without solving SD for any ring member")
    # Eve re-presents the member's signature on another message, and random bytes
    # of the right length; both must fail the transcript check.
    _eve_rand = os.urandom(len(_ring_sig))
    if (hpks_stern_ring_verify(decoy, _ring_sig, _ring_pub, KEYBITS, _ring_rounds)
            or hpks_stern_ring_verify(plaintext, _eve_rand, _ring_pub, KEYBITS, _ring_rounds)):
        print("[FAIL] Eve forged ring signature (Eve wins!)")
    else:
        print("- Eve cannot forge: the transcript digest does not match  (SD + hash protection)")

    print("*** HPKS-XMSS-F — Eve cannot forge without inverting NL-FSCX v1 OWF")
    # Eve tries to forge a WOTS signature on a different message by randomising sig
    _xmss_eve_sig = {
        'leaf_idx':  _xmss_sig['leaf_idx'],
        'wots_sig':  [BitArray.random(KEYBITS) for _ in range(_WOTS_L)],
        'auth_path': _xmss_sig['auth_path'],
    }
    _xmss_eve_ok = hpks_xmss_verify(b"HPKS-XMSS-F test message", _xmss_eve_sig, _xmss_root)
    if _xmss_eve_ok:
        print("[FAIL] Eve forged HPKS-XMSS-F (Eve wins!)")
    else:
        print("- Eve cannot forge HPKS-XMSS-F: OWF inversion required")

    print("*** HPKS-XMSS-F — leaf reuse with wrong auth path cannot verify at different index")
    _xmss_reuse_sig = {k: v for k, v in _xmss_sig.items()}
    _xmss_reuse_sig['leaf_idx'] = 1   # wrong index, stale auth path
    _xmss_reuse_ok = hpks_xmss_verify(b"HPKS-XMSS-F test message", _xmss_reuse_sig, _xmss_root)
    if _xmss_reuse_ok:
        print("[FAIL] Index-swap accepted (unexpected — audit Merkle proof)")
    else:
        print("- Index-swap correctly rejected: Merkle proof anchors leaf identity")

    # 80 — OPRF demo (blind / eval / unblind round-trip)
    print("*** OPRF (80) — 2HashDH over GF(2^256)*")
    _oprf_k   = oprf_keygen()
    _oprf_pw  = b"oprf-demo-input"
    _oprf_r, _oprf_alpha = oprf_blind(_oprf_pw)
    _oprf_beta  = oprf_eval(_oprf_alpha, _oprf_k)
    _oprf_F     = oprf_unblind(_oprf_beta, _oprf_r)
    _oprf_check = oprf_direct(_oprf_pw, _oprf_k)
    if _oprf_F == _oprf_check:
        print("+ OPRF blind/eval/unblind round-trip correct")
    else:
        print("[FAIL] OPRF round-trip failed!")
    # aPAKE: OPRF output replaces direct password hash
    _oprf_salt   = os.urandom(32)
    _oprf_pw_key = hfscx_256(_oprf_F.to_bytes(KEYBITS // 8, 'big') + _oprf_salt)
    _oprf_F2     = oprf_direct(_oprf_pw, _oprf_k)
    _oprf_pw_key2 = hfscx_256(_oprf_F2.to_bytes(KEYBITS // 8, 'big') + _oprf_salt)
    if _oprf_pw_key == _oprf_pw_key2:
        print("+ OPRF aPAKE: pw_key derived from OPRF output is deterministic")
    else:
        print("[FAIL] OPRF aPAKE pw_key mismatch!")

    # 80 — aPAKE demo (register + login with correct password + wrong password)
    print("*** aPAKE (80) — HKEX-RNL + ZKBoo + OPRF augmented PAKE")
    _pake_key     = oprf_keygen()
    _pake_record  = hpake_register("alice", b"s3cr3t-pw", _pake_key)
    _pake_sk      = hpake_login_demo(_pake_record, b"s3cr3t-pw", _pake_key)
    if _pake_sk is not None:
        print("+ aPAKE login with correct password: session key established")
    else:
        print("[FAIL] aPAKE login with correct password failed!")
    _pake_sk_bad  = hpake_login_demo(_pake_record, b"wrong-pw", _pake_key)
    if _pake_sk_bad is None:
        print("+ aPAKE login with wrong password: correctly rejected")
    else:
        print("[FAIL] aPAKE login with wrong password ACCEPTED (security failure)!")

    # Failure gate (TODO #259).  Exit non-zero if any check reported [FAIL],
    # mirroring tests/suite/herradura_tests.py's TODO #233 gate.
    if g_failures:
        _emit(f"\n*** FAILED: {g_failures} check(s) reported [FAIL] ***")
        for line in g_fail_lines:
            _emit(f"    {line}")
        sys.exit(1)
    _emit("\n*** OK: no check reported [FAIL] ***")


hkex_rnl_keygen = _rnl_keygen   # (m_blind, n, q, p, b) -> (s, C)
hkex_rnl_agree  = _rnl_agree    # (s, C_other, q, p, pp, n, key_bits, hint=None) -> (K, hint) or K

if __name__ == '__main__':
    main()
