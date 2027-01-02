'''
    Herradura KEx — Security & Performance Tests (Python) v1.9.91
    v1.9.91: test [45] — weak-key/malformed-input rejection: gf_pub_is_valid rejects the
            GF(2^n)* identity/zero element in HKEX-GF/HPKS/HPKE-style checked helpers, and
            HPKS-Stern-F rejects a corrupted syndrome (TODO #131).
    v1.9.78: HCRED test [44] — completeness, replay/tamper/split-witness rejection, issuer
            binding (TODO #128 Batch 4b).
    v1.9.43: HPKS-T threshold Schnorr test [31] (TODO #98); benchmarks renumbered [32]–[43].
    v1.9.42: HPKS-WOTS-F / HPKS-XMSS-F test [30] (TODO #102); benchmarks renumbered [31]–[42].
    v1.9.35: HFSCX-256-DM finalization of Stern parity-matrix rows (TODO #88);
    v1.9.34: HDRBG test [29] — KAT, determinism, reseed separation, block limit (TODO #96);
            benchmarks renumbered [30]–[41].
    v1.9.33: HSKE-NL-AEAD test [28] — round-trip, tamper rejection, cross-language KAT (TODO #95);
            benchmarks renumbered [29]–[40].
    v1.9.32: ZKP-RNL test [21] structured cheats — wrong-key, tampered-w, perturbed-z rejection (TODO #94).
    v1.9.31: Unified test numbering [1]–[27] across C/Go/Python; benchmarks [28]–[39] (TODO #87).
            HPKS-Stern-Ring [27]→[20]; ZKP/FPE/TWK/Acc/Masked/Ratchet shifted +1; benchmarks shifted +3.
    v1.9.11: ZKP-RNL + ZKP-NL security tests [20][21] and benchmarks [32][33] (TODO #77 Batch 7);
            benchmarks renumbered [22]-[33].
    v1.8.7: 32-bit benchmark columns; bench_hpks_stern_f loops over all sizes (TODO #61 extension).
    v1.8.0: KDF domain constant (TODO #38) — _RNL_KDF_DC_256 applied to all HSKE-NL-A1 and HKEX-RNL seed sites.
    v1.7.3: NumPy NTT acceleration — ~10× speedup on _rnl_poly_mul (TODO #40).
    v1.5.24: HFSCX-256 hash primitive (TODO #26 Phase 1) — KAT, determinism, collision sanity.
    v1.5.23: HerraduraCli OpenSSL-style CLI (TODO #25); tests/cli shell test suite.
    v1.5.20: multi-size standardization — GF/RNL/Stern-F tests at 32,64,128,256 bits.
    v1.5.18: HPKS-Stern-F [17] + HPKE-Stern-F [18] + bench [26] (code-based PQC).
    v1.5.13: HSKE-NL-A1 seed fix — seed=ROL(base,n/8) breaks counter=0 step-1 degeneracy.
    v1.5.10: HKEX-RNL KDF seed fix — seed=ROL(K,n/8) breaks step-1 degeneracy.
    v1.5.9: nl_fscx_revolve_v2_inv precomputes delta(B) once — eliminates per-step multiply.
    v1.5.7: _m_inv uses precomputed rotation table (lazy init, cached per bit-size).
    v1.5.6: rnl_rand_poly bias fix — 3-byte rejection sampling (threshold=16711935).
    v1.5.5: fixed version banner (was stuck at v1.5.3).
    v1.5.4: NTT-based negacyclic polynomial multiplication (O(n log n), ~6× speedup at n=32).
    v1.5.3: HKEX-RNL secret sampler upgraded to CBD(eta=1); zero-mean distribution.
    v1.5.2: proposed multi-size key-length tests for herradura_tests.c (matching Python).
    v1.5.1: added --rounds/-r and --time/-t CLI options (also HTEST_ROUNDS / HTEST_TIME env).
    v1.5.0: added PQC extension tests [10-16] and benchmarks [22-25].
            benchmarks renumbered [17-21] (were [10-14] in v1.4.0) (now [22]-[33]).
    v1.4.0: replaced broken fscx_revolve_n HKEX tests with HKEX-GF tests.
    v1.3.6: added HPKS sign+verify correctness test [7]; benchmarks renumbered [8-12].
    v1.3.3: added HPKE encrypt+decrypt round-trip benchmark [11].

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
'''

import argparse
import itertools
import math
import os
import random
import re
import sys
import time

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
# BitArray class (self-contained, do not import from other files)
# ---------------------------------------------------------------------------

class BitArray:
    """Variable-width bit string: nbits/8 big-endian octets (TODO #314 pass 4).

    SELF-CONTAINED ON PURPOSE, like the rest of this harness: [46], [47], [49]
    and [51] each cross-check a local copy against the shipped suite, and a
    harness that imported the thing it is testing could not.  This is the same
    contract (BITARRAY.md §1-§5) written independently, which is why the width
    check, the mixed-width rule and the octet storage are all here rather than
    borrowed.
    """

    __slots__ = ('_nbits', '_b')

    def __init__(self, size: int, value: int = 0):
        if size <= 0 or size % 8 or size < 16 or size > 256:
            raise ValueError(f'E_WIDTH: {size}')
        self._nbits = size
        self._b = (int(value) & ((1 << size) - 1)).to_bytes(size // 8, 'big')

    @property
    def size(self) -> int:
        return self._nbits

    @property
    def _mask(self) -> int:
        return (1 << self._nbits) - 1

    @property
    def uint(self) -> int:
        return int.from_bytes(self._b, 'big')

    @uint.setter
    def uint(self, value: int):
        self._b = (int(value) & self._mask).to_bytes(self._nbits // 8, 'big')

    @property
    def bytes(self) -> bytes:
        return self._b

    @bytes.setter
    def bytes(self, data: bytes):
        if len(data) != self._nbits // 8:
            raise ValueError('E_LENGTH')
        self._b = bytes(data)

    @property
    def hex(self) -> str:
        return self._b.hex()

    def copy(self) -> 'BitArray':
        return BitArray(self._nbits, self.uint)

    def rotated(self, n: int) -> 'BitArray':
        n %= self._nbits
        if n == 0:
            return self.copy()
        v = self.uint
        return BitArray(self._nbits, (v << n) | (v >> (self._nbits - n)))

    def rol(self, n: int) -> None:
        self._b = self.rotated(n)._b

    def ror(self, n: int) -> None:
        self._b = self.rotated(-n)._b

    def truncate(self, m: int) -> 'BitArray':
        """The HIGH m bits — the big-endian prefix (BITARRAY.md §4.4)."""
        if m <= 0 or m % 8 or m < 16 or m > self._nbits:
            raise ValueError(f'E_WIDTH: {m}')
        return BitArray(m, int.from_bytes(self._b[:m // 8], 'big'))

    def _same_width(self, other: 'BitArray') -> None:
        """BITARRAY.md §3: equal widths REQUIRED, never coerced."""
        if not isinstance(other, BitArray) or self._nbits != other._nbits:
            raise ValueError('E_MIXED_WIDTH')

    def __xor__(self, other: 'BitArray') -> 'BitArray':
        self._same_width(other)
        return BitArray(self._nbits, self.uint ^ other.uint)

    def __ixor__(self, other: 'BitArray') -> 'BitArray':
        self._same_width(other)
        self._b = bytes(x ^ y for x, y in zip(self._b, other._b))
        return self

    def __eq__(self, other: object) -> bool:
        if isinstance(other, BitArray):
            return self._nbits == other._nbits and self._b == other._b
        return NotImplemented

    def __hash__(self):
        return hash((self._nbits, self._b))

    def __str__(self) -> str:
        return f'0x{self.hex}'

    def __repr__(self) -> str:
        return f'BitArray({self._nbits}, 0x{self.hex})'

    @classmethod
    def random(cls, size: int) -> 'BitArray':
        ba = cls(size)
        ba.bytes = os.urandom(size // 8)
        return ba

    def flip_bit(self, pos: int) -> 'BitArray':
        return BitArray(self._nbits, self.uint ^ (1 << pos))

    def popcount(self) -> int:
        return bin(self.uint).count('1')


# ---------------------------------------------------------------------------
# FSCX functions (classical — linear map M = I+ROL+ROR over GF(2))
# ---------------------------------------------------------------------------

def fscx(A: BitArray, B: BitArray) -> BitArray:
    return A ^ B ^ A.rotated(1) ^ B.rotated(1) ^ A.rotated(-1) ^ B.rotated(-1)


def fscx_revolve(A: BitArray, B: BitArray, steps: int) -> BitArray:
    result = A.copy()
    for _ in range(steps):
        result = fscx(result, B)
    return result


# ---------------------------------------------------------------------------
# GF(2^n) field arithmetic (classical)
# ---------------------------------------------------------------------------

GF_POLY = {32: 0x00400007, 64: 0x0000001B, 128: 0x00000087, 256: 0x00000425}
GF_GEN  = 3

def gf_mul(a: int, b: int, poly: int, n: int) -> int:
    result = 0; mask = (1 << n) - 1; hb = 1 << (n - 1)
    for _ in range(n):
        if b & 1: result ^= a
        carry = bool(a & hb)
        a = (a << 1) & mask
        if carry: a ^= poly
        b >>= 1
    return result

def gf_pow(base: int, exp: int, poly: int, n: int) -> int:
    result = 1; base &= (1 << n) - 1
    while exp:
        if exp & 1: result = gf_mul(result, base, poly, n)
        base = gf_mul(base, base, poly, n)
        exp >>= 1
    return result


# ---------------------------------------------------------------------------
# NL-FSCX primitives (v1.5.0 — non-linear; for PQC-hardened protocols)
# ---------------------------------------------------------------------------

_m_inv_rotations: dict[int, tuple[int, ...]] = {}

def _m_inv(X: BitArray) -> BitArray:
    """M^{-1}(X) via precomputed rotation table, cached per bit-size."""
    n = X.size
    if n not in _m_inv_rotations:
        unit = BitArray(n, 1)
        zero = BitArray(n, 0)
        v = fscx_revolve(unit, zero, n // 2 - 1)
        _m_inv_rotations[n] = tuple(k for k in range(n) if (v.uint >> k) & 1)
    result = BitArray(n, 0)
    for k in _m_inv_rotations[n]:
        result = result ^ X.rotated(k)
    return result


def nl_fscx_v1(A: BitArray, B: BitArray) -> BitArray:
    """NL-FSCX v1: fscx(A,B) XOR ROL((A+B) mod 2^n, n/4).
    Non-linear over GF(2) via integer carry.  NOT bijective in A."""
    n   = A.size
    mix = BitArray(n, (A.uint + B.uint) & A._mask)
    return fscx(A, B) ^ mix.rotated(n // 4)


def nl_fscx_revolve_v1(A: BitArray, B: BitArray, steps: int) -> BitArray:
    result = A.copy()
    for _ in range(steps):
        result = nl_fscx_v1(result, B)
    return result


def nl_fscx_v2(A: BitArray, B: BitArray) -> BitArray:
    """NL-FSCX v2: (fscx(A,B) + delta(B)) mod 2^n.
    delta(B) = ROL(B*(B+1)//2 mod 2^n, n/4).  Bijective in A; exact inverse."""
    n     = A.size
    mask  = A._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    return BitArray(n, (fscx(A, B).uint + delta.uint) & mask)


def nl_fscx_v2_inv(Y: BitArray, B: BitArray) -> BitArray:
    """Exact inverse of one nl_fscx_v2 step: A = B XOR M^{-1}((Y-delta(B)) mod 2^n)."""
    n     = Y.size
    mask  = Y._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    Z     = BitArray(n, (Y.uint - delta.uint) & mask)
    return B ^ _m_inv(Z)


# Round constant (TODO #245), mirroring the suite: the 1-based round index is
# XORed into the state before each step, so the cipher stops being F_B^steps.
# This harness is standalone by design; test [46] cross-checks its copy against
# the shipped suite, which is what catches drift here.
def nl_fscx_revolve_v2(A: BitArray, B: BitArray, steps: int) -> BitArray:
    n = A.size
    result = A.copy()
    for i in range(1, steps + 1):
        result = nl_fscx_v2(BitArray(n, result.uint ^ i), B)
    return result


def nl_fscx_revolve_v2_inv(Y: BitArray, B: BitArray, steps: int) -> BitArray:
    n     = Y.size
    mask  = Y._mask
    delta = BitArray(n, (B.uint * (((B.uint + 1) & mask) >> 1)) & mask).rotated(n // 4)
    result = Y.copy()
    for i in range(steps, 0, -1):
        z      = BitArray(n, (result.uint - delta.uint) & mask)
        result = BitArray(n, (B ^ _m_inv(z)).uint ^ i)
    return result


# NL-FSCX v3 (TODO #255): the v2 round followed by a Keccak-chi layer over a
# partition of the state into short odd rows.  Standalone copy, like the rest of
# this harness; test [47] cross-checks it against the shipped suite, which is
# what catches drift here.
#
# MINIMUM ROW LENGTH 5 IS A HARD CONSTRAINT (§11.33.4): oddness alone is not
# sufficient and 3 is odd -- a 3-bit row admits a correlation-1 one-round linear
# approximation.  _v3_rows emits only 5s and 7s.
_R3_VALUE = 5 * 256 // 8   # 160


def _v3_rows(n: int) -> tuple:
    for k in range(n // 7 + 1):
        rest = n - 7 * k
        if rest % 5 == 0:
            return (5,) * (rest // 5) + (7,) * k
    raise ValueError(f"NL-FSCX v3: no legal row partition at width {n}")


def _chi_row(v: int, L: int) -> int:
    out = 0
    for i in range(L):
        bi = (v >> i) & 1
        b1 = (v >> ((i + 1) % L)) & 1
        b2 = (v >> ((i + 2) % L)) & 1
        out |= (bi ^ ((1 - b1) & b2)) << i
    return out


def _chi_inv_table(L: int) -> tuple:
    inv = [0] * (1 << L)
    for x in range(1 << L):
        inv[_chi_row(x, L)] = x
    return tuple(inv)


_CHI_INV_T = {5: _chi_inv_table(5), 7: _chi_inv_table(7)}


def nl_chi_v3(X: BitArray) -> BitArray:
    n, x, out, off = X.size, X.uint, 0, 0
    for L in _v3_rows(n):
        out |= _chi_row((x >> off) & ((1 << L) - 1), L) << off
        off += L
    return BitArray(n, out)


def nl_chi_v3_inv(Y: BitArray) -> BitArray:
    n, y, out, off = Y.size, Y.uint, 0, 0
    for L in _v3_rows(n):
        out |= _CHI_INV_T[L][(y >> off) & ((1 << L) - 1)] << off
        off += L
    return BitArray(n, out)


def nl_fscx_revolve_v3(A: BitArray, B: BitArray, steps: int) -> BitArray:
    n = A.size
    result = A.copy()
    for i in range(1, steps + 1):
        result = nl_chi_v3(nl_fscx_v2(BitArray(n, result.uint ^ i), B))
    return result


def nl_fscx_revolve_v3_inv(Y: BitArray, B: BitArray, steps: int) -> BitArray:
    n = Y.size
    result = Y.copy()
    for i in range(steps, 0, -1):
        result = BitArray(n, nl_fscx_v2_inv(nl_chi_v3_inv(result), B).uint ^ i)
    return result


# ---------------------------------------------------------------------------
# HFSCX-256 (self-contained, mirrors suite)
# ---------------------------------------------------------------------------

_HFSCX256_IV_BYTES = b'HFSCX-256/HERRADURA-SUITE\x00\x00\x00\x00\x00\x00\x00'
_RNL_KDF_DC_256 = 0x6A09E667BB67AE853C6EF372A54FF53A510E527F9B05688C1F83D9AB5BE0CD19


def hfscx_256(data: bytes, *, iv: BitArray | None = None) -> bytes:
    """HFSCX-256: 256-bit Merkle-Damgård hash over NL-FSCX v1 (self-contained copy)."""
    n    = 256
    blen = 32
    iv_int   = int.from_bytes(_HFSCX256_IV_BYTES, 'big')
    init_int = iv_int if iv is None else iv.uint
    state    = BitArray(n, init_int)

    padded = bytearray(data) + b'\x80'
    rem = len(padded) % blen
    if rem:
        padded += b'\x00' * (blen - rem)

    # Length block XOR'd with initial state to bind the key into the final block.
    len_raw = int.from_bytes(b'\x00' * (blen - 8) + (len(data) * 8).to_bytes(8, 'big'), 'big')
    padded += (len_raw ^ init_int).to_bytes(blen, 'big')

    # Chain blocks: C(s, m) = F_s^{192}(m) ⊕ m (Matyas-Meyer-Oseas, TODO #351)
    steps = 3 * n // 4  # 192 (TODO #347; n/4 until v10.0.0)
    for off in range(0, len(padded), blen):
        block = BitArray(n, int.from_bytes(padded[off:off + blen], 'big'))
        state = nl_fscx_revolve_v1(block, state, steps)
        state = BitArray(n, state.uint ^ block.uint)

    return state.uint.to_bytes(blen, 'big')


# ---------------------------------------------------------------------------
# 78.A FPE / 78.B Tweakable / 78.J Accumulator (self-contained copies)
# ---------------------------------------------------------------------------

_KEYBITS = 256
_I_VALUE = _KEYBITS // 4  # 64

# fpe/twk subkey derivation, mirroring the suite as of TODO #242: a
# per-primitive domain-separation tag and an 8-byte big-endian key length, at
# HSKE-NL-A2's R_VALUE step count.  The C and Go harnesses call the shipped
# functions directly; this harness is standalone by design, so [51] below
# cross-checks this copy against the shipped suite to catch drift.
_R_VALUE = 3 * _KEYBITS // 4  # 192
_FPE_DS  = 0x20
_TWK_DS  = 0x21

def _hfscx_256_ds(ds: int, data: bytes) -> bytes:
    return hfscx_256(bytes([ds]) + data)

def _fpe_twk_derive_b(ds: int, key: bytes, tweak: bytes) -> BitArray:
    h = _hfscx_256_ds(ds, len(key).to_bytes(8, 'big') + key + tweak)
    B = BitArray(_KEYBITS, int.from_bytes(h, 'big'))
    while not nl_v2_key_is_valid(B.uint, _KEYBITS):
        h = _hfscx_256_ds(ds, h)
        B = BitArray(_KEYBITS, int.from_bytes(h, 'big'))
    return B

def _twk_tweak(sector: int, bidx: int) -> bytes:
    return sector.to_bytes(8, 'big') + bidx.to_bytes(4, 'big')

def fpe_encrypt_test(pt: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    return nl_fscx_revolve_v2(pt, _fpe_twk_derive_b(_FPE_DS, key, ctx), _R_VALUE)

def fpe_decrypt_test(ct: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    return nl_fscx_revolve_v2_inv(ct, _fpe_twk_derive_b(_FPE_DS, key, ctx), _R_VALUE)

def twk_encrypt_test(block: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    B = _fpe_twk_derive_b(_TWK_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v2(block, B, _R_VALUE)

def twk_decrypt_test(ct: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    B = _fpe_twk_derive_b(_TWK_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v2_inv(ct, B, _R_VALUE)

# ... the same two, over NL-FSCX v3 (TODO #255).  Distinct tags 0x22/0x23, at
# R3_VALUE, and with NO rejection loop: v3 has no affine-degenerate subkey class
# to reject (SecurityProofs-8.md §11.34.4), so the derivation is a single hash.
# _R3_VALUE is already defined above with the v3 primitive.
_FPE_V3_DS  = 0x22
_TWK_V3_DS  = 0x23

def _fpe_twk_v3_derive_b(ds: int, key: bytes, tweak: bytes) -> BitArray:
    h = _hfscx_256_ds(ds, len(key).to_bytes(8, 'big') + key + tweak)
    return BitArray(_KEYBITS, int.from_bytes(h, 'big'))

def fpe_v3_encrypt_test(pt: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    return nl_fscx_revolve_v3(pt, _fpe_twk_v3_derive_b(_FPE_V3_DS, key, ctx), _R3_VALUE)

def fpe_v3_decrypt_test(ct: BitArray, key: bytes, ctx: bytes = b'') -> BitArray:
    return nl_fscx_revolve_v3_inv(ct, _fpe_twk_v3_derive_b(_FPE_V3_DS, key, ctx), _R3_VALUE)

def twk_v3_encrypt_test(block: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    B = _fpe_twk_v3_derive_b(_TWK_V3_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v3(block, B, _R3_VALUE)

def twk_v3_decrypt_test(ct: BitArray, key: bytes, sector: int, bidx: int) -> BitArray:
    B = _fpe_twk_v3_derive_b(_TWK_V3_DS, key, _twk_tweak(sector, bidx))
    return nl_fscx_revolve_v3_inv(ct, B, _R3_VALUE)


def haccum_leaf_test(data: bytes) -> bytes:
    return hfscx_256(b'\x00' + data)

def haccum_node_test(left: bytes, right: bytes) -> bytes:
    return hfscx_256(b'\x01' + left + right)

def haccum_root_test(leaf_hashes: list) -> bytes:
    n = len(leaf_hashes)
    sz = 1
    while sz < n:
        sz <<= 1
    zero_hash = hfscx_256(b'\x00')
    nodes = [lh for lh in leaf_hashes] + [zero_hash] * (sz - n)
    while len(nodes) > 1:
        nodes = [haccum_node_test(nodes[2*i], nodes[2*i+1]) for i in range(len(nodes) // 2)]
    return nodes[0]

def haccum_prove_test(leaf_hashes: list, idx: int) -> list:
    n = len(leaf_hashes)
    sz = 1
    while sz < n:
        sz <<= 1
    zero_hash = hfscx_256(b'\x00')
    nodes = [lh for lh in leaf_hashes] + [zero_hash] * (sz - n)
    proof = []
    cur = idx
    while len(nodes) > 1:
        sib = cur ^ 1
        if sib < len(nodes):
            proof.append(nodes[sib])
        cur //= 2
        nodes = [haccum_node_test(nodes[2*i], nodes[2*i+1]) for i in range(len(nodes) // 2)]
    return proof

def haccum_verify_test(root: bytes, leaf_hash: bytes, proof: list, idx: int) -> bool:
    cur = leaf_hash
    for sib in proof:
        if idx % 2 == 0:
            cur = haccum_node_test(cur, sib)
        else:
            cur = haccum_node_test(sib, cur)
        idx //= 2
    return cur == root


# ---------------------------------------------------------------------------
# 78.H Masking / 78.C Ratchet (self-contained copies)
# ---------------------------------------------------------------------------

_R_VALUE = _KEYBITS * 3 // 4  # 192

def fscx_revolve_masked_test(A: BitArray, B: BitArray, mask: BitArray, steps: int) -> BitArray:
    zero = BitArray(_KEYBITS, 0)
    am   = BitArray(_KEYBITS, A.uint ^ mask.uint)
    fm   = fscx_revolve(am, B, steps)
    fz   = fscx_revolve(mask, zero, steps)
    return BitArray(_KEYBITS, fm.uint ^ fz.uint)

_RATCHET_DOMAIN_TEST = BitArray(
    _KEYBITS,
    int.from_bytes(b'NL-FSCX-RATCHET-V1\x00NL-FSCX-RATCHET-V'[:_KEYBITS // 8], 'big')
)

def ratchet_init_test(seed: bytes) -> BitArray:
    return BitArray(_KEYBITS, int.from_bytes(hfscx_256(seed + b'\x02'), 'big'))

def ratchet_advance_test(state: BitArray):
    msg_key   = hfscx_256(state.bytes + b'\x01')
    new_state = nl_fscx_revolve_v1(state, _RATCHET_DOMAIN_TEST, 1)
    return new_state, msg_key


# ---------------------------------------------------------------------------
# HPKS-Stern-F / HPKE-Stern-F helpers (self-contained, mirrors suite)
# ---------------------------------------------------------------------------

def _stern_hash(n: int, *items, ds: int = 0) -> 'BitArray':
    """HFSCX-256-DS(0x31, ds || items), high n bits (TODO #348, v12.0.0; an
    NL-FSCX v1 chain with the item as v1's B until v11.x).  ds: domain-sep tag
    (TODO #36, v1.6.1)."""
    mask = (1 << n) - 1
    data = bytes([ds & 0xFF])
    for item in items:
        v = item if isinstance(item, BitArray) else BitArray(n, int(item) & mask)
        data += v.bytes
    digest = _hfscx_256_ds(0x31, data)
    return BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))

def _stern_matrix_row(seed_int: int, row: int, n: int) -> 'BitArray':
    seed = BitArray(n, seed_int)
    A0   = BitArray(n, seed_int ^ row).rotated(n // 8)
    raw  = nl_fscx_revolve_v1(A0, seed, n // 4)
    digest = hfscx_256(raw.bytes)
    return BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))

def _stern_syndrome(seed_int: int, e_int: int, n: int, n_rows: int) -> int:
    s = 0
    for i in range(n_rows):
        row = _stern_matrix_row(seed_int, i, n)
        s  |= (bin(row.uint & e_int).count('1') & 1) << i
    return s

def _stern_gen_perm(pi_seed: 'BitArray', N: int) -> list:
    # Counter-mode + Lemire multiply-shift, bit-identical with the shipped suite
    # and the C/Go ports (CT-01, TODO #129): consume all n/8 bytes of each state
    # block as sequential 32-bit draws before advancing, and map each to [0,
    # range) via (v*range)>>32.  This harness carried the pre-#129 copy (advance
    # every swap, modulo bias) until TODO #416 synced it; check_suite_parity.py
    # now holds it to the suite.
    n       = pi_seed.size
    nb      = n // 8
    key     = pi_seed.rotated(n // 8)
    perm    = list(range(N))
    st      = pi_seed.copy()
    buf     = b'\x00' * nb
    cursor  = nb                               # force a state advance on the first draw
    for i in range(N - 1, 0, -1):
        range_ = i + 1
        if cursor + 4 > nb:
            st     = nl_fscx_v1(st, key)
            buf    = st.bytes
            cursor = 0
        v       = int.from_bytes(buf[cursor:cursor + 4], 'big')
        cursor += 4
        perm[i], perm[(v * range_) >> 32] = perm[(v * range_) >> 32], perm[i]
    return perm

def _stern_apply_perm(perm: list, v_int: int, N: int) -> int:
    result = 0
    for i in range(N):
        if (v_int >> i) & 1:
            result |= 1 << perm[i]
    return result

def _csprng_weight_t(n: int, t: int) -> int:
    """SA-07: os.urandom-based weight-t bit vector via index sampling.
    Rejection-samples t distinct indices from [0, n) using 4-byte draws with
    bias elimination (threshold method), then sets those bits.
    Replaces random.sample() (Mersenne Twister) for secret material."""
    chosen: set = set()
    threshold = (1 << 32) - (1 << 32) % n
    while len(chosen) < t:
        v = int.from_bytes(os.urandom(4), 'big')
        if v < threshold:
            chosen.add(v % n)
    return sum(1 << p for p in chosen)

def stern_f_keygen(n: int):
    n_rows = n // 2
    t      = max(2, n // 16)
    seed   = BitArray.random(n)
    e_int  = _csprng_weight_t(n, t)
    return seed, e_int, _stern_syndrome(seed.uint, e_int, n, n_rows)

# Grinding the Fiat-Shamir challenge (TODO #500; the suite's _stern_grind*):
#   work(S, g) = HFSCX-256-DS(0x35, 0x00 || S || g_be32), top 8 bits zero
#   seed(S, g) = HFSCX-256-DS(0x35, 0x01 || S || g_be32)
def _stern_grind_ok(S, g):
    d = _hfscx_256_ds(0x35, b'\x00' + bytes(S) + g.to_bytes(4, 'big'))
    return 0 <= g < (1 << 32) and d[0] == 0

def _stern_grind_seed(S, g):
    return _hfscx_256_ds(0x35, b'\x01' + bytes(S) + g.to_bytes(4, 'big'))

def _stern_grind(S):
    g = 0
    while not _stern_grind_ok(S, g):
        g += 1
    return g

def hpks_stern_f_sign(msg, e_int, seed, syndrome, n, rounds):
    n_rows = n // 2
    t      = max(2, n // 16)
    commits = []; round_data = []
    for _ in range(rounds):
        r_int   = int.from_bytes(os.urandom(n // 8), 'big') & ((1 << n) - 1)  # UNIFORM, TODO #298
        y_int   = (e_int ^ r_int) & ((1 << n) - 1)
        pi_seed = BitArray.random(n)
        perm    = _stern_gen_perm(pi_seed, n)
        Hr  = _stern_syndrome(seed.uint, r_int, n, n_rows)
        sr  = _stern_apply_perm(perm, r_int, n)
        sy  = _stern_apply_perm(perm, y_int, n)
        commits.append((_stern_hash(n, pi_seed, BitArray(n, Hr), ds=1),
                        _stern_hash(n, BitArray(n, sr), ds=2),
                        _stern_hash(n, BitArray(n, sy), ds=3)))
        round_data.append((r_int, y_int, pi_seed, Hr, sr, sy))
    flat = [msg]
    for c0, c1, c2 in commits:
        flat += [c0, c1, c2]
    ch_st = _stern_hash(n, *flat); challenges = []
    grind = _stern_grind(ch_st.bytes)
    ch_st = BitArray(n, int.from_bytes(_stern_grind_seed(ch_st.bytes, grind), 'big') >> (256 - n))
    for i in range(rounds):
        ch_st = nl_fscx_v1(ch_st, BitArray(n, i))
        challenges.append((ch_st.uint & 0xFFFFFFFF) % 3)  # low 32 bits, matching the suite (TODO #416)
    responses = []
    for i, (r_int, y_int, pi_seed, _Hr, sr, sy) in enumerate(round_data):
        b = challenges[i]
        if   b == 0: responses.append((sr, sy))
        elif b == 1: responses.append((pi_seed, r_int))
        else:        responses.append((pi_seed, y_int))
    return (commits, challenges, responses, grind)

def hpks_stern_f_verify(msg, sig, seed, syndrome, n):
    n_rows = n // 2; t = max(2, n // 16)
    if len(sig) != 4: return False
    commits, challenges, responses, grind = sig
    flat = [msg]
    for c0, c1, c2 in commits:
        flat += [c0, c1, c2]
    ch_st = _stern_hash(n, *flat)
    if not _stern_grind_ok(ch_st.bytes, grind): return False     # the work first (TODO #500)
    ch_st = BitArray(n, int.from_bytes(_stern_grind_seed(ch_st.bytes, grind), 'big') >> (256 - n))
    for i, b in enumerate(challenges):
        ch_st = nl_fscx_v1(ch_st, BitArray(n, i))
        if (ch_st.uint & 0xFFFFFFFF) % 3 != b: return False  # TODO #416: low 32 bits
    for i, b in enumerate(challenges):
        c0, c1, c2 = commits[i]; resp = responses[i]
        if b == 0:
            sr, sy = resp
            if _stern_hash(n, BitArray(n, sr), ds=2) != c1: return False
            if _stern_hash(n, BitArray(n, sy), ds=3) != c2: return False
            if bin(sr ^ sy).count('1') != t:                return False
        elif b == 1:
            pi_seed, r_int = resp
            perm = _stern_gen_perm(pi_seed, n)
            Hr   = _stern_syndrome(seed.uint, r_int, n, n_rows)
            if _stern_hash(n, pi_seed, BitArray(n, Hr), ds=1) != c0: return False
            sr   = _stern_apply_perm(perm, r_int, n)
            if _stern_hash(n, BitArray(n, sr), ds=2) != c1: return False
        else:
            pi_seed, y_int = resp
            perm = _stern_gen_perm(pi_seed, n)
            Hy   = _stern_syndrome(seed.uint, y_int, n, n_rows)
            if _stern_hash(n, pi_seed, BitArray(n, Hy ^ syndrome), ds=1) != c0: return False
            sy   = _stern_apply_perm(perm, y_int, n)
            if _stern_hash(n, BitArray(n, sy), ds=3) != c2: return False
    return True

def hpke_stern_f_encap(seed, n):
    n_rows = n // 2; t = max(2, n // 16)
    e_p    = _csprng_weight_t(n, t)  # SA-07: was random.sample()
    ct     = _stern_syndrome(seed.uint, e_p, n, n_rows)
    K      = _stern_hash(n, seed, BitArray(n, e_p & ((1 << n) - 1)), ds=4)
    return K, ct

def hpke_stern_f_decap(ciphertext, seed, n):
    n_rows = n // 2; t = max(2, n // 16)
    for pos in itertools.combinations(range(n), t):
        e_p = sum(1 << p for p in pos)
        if _stern_syndrome(seed.uint, e_p, n, n_rows) == ciphertext:
            return _stern_hash(n, seed, BitArray(n, e_p & ((1 << n) - 1)), ds=4)
    return None

def stern_f_first_preimage(ciphertext, seed, n):
    """First weight-t preimage of ciphertext, in the order hpke_stern_f_decap
    scans.  Test [18] needs it to tell "the implementation is wrong" from
    "this ciphertext has two weight-t preimages and brute force legitimately
    found the other one" (TODO #233)."""
    n_rows = n // 2; t = max(2, n // 16)
    for pos in itertools.combinations(range(n), t):
        e_p = sum(1 << p for p in pos)
        if _stern_syndrome(seed.uint, e_p, n, n_rows) == ciphertext:
            return e_p
    return None

def hpke_stern_f_encap_with_e(seed, n):
    """Like hpke_stern_f_encap but also returns the plaintext error e_p (for tests)."""
    n_rows = n // 2; t = max(2, n // 16)
    e_p = _csprng_weight_t(n, t)  # SA-07: was random.sample()
    ct  = _stern_syndrome(seed.uint, e_p, n, n_rows)
    K   = _stern_hash(n, seed, BitArray(n, e_p & ((1 << n) - 1)), ds=4)
    return K, ct, e_p

def hpke_stern_f_decap_known(e_int, seed, n):
    """Known-error decap: given the plaintext error e_int, derive K directly."""
    return _stern_hash(n, seed, BitArray(n, e_int & ((1 << n) - 1)), ds=4)


# ---------------------------------------------------------------------------
# HPKS-Ring: one Stern proof over the ring's block-diagonal statement (TODO #415)
#
# This harness's own transcription of the suite's hpks_stern_ring_sign /
# hpks_stern_ring_verify (SPEC.md section 11.2), short form only (n <= 256).
# Test [20] holds it to the SHIPPED suite both ways: under one fixed stream the
# two signers must produce the same bytes, each verifier must accept the other's
# signature, and the tamper refusals are asserted against the shipped verifier.

_RING_DS = 0x32

def _ring_h_local(tag, *items):
    return _hfscx_256_ds(_RING_DS, bytes([tag]) + b''.join(items))

def _ring_setup_local(ring_keys, n):
    """(canonical encoding, seeds, syndromes, H rows, caller index -> canonical)."""
    mem = []
    for sd, sy in ring_keys:
        sd = sd.uint if hasattr(sd, 'uint') else int(sd)
        mem.append((sd.to_bytes(n // 8, 'big') + int(sy).to_bytes(n // 16, 'big'), sd, int(sy)))
    order = sorted(range(len(mem)), key=lambda i: mem[i][0])
    if len({m[0] for m in mem}) != len(mem):
        raise ValueError("ring lists a member twice")
    enc = b''.join(mem[i][0] for i in order)
    H = [[_stern_matrix_row(mem[i][1], r, n).uint for r in range(n // 2)] for i in order]
    return (enc, [mem[i][1] for i in order], [mem[i][2] for i in order], H,
            {o: p for p, o in enumerate(order)})

def _ring_syn_local(rows, x):
    s = 0
    for i, row in enumerate(rows):
        s |= (bin(row & x).count('1') & 1) << i
    return s

def _ring_challenges_local(D, rounds):
    out, ctr = [], 0
    while len(out) < rounds:
        for byte in _ring_h_local(6, D, ctr.to_bytes(4, 'big')):
            if byte != 255 and len(out) < rounds:
                out.append(byte % 3)
        ctr += 1
    return out

def _ring_ops_local(n, k, syns, H):
    nb, kb = n // 8, (k + 7) // 8
    def venc(v):
        return b''.join(x.to_bytes(nb, 'big') for x in v[0]) + v[1].to_bytes(kb, 'big')
    def perms(ps):
        tau = _stern_gen_perm(BitArray(256, int.from_bytes(_ring_h_local(4, ps), 'big')), k)
        pis = [_stern_gen_perm(BitArray(256, int.from_bytes(_ring_h_local(5, ps, i.to_bytes(2, 'big')), 'big')), n)
               for i in range(k)]
        return tau, pis
    def apply(P, v):
        tau, pis = P
        out, oc = [0] * k, 0
        for i in range(k):
            out[tau[i]] = _stern_apply_perm(pis[i], v[0][i], n)
            if (v[1] >> i) & 1:
                oc |= 1 << tau[i]
        return (out, oc)
    def htilde(v):
        return b''.join((_ring_syn_local(H[i], v[0][i]) ^ (syns[i] if (v[1] >> i) & 1 else 0))
                        .to_bytes(n // 16, 'big') for i in range(k))
    return venc, perms, apply, htilde

def _ring_digest_local(enc, n, k, rounds, msg, commits):
    hdr = bytes([2]) + n.to_bytes(2, 'big') + k.to_bytes(2, 'big') + rounds.to_bytes(2, 'big')
    return _ring_h_local(0, hdr, msg, enc, *[b''.join(c) for c in commits])

def hpks_stern_ring_sign_local(msg, e_int, j, ring_keys, n, rounds):
    """Ring-sign the 32-byte msg as ring_keys[j]; returns the signature bytes."""
    k, nb, kb = len(ring_keys), n // 8, (len(ring_keys) + 7) // 8
    enc, seeds, syns, H, pos = _ring_setup_local(ring_keys, n)
    jj = pos[j]
    if bin(e_int).count('1') != max(2, n // 16) or _ring_syn_local(H[jj], e_int) != syns[jj]:
        raise ValueError("the secret key is not ring member j's")
    venc, perms, apply, htilde = _ring_ops_local(n, k, syns, H)
    zb = [0] * k; zb[jj] = e_int
    commits, states = [], []
    for _ in range(rounds):
        rb = [int.from_bytes(os.urandom(nb), 'big') for _ in range(k)]
        rc = int.from_bytes(os.urandom(kb), 'big') & ((1 << k) - 1)
        r = (rb, rc)
        y = ([a ^ b for a, b in zip(rb, zb)], rc ^ (1 << jj))
        ps, s1, s2 = os.urandom(32), os.urandom(32), os.urandom(32)
        P = perms(ps)
        u, v = apply(P, r), apply(P, y)
        commits.append((_ring_h_local(1, ps, htilde(r)), _ring_h_local(2, s1, venc(u)),
                        _ring_h_local(3, s2, venc(v))))
        states.append((r, y, ps, s1, s2, u, v))
    D = _ring_digest_local(enc, n, k, rounds, msg, commits)
    g = _stern_grind(D)                                          # TODO #500
    out = bytearray(D) + g.to_bytes(4, 'big')
    for b, c, (r, y, ps, s1, s2, u, v) in zip(_ring_challenges_local(_stern_grind_seed(D, g), rounds),
                                              commits, states):
        if b == 0:
            out += c[0] + s1 + s2 + venc(u) + venc(v)
        elif b == 1:
            out += c[2] + ps + s1 + venc(r)
        else:
            out += c[1] + ps + s2 + venc(y)
    return bytes(out)

def hpks_stern_ring_verify_local(msg, sig, ring_keys, n, rounds):
    k, nb, kb = len(ring_keys), n // 8, (len(ring_keys) + 7) // 8
    try:
        enc, seeds, syns, H, _pos = _ring_setup_local(ring_keys, n)
    except ValueError:
        return False
    venc, perms, apply, htilde = _ring_ops_local(n, k, syns, H)
    vl = k * nb + kb
    if len(sig) < 36:
        return False
    D, g = sig[:32], int.from_bytes(sig[32:36], 'big')
    if not _stern_grind_ok(D, g):                                 # TODO #500: the work first
        return False
    chal = _ring_challenges_local(_stern_grind_seed(D, g), rounds)
    if len(sig) != 36 + sum(96 + (2 * vl if b == 0 else vl) for b in chal):
        return False
    def vdec(bs):
        v = ([int.from_bytes(bs[i * nb:(i + 1) * nb], 'big') for i in range(k)],
             int.from_bytes(bs[k * nb:], 'big'))
        return v if v[1] >> k == 0 else None
    p, commits = 36, []
    for b in chal:
        un, a, c = sig[p:p + 32], sig[p + 32:p + 64], sig[p + 64:p + 96]
        p += 96
        if b == 0:
            u, v = vdec(sig[p:p + vl]), vdec(sig[p + vl:p + 2 * vl]); p += 2 * vl
            if u is None or v is None:
                return False
            zb, zc = [x ^ w for x, w in zip(u[0], v[0])], u[1] ^ v[1]
            if zc == 0 or zc & (zc - 1):
                return False
            q = zc.bit_length() - 1
            if any((bin(x).count('1') != max(2, n // 16)) if i == q else x != 0
                   for i, x in enumerate(zb)):
                return False
            commits.append((un, _ring_h_local(2, a, venc(u)), _ring_h_local(3, c, venc(v))))
        else:
            w = vdec(sig[p:p + vl]); p += vl
            if w is None:
                return False
            c0 = _ring_h_local(1, a, htilde(w))
            cw = _ring_h_local(2 if b == 1 else 3, c, venc(apply(perms(a), w)))
            commits.append((c0, cw, un) if b == 1 else (c0, un, cw))
    return _ring_digest_local(enc, n, k, rounds, msg, commits) == D


# ---------------------------------------------------------------------------
# HKEX-RNL ring-arithmetic helpers (negacyclic Z_q[x]/(x^n+1))
# ---------------------------------------------------------------------------

def _ntt_inplace(a, q, invert):
    n = len(a); j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit: j ^= bit; bit >>= 1
        j ^= bit
        if i < j: a[i], a[j] = a[j], a[i]
    length = 2
    while length <= n:
        w = pow(3, (q - 1) // length, q)
        if invert: w = pow(w, q - 2, q)
        for i in range(0, n, length):
            wn = 1
            for k in range(length >> 1):
                u = a[i + k]; v = a[i + k + (length >> 1)] * wn % q
                a[i + k] = (u + v) % q; a[i + k + (length >> 1)] = (u - v) % q
                wn = wn * w % q
        length <<= 1
    if invert:
        inv_n = pow(n, q - 2, q)
        for i in range(n): a[i] = a[i] * inv_n % q

def _rnl_poly_mul(f, g, q, n):
    if _NUMPY:
        _, _, _, _, psi_pows, psi_inv_pows = _ntt_tables(q, n)
        fa = _np.array(f, dtype=_np.int64) * psi_pows % q
        ga = _np.array(g, dtype=_np.int64) * psi_pows % q
        _ntt_np(fa, q, False)
        _ntt_np(ga, q, False)
        ha = fa * ga % q
        _ntt_np(ha, q, True)
        return (ha * psi_inv_pows % q).tolist()
    psi = pow(3, (q - 1) // (2 * n), q); psi_inv = pow(psi, q - 2, q)
    fa, ga = list(f), list(g); pw = 1
    for i in range(n):
        fa[i] = fa[i] * pw % q; ga[i] = ga[i] * pw % q; pw = pw * psi % q
    _ntt_inplace(fa, q, False); _ntt_inplace(ga, q, False)
    ha = [fa[i] * ga[i] % q for i in range(n)]
    _ntt_inplace(ha, q, True)
    pw_inv = 1
    for i in range(n): ha[i] = ha[i] * pw_inv % q; pw_inv = pw_inv * psi_inv % q
    return ha

def _rnl_poly_add(f, g, q):
    return [(a + b) % q for a, b in zip(f, g)]

def _rnl_round(poly, from_q, to_p):
    return [(c * to_p + from_q // 2) // from_q % to_p for c in poly]

def _rnl_lift(poly, from_p, to_q):
    return [(c * to_q + from_p // 2) // from_p % to_q for c in poly]

def _rnl_m_poly(n):
    p = [0] * n; p[0] = p[1] = p[n - 1] = 1; return p

def _rnl_rand_poly(n, q):
    return [int.from_bytes(os.urandom(4), 'big') % q for _ in range(n)]

def _rnl_cbd_poly(n, q):
    """CBD(eta=1): 4 coefficients per byte, bit-pairs (0-1),(2-3),(4-5),(6-7)."""
    raw = os.urandom((n + 3) // 4)
    return [(((raw[i >> 2] >> ((i & 3) * 2)) & 1) - ((raw[i >> 2] >> ((i & 3) * 2 + 1)) & 1) + q) % q
            for i in range(n)]

def _rnl_bits_to_bitarray(poly, pp, size):
    val = 0; thr = pp // 2
    for i, c in enumerate(poly[:size]):
        if c >= thr:
            val |= (1 << i)
    return BitArray(size, val)

def _rnl_hint(K_poly, q):
    return [((8 * c + q // 4) // q) % 4 for c in K_poly]

def _rnl_reconcile_bits(K_poly, hint, q, pp, key_bits):
    qq = q // 4
    val = 0
    for i, (c, h) in enumerate(zip(K_poly[:key_bits // 2], hint[:key_bits // 2])):
        b = ((4 * c + (2 * h + 1) * qq) // q) % pp
        val |= (b << (2 * i))
    return val

def _rnl_keygen(m_blind, n, q, p):
    s = _rnl_cbd_poly(n, q)
    C = _rnl_round(_rnl_poly_mul(m_blind, s, q, n), q, p)
    return s, C

def _rnl_agree(s, C_other, q, p, pp, n, key_bits, hint=None):
    K = _rnl_poly_mul(s, _rnl_lift(C_other, p, q), q, n)
    if hint is None:
        hint = _rnl_hint(K, q)
        return BitArray(key_bits, _rnl_reconcile_bits(K, hint, q, pp, key_bits)), hint
    return BitArray(key_bits, _rnl_reconcile_bits(K, hint, q, pp, key_bits))


# ---------------------------------------------------------------------------
# ZKP-RNL Sigma-protocol helpers (self-contained, mirrors suite)
# ---------------------------------------------------------------------------

_SIGMA_GAMMA       = {32: 4096, 64: 8192, 128: 8192, 256: 8192}
_SIGMA_T           = {32: 4,    64: 8,    128: 12,   256: 16}
_SIGMA_MAX_ATTEMPTS = 1000


def _sigma_params(n):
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
    return b''.join((c % (1 << 32)).to_bytes(4, 'big') for c in poly)


def _sigma_challenge(m_poly, C_poly, w_poly, n, q, t, msg_bytes):
    seed = hfscx_256(
        n.to_bytes(4, 'big')
        + _sigma_poly_bytes(m_poly)
        + _sigma_poly_bytes(C_poly)
        + _sigma_poly_bytes(w_poly)
        + msg_bytes
    )
    positions = []
    idx = 0
    while len(positions) < t:
        h = hfscx_256(seed + b'pos' + idx.to_bytes(4, 'big'))
        v = int.from_bytes(h[:4], 'big') % n
        if v not in positions:
            positions.append(v)
        idx += 1
    c = [0] * n
    for k, pos in enumerate(positions):
        h = hfscx_256(seed + b'sgn' + k.to_bytes(4, 'big'))
        c[pos] = 1 if (h[0] & 1) == 0 else q - 1
    return c


def _rnl_sigma_sign(s_poly, m_poly, C_poly, n, msg_bytes):
    q     = RNLQ
    gamma, t = _sigma_params(n)
    bound = gamma - t
    h     = q // 2
    for _ in range(_SIGMA_MAX_ATTEMPTS):
        y    = [int.from_bytes(os.urandom(4), 'big') % (2 * gamma + 1) - gamma
                for _ in range(n)]
        y_q  = [yi % q for yi in y]
        my   = _rnl_poly_mul(m_poly, y_q, q, n)
        w    = [c - q if c > h else c for c in my]
        c    = _sigma_challenge(m_poly, C_poly, w, n, q, t, msg_bytes)
        cs   = _rnl_poly_mul(c, s_poly, q, n)
        cs_c = [x - q if x > h else x for x in cs]
        z    = [y[i] + cs_c[i] for i in range(n)]
        if max(abs(zi) for zi in z) <= bound:
            return w, c, z
    raise RuntimeError("_rnl_sigma_sign: rejection limit reached")


def _rnl_sigma_verify(m_poly, C_poly, n, msg_bytes, w_poly, c_poly, z_poly):
    q = RNLQ
    p = RNLP
    gamma, t = _sigma_params(n)
    bound = gamma - t
    slack = t * (q // (2 * p) + 1)
    if max(abs(zi) for zi in z_poly) > bound:
        return False
    if c_poly != _sigma_challenge(m_poly, C_poly, w_poly, n, q, t, msg_bytes):
        return False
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
# ZKP-NL ZKBoo helpers (self-contained, mirrors suite)
# ---------------------------------------------------------------------------

def _zkp_nl_h(*args):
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
    h = _zkp_nl_h(tape_key, gate_id.to_bytes(4, 'big'))
    return h[0] & 1


def _zkp_nl_rol(x, r, n):
    m = (1 << n) - 1
    r = r % n
    return ((x << r) | (x >> (n - r))) & m


def _zkp_nl_evaluate_circuit(shares, tapes, B, n):
    mask = (1 << n) - 1
    carry = [[0, 0, 0]] * n
    gate_views = [[], [], []]
    gate_id = 0
    for i in range(n - 1):
        ai = [(shares[p] >> i) & 1 for p in range(3)]
        ci = [carry[i][p] for p in range(3)]
        Bi = (B >> i) & 1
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
    sum_shares = [0, 0, 0]
    for i in range(n):
        for p in range(3):
            bit_i = ((shares[p] >> i) & 1) ^ ((B >> i) & 1) ^ carry[i][p]
            sum_shares[p] ^= bit_i << i
    rot_shares = [_zkp_nl_rol(sum_shares[p], n // 4, n) for p in range(3)]
    B_const = (B ^ _zkp_nl_rol(B, 1, n) ^ _zkp_nl_rol(B, n - 1, n)) & mask
    lin_shares = [0, 0, 0]
    for p in range(3):
        A_terms = (shares[p] ^ _zkp_nl_rol(shares[p], 1, n)
                   ^ _zkp_nl_rol(shares[p], n - 1, n)) & mask
        lin_shares[p] = A_terms
    lin_shares[0] ^= B_const
    out_shares = [(lin_shares[p] ^ rot_shares[p]) & mask for p in range(3)]
    return out_shares, gate_views


def _zkp_nl_keygen(n):
    mask = (1 << n) - 1
    nb   = (n + 7) // 8
    A = int.from_bytes(os.urandom(nb), 'big') & mask
    B = int.from_bytes(os.urandom(nb), 'big') & mask
    y = nl_fscx_v1(BitArray(n, A), BitArray(n, B)).uint
    return A, B, y


def _zkp_nl_out_share(p, share, carries, B, n):
    """Party p's output share from its input share and carry bits: the linear
    tail of _zkp_nl_evaluate_circuit (the suite's _zkpp_out_share).  The ZKBoo
    verifier recomputes both revealed parties' shares with it (TODO #409)."""
    mask = (1 << n) - 1
    sum_share = 0
    for i in range(n):
        sum_share ^= (((share >> i) & 1) ^ ((B >> i) & 1) ^ carries[i]) << i
    rot = _zkp_nl_rol(sum_share, n // 4, n)
    lin = (share ^ _zkp_nl_rol(share, 1, n) ^ _zkp_nl_rol(share, n - 1, n)) & mask
    if p == 0:
        lin ^= (B ^ _zkp_nl_rol(B, 1, n) ^ _zkp_nl_rol(B, n - 1, n)) & mask
    return (lin ^ rot) & mask


def _zkp_nl_prove(A, B, y, n, rounds, msg_bytes):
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


def _zkp_nl_verify(B, y, n, rounds, msg_bytes, proof_rounds):
    """ZKBoo verifier: verify proof that prover knows A s.t. nl_fscx_v1(A, B) = y.

    Returns True iff all rounds verify.
    """
    # rounds == 0 would make every loop below run zero times and fall through to
    # `return True` — accepting any message under any key (TODO #275).
    #
    # n is bounded only below: _ZKP_NL_MAX_N is a WIRE bound, enforced by
    # codec.py's decoders, not a limit on a library caller's own width.
    if (n <= 0 or rounds <= 0 or len(proof_rounds) != rounds):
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

        if (_zkp_nl_out_share(p1, share_p1, carries_1, B, n) != out_p1
                or _zkp_nl_out_share(p2, share_p2, carries_2, B, n) != out_p2):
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
# Helpers
# ---------------------------------------------------------------------------

def i_val(size: int) -> int:
    return size // 4

def r_val(size: int) -> int:
    return size * 3 // 4


SIZES     = [32, 64, 128, 256]  # bit sizes for FSCX/HSKE/NL benchmarks
GF_SIZES  = [32, 64, 128, 256]  # bit sizes for GfPow tests (Python big-int handles all)
GF_TRIALS = 100                 # trials for GfPow-heavy tests
RNL_SIZES = [32, 64, 128, 256]  # ring polynomial degrees for HKEX-RNL tests
RNLQ  = 65537  # Fermat prime (2^16+1); lower noise-to-margin ratio than q=3329
RNLP  = 4096   # public-key rounding modulus
RNLPP = 4      # reconciliation modulus (2 bits per coefficient)
RNLETA = 1     # CBD eta: secret coefficients from CBD(1) in {-1,0,1}

TARGET_SEC = 1.0  # kept for reference; overridden by g_bench_sec at runtime

# --- Runtime limits (set in __main__ via CLI / env vars) -----------------
g_rounds     = 0    # 0 = use per-test default
g_bench_sec  = 1.0  # benchmark duration (seconds)
g_time_limit = 0.0  # per-test wall-clock cap; 0 = none


# --- Failure aggregation (TODO #233) --------------------------------------
# Until v3.0.8 this harness printed "[PASS]"/"[FAIL]" and exited 0 either way,
# so a failing security test could not fail its CI job: `native-python` was a
# required, blocking check that went green whenever a test failed.  The same
# was true of the C and Go harnesses.
#
# The aggregate status is read off the printed output rather than threaded out
# of each of the ~50 report sites.  That is deliberate: this harness's contract
# *is* its output, the marker format is uniform, and a wrapper here cannot be
# forgotten by whoever adds test [46] -- a per-site helper can, and would then
# regress the gate in silence, which is exactly the failure mode being fixed.
_FAIL_MARKERS = ("[FAIL]", "FAIL (accepted!)")
g_failures = 0
g_fail_lines = []
_emit = print


def print(*args, **kwargs):      # noqa: A001 -- deliberate builtin shadow
    """print() that also counts the failure markers passing through it."""
    global g_failures
    text = kwargs.get("sep", " ").join(str(a) for a in args)
    if any(marker in text for marker in _FAIL_MARKERS):
        g_failures += 1
        g_fail_lines.append(text.strip())
    _emit(*args, **kwargs)


def _iters(default_n: int) -> int:
    """Effective iteration count: g_rounds if set, otherwise default_n."""
    return g_rounds if g_rounds > 0 else default_n


# Cap accounting (TODO #225).  The -t cap bounds iteration *count*, not wall
# time, at the granularity of the poll below: every _TRANGE_POLL iterations.
# A site requesting fewer than that used to be never polled at all, so the cap
# could not reach it however slow its work became (18 of 95 sites carrying ~71%
# of capped time, TODO #225's census).  Such a site is now polled after EVERY
# iteration (TODO #340); a clock read is negligible beside an iteration that
# slow.  The poll follows an iteration, so a truncated site still ran.
_TRANGE_POLL = 64          # poll fires when (i & (_TRANGE_POLL - 1)) == last
_cap_sites_total = 0       # capped call sites entered
_cap_sites_cut = 0         # sites the cap actually truncated
_cap_sites_short = 0       # sites below the stride, polled every iteration
_cap_sites_short_cut = 0   # ... and of those, the ones the cap truncated


def _trange(n: int):
    """Like range(n) but stops early when g_time_limit is reached.
    Yields the iteration index so callers can use it as a loop variable."""
    global _cap_sites_total, _cap_sites_cut, _cap_sites_short, _cap_sites_short_cut
    if g_time_limit <= 0:
        yield from range(n)
        return
    _cap_sites_total += 1
    short = n < _TRANGE_POLL
    if short:
        _cap_sites_short += 1
    t0 = time.monotonic()
    for i in range(n):
        yield i
        if i + 1 < n and (short or (i & (_TRANGE_POLL - 1)) == _TRANGE_POLL - 1) and \
                time.monotonic() - t0 >= g_time_limit:
            _cap_sites_cut += 1
            if short:
                _cap_sites_short_cut += 1
            return


# ---------------------------------------------------------------------------
# S_op helper for Eve-resistance test [6]
# ---------------------------------------------------------------------------

def s_op(delta: BitArray, r: int) -> BitArray:
    size = delta.size
    zero = BitArray(size, 0)
    acc  = BitArray(size, 0)
    cur  = delta.copy()
    for _ in range(r + 1):
        acc ^= cur
        cur = fscx(cur, zero)
    return acc


# ---------------------------------------------------------------------------
# Security tests — classical protocols [1-9]
# ---------------------------------------------------------------------------

def test_hkex_gf_correctness():
    print("[1] HKEX-GF correctness: g^{ab} == g^{ba} in GF(2^n)*  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425)
        ok = 0; n_run = 0
        for _ in _trange(_iters(GF_TRIALS)):
            n_run += 1
            a = BitArray.random(size)
            b = BitArray.random(size)
            C  = gf_pow(GF_GEN, a.uint, poly, size)
            C2 = gf_pow(GF_GEN, b.uint, poly, size)
            if gf_pow(C2, a.uint, poly, size) == gf_pow(C, b.uint, poly, size):
                ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  {ok:5d} / {n_run} correct  [{status}]")
    print()


def test_avalanche():
    print("[2] FSCX single-step linear diffusion (expected: exactly 3 bits per flip)  [CLASSICAL]")
    for size in SIZES:
        total = 0.0; gmin = size + 1; gmax = -1; n_run = 0
        for _ in _trange(_iters(1000)):
            n_run += 1
            a = BitArray.random(size); b = BitArray.random(size)
            base = fscx(a, b)
            for bit in range(size):
                hd = (fscx(a.flip_bit(bit), b) ^ base).popcount()
                total += hd
                gmin = min(gmin, hd); gmax = max(gmax, hd)
        mean = total / (float(n_run) * size) if n_run > 0 else 0.0
        status = "PASS" if 2.9 <= mean <= 3.1 else "FAIL"
        print(f"    bits={size:3d}  mean={mean:.2f} (expected 3/{size})  min={gmin}  max={gmax}  [{status}]")
    print()


def test_orbit_period():
    print("[3] Orbit period: FSCX_REVOLVE cycles back to A  [CLASSICAL]")
    for size in SIZES:
        cnt_p = 0; cnt_hp = 0; other = 0; cap = 2 * size
        for _ in _trange(_iters(100)):
            a = BitArray.random(size); b = BitArray.random(size)
            cur = fscx(a, b); period = 1
            while cur != a and period < cap:
                cur = fscx(cur, b); period += 1
            if period == size:        cnt_p  += 1
            elif period == size // 2: cnt_hp += 1
            else:                     other  += 1
        status = "PASS" if other == 0 else "FAIL"
        print(f"    bits={size:3d}  period={size}: {cnt_p:3d}  period={size//2}: {cnt_hp:3d}  other: {other}  [{status}]")
    print()


def test_bit_frequency():
    N = _iters(10000)
    print(f"[4] Bit-frequency bias: {N} FSCX outputs per size  [CLASSICAL]")
    for size in SIZES:
        counts = [0] * size; n_run = 0
        for _ in _trange(N):
            n_run += 1
            val = fscx(BitArray.random(size), BitArray.random(size)).uint
            for bit in range(size):
                if (val >> bit) & 1: counts[bit] += 1
        pcts  = [c / n_run * 100.0 for c in counts] if n_run > 0 else [0.0] * size
        mn = min(pcts); mx = max(pcts); mean = sum(pcts) / size
        # Sample-size-aware tolerance (TODO #233).  Each bit count is
        # Binomial(n_run, 1/2), so the per-bit percentage has sigma =
        # 50/sqrt(n_run) points.  The historical window was a hard +/-3, which
        # is 6 sigma at the default N=10000 -- but only 0.19 sigma once -r 2
        # or a -t truncation cuts n_run to 1000x fewer samples, so the check
        # failed on sample noise rather than on bias.  Keeping the 6-sigma
        # intent and letting the window follow n_run reproduces +/-3.00
        # exactly at N=10000 and stays sound below it; the union bound over
        # 32+64+128+256 = 480 bits puts the false-alarm rate near 1e-6 per
        # run.  That enumeration said 256+128+64 until TODO #321 audited it,
        # dropping the 32-bit size this very loop sweeps: a union bound over
        # too few terms understates the rate, so the slip was in the lenient
        # direction (it does not move the figure -- 8.8e-7 against 9.5e-7).
        tol = 6.0 * 50.0 / math.sqrt(n_run) if n_run > 0 else 100.0
        # At tol >= 50 the window spans the whole 0-100% range, so the check
        # cannot discriminate at all (n_run <= 36).  Say SKIP rather than
        # claim a PASS the samples do not support.
        status = ("SKIP" if tol >= 50.0 else
                  "PASS" if 50.0 - tol < mn and mx < 50.0 + tol else "FAIL")
        print(f"    bits={size:3d}  min={mn:.2f}%  max={mx:.2f}%  mean={mean:.2f}%"
              f"  (tol +/-{tol:.2f}, N={n_run})  [{status}]")
    print()


def test_hkex_gf_key_sensitivity():
    print("[5] HKEX-GF key sensitivity: flip 1 bit of a, measure HD of sk change  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); total = 0.0; n_run = 0
        for _ in _trange(_iters(GF_TRIALS)):
            n_run += 1
            a  = BitArray.random(size); b  = BitArray.random(size)
            C2 = gf_pow(GF_GEN, b.uint, poly, size)
            sk1 = gf_pow(C2, a.uint,             poly, size)
            sk2 = gf_pow(C2, a.flip_bit(0).uint, poly, size)
            total += BitArray(size, sk1 ^ sk2).popcount()
        mean = total / float(n_run) if n_run > 0 else 0.0
        status = "PASS" if mean >= size // 4 else "FAIL"
        print(f"    bits={size:3d}  mean HD={mean:.2f} (expected >={size//4})  [{status}]")
    print()


def test_hkex_gf_eve_resistance():
    T = _iters(GF_TRIALS)
    print(f"[6] HKEX-GF Eve resistance: S_op(C^C2, r) != sk for {T} trials  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); rv = r_val(size); successes = 0; n_run = 0
        for _ in _trange(T):
            n_run += 1
            a  = BitArray.random(size); b  = BitArray.random(size)
            C  = BitArray(size, gf_pow(GF_GEN, a.uint, poly, size))
            C2 = BitArray(size, gf_pow(GF_GEN, b.uint, poly, size))
            real_sk = BitArray(size, gf_pow(C2.uint, a.uint, poly, size))
            if s_op(C ^ C2, rv) == real_sk: successes += 1
        status = "PASS" if successes == 0 else "FAIL"
        print(f"    bits={size:3d}  {successes:5d} / {n_run} Eve successes (expected 0)  [{status}]")
    print()


def test_hpks_schnorr_correctness():
    print("[7] HPKS Schnorr correctness: g^s · C^e == R  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); iv = i_val(size); ord_ = (1 << size) - 1; ok = 0; n_run = 0
        for _ in _trange(_iters(GF_TRIALS)):
            n_run += 1
            a     = BitArray.random(size)
            C_int = gf_pow(GF_GEN, a.uint, poly, size)
            pt    = BitArray.random(size)
            k     = BitArray.random(size)
            R_int = gf_pow(GF_GEN, k.uint, poly, size)
            R_b   = BitArray(size, R_int)
            e     = fscx_revolve(R_b, pt, iv)
            s     = (k.uint - a.uint * e.uint) % ord_
            lhs   = gf_mul(gf_pow(GF_GEN, s,      poly, size),
                           gf_pow(C_int,  e.uint,  poly, size), poly, size)
            if lhs == R_int: ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  {ok:4d} / {n_run} verified  [{status}]")
    print()


def test_hpks_schnorr_eve_resistance():
    print("[8] HPKS Schnorr Eve resistance: random forgery attempts fail  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); iv = i_val(size); wins = 0; n_run = 0
        for _ in _trange(_iters(GF_TRIALS)):
            n_run += 1
            a     = BitArray.random(size)
            C_int = gf_pow(GF_GEN, a.uint, poly, size)
            decoy = BitArray.random(size)
            R_eve = BitArray(size, gf_pow(GF_GEN, BitArray.random(size).uint, poly, size))
            e_eve = fscx_revolve(R_eve, decoy, iv)
            s_eve = BitArray.random(size).uint
            lhs   = gf_mul(gf_pow(GF_GEN, s_eve,      poly, size),
                           gf_pow(C_int,  e_eve.uint,  poly, size), poly, size)
            if lhs == R_eve.uint: wins += 1
        status = "PASS" if wins == 0 else "FAIL"
        print(f"    bits={size:3d}  {wins:4d} / {n_run} Eve wins (expected 0)  [{status}]")
    print()


def test_hpke_roundtrip():
    print("[9] HPKE encrypt+decrypt correctness (El Gamal + fscx_revolve)  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); iv = i_val(size); rv = r_val(size); ok = 0; n_run = 0
        for _ in _trange(_iters(GF_TRIALS)):
            n_run += 1
            a   = BitArray.random(size); pt = BitArray.random(size)
            C   = gf_pow(GF_GEN, a.uint, poly, size)
            r   = BitArray.random(size)
            R   = gf_pow(GF_GEN, r.uint, poly, size)
            enc = BitArray(size, gf_pow(C, r.uint, poly, size))
            E   = fscx_revolve(pt,  enc, iv)
            dec = BitArray(size, gf_pow(R, a.uint, poly, size))
            D   = fscx_revolve(E,   dec, rv)
            if D == pt: ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  {ok:4d} / {n_run} decrypted  [{status}]")
    print()


# ---------------------------------------------------------------------------
# Security tests — PQC extension [10-16]
# ---------------------------------------------------------------------------

def test_nl_fscx_v1_nonlinearity():
    # NL-FSCX v1 must violate GF(2) linearity: if linear,
    # f(A,B) XOR f(0,B) == fscx(A,0) for all A,B.  Count violations.
    # Also verify period is destroyed: no period found in 4*n steps.
    print("[10] NL-FSCX v1 non-linearity and aperiodicity  [PQC-EXT]")
    for size in SIZES:
        zero = BitArray(size, 0)
        N1 = _iters(1000); N2 = _iters(200)
        # Linearity violations
        violations = 0; n1_run = 0
        for _ in _trange(N1):
            n1_run += 1
            A = BitArray.random(size); B = BitArray.random(size)
            lin_pred = fscx(A, zero) ^ nl_fscx_v1(zero, B)
            if nl_fscx_v1(A, B) != lin_pred:
                violations += 1
        # Period check: no period in 4*n steps
        cap = 4 * size; no_period = 0; n2_run = 0
        for _ in _trange(N2):
            n2_run += 1
            A = BitArray.random(size); B = BitArray.random(size)
            cur = nl_fscx_v1(A, B); found = False
            for _ in range(1, cap):
                cur = nl_fscx_v1(cur, B)
                if cur == A: found = True; break
            if not found: no_period += 1
        status = "PASS" if violations == n1_run and no_period >= n2_run * 95 // 100 else "FAIL"
        print(f"    bits={size:3d}  linearity violations={violations}/{n1_run}  "
              f"no-period={no_period}/{n2_run}  [{status}]")
    print()


def test_nl_fscx_v2_bijective_inverse():
    # NL-FSCX v2 must be bijective in A for all B (non-bijective count = 0),
    # and the closed-form inverse must be correct for N random (A,B) pairs.
    print("[11] NL-FSCX v2 bijectivity and exact inverse  [PQC-EXT]")
    for size in SIZES:
        N1 = _iters(500); N2 = _iters(1000); N3 = _iters(500)
        # Bijectivity: map A -> nl_fscx_v2(A, B) must be injective for fixed B
        non_bij = 0; n1_run = 0
        for _ in _trange(N1):
            n1_run += 1
            B    = BitArray.random(size)
            seen = {}
            for _ in range(min(256, 1 << min(size, 8))):
                A   = BitArray.random(size)
                out = nl_fscx_v2(A, B).uint
                if out in seen and seen[out] != A.uint:
                    non_bij += 1; break
                seen[out] = A.uint
        # Inverse correctness
        inv_ok = 0; n2_run = 0
        for _ in _trange(N2):
            n2_run += 1
            A = BitArray.random(size); B = BitArray.random(size)
            if nl_fscx_v2_inv(nl_fscx_v2(A, B), B) == A:
                inv_ok += 1
        # Non-linearity check
        zero = BitArray(size, 0)
        nl_ok = 0; n3_run = 0
        for _ in _trange(N3):
            n3_run += 1
            A = BitArray.random(size); B = BitArray.random(size)
            if nl_fscx_v2(A, B) != BitArray(size,
               (fscx(A, zero).uint ^ nl_fscx_v2(zero, B).uint)):
                nl_ok += 1
        status = "PASS" if non_bij == 0 and inv_ok == n2_run and nl_ok >= n3_run * 98 // 100 else "FAIL"
        print(f"    bits={size:3d}  collisions={non_bij}/{n1_run}  inv={inv_ok}/{n2_run}  "
              f"nonlinear={nl_ok}/{n3_run}  [{status}]")
    print()


def test_hske_nl_a1_correctness():
    # HSKE-NL-A1 counter-mode with per-session nonce: N random; base = K XOR N.
    # keystream[i] = nl_fscx_revolve_v1(ROL(base, n/8), base XOR i, 3n/4).
    print("[12] HSKE-NL-A1 counter-mode correctness: D == P  [PQC-EXT]")
    for size in SIZES:
        iv = 3 * size // 4; ok = 0; n_run = 0   # 3n/4 since v10.0.0 (TODO #347)
        for trial in _trange(_iters(1000)):
            n_run += 1
            K    = BitArray.random(size)
            N    = BitArray.random(size)                 # per-session nonce
            P    = BitArray.random(size)
            base = BitArray(size, K.uint ^ N.uint)       # session key base
            ctr  = trial % (1 << min(size, 16))
            B    = BitArray(size, base.uint ^ ctr)
            ks   = nl_fscx_revolve_v1(BitArray(size, base.rotated(size // 8).uint ^ (_RNL_KDF_DC_256 >> (256 - size))), B, iv)
            C    = BitArray(size, P.uint ^ ks.uint)
            D    = BitArray(size, C.uint ^ ks.uint)
            if D == P: ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  {ok:4d} / {n_run} correct  [{status}]")
    print()


def test_hske_nl_a2_correctness():
    # HSKE-NL-A2 revolve mode: E = nl_fscx_revolve_v2(P, K, r);
    # D = nl_fscx_revolve_v2_inv(E, K, r) must equal P.
    # Default 50 trials: nl_fscx_v2_inv calls M^{n/2-1} per step — O(n^2) fscx ops total.
    print("[13] HSKE-NL-A2 revolve-mode correctness: D == P  [PQC-EXT]")
    for size in SIZES:
        rv = r_val(size); ok = 0; n_run = 0
        for _ in _trange(_iters(50)):
            n_run += 1
            K = BitArray.random(size); P = BitArray.random(size)
            E = nl_fscx_revolve_v2(P, K, rv)
            D = nl_fscx_revolve_v2_inv(E, K, rv)
            if D == P: ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  {ok:3d} / {n_run:3d} correct  [{status}]")
    print()


def test_hkex_rnl_correctness():
    # HKEX-RNL: both parties must derive equal raw key bits K_raw (near-certainty
    # at the chosen parameters) and equal final sk after NL-FSCX KDF.
    # Uses RNL_SIZES (smaller than KEYBITS) for performance.
    # Production size is n=256; error probability is negligible at n>=64, b=1.
    #
    # Protocol: one party generates a_rand and transmits it in the clear; both
    # derive the shared m_blind = m_base + a_rand and compute individual public keys
    # C = round_p(m_blind · s).  Agreement holds by ring commutativity:
    # s_A·(m_blind·s_B) = s_B·(m_blind·s_A).  See §11.4.2 of SecurityProofs-4.md.
    print("[14] HKEX-RNL key agreement: K_raw_A == K_raw_B / sk_A == sk_B  [PQC-EXT]")
    print(f"     (ring sizes {RNL_SIZES}; Peikert reconciliation — expect 100% agreement)")
    for n_rnl in RNL_SIZES:
        m_base = _rnl_m_poly(n_rnl)
        ok_raw = 0; ok_sk = 0; n_run = 0
        for _ in _trange(_iters(200)):
            n_run += 1
            a_rand  = _rnl_rand_poly(n_rnl, RNLQ)
            m_blind = _rnl_poly_add(m_base, a_rand, RNLQ)   # shared public polynomial
            s_A, C_A = _rnl_keygen(m_blind, n_rnl, RNLQ, RNLP)
            s_B, C_B = _rnl_keygen(m_blind, n_rnl, RNLQ, RNLP)
            K_A, hint_A = _rnl_agree(s_A, C_B, RNLQ, RNLP, RNLPP, n_rnl, n_rnl)
            K_B         = _rnl_agree(s_B, C_A, RNLQ, RNLP, RNLPP, n_rnl, n_rnl, hint_A)
            if K_A == K_B: ok_raw += 1
            sk_A = nl_fscx_revolve_v1(BitArray(n_rnl, K_A.rotated(n_rnl // 8).uint ^ (_RNL_KDF_DC_256 >> (256 - n_rnl))), K_A, n_rnl // 4)
            sk_B = nl_fscx_revolve_v1(BitArray(n_rnl, K_B.rotated(n_rnl // 8).uint ^ (_RNL_KDF_DC_256 >> (256 - n_rnl))), K_B, n_rnl // 4)
            if sk_A == sk_B: ok_sk += 1
        status = "PASS" if ok_raw == n_run else "FAIL"
        print(f"    n={n_rnl:3d}  raw agree={ok_raw}/{n_run}  sk agree={ok_sk}/{n_run}  [{status}]")
    print()


def test_hpks_nl_correctness():
    # HPKS-NL: Schnorr with the HFSCX-256-DS challenge (TODO #348, v12.0.0;
    # NL-FSCX v1 until v11.x).
    # Sign:   k random; R=g^k; e=HFSCX-256-DS(0x30, R || P), high n bits;
    #         s=(k-a*e) mod ord
    # Verify: g^s * C^e == R
    print("[15] HPKS-NL correctness: g^s · C^e == R (HFSCX-256-DS challenge)  [PQC-EXT]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); iv = i_val(size); ord_ = (1 << size) - 1; ok = 0; n_run = 0
        for _ in _trange(_iters(GF_TRIALS)):
            n_run += 1
            a     = BitArray.random(size)
            C_int = gf_pow(GF_GEN, a.uint, poly, size)
            pt    = BitArray.random(size)
            k     = BitArray.random(size)
            R_int = gf_pow(GF_GEN, k.uint, poly, size)
            R_b   = BitArray(size, R_int)
            e     = BitArray(size, int.from_bytes(
                _hfscx_256_ds(0x30, R_b.bytes + pt.bytes), 'big') >> (256 - size))
            s     = (k.uint - a.uint * e.uint) % ord_
            lhs   = gf_mul(gf_pow(GF_GEN, s,      poly, size),
                           gf_pow(C_int,  e.uint,  poly, size), poly, size)
            if lhs == R_int: ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  {ok:4d} / {n_run} verified  [{status}]")
    print()


def test_hpke_nl_correctness():
    # HPKE-NL: El Gamal + NL-FSCX v2 encryption.
    # Bob:   enc=C^r; E=nl_fscx_revolve_v2(P, enc, I)
    # Alice: dec=R^a=enc; D=nl_fscx_revolve_v2_inv(E, dec, I) must equal P.
    print("[16] HPKE-NL correctness: D == P (NL-FSCX v2 encrypt/decrypt)  [PQC-EXT]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); iv = i_val(size); ok = 0; n_run = 0
        for _ in _trange(_iters(GF_TRIALS)):
            n_run += 1
            a   = BitArray.random(size); pt = BitArray.random(size)
            C   = gf_pow(GF_GEN, a.uint, poly, size)
            r   = BitArray.random(size)
            R   = gf_pow(GF_GEN, r.uint, poly, size)
            enc = BitArray(size, gf_pow(C, r.uint, poly, size))
            E   = nl_fscx_revolve_v2(pt, enc, iv)
            dec = BitArray(size, gf_pow(R, a.uint, poly, size))
            D   = nl_fscx_revolve_v2_inv(E, dec, iv)
            if D == pt: ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  {ok:3d} / {n_run} decrypted  [{status}]")
    print()


def test_hpks_stern_f_correctness():
    print("[17] HPKS-Stern-F sign/verify correctness  [CODE-BASED PQC]")
    SDF_SIZES  = [32, 64, 128, 256]
    SDF_ROUNDS = 8        # reduced for speed; 219 needed for 128-bit soundness
    SDF_TRIALS = 20
    for size in SDF_SIZES:
        ok = 0; n_run = 0
        for _ in _trange(_iters(SDF_TRIALS)):
            n_run += 1
            sf_seed, sf_e, sf_syn = stern_f_keygen(size)
            msg = BitArray.random(size)
            sig = hpks_stern_f_sign(msg, sf_e, sf_seed, sf_syn, size, SDF_ROUNDS)
            if hpks_stern_f_verify(msg, sig, sf_seed, sf_syn, size):
                ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d} rounds={SDF_ROUNDS}  {ok:3d}/{n_run} verified  [{status}]")
    # Eve bypass: random signature should not verify
    size = 32; sf_seed, sf_e, sf_syn = stern_f_keygen(size)
    decoy = BitArray.random(size)
    fake_pi = BitArray.random(size); fake_r = _csprng_weight_t(size, max(2, size//16))  # SA-07
    fake_c0 = _stern_hash(size, fake_pi, BitArray(size, 0))
    fake_c1 = _stern_hash(size, BitArray(size, fake_r))
    fake_c2 = _stern_hash(size, BitArray(size, 0))
    fake_commits = [(fake_c0, fake_c1, fake_c2)] * SDF_ROUNDS
    fake_chal = [0] * SDF_ROUNDS
    # WELL-TYPED on purpose (TODO #316).  A real b = 0 response is a pair of
    # ints, and this pair carried a BitArray in its first slot until v9.5.2 --
    # harmless while the verifier rejected at the CHALLENGE check, which it
    # does unless every recomputed challenge is 0, i.e. (1/3)^SDF_ROUNDS =
    # 1.5e-5 of runs.  On that branch `BitArray(n, sr)` raised TypeError and
    # took the whole harness down, so the assertion was a sampled gate whose
    # failure mode was a crash rather than a [FAIL] line.  Typed correctly the
    # verifier RUNS the b = 0 branch and rejects on the merits -- c1 was built
    # without ds=2, and #298's wt(respA ^ respB) == t binding fails at weight 0
    # -- so the check is deterministic and strictly stronger: it now exercises
    # the branch it used to crash through.  Measured: 0 accepted and 0 raised
    # in 6000 forgeries at rounds = 1, where that branch is reached ~2000 times.
    fake_resp  = [(fake_r, fake_r)] * SDF_ROUNDS
    eve_sig = (fake_commits, fake_chal, fake_resp)
    eve_ok = hpks_stern_f_verify(decoy, eve_sig, sf_seed, sf_syn, size)
    print(f"    Eve forge attempt: {'PASS (rejected)' if not eve_ok else 'FAIL (accepted!)'}")
    print()


def test_hpke_stern_f_correctness():
    print("[18] HPKE-Stern-F encap/decap correctness  [CODE-BASED PQC]")
    SDF_TRIALS_KEM = _iters(30)
    # N=32: brute-force decap (full decoder path; C(32,2)=496 candidates).
    #
    # A weight-2 code of length 32 with a 16-bit syndrome is NOT uniquely
    # decodable: C(32,2)=496 error vectors land in 2^16 syndromes, so the
    # birthday model predicts ~1.87 colliding pairs per key and 43% of keys
    # carry at least one.  Measured over 5000 keys: 0.76% of weight-2 vectors
    # share a syndrome and 0.38% decode to a different e' -- which made this
    # line report [FAIL] on 7.4% of runs, a failure nothing propagated until
    # TODO #233 added the exit gate.  Brute force is not wrong when it returns
    # the other preimage; the parameters are simply ambiguous, so those trials
    # are counted and reported separately rather than scored.
    size = 32; ok = 0; n_run = 0; ambiguous = 0; bad = 0
    for _ in _trange(SDF_TRIALS_KEM):
        n_run += 1
        sf_seed, _sf_e, _sf_syn = stern_f_keygen(size)
        K_enc, ct, e_p = hpke_stern_f_encap_with_e(sf_seed, size)
        K_dec = hpke_stern_f_decap(ct, sf_seed, size)
        if K_dec is not None and K_dec == K_enc:
            ok += 1
        else:
            first = stern_f_first_preimage(ct, sf_seed, size)
            # A decode that returns a *different* weight-t preimage of the
            # same syndrome is the code being ambiguous, not the decoder
            # being wrong.  Anything else -- including no preimage at all,
            # which cannot happen since e_p is one -- is a real failure.
            if first is not None and first != e_p:
                ambiguous += 1
            else:
                bad += 1
    status = "PASS" if bad == 0 else "FAIL"
    print(f"    bits={size:3d}  brute-force decap  {ok:3d}/{n_run} agreed"
          f"  ({ambiguous} ambiguous syndrome"
          f"{'' if ambiguous == 1 else 's'}, not a failure)  [{status}]")
    # N=32,64,128,256: known-e' decap (verifies key derivation at all sizes)
    for size in [32, 64, 128, 256]:
        ok = 0; n_run = 0
        for _ in _trange(_iters(SDF_TRIALS_KEM)):
            n_run += 1
            sf_seed, _sf_e, _sf_syn = stern_f_keygen(size)
            K_enc, ct, e_p = hpke_stern_f_encap_with_e(sf_seed, size)
            K_dec = hpke_stern_f_decap_known(e_p, sf_seed, size)
            if K_dec == K_enc:
                ok += 1
        status = "PASS" if ok == n_run else "FAIL"
        print(f"    bits={size:3d}  known-e' decap     {ok:3d}/{n_run} agreed  [{status}]")
    print()


def test_hpks_stern_ring_correctness():
    # TODO #415: one Stern proof over the ring's block-diagonal statement.  The
    # accept-control is the honest verify; the ring is also verified reversed
    # (the signature binds the canonical ring, not the order given).  Refused:
    # the signature on another message, with one byte flipped, and a sign
    # attempt with another member's secret.  This harness's copy is held to the
    # SHIPPED suite both ways (CLAUDE.md, TODO #416): one fixed stream gives the
    # two signers the same bytes, each verifier accepts the other's signature,
    # and the tamper refusals are asserted against the shipped verifier too.
    N_SDF = 64; SDF_RING_ROUNDS = 8; RING_K = 3
    print(f"[20] HPKS-Ring: one Stern proof over the ring, k={RING_K}, N={N_SDF}, rounds={SDF_RING_ROUNDS}  [CODE-BASED RING SIG]")
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_ring", _p)
        _m = _ilu.module_from_spec(_sp); _sp.loader.exec_module(_m)
    except Exception:                             # pragma: no cover
        _m = None
    n_req = _iters(3)
    ok = ordf = other = tam = wrong = same = cross = 0
    n_run = 0
    for i in _trange(n_req):
        n_run += 1
        keys = [stern_f_keygen(N_SDF) for _ in range(RING_K)]
        ring = [(sd, sy) for sd, _e, sy in keys]
        j = i % RING_K
        msg = os.urandom(32)
        sig = hpks_stern_ring_sign_local(msg, keys[j][1], j, ring, N_SDF, SDF_RING_ROUNDS)
        if hpks_stern_ring_verify_local(msg, sig, ring, N_SDF, SDF_RING_ROUNDS):
            ok += 1
            ordf += hpks_stern_ring_verify_local(msg, sig, ring[::-1], N_SDF, SDF_RING_ROUNDS)
            bad_msg = bytes([msg[0] ^ 1]) + msg[1:]
            bad_sig = bytearray(sig); bad_sig[len(sig) // 2] ^= 1
            lo = not hpks_stern_ring_verify_local(bad_msg, sig, ring, N_SDF, SDF_RING_ROUNDS)
            lt = not hpks_stern_ring_verify_local(msg, bytes(bad_sig), ring, N_SDF, SDF_RING_ROUNDS)
            if _m is not None:
                lo = lo and not _m.hpks_stern_ring_verify(bad_msg, sig, ring, N_SDF, SDF_RING_ROUNDS)
                lt = lt and not _m.hpks_stern_ring_verify(msg, bytes(bad_sig), ring, N_SDF, SDF_RING_ROUNDS)
            other += lo; tam += lt
        try:
            hpks_stern_ring_sign_local(msg, keys[(j + 1) % RING_K][1], j, ring, N_SDF, SDF_RING_ROUNDS)
        except ValueError:
            wrong += 1
        if _m is not None:
            # one stream, two signers: the same bytes; and each verifier
            # accepts the other's signature
            stream = os.urandom(SDF_RING_ROUNDS * (RING_K * N_SDF // 8 + 1 + 96))
            def _signed_by(fn):
                buf = [0]
                real = os.urandom
                def rd(nbytes):
                    out = stream[buf[0]:buf[0] + nbytes]; buf[0] += nbytes
                    return out
                os.urandom = rd
                try:
                    return fn(msg, keys[j][1], j, ring, N_SDF, SDF_RING_ROUNDS)
                finally:
                    os.urandom = real
            mine, theirs = _signed_by(hpks_stern_ring_sign_local), _signed_by(_m.hpks_stern_ring_sign)
            same += mine == theirs
            cross += (_m.hpks_stern_ring_verify(msg, sig, ring, N_SDF, SDF_RING_ROUNDS)
                      and hpks_stern_ring_verify_local(msg, _m.hpks_stern_ring_sign(
                          msg, keys[j][1], j, ring, N_SDF, SDF_RING_ROUNDS), ring, N_SDF, SDF_RING_ROUNDS))
    vs = (f"vs shipped suite: {same} / {n_run} identical under one stream, {cross} / {n_run} cross-verified"
          if _m is not None else "vs shipped suite: n/a (suite not importable)")
    good = (ok == n_run and ordf == n_run and other == n_run and tam == n_run and wrong == n_run
            and (_m is None or (same == n_run and cross == n_run)))
    print(f"    {ok} / {n_run} ring-verified, {ordf} / {n_run} in reversed order; refused: "
          f"{other} / {n_run} other message, {tam} / {n_run} tampered, {wrong} / {n_run} wrong secret")
    print(f"    {vs}  [{'PASS' if good else 'FAIL'}]\n")


def test_hfscx_256():
    print("[19] HFSCX-256-DM hash — output length, known-answer, determinism, "
          "collision sanity, block boundaries, keyed MAC  [HASH]")

    # Known-answer tests (KAT) — pre-computed from the reference implementation
    KAT = [
        (b'',
         'd792dc35810d35b9ceef7c769e3e4f04'
         '2e687c92484a26204f7333c5c9b7df46'),
        (b'a',
         'b6e2037cb2bff05ad287a88157b3b0d5'
         'ca8a8805a3665de789b70098e1f37038'),
        (b'abc',
         '48a823e80b4d0f86a319bbe5518ff5f1'
         'ab8561a785b731328095b4efaccacf94'),
        (b'a' * 33,
         'df7157af2d044a299c8df3c652073ee8'
         '1205c8299f407fb58fd9e59d515870b0'),
    ]
    kat_ok = True
    for msg, expected in KAT:
        got = hfscx_256(msg).hex()
        if got != expected:
            print(f"    KAT FAIL for {msg!r}: got {got}")
            kat_ok = False
    print(f"    Known-answer tests ({len(KAT)} vectors) [{'PASS' if kat_ok else 'FAIL'}]")

    # Output length: always 32 bytes regardless of input size
    len_ok = all(len(hfscx_256(b'\xaa' * sz)) == 32 for sz in [0, 1, 31, 32, 33, 63, 64, 65])
    print(f"    Output always 32 bytes [{'PASS' if len_ok else 'FAIL'}]")

    # Determinism: same input always gives same digest
    n_det = _iters(200)
    det_fail = 0; det_run = 0
    for _ in _trange(n_det):
        det_run += 1
        data = os.urandom(random.randint(0, 128))
        if hfscx_256(data) != hfscx_256(data):
            det_fail += 1
    print(f"    Determinism: {det_run - det_fail}/{det_run} consistent "
          f"[{'PASS' if det_fail == 0 else 'FAIL'}]")

    # Collision sanity: distinct random inputs rarely collide
    n_coll = _iters(500)
    collisions = 0; coll_run = 0
    for _ in _trange(n_coll):
        coll_run += 1
        a = os.urandom(random.randint(0, 64))
        b_bytes = os.urandom(random.randint(0, 64))
        if a != b_bytes and hfscx_256(a) == hfscx_256(b_bytes):
            collisions += 1
    print(f"    Collision sanity: {collisions}/{coll_run} collisions found "
          f"[{'PASS' if collisions == 0 else 'FAIL'}]")

    # Block boundary sensitivity: inputs near 32/64-byte boundaries produce different hashes
    boundary_ok = True
    for ref_len in [31, 32, 33, 63, 64, 65]:
        data = os.urandom(ref_len)
        if hfscx_256(data) == hfscx_256(data + b'\x00'):
            boundary_ok = False
    print(f"    Block boundary sensitivity [{'PASS' if boundary_ok else 'FAIL'}]")

    # Keyed MAC domain separation: keyed hash differs from bare hash and from other keys
    iv_const = int.from_bytes(_HFSCX256_IV_BYTES, 'big')
    mac_sep_ok = True
    same_key_ok = True
    for _ in range(50):
        data = os.urandom(random.randint(0, 64))
        key  = BitArray(256, int.from_bytes(os.urandom(32), 'big'))
        mac_iv = BitArray(256, key.uint ^ iv_const)
        bare   = hfscx_256(data)
        tag1   = hfscx_256(data, iv=mac_iv)
        tag2   = hfscx_256(data, iv=mac_iv)
        if bare == tag1:
            mac_sep_ok = False
        if tag1 != tag2:
            same_key_ok = False
    print(f"    Keyed MAC differs from bare hash [{'PASS' if mac_sep_ok else 'FAIL'}]")
    print(f"    Keyed MAC deterministic (same key) [{'PASS' if same_key_ok else 'FAIL'}]")
    print()


# ---------------------------------------------------------------------------
# Security tests [20]-[21]: ZKP-RNL and ZKP-NL
# ---------------------------------------------------------------------------

ZKP_MSG  = b"Herradura ZKP test"
ZKP_MSG2 = b"Herradura ZKP tamper"


def test_zkp_rnl_correctness():
    print("[21] ZKP-RNL Sigma-protocol completeness + tamper-rejection  [PQC-EXT]")
    fs_any = False
    for n in [32, 256]:
        N = _iters(5)
        ok_verify = 0; ok_tamper = 0; n_run = 0
        ok_wrongkey = 0; ok_wtamper = 0; ok_ztamper = 0
        # THE TWO FIAT-SHAMIR-BINDING CHEATS GET THEIR OWN WIDTH (TODO #330).
        # ok_tamper (verify under a different message) and ok_wtamper (verify
        # against a tampered commitment) both require the verifier's RECOMPUTED
        # challenge to DIFFER, so each turns on a CHALLENGE COLLISION -- and the
        # challenge is a weight-t signed sparse polynomial, so its space is
        # comb(n, t) * 2**t: 575 360 at n = 32, t = 4, against about 2**96 at
        # n = 256, t = 16.  At n = 32 that is 1/575360 per trial per case, which
        # is exactly the 8.7e-6 TODO #321 recorded for the w case after taking
        # this row off `exact` -- and the MESSAGE case, which that record did
        # not cover, FIRED in CI.
        # ON A COLLISION THE VERIFIER IS RIGHT TO ACCEPT: the proof genuinely is
        # valid for the second message, so scoring the accept as a rejection
        # failure scores the verifier for being correct.  Measured witness at a
        # reduced t = 1, where the space is 64: 28 wrong-message accepts in 2000
        # trials, 28 challenge collisions, and the two sets were THE SAME 28 --
        # exactly, no exceptions.
        # The remedy is TODO #310's for [53] ("give it its own round count") on
        # the WIDTH axis, and it adopts the port that was already right:
        # SelfTest.java's [30] runs at n = 256 only and so never had the defect
        # (#294's and #296's precedent).  The other two cheats are exact at BOTH
        # widths and stay at both: wrongkey and z_tamper are caught by the
        # residual-norm check, where the perturbation is full-range garbage in
        # every coefficient, about 1e-93 over n of them.  A case that did not
        # run keeps its OWN denominator so it cannot be scored (TODO #291).
        fs_bound = n >= 256
        n_fs = 0
        if fs_bound:
            fs_any = True
        m_base = _rnl_m_poly(n)
        for _ in _trange(N):
            n_run += 1
            a_rand  = _rnl_rand_poly(n, RNLQ)
            m_blind = _rnl_poly_add(m_base, a_rand, RNLQ)
            s, C    = _rnl_keygen(m_blind, n, RNLQ, RNLP)
            try:
                w, c, z = _rnl_sigma_sign(s, m_blind, C, n, ZKP_MSG)
            except RuntimeError:
                n_run -= 1; continue
            if _rnl_sigma_verify(m_blind, C, n, ZKP_MSG, w, c, z):
                ok_verify += 1
            if fs_bound:
                n_fs += 1
                if not _rnl_sigma_verify(m_blind, C, n, ZKP_MSG2, w, c, z):
                    ok_tamper += 1
            # Structured cheats (TODO #94):
            # (a) wrong-key witness: honest signer algorithm run with a fresh
            #     s' != s against the original public key C — must not verify.
            s2, _C2 = _rnl_keygen(m_blind, n, RNLQ, RNLP)
            try:
                w2, c2, z2 = _rnl_sigma_sign(s2, m_blind, C, n, ZKP_MSG)
                if not _rnl_sigma_verify(m_blind, C, n, ZKP_MSG, w2, c2, z2):
                    ok_wrongkey += 1
            except RuntimeError:
                ok_wrongkey += 1   # rejection-limit on a wrong key is also a reject
            # (b) tampered commitment w — must fail Fiat-Shamir re-derivation.
            if fs_bound:
                w_t = list(w); w_t[0] += 1
                if not _rnl_sigma_verify(m_blind, C, n, ZKP_MSG, w_t, c, z):
                    ok_wtamper += 1
            # (c) perturbed response z (FS check still passes; the residual
            #     norm check must catch it).
            z_t = list(z); z_t[0] += 1
            if not _rnl_sigma_verify(m_blind, C, n, ZKP_MSG, w, c, z_t):
                ok_ztamper += 1
        # n_run > 0 is load-bearing (TODO #316).  _rnl_sigma_sign raises
        # RuntimeError when rejection sampling exhausts its 1000 attempts, and
        # this loop correctly decrements n_run and continues -- so if EVERY
        # trial exhausted, all five counters and n_run would be 0 and the five
        # comparisons below would all hold, printing 0/0 [PASS].  That is
        # TODO #291's rule (a section that did not run must not be scored) in
        # the shape TODO #300 found in qcmdpc_bgf_failure_rate.py: a gate that
        # cannot fail.  Not reachable at these parameters -- 0 exhaustions in
        # 1166 signs at n=32 and 136 at n=256 -- but _sigma_params' own comment
        # records 72% exhaustion at t=64, so the margin is a parameter choice
        # rather than a property.
        exp_fs = n_run if fs_bound else 0
        all_ok = (n_run > 0 and
                  ok_verify == n_run and
                  ok_wrongkey == n_run and ok_ztamper == n_run and
                  ok_tamper == n_fs and ok_wtamper == n_fs and
                  n_fs == exp_fs)
        status = "PASS" if all_ok else "FAIL"
        # A skipped case prints n/a rather than 0/0, so "did not run" and "ran
        # and scored zero" are distinguishable in the output as well as in the
        # verdict (TODO #291).
        tbuf = f"{ok_tamper}/{n_fs}" if fs_bound else "n/a"
        wbuf = f"{ok_wtamper}/{n_fs}" if fs_bound else "n/a"
        print(f"    n={n:3d}  verify={ok_verify}/{n_run}  tamper_reject={tbuf}"
              f"  wrongkey_reject={ok_wrongkey}/{n_run}"
              f"  w_tamper={wbuf}  z_tamper={ok_ztamper}/{n_run}"
              f"  [{status}]")
    # THE POSITIVE HALF OF THE WIDTH GATE (TODO #330).  Skipping the two
    # Fiat-Shamir cheats where the challenge space makes them sampled is only
    # sound while SOME width still runs them; widening the gate to skip
    # everywhere would otherwise satisfy every assertion above by asserting
    # nothing, which is TODO #234's vacuous pass.
    if not fs_any:
        print("    no width ran the Fiat-Shamir binding cheats, so this test "
              "asserted nothing about message or commitment binding  [FAIL]")
    print()


def test_zkp_nl_correctness():
    print("[22] ZKP-NL (ZKBoo) completeness + tamper-rejection  [PQC-EXT]")
    zkp_nl_rounds = 16
    for n in [32, 64]:
        N = _iters(5)
        ok_verify = 0; ok_tamper = 0; n_run = 0
        for _ in _trange(N):
            n_run += 1
            A, B, y = _zkp_nl_keygen(n)
            proof = _zkp_nl_prove(A, B, y, n, zkp_nl_rounds, ZKP_MSG)
            if _zkp_nl_verify(B, y, n, zkp_nl_rounds, ZKP_MSG, proof):
                ok_verify += 1
            # tamper: flip one bit in com_1[0]
            tampered = [dict(r) for r in proof]
            c1 = bytearray(tampered[0]['com_1'])
            c1[0] ^= 1
            tampered[0] = dict(tampered[0])
            tampered[0]['com_1'] = bytes(c1)
            if not _zkp_nl_verify(B, y, n, zkp_nl_rounds, ZKP_MSG, tampered):
                ok_tamper += 1
        status = "PASS" if (ok_verify == n_run and ok_tamper == n_run) else "FAIL"
        print(f"    n={n:2d}  rounds={zkp_nl_rounds}  verify={ok_verify}/{n_run}"
              f"  tamper_reject={ok_tamper}/{n_run}  [{status}]")
    print()


# Security tests [22]-[24]: FPE / Tweakable / Accumulator (78.A/B/J)
# ---------------------------------------------------------------------------

def test_fpe_correctness():
    print("[23] FPE (78.A) encrypt→decrypt round-trip  [NEW]")
    N = _iters(1000); ok = 0; n_run = 0
    for _ in _trange(N):
        n_run += 1
        P   = BitArray.random(_KEYBITS)
        key = BitArray.random(_KEYBITS).bytes
        ctx = BitArray.random(64).bytes
        C = fpe_encrypt_test(P, key, ctx)
        D = fpe_decrypt_test(C, key, ctx)
        if D.uint == P.uint:
            ok += 1
    status = "PASS" if ok == n_run else "FAIL"
    print(f"    {ok} / {n_run} round-trips correct  [{status}]")
    print()


def test_twk_correctness():
    print("[24] Tweakable wide-block cipher (78.B) encrypt→decrypt round-trip  [NEW]")
    N = _iters(1000); ok = 0; n_run = 0
    for _ in _trange(N):
        n_run += 1
        P      = BitArray.random(_KEYBITS)
        key    = BitArray.random(_KEYBITS).bytes
        sector = random.getrandbits(64)
        bidx   = random.getrandbits(32)
        C = twk_encrypt_test(P, key, sector, bidx)
        D = twk_decrypt_test(C, key, sector, bidx)
        if D.uint == P.uint:
            ok += 1
    status = "PASS" if ok == n_run else "FAIL"
    print(f"    {ok} / {n_run} round-trips correct  [{status}]")
    print()


def test_accumulator_correctness():
    print("[25] Cryptographic Accumulator (78.J) — Merkle proof  [NEW]")
    sizes = [1, 2, 4, 8, 16]
    total = ok_valid = ok_reject = 0
    for n in sizes:
        leaves = [haccum_leaf_test(BitArray.random(64).bytes) for _ in range(n)]
        root   = haccum_root_test(leaves)
        for idx in range(n):
            proof = haccum_prove_test(leaves, idx)
            if haccum_verify_test(root, leaves[idx], proof, idx):
                ok_valid += 1
            # tamper: flip a byte in the first sibling hash
            if proof:
                tampered = [bytearray(s) for s in proof]
                tampered[0][0] ^= 0xFF
                tampered_list = [bytes(s) for s in tampered]
                if not haccum_verify_test(root, leaves[idx], tampered_list, idx):
                    ok_reject += 1
            else:
                ok_reject += 1  # n=1: empty proof, tamper not applicable
            total += 1
    status = "PASS" if ok_valid == total and ok_reject == total else "FAIL"
    print(f"    valid={ok_valid}/{total}  tamper_reject={ok_reject}/{total}  [{status}]")
    print()


def test_masked_hske():
    print("[26] Masked HSKE (78.H) — GF(2)-linearity masking correctness  [NEW]")
    N = _iters(200)
    ok = 0; n_run = 0
    for _ in _trange(N):
        n_run += 1
        pt   = BitArray.random(_KEYBITS)
        key  = BitArray.random(_KEYBITS)
        mask = BitArray.random(_KEYBITS)
        ct  = fscx_revolve_masked_test(pt,  key, mask, _I_VALUE)
        rec = fscx_revolve_masked_test(ct,  key, mask, _R_VALUE)
        if rec.uint == pt.uint:
            ok += 1
    status = "PASS" if ok == n_run else "FAIL"
    print(f"    round-trips={ok}/{n_run}  [{status}]")
    # linearity check: F(A⊕r,B,n) ⊕ F(r,0,n) == F(A,B,n)
    zero = BitArray(_KEYBITS, 0)
    lin_ok = 0
    for _ in range(min(N, 100)):
        A  = BitArray.random(_KEYBITS)
        B  = BitArray.random(_KEYBITS)
        r  = BitArray.random(_KEYBITS)
        direct   = fscx_revolve(A, B, _I_VALUE)
        am       = BitArray(_KEYBITS, A.uint ^ r.uint)
        masked   = BitArray(_KEYBITS,
                            fscx_revolve(am, B, _I_VALUE).uint ^ fscx_revolve(r, zero, _I_VALUE).uint)
        if masked.uint == direct.uint:
            lin_ok += 1
    lin_status = "PASS" if lin_ok == min(N, 100) else "FAIL"
    print(f"    linearity={lin_ok}/{min(N, 100)}  [{lin_status}]")
    print()


def test_ratchet_forward_secrecy():
    print("[27] Ratchet (78.C) — forward secrecy & key uniqueness  [NEW]")
    steps = min(_iters(20), 20)
    seeds_tested = 5; all_ok = True
    for trial in range(seeds_tested):
        seed  = f"test-seed-{trial}".encode()
        state = ratchet_init_test(seed)
        keys  = []
        for _ in range(steps):
            state, mk = ratchet_advance_test(state)
            keys.append(mk)
        if len(set(keys)) < len(keys):
            all_ok = False
            print(f"    trial {trial}: duplicate message key!")
    # forward secrecy: two seeds must not converge in <steps
    state1 = ratchet_init_test(b"seed-alice")
    state2 = ratchet_init_test(b"seed-bob")
    diverge = True
    for _ in range(steps):
        state1, _ = ratchet_advance_test(state1)
        state2, _ = ratchet_advance_test(state2)
        if state1.uint == state2.uint:
            diverge = False
    status = "PASS" if all_ok and diverge else "FAIL"
    print(f"    key_uniqueness={'PASS' if all_ok else 'FAIL'}  "
          f"divergence={'PASS' if diverge else 'FAIL'}  [{status}]")
    print()


_AEAD_N, _AEAD_BLEN, _AEAD_STEPS = 256, 32, 192   # 3n/4 (TODO #347)
_AEAD_DS = b'HSKE-NL-AEAD-v1'


def _aead_parts(key, nonce):
    n, steps = _AEAD_N, _AEAD_STEPS
    base    = BitArray(n, key.uint ^ nonce.uint)
    seed    = BitArray(n, base.rotated(n // 8).uint ^ _RNL_KDF_DC_256)
    mac_key = nl_fscx_revolve_v1(seed.rotated(n // 4), base, steps)
    mac_iv  = BitArray(n, mac_key.uint ^ int.from_bytes(_HFSCX256_IV_BYTES, 'big'))
    return base, seed, mac_iv


def _aead_xor_ks(seed, base, data):
    blen, steps = _AEAD_BLEN, _AEAD_STEPS
    out = bytearray()
    for i in range((len(data) + blen - 1) // blen):
        ks   = nl_fscx_revolve_v1(seed, BitArray(_AEAD_N, base.uint ^ i), steps)
        out += bytes(d ^ k for d, k in zip(data[i*blen:(i+1)*blen],
                                           ks.uint.to_bytes(blen, 'big')))
    return bytes(out)


def _aead_tag(mac_iv, nonce, ad, ct):
    data = (_AEAD_DS + nonce.uint.to_bytes(_AEAD_BLEN, 'big')
            + len(ad).to_bytes(8, 'big') + ad
            + len(ct).to_bytes(8, 'big') + ct)
    return hfscx_256(data, iv=mac_iv)


def aead_encrypt(key, nonce, ad, pt):
    base, seed, mac_iv = _aead_parts(key, nonce)
    ct = _aead_xor_ks(seed, base, pt)
    return ct, _aead_tag(mac_iv, nonce, ad, ct)


def aead_decrypt(key, nonce, ad, ct, tag):
    base, seed, mac_iv = _aead_parts(key, nonce)
    if _aead_tag(mac_iv, nonce, ad, ct) != tag:
        return None
    return _aead_xor_ks(seed, base, ct)


# TODO #430: HSKE-NL-A3-AEAD.  Same names and signatures as the suite's, so
# check_suite_parity.py's census holds this copy to the shipped encrypt and
# cross-verifies the decrypt both ways against the SHIPPED one.
#   K_enc = HFSCX-256-DS(0x33, 0x01 || K);  K_mac = HFSCX-256-DS(0x33, 0x02 || K)
#   ks_i  = nl_fscx_revolve_v3(nonce ^ i, K_enc, R3);  ct = pt ^ ks
#   tag   = HMAC-HFSCX-256(K_mac, DS || nonce || len(ad) || ad || len(ct) || ct)
_A3_AEAD_DS = b'HSKE-NL-A3-AEAD-v1'


def _a3_hmac(key, data):
    ik = bytes(k ^ 0x36 for k in key); ok = bytes(k ^ 0x5C for k in key)
    return hfscx_256(ok + hfscx_256(ik + data))


def _a3_subkeys(key):
    kb = key.uint.to_bytes(_AEAD_BLEN, 'big')
    k_enc = hfscx_256(b'\x33\x01' + kb)
    return BitArray(_AEAD_N, int.from_bytes(k_enc, 'big')), hfscx_256(b'\x33\x02' + kb)


def _a3_xor_ks(k_enc, nonce, data):
    blen = _AEAD_BLEN
    out = bytearray()
    for i in range((len(data) + blen - 1) // blen):
        ks   = nl_fscx_revolve_v3(BitArray(_AEAD_N, nonce.uint ^ i), k_enc, _R3_VALUE)
        out += bytes(d ^ k for d, k in zip(data[i*blen:(i+1)*blen],
                                           ks.uint.to_bytes(blen, 'big')))
    return bytes(out)


def _a3_tag(k_mac, nonce, ad, ct):
    return _a3_hmac(k_mac, _A3_AEAD_DS + nonce.uint.to_bytes(_AEAD_BLEN, 'big')
                    + len(ad).to_bytes(8, 'big') + ad
                    + len(ct).to_bytes(8, 'big') + ct)


def hske_nla3_aead_encrypt(key, pt, ad=b'', nonce=None):
    # The nonce is REQUIRED here (the suite's draws one when it is omitted):
    # this copy is pinned by [28]'s vector and by check_suite_parity.py, and a
    # draw would sit in [27]'s span of the numbered-test census.
    if nonce is None:
        raise ValueError("harness hske_nla3_aead_encrypt needs an explicit nonce")
    k_enc, k_mac = _a3_subkeys(key)
    ct = _a3_xor_ks(k_enc, nonce, pt)
    return nonce, ct, _a3_tag(k_mac, nonce, ad, ct)


def hske_nla3_aead_decrypt(key, nonce, ct, tag, ad=b''):
    k_enc, k_mac = _a3_subkeys(key)
    if _a3_tag(k_mac, nonce, ad, ct) != bytes(tag):
        return None
    return _a3_xor_ks(k_enc, nonce, ct)


def test_hske_nl_aead():
    print("[28] HSKE-NL-AEAD (TODO #95) — round-trip, tamper rejection, cross-language KAT  [NEW]")
    n = _AEAD_N

    # Cross-language known-answer test (must match C/Go/Python suite outputs)
    kat_key   = BitArray(n, int.from_bytes(bytes(range(32)), 'big'))
    kat_nonce = BitArray(n, int.from_bytes(bytes(0xA0 ^ i for i in range(32)), 'big'))
    kat_pt    = b'HSKE-NL-AEAD cross-language vector, 41 bytes!'
    kat_ct, kat_tag = aead_encrypt(kat_key, kat_nonce, b'hdr', kat_pt)
    kat_ok = (kat_ct.hex() == 'd6f79a7caf75d073b25eb5107199f6fce5a29cd6428acc45'
                              '37a2d2f3820ac4b6ee086d6b657734a37af5228e93'
              and kat_tag.hex() == '77f81d25cb1a4832a07a699839531025'
                                   '654fa30343aa85b7d17738efd2361839')
    # TODO #430: HSKE-NL-A3-AEAD under the same key and nonce, ad "hdr".
    _, kat3_ct, kat3_tag = hske_nla3_aead_encrypt(
        kat_key, b'HSKE-NL-A3-AEAD cross-language vector, 44 B!', b'hdr', nonce=kat_nonce)
    kat3_ok = (kat3_ct.hex() == 'd5853f791872b5fa4c01316041739c288a0c024f9059d099'
                                '649da2342ab57020559f8248c7bd69a401d342dc'
               and kat3_tag.hex() == 'd2b8b4dede6984b3003481a348143d2c'
                                     '1587e642cc25f79248dee1175af33af6')

    # Round-trip + tamper rejection over random inputs of irregular lengths
    trials = min(_iters(50), 50)
    rt_ok = tamper_ok = 0
    rt3_ok = tamper3_ok = cross_ok = 0
    for t in range(trials):
        key   = BitArray.random(n); nonce = BitArray.random(n)
        pt    = os.urandom(1 + (t * 7) % 97)
        ad    = os.urandom(t % 17)
        ct, tag = aead_encrypt(key, nonce, ad, pt)
        if aead_decrypt(key, nonce, ad, ct, tag) == pt:
            rt_ok += 1
        bad_ct  = bytes([ct[0] ^ 1]) + ct[1:]
        bad_tag = bytes([tag[0] ^ 1]) + tag[1:]
        bad_n   = BitArray(n, nonce.uint ^ 1)
        bad_key = BitArray(n, key.uint ^ 1)
        if (aead_decrypt(key, nonce, ad, bad_ct, tag) is None
                and aead_decrypt(key, nonce, ad, ct, bad_tag) is None
                and aead_decrypt(key, nonce, ad + b'x', ct, tag) is None
                and aead_decrypt(key, bad_n, ad, ct, tag) is None
                and aead_decrypt(bad_key, nonce, ad, ct, tag) is None):
            tamper_ok += 1

        # TODO #430: the same five axes against HSKE-NL-A3-AEAD, on the same
        # (key, nonce, ad, pt); the round-trip is the accept-control.  Then each
        # scheme's artifact handed to the OTHER's decrypt: both are format tag 2
        # on the wire, so only the tag keeps them apart.
        _, ct3, tag3 = hske_nla3_aead_encrypt(key, pt, ad, nonce=nonce)
        if hske_nla3_aead_decrypt(key, nonce, ct3, tag3, ad) == pt:
            rt3_ok += 1
        bad_ct3  = bytes([ct3[0] ^ 1]) + ct3[1:]
        bad_tag3 = bytes([tag3[0] ^ 1]) + tag3[1:]
        if (hske_nla3_aead_decrypt(key, nonce, bad_ct3, tag3, ad) is None
                and hske_nla3_aead_decrypt(key, nonce, ct3, bad_tag3, ad) is None
                and hske_nla3_aead_decrypt(key, nonce, ct3, tag3, ad + b'x') is None
                and hske_nla3_aead_decrypt(key, bad_n, ct3, tag3, ad) is None
                and hske_nla3_aead_decrypt(bad_key, nonce, ct3, tag3, ad) is None):
            tamper3_ok += 1
        if (hske_nla3_aead_decrypt(key, nonce, ct, tag, ad) is None
                and aead_decrypt(key, nonce, ad, ct3, tag3) is None):
            cross_ok += 1
    status = "PASS" if kat_ok and rt_ok == trials and tamper_ok == trials else "FAIL"
    print(f"    kat={'PASS' if kat_ok else 'FAIL'}  roundtrip={rt_ok}/{trials}  "
          f"tamper_reject={tamper_ok}/{trials}  [{status}]")
    status3 = ("PASS" if kat3_ok and rt3_ok == trials and tamper3_ok == trials
               and cross_ok == trials else "FAIL")
    print(f"    HSKE-NL-A3-AEAD (TODO #430): kat={'PASS' if kat3_ok else 'FAIL'}  "
          f"roundtrip={rt3_ok}/{trials}  tamper_reject={tamper3_ok}/{trials}  "
          f"a1_a3_cross_reject={cross_ok}/{trials}  [{status3}]")
    print()


def test_hdrbg():
    print("[29] HDRBG (TODO #96) — KAT, determinism, reseed separation, "
          "block limit, monobit  [NEW]")
    n = 256
    DOMAIN = BitArray(n, int.from_bytes(b'NL-FSCX-DRBG-V1\x00'.ljust(32, b'\x00'), 'big'))
    MAX_BLOCKS = 1 << 20

    def seed(entropy, pers=b''):
        h = hfscx_256(b'DRBG-INIT' + len(entropy).to_bytes(8, 'big') + entropy + pers)
        return [BitArray(n, int.from_bytes(h, 'big')), 0]   # [state, blocks]

    def generate(d, n_bytes):
        n_blocks = (n_bytes + 31) // 32
        if d[1] + n_blocks > MAX_BLOCKS:
            return None   # reseed required
        out = bytearray()
        while len(out) < n_bytes:
            out += hfscx_256(d[0].uint.to_bytes(32, 'big')
                             + d[1].to_bytes(8, 'big') + b'DRBG-OUT')
            d[0] = nl_fscx_revolve_v1(d[0], DOMAIN, n // 4)
            d[1] += 1
        return bytes(out[:n_bytes])

    def reseed(d, entropy):
        h = hfscx_256(b'DRBG-RESEED' + d[0].uint.to_bytes(32, 'big')
                      + len(entropy).to_bytes(8, 'big') + entropy)
        d[0] = BitArray(n, int.from_bytes(h, 'big'))
        d[1] = 0

    # Cross-language KAT (must match C/Go/Python suite outputs)
    d = seed(bytes(range(32)), b'HDRBG-KAT')
    kat_ok = (generate(d, 80).hex() ==
              '3415ea7851088150aaf313cee57af5108080fbc51484c0923df9c39e53425e54'
              '3ab48f56ee04d43c7e4004542858b1f7860dde85e300306186f82651fcfbda36'
              'c5aac4a98998ae88d202edf9a6d02750')
    reseed(d, b'\xa5' * 16)
    kat_ok = kat_ok and (generate(d, 32).hex() ==
              '94a0a9e9b10adfb38f72383ab5658a15e535ae6879e11adb9bd476ef0af08072')

    # Determinism + personalization divergence + reseed separation
    d1, d2 = seed(b'ent-A', b'p1'), seed(b'ent-A', b'p1')
    d3 = seed(b'ent-A', b'p2')
    s1, s2, s3 = generate(d1, 64), generate(d2, 64), generate(d3, 64)
    det_ok = (s1 == s2) and (s1 != s3)
    reseed(d2, b'fresh')
    det_ok = det_ok and generate(d2, 64) != generate(d1, 64)

    # Block-limit enforcement: 2 blocks requested with 1 remaining
    d4 = seed(b'ent-limit')
    d4[1] = MAX_BLOCKS - 1
    limit_ok = generate(d4, 64) is None and generate(d4, 32) is not None

    # Monobit sanity on 8 KiB of output
    d5 = seed(b'ent-monobit')
    stream = generate(d5, 8192)
    ones = sum(bin(b).count('1') for b in stream)
    frac = ones / (8192 * 8)
    mono_ok = 0.48 <= frac <= 0.52

    status = "PASS" if kat_ok and det_ok and limit_ok and mono_ok else "FAIL"
    print(f"    kat={'PASS' if kat_ok else 'FAIL'}  "
          f"determinism={'PASS' if det_ok else 'FAIL'}  "
          f"block_limit={'PASS' if limit_ok else 'FAIL'}  "
          f"monobit={frac*100:.2f}%  [{status}]")
    print()


# ---------------------------------------------------------------------------
# Performance benchmarks
# ---------------------------------------------------------------------------

def _bench(label: str, fn):
    """Time `fn`, with a batch DERIVED from what one call costs (TODO #327).

    This used to be `for _ in range(10): fn()` then a `while True` whose elapsed
    check came AFTER a 100-call batch -- a hard floor of 110 invocations that no
    time cap could reduce.  Measured on TODO #326's own CI run: 66 of 138
    benchmark rows overshot a 0.05 s cap, the worst by 6683x (334 s), every one
    of them reading exactly `100 ops`.  With -r and -t both unable to reach it,
    the harness's runtime did not depend on its own cost-control flags at all:
    -r 2 and -r 500 alike ran past a 600 s timeout.

    C does not have the defect -- it has no shared helper, and its benchmark
    loops carry eight different hand-picked batch constants (1000 ... 2, the
    last for the slow Stern-F).  Rather than copy a constant into a third place,
    the batch is DERIVED here, which is what those eight encode by hand.  That
    is #294/#296's rule -- there is a correct port, so do not invent a fourth
    design -- applied to a timing helper instead of a sampler.

    RATES ARE PRESERVED, which is the property that matters: a benchmark exists
    to report a rate, and only the SAMPLE SIZE moves.  An operation faster than
    the budget keeps batch 100 and warmup 10 exactly, so its output is
    byte-identical; only one slower than the budget sees a smaller batch.
    """
    budget = g_bench_sec
    # One timed probe call chooses the batch.  It doubles as a warmup, so the
    # floor for a slow operation is 3 calls (probe + warm + batch), not 110.
    t0 = time.perf_counter(); fn(); per_call = time.perf_counter() - t0
    if per_call <= 0.0 or budget <= 0.0:
        # Below timer resolution, so the operation is cheap by definition and
        # the historical constants apply unchanged.
        warm, batch = 10, 100
    else:
        # Aim to check the budget ~10 times across it; never above the
        # historical 100, never below 1.
        batch = max(1, min(100, int(budget / (10.0 * per_call))))
        warm = max(1, min(10, batch))
    for _ in range(warm):
        fn()
    t0 = time.perf_counter(); ops = 0
    while True:
        for _ in range(batch): fn()
        ops += batch
        elapsed = time.perf_counter() - t0
        if elapsed >= budget: break
    rate = ops / elapsed
    if rate >= 1e6:    rate_str = f"{rate/1e6:.2f} M ops/sec"
    elif rate >= 1e3:  rate_str = f"{rate/1e3:.2f} K ops/sec"
    else:              rate_str = f"{rate:.2f} ops/sec"
    print(f"    {label:<44s}: {rate_str}  ({ops} ops in {elapsed:.2f}s)")


# ---------------------------------------------------------------------------
# HPKS-WOTS-F / HPKS-XMSS-F helpers (self-contained, mirrors suite logic)
# ---------------------------------------------------------------------------

_WOTS_W     = 16
_WOTS_LOG2W = 4
_WOTS_L1    = _KEYBITS // _WOTS_LOG2W   # 64
_WOTS_L2    = 3
_WOTS_L     = _WOTS_L1 + _WOTS_L2      # 67

def _wots_h_t(x: BitArray) -> BitArray:
    n = x.size
    return nl_fscx_revolve_v1(x.rotated(n // 8), x, 3 * n // 4)

def _wots_chain_t(x: BitArray, steps: int) -> BitArray:
    for _ in range(steps):
        x = _wots_h_t(x)
    return x

def _wots_leaf_seed_t(master_seed: bytes, leaf_idx: int, chain_idx: int) -> BitArray:
    raw = hfscx_256(master_seed + leaf_idx.to_bytes(4, 'big') + chain_idx.to_bytes(2, 'big'))
    return BitArray(_KEYBITS, int.from_bytes(raw, 'big'))

def _wots_msg_digits_t(msg: bytes) -> list:
    msg_hash = hfscx_256(msg)
    val      = int.from_bytes(msg_hash, 'big')
    digits   = [(val >> (4 * (_WOTS_L1 - 1 - i))) & 0xF for i in range(_WOTS_L1)]
    cs       = sum(_WOTS_W - 1 - d for d in digits)
    cs_d     = [(cs >> (4 * (_WOTS_L2 - 1 - i))) & 0xF for i in range(_WOTS_L2)]
    return digits + cs_d

def _wots_keygen_t(master_seed: bytes, leaf_idx: int):
    sk = [_wots_leaf_seed_t(master_seed, leaf_idx, i) for i in range(_WOTS_L)]
    pk = [_wots_chain_t(sk[i], _WOTS_W - 1) for i in range(_WOTS_L)]
    return sk, pk

def _wots_sign_t(msg: bytes, master_seed: bytes, leaf_idx: int):
    digits  = _wots_msg_digits_t(msg)
    sk, _pk = _wots_keygen_t(master_seed, leaf_idx)
    return [_wots_chain_t(sk[i], _WOTS_W - 1 - digits[i]) for i in range(_WOTS_L)]

def _wots_recover_pk_t(msg: bytes, sig: list) -> list:
    digits = _wots_msg_digits_t(msg)
    return [_wots_chain_t(sig[i], digits[i]) for i in range(_WOTS_L)]

def _wots_pk_bytes_t(pk: list) -> bytes:
    return b''.join(v.uint.to_bytes(_KEYBITS // 8, 'big') for v in pk)

def _xmss_keygen_t(master_seed: bytes, h: int):
    num = 1 << h
    leaf_hashes = []
    for idx in range(num):
        _, pk = _wots_keygen_t(master_seed, idx)
        leaf_hashes.append(haccum_leaf_test(_wots_pk_bytes_t(pk)))
    return haccum_root_test(leaf_hashes), leaf_hashes

def _xmss_sign_t(msg: bytes, master_seed: bytes, leaf_hashes: list, leaf_idx: int) -> dict:
    return {
        'leaf_idx': leaf_idx,
        'wots_sig': _wots_sign_t(msg, master_seed, leaf_idx),
        'auth_path': haccum_prove_test(leaf_hashes, leaf_idx),
    }

def _xmss_verify_t(msg: bytes, sig: dict, root: bytes) -> bool:
    recovered = _wots_recover_pk_t(msg, sig['wots_sig'])
    lh = haccum_leaf_test(_wots_pk_bytes_t(recovered))
    return haccum_verify_test(root, lh, sig['auth_path'], sig['leaf_idx'])


def test_wots_xmss():
    XMSS_H = 3  # 8 leaves; matches C/Go's h=3 (TODO #146.B)
    N = g_rounds if g_rounds > 0 else 1
    ok_sign = ok_tamper = ok_reuse = done = 0
    print(f"[30] HPKS-WOTS-F / HPKS-XMSS-F sign+verify (h={XMSS_H})  [PQC]")
    t0 = time.perf_counter()
    for _ in range(N):
        if g_time_limit > 0 and time.perf_counter() - t0 >= g_time_limit:
            break
        seed = random.randbytes(32)
        root, leaves = _xmss_keygen_t(seed, XMSS_H)
        msg   = b"HPKS-XMSS-F security test"
        sig0  = _xmss_sign_t(msg, seed, leaves, 0)
        sig1  = _xmss_sign_t(msg, seed, leaves, 1)
        if _xmss_verify_t(msg, sig0, root) and _xmss_verify_t(msg, sig1, root):
            ok_sign += 1
        if not _xmss_verify_t(b"tampered", sig0, root):
            ok_tamper += 1
        if not _xmss_verify_t(b"different message", sig0, root):
            ok_reuse += 1
        done += 1
    N = done
    status = "PASS" if N > 0 and ok_sign == N and ok_tamper == N and ok_reuse == N else (
             "SKIP" if N == 0 else "FAIL")
    print(f"    sign_ok={ok_sign}/{N}  tamper_reject={ok_tamper}/{N}  reuse_reject={ok_reuse}/{N}  [{status}]\n")


def _hpkst_mu_t(L_bytes: bytes, C_j_val: int) -> int:
    cjb = C_j_val.to_bytes(_KEYBITS // 8, 'big')
    h   = hfscx_256(L_bytes + cjb)
    mu  = int.from_bytes(h, 'big') % (2**_KEYBITS - 1)
    return mu or 1

def _hpkst_aggregate_t(pubkeys: list[int]) -> tuple[int, list[int]]:
    _poly = GF_POLY[_KEYBITS]
    bkeys = sorted(pk.to_bytes(_KEYBITS // 8, 'big') for pk in pubkeys)
    L_bytes = b''.join(bkeys)
    coeffs  = [_hpkst_mu_t(L_bytes, pk) for pk in pubkeys]
    agg = 1
    for pk, mu in zip(pubkeys, coeffs):
        agg = gf_mul(agg, gf_pow(pk, mu, _poly, _KEYBITS), _poly, _KEYBITS)
    return agg, coeffs

def _hpkst_sign_t(secrets: list[int], pubkeys: list[int], msg: bytes) -> tuple[int, int, int]:
    _poly = GF_POLY[_KEYBITS]; _ord = 2**_KEYBITS - 1
    cagg, coeffs = _hpkst_aggregate_t(pubkeys)
    # TODO #466: two nonces per signer (MuSig2), R = R1 * R2^b
    nonces = [(random.randrange(1, _ord), random.randrange(1, _ord)) for _ in secrets]
    R1 = R2 = 1
    for k1, k2 in nonces:
        R1 = gf_mul(R1, gf_pow(GF_GEN, k1, _poly, _KEYBITS), _poly, _KEYBITS)
        R2 = gf_mul(R2, gf_pow(GF_GEN, k2, _poly, _KEYBITS), _poly, _KEYBITS)
    msg_ba = BitArray(_KEYBITS, int.from_bytes(msg[:_KEYBITS//8].ljust(_KEYBITS//8, b'\x00'), 'big'))
    nb = _KEYBITS // 8
    b = int.from_bytes(_hfscx_256_ds(0x34,            # HFSCX-256-DS(0x34, C_agg || R1 || R2 || msg)
        cagg.to_bytes(nb, 'big') + R1.to_bytes(nb, 'big') + R2.to_bytes(nb, 'big') + msg_ba.bytes), 'big')
    R = gf_mul(R1, gf_pow(R2, b, _poly, _KEYBITS), _poly, _KEYBITS)
    e = BitArray(_KEYBITS, int.from_bytes(            # HFSCX-256-DS(0x30, R || msg), TODO #348
        _hfscx_256_ds(0x30, BitArray(_KEYBITS, R).bytes + msg_ba.bytes), 'big'))
    e_val = e.uint
    s = 0
    for a_j, (k1, k2), mu_j in zip(secrets, nonces, coeffs):
        s_j = (k1 + b * k2 - a_j * mu_j * e_val) % _ord
        s = (s + s_j) % _ord
    return cagg, R, s

def _hpkst_verify_t(cagg: int, R: int, s: int, msg: bytes) -> bool:
    _poly = GF_POLY[_KEYBITS]
    msg_ba = BitArray(_KEYBITS, int.from_bytes(msg[:_KEYBITS//8].ljust(_KEYBITS//8, b'\x00'), 'big'))
    e = BitArray(_KEYBITS, int.from_bytes(            # HFSCX-256-DS(0x30, R || msg), TODO #348
        _hfscx_256_ds(0x30, BitArray(_KEYBITS, R).bytes + msg_ba.bytes), 'big'))
    e_val = e.uint
    lhs = gf_mul(gf_pow(GF_GEN, s, _poly, _KEYBITS),
                 gf_pow(cagg, e_val, _poly, _KEYBITS), _poly, _KEYBITS)
    return lhs == R

def test_hpkst():
    T_N = 3
    N = g_rounds if g_rounds > 0 else 3
    ok_sign = ok_tamper = done = 0
    print(f"[31] HPKS-T  {T_N}-of-{T_N} threshold Schnorr over GF(2^n)*  [CLASSICAL]")
    t0 = time.perf_counter()
    _poly = GF_POLY[_KEYBITS]; _ord = 2**_KEYBITS - 1
    for _ in range(N):
        if g_time_limit > 0 and time.perf_counter() - t0 >= g_time_limit:
            break
        secrets = [random.randrange(1, _ord) for _ in range(T_N)]
        pubkeys = [gf_pow(GF_GEN, a, _poly, _KEYBITS) for a in secrets]
        msg = b"HPKS-T threshold security test!"
        cagg, R, s = _hpkst_sign_t(secrets, pubkeys, msg)
        if _hpkst_verify_t(cagg, R, s, msg):
            ok_sign += 1
        if not _hpkst_verify_t(cagg, R, s ^ 1, msg):
            ok_tamper += 1
        done += 1
    N = done
    status = "PASS" if N > 0 and ok_sign == N and ok_tamper == N else (
             "SKIP" if N == 0 else "FAIL")
    print(f"    sign_ok={ok_sign}/{N}  tamper_reject={ok_tamper}/{N}  [{status}]\n")


# ---------------------------------------------------------------------------
# HCRED helpers (self-contained, mirrors suite)
# ---------------------------------------------------------------------------

_HCRED_EPS_BITS    = 5   # range bits per rounding error ε_i
_HCRED_EPS_OFF     = 16  # ε_i ∈ [−16, 15] → δ = ε + 16 ∈ [0, 31]
_HCRED_DEMO_ROUNDS = 4   # demo MPCitH repetitions; production: 219


def _hcred_params(n):
    rows     = n // 2
    row_bits = n.bit_length()
    w_max    = int(n / 4 + 4 * math.sqrt(n * 3 / 16))
    return rows, row_bits, w_max


def hcred_phi(s_poly):
    e = 0
    for i, c in enumerate(s_poly):
        if c == 1:
            e |= 1 << i
    return e


def hcred_user_keygen(m_poly, n):
    s, C = _rnl_keygen(m_poly, n, RNLQ, RNLP)
    return s, C, hcred_phi(s)


def hcred_syndrome(seed_H, e_int, n):
    return _stern_syndrome(seed_H.uint, e_int, n, n // 2)


def _hcred_ser(vec):
    return b''.join((c % RNLQ).to_bytes(3, 'big') for c in vec)


class _HcredTape:
    def __init__(self, seed):
        self._seed = seed; self._ctr = 0; self._buf = b''; self._pos = 0

    def draw(self):
        while True:
            if self._pos + 3 > len(self._buf):
                self._buf = hfscx_256(b'HCRED-tape' + self._seed
                                      + self._ctr.to_bytes(4, 'big'))
                self._ctr += 1; self._pos = 0
            v = int.from_bytes(self._buf[self._pos:self._pos + 3], 'big') & 0x1FFFF
            self._pos += 3
            if v < RNLQ:
                return v

    def draws(self, k):
        return [self.draw() for _ in range(k)]


def _hcred_build_H(seed_H, n):
    return [_stern_matrix_row(seed_H.uint, r, n).uint for r in range(n // 2)]


def _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes):
    rows = n // 2
    return hfscx_256(b'HCRED-stmt' + n.to_bytes(4, 'big')
                     + _hcred_ser(m_poly) + _hcred_ser(C_poly)
                     + seed_H.bytes + y_synd.to_bytes((rows + 7) // 8, 'big')
                     + msg_bytes)


def _hcred_challenges(stmt, coms_ser, outs_ser, rounds):
    seed = hfscx_256(b'HCRED-ch' + stmt + coms_ser + outs_ser)
    out, ctr = [], 0
    while len(out) < rounds:
        blk = hfscx_256(b'HCRED-trit' + seed + ctr.to_bytes(4, 'big'))
        ctr += 1
        for byte in blk:
            if byte < 252 and len(out) < rounds:
                out.append(byte % 3)
    return out


def _hcred_outputs(sh_s, sh_B, sh_D, a, b, g, h, m_poly, H_rows, n, rows, row_bits):
    q = RNLQ; inv2 = (q + 1) // 2; eb = _HCRED_EPS_BITS
    outs = {'ter': [], 'bit': [], 'del': [], 'W': [], 'S': [], 'y': [], 'rnd': []}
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
            dec = sum((1 << t) * sh_B[j][r * row_bits + t] for t in range(row_bits))
            o_S.append((acc - dec) % q)
            o_y.append(sh_B[j][r * row_bits] % q)
        ms_j  = _rnl_poly_mul(m_poly, sh_s[j], q, n)
        o_rnd = []
        for i in range(n):
            dec = sum((1 << t) * sh_D[j][i * eb + t] for t in range(eb))
            o_rnd.append((ms_j[i] - dec) % q)
        outs['ter'].append(o_ter); outs['bit'].append(o_bit)
        outs['del'].append(o_del); outs['W'].append(o_W)
        outs['S'].append(o_S); outs['y'].append(o_y); outs['rnd'].append(o_rnd)
    return outs


def _hcred_commit(j, seed, aux_s, aux_B, aux_D, a_j, b_j, g_j, h_j, outs, r_idx, stmt):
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
    buf = b''
    for j in range(3):
        buf += (_hcred_ser(outs['ter'][j]) + _hcred_ser(outs['bit'][j])
                + _hcred_ser(outs['del'][j])
                + _hcred_ser([outs['W'][j]]) + _hcred_ser(outs['S'][j])
                + _hcred_ser(outs['y'][j]) + _hcred_ser(outs['rnd'][j]))
    return buf


def _hcred_mpc_round(s_poly, beta_bits, delta_bits, m_poly, H_rows, n, rows, row_bits):
    q = RNLQ; nb = rows * row_bits; nd = n * _HCRED_EPS_BITS
    seeds = [os.urandom(32) for _ in range(3)]
    tp    = [_HcredTape(sd) for sd in seeds]
    sh_s  = [tp[0].draws(n), tp[1].draws(n), None]
    sh_s[2] = [(s_poly[i] - sh_s[0][i] - sh_s[1][i]) % q for i in range(n)]
    sh_B  = [tp[0].draws(nb), tp[1].draws(nb), None]
    sh_B[2] = [(beta_bits[i] - sh_B[0][i] - sh_B[1][i]) % q for i in range(nb)]
    sh_D  = [tp[0].draws(nd), tp[1].draws(nd), None]
    sh_D[2] = [(delta_bits[i] - sh_D[0][i] - sh_D[1][i]) % q for i in range(nd)]
    R1 = [t.draws(n) for t in tp]; R2 = [t.draws(n) for t in tp]
    R3 = [t.draws(nb) for t in tp]; R4 = [t.draws(nd) for t in tp]
    a = [[0] * n for _ in range(3)]; b = [[0] * n for _ in range(3)]
    g = [[0] * nb for _ in range(3)]; h = [[0] * nd for _ in range(3)]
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
    outs = _hcred_outputs(sh_s, sh_B, sh_D, a, b, g, h, m_poly, H_rows, n, rows, row_bits)
    return seeds, sh_s, sh_B, sh_D, a, b, g, h, outs


def _hcred_witness(s_poly, m_poly, C_poly, H_rows, y_synd, n, rows, row_bits):
    q, hq = RNLQ, RNLQ // 2; eb, off = _HCRED_EPS_BITS, _HCRED_EPS_OFF
    e_int = hcred_phi(s_poly); W = bin(e_int).count('1')
    beta = []
    for r in range(rows):
        S_r = bin(H_rows[r] & e_int).count('1')
        if (S_r & 1) != ((y_synd >> r) & 1):
            raise ValueError("hcred witness does not match syndrome y")
        for t in range(row_bits):
            beta.append((S_r >> t) & 1)
    ms = _rnl_poly_mul(m_poly, s_poly, q, n)
    lift = _rnl_lift(C_poly, RNLP, q)
    delta = []
    for i in range(n):
        d = (ms[i] - lift[i]) % q; d = d - q if d > hq else d; v = d + off
        if not (0 <= v < (1 << eb)):
            raise ValueError("hcred witness does not match public key C")
        for t in range(eb):
            delta.append((v >> t) & 1)
    return W, beta, delta


def hcred_prove(s_poly, m_poly, C_poly, seed_H, y_synd, n=32, rounds=None, msg_bytes=b''):
    if rounds is None: rounds = _HCRED_DEMO_ROUNDS
    rows, row_bits, w_max = _hcred_params(n)
    H_rows = _hcred_build_H(seed_H, n)
    W, beta, delta = _hcred_witness(s_poly, m_poly, C_poly, H_rows, y_synd, n, rows, row_bits)
    stmt  = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes)
    execs = [_hcred_mpc_round(s_poly, beta, delta, m_poly, H_rows, n, rows, row_bits)
             for _ in range(rounds)]
    coms  = [[_hcred_commit(j, ex[0][j], ex[1][2], ex[2][2], ex[3][2],
                            ex[4][j], ex[5][j], ex[6][j], ex[7][j], ex[8], ri, stmt)
              for j in range(3)] for ri, ex in enumerate(execs)]
    coms_ser = b''.join(b''.join(c) for c in coms)
    outs_ser = b''.join(_hcred_outputs_ser(ex[8]) for ex in execs)
    chals = _hcred_challenges(stmt, coms_ser, outs_ser, rounds)
    proof_rounds = []
    for ri, ex in enumerate(execs):
        seeds, sh_s, sh_B, sh_D, a, b, g, h, outs = ex
        c = chals[ri]; cp1 = (c + 1) % 3
        rd = dict(coms=coms[ri], outs=outs,
                  seed_c=seeds[c], seed_c1=seeds[cp1],
                  a1=a[cp1], b1=b[cp1], g1=g[cp1], h1=h[cp1],
                  aux_s=sh_s[2] if 2 in (c, cp1) else None,
                  aux_B=sh_B[2] if 2 in (c, cp1) else None,
                  aux_D=sh_D[2] if 2 in (c, cp1) else None)
        proof_rounds.append(rd)
    return {'W': W, 'rounds': proof_rounds}


def hcred_verify(m_poly, C_poly, seed_H, y_synd, proof, n=32, rounds=None, msg_bytes=b''):
    if rounds is None: rounds = _HCRED_DEMO_ROUNDS
    rows, row_bits, w_max = _hcred_params(n)
    q = RNLQ; inv2 = (q + 1) // 2; eb, off = _HCRED_EPS_BITS, _HCRED_EPS_OFF
    nb = rows * row_bits; nd = n * eb
    W = proof['W']
    if not (1 <= W <= w_max) or len(proof['rounds']) != rounds:
        return False
    stmt     = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, msg_bytes)
    coms_ser = b''.join(b''.join(rd['coms']) for rd in proof['rounds'])
    outs_ser = b''.join(_hcred_outputs_ser(rd['outs']) for rd in proof['rounds'])
    H_rows   = _hcred_build_H(seed_H, n)
    lift     = _rnl_lift(C_poly, RNLP, q)
    chals    = _hcred_challenges(stmt, coms_ser, outs_ser, rounds)
    for ri, rd in enumerate(proof['rounds']):
        c = chals[ri]; cp1 = (c + 1) % 3; outs = rd['outs']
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
        if 2 in (c, cp1) and (rd['aux_s'] is None or rd['aux_B'] is None
                              or rd['aux_D'] is None):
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
        sh_s3 = [None]*3; sh_B3 = [None]*3; sh_D3 = [None]*3
        sh_s3[c] = sh_s_c; sh_s3[cp1] = sh_s_c1
        sh_B3[c] = sh_B_c; sh_B3[cp1] = sh_B_c1
        sh_D3[c] = sh_D_c; sh_D3[cp1] = sh_D_c1
        a3 = [None]*3; b3 = [None]*3; g3 = [None]*3; h3 = [None]*3
        a3[c] = a_c; a3[cp1] = rd['a1']
        b3[c] = b_c; b3[cp1] = rd['b1']
        g3[c] = g_c; g3[cp1] = rd['g1']
        h3[c] = h_c; h3[cp1] = rd['h1']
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
                dec = sum((1 << t) * sh_B3[j][r * row_bits + t]
                          for t in range(row_bits))
                if (acc - dec) % q != outs['S'][j][r]:
                    return False
                if sh_B3[j][r * row_bits] % q != outs['y'][j][r]:
                    return False
            ms_j = _rnl_poly_mul(m_poly, sh_s3[j], q, n)
            for i in range(n):
                dec = sum((1 << t) * sh_D3[j][i * eb + t] for t in range(eb))
                if (ms_j[i] - dec) % q != outs['rnd'][j][i]:
                    return False
            aux = ((_hcred_ser(rd['aux_s']) + _hcred_ser(rd['aux_B'])
                    + _hcred_ser(rd['aux_D'])) if j == 2 else b'')
            seed_j = rd['seed_c'] if j == c else rd['seed_c1']
            com = hfscx_256(b'HCRED-com' + stmt + bytes([j])
                            + ri.to_bytes(2, 'big') + seed_j + aux
                            + _hcred_ser(a3[j]) + _hcred_ser(b3[j])
                            + _hcred_ser(g3[j]) + _hcred_ser(h3[j])
                            + _hcred_ser(outs['ter'][j]) + _hcred_ser(outs['bit'][j])
                            + _hcred_ser(outs['del'][j])
                            + _hcred_ser([outs['W'][j]]) + _hcred_ser(outs['S'][j])
                            + _hcred_ser(outs['y'][j]) + _hcred_ser(outs['rnd'][j]))
            if com != rd['coms'][j]:
                return False
    return True


def hcred_issue(m_poly, C_poly, seed_H, y_synd, n, issuer_e, issuer_seed,
                issuer_syn, rounds=8):
    digest = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, b'HCRED-issue')
    msg = BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))
    return hpks_stern_f_sign(msg, issuer_e, issuer_seed, issuer_syn, n, rounds)


def hcred_cred_verify(m_poly, C_poly, seed_H, y_synd, n, cred_sig, issuer_seed, issuer_syn):
    digest = _hcred_stmt_hash(m_poly, C_poly, seed_H, y_synd, n, b'HCRED-issue')
    msg = BitArray(n, int.from_bytes(digest, 'big') >> (256 - n))
    return hpks_stern_f_verify(msg, cred_sig, issuer_seed, issuer_syn, n)


# Security test [44]: HCRED hybrid credential — appended after benchmarks
# to avoid renumbering [32]-[43] (same number in C, Go, Python; TODO #128 Batch 4b).
def test_hcred():
    print("[44] HCRED hybrid credential: completeness + tamper/replay rejection  [PQC-EXT]")
    n = 32; R = _HCRED_DEMO_ROUNDS
    N = g_rounds if g_rounds > 0 else 3
    ok_verify = ok_replay = ok_synd = ok_key = ok_split = ok_cred = 0
    t0 = time.perf_counter()
    m_base = _rnl_m_poly(n)
    for i in range(N):
        if g_time_limit > 0 and time.perf_counter() - t0 >= g_time_limit:
            N = i; break
        a_rand = [random.randrange(RNLQ) for _ in range(n)]
        m_b    = [(m_base[j] + a_rand[j]) % RNLQ for j in range(n)]
        seed_H = BitArray.random(n)
        s, C, e_int = hcred_user_keygen(m_b, n)
        y_synd = hcred_syndrome(seed_H, e_int, n)
        try:
            proof = hcred_prove(s, m_b, C, seed_H, y_synd, n, R, b'Herradura ZKP test')
        except ValueError:
            N = i; break
        if hcred_verify(m_b, C, seed_H, y_synd, proof, n, R, b'Herradura ZKP test'):
            ok_verify += 1
        if not hcred_verify(m_b, C, seed_H, y_synd, proof, n, R, b'Herradura ZKP tamper'):
            ok_replay += 1
        y_bad = y_synd ^ 1
        if not hcred_verify(m_b, C, seed_H, y_bad, proof, n, R, b'Herradura ZKP test'):
            ok_synd += 1
        s2, C2, e2 = hcred_user_keygen(m_b, n)
        if not hcred_verify(m_b, C2, seed_H, y_synd, proof, n, R, b'Herradura ZKP test'):
            ok_key += 1
        try:
            hcred_prove(s2, m_b, C2, seed_H, y_synd, n, R, b'Herradura ZKP test')
        except ValueError:
            ok_split += 1
        isd, ie_int, isyndr = stern_f_keygen(n)
        cred_sig = hcred_issue(m_b, C, seed_H, y_synd, n, ie_int, isd, isyndr, 8)
        if hcred_cred_verify(m_b, C, seed_H, y_synd, n, cred_sig, isd, isyndr):
            ok_cred += 1
    if N == 0:
        print("    SKIP (no iterations completed)\n")
        return
    status = ("PASS" if ok_verify == N and ok_replay == N and ok_synd == N
              and ok_key == N and ok_split == N and ok_cred == N else "FAIL")
    print(f"    n={n} R={R}  verify={ok_verify}/{N}  replay_reject={ok_replay}/{N}"
          f"  synd_reject={ok_synd}/{N}  key_reject={ok_key}/{N}"
          f"  split_refuse={ok_split}/{N}  cred={ok_cred}/{N}  [{status}]")
    print()


def nl_v2_key_is_valid(K_int: int, n: int) -> bool:
    """NL-FSCX v2 short-arc weak-key screen (mirrors the suite's nl_v2_key_is_valid):
    valid iff arc(delta(K)) > n/4, arc = n - longest cyclic zero run (TODO #354).
    Contains the affine class delta(K) in {0, 2^(n-1)} of TODO #168."""
    mask  = (1 << n) - 1
    prod  = (K_int * (((K_int + 1) & mask) >> 1)) & mask
    r     = n // 4
    delta = ((prod << r) | (prod >> (n - r))) & mask
    if delta == 0:
        return False
    bits = format(delta, '0%db' % n)
    zero_run = max(len(z) for z in (bits + bits).split('1'))
    return n - zero_run > n // 4


def gf_pub_is_valid(pub_int: int) -> bool:
    """Rejects the additive zero and the multiplicative identity (g^0=1):
    a degenerate GF(2^n)* public element that collapses HKEX-GF/HPKS/HPKE
    to trivially forgeable/decryptable cases (TODO #131; mirrors
    herradura.h's gf_pub_is_valid)."""
    return pub_int not in (0, 1)


def hpks_verify_checked(msg: 'BitArray', pub_int: int, R_int: int, s_int: int,
                         poly: int, size: int) -> bool:
    """Mirrors herradura.h's hardened hpks_verify (TODO #131): rejects a
    degenerate pub before evaluating the raw Schnorr equation, since
    pub=1 would make pub^e == 1 for any e — any (s, R=g^s) pair would
    otherwise trivially verify against any message."""
    if not gf_pub_is_valid(pub_int):
        return False
    if not 0 <= s_int < ((1 << size) - 1) // {32: 15, 64: 1, 128: 3, 256: 1}[size]:
        return False                     # TODO #423: s must lie below ord(g)
    e = fscx_revolve(BitArray(size, R_int), msg, _I_VALUE).uint
    lhs = gf_mul(gf_pow(GF_GEN, s_int, poly, size),
                 gf_pow(pub_int, e, poly, size), poly, size)
    return lhs == R_int


def hpke_encrypt_checked(pt: 'BitArray', pub_int: int, poly: int, size: int):
    """Mirrors herradura.h's hardened hpke_encrypt (TODO #131): refuses a
    degenerate recipient pub rather than silently producing ciphertext
    whose enc_key = pub^r would be a constant independent of r."""
    if not gf_pub_is_valid(pub_int):
        return None
    r = BitArray.random(size).uint
    R = gf_pow(GF_GEN, r, poly, size)
    enc_key = gf_pow(pub_int, r, poly, size)
    ct = fscx_revolve(pt, BitArray(size, enc_key), _I_VALUE)
    return R, ct


def hpke_decrypt_checked(ct: 'BitArray', R_int: int, priv: int, poly: int, size: int):
    """Mirrors herradura.h's hardened hpke_decrypt (TODO #131): refuses a
    degenerate ephemeral R rather than deriving a dec_key = R^priv that is
    a constant independent of priv."""
    if not gf_pub_is_valid(R_int):
        return None
    dec_key = gf_pow(R_int, priv, poly, size)
    return fscx_revolve(ct, BitArray(size, dec_key), _R_VALUE)


# ---------------------------------------------------------------------------
# Security test [47]: NL-FSCX v3 primitive (TODO #255).  Five properties, each
# of which the design rests on and none of which is implied by the others:
#   (a) the chi layer matches a straightforward per-row reference;
#   (b) chi^-1 . chi == id, and the revolve round-trips at R3_VALUE -- chi being
#       a bijection on ODD rows is what makes the layer invertible;
#   (c) the row partition is legal: every row odd and >= 5, summing to the key
#       width.  A 3-row would be a complete break (§11.33.4), so this is a
#       security assertion, not a bookkeeping one;
#   (d) v3 differs from v2 at the same round count -- a guard against a chi
#       layer that silently degenerates to the identity;
#   (e) this harness's standalone copy agrees BYTE-FOR-BYTE with the shipped
#       suite.  The C and Go harnesses call herradura.h / the herradura package
#       directly and so cannot drift; this one re-implements, exactly as it does
#       for fpe/twk in [46], so the cross-check has to be explicit.
# ---------------------------------------------------------------------------

def test_nl_fscx_v3():
    print("[47] NL-FSCX v3: chi vs reference, invertibility, partition  [SECURITY]")
    N = _iters(200)
    rows = _v3_rows(_KEYBITS)
    badrow = sum(1 for L in rows if L < 5 or L % 2 == 0)
    rowsum = sum(rows)
    bad_ref = bad_inv = bad_rt = same_as_v2 = n_run = 0
    for _ in _trange(N):
        n_run += 1
        P = BitArray.random(_KEYBITS)
        K = BitArray.random(_KEYBITS)
        # (a) per-row reference
        C = nl_chi_v3(P)
        x, ref, off = P.uint, 0, 0
        for L in rows:
            for j in range(L):
                bi = (x >> (off + j)) & 1
                b1 = (x >> (off + (j + 1) % L)) & 1
                b2 = (x >> (off + (j + 2) % L)) & 1
                ref |= (bi ^ ((1 - b1) & b2)) << (off + j)
            off += L
        if ref != C.uint:
            bad_ref += 1
        # (b) invertibility
        if nl_chi_v3_inv(C).uint != P.uint:
            bad_inv += 1
        Y = nl_fscx_revolve_v3(P, K, _R3_VALUE)
        if nl_fscx_revolve_v3_inv(Y, K, _R3_VALUE).uint != P.uint:
            bad_rt += 1
        # (d) v3 != v2
        if nl_fscx_revolve_v2(P, K, _R3_VALUE).uint == Y.uint:
            same_as_v2 += 1

    # (e) cross-check the harness copy against the shipped suite
    drift = "n/a (suite not importable)"
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_v3", _p)
        _m = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(_m)
        mism = 0
        for _ in range(5):
            pv = random.getrandbits(_KEYBITS)
            kv = random.getrandbits(_KEYBITS)
            mine = nl_fscx_revolve_v3(BitArray(_KEYBITS, pv),
                                      BitArray(_KEYBITS, kv), _R3_VALUE).uint
            theirs = _m.nl_fscx_revolve_v3(_m.BitArray(_KEYBITS, pv),
                                           _m.BitArray(_KEYBITS, kv),
                                           _m.R3_VALUE).uint
            if mine != theirs:
                mism += 1
        if _m.R3_VALUE != _R3_VALUE:
            mism += 1
        drift = str(mism)
    except Exception as exc:                       # pragma: no cover
        drift = f"n/a ({type(exc).__name__})"

    ok = (rowsum == _KEYBITS and badrow == 0 and bad_ref == 0 and bad_inv == 0
          and bad_rt == 0 and same_as_v2 == 0 and drift == "0")
    print(f"    n={n_run}  R3_VALUE={_R3_VALUE}  rows={len(rows)} sum={rowsum} "
          f"illegal={badrow}  chi!=ref={bad_ref}  chi-inv fails={bad_inv}  "
          f"revolve round-trip fails={bad_rt}  v3==v2={same_as_v2}  "
          f"suite mismatches={drift}  [{'PASS' if ok else 'FAIL'}]\n")


# ---------------------------------------------------------------------------
# Security test [48]: the NL-FSCX v3 consumers (TODO #255).  [47] pins the
# primitive; this pins the constructions on top of it, and every check is a
# property the primitive alone does not give:
#   (a) each consumer round-trips.  A wrong round count still round-trips; a
#       wrong INVERSE round count does not;
#   (b) each v3 consumer differs from its v2 counterpart on the same inputs --
#       the domain-separation assertion.  A copy-paste that reused v2's tags
#       would still round-trip;
#   (c) fpe --v3 and twk --v3 disagree at a 12-BYTE CONTEXT, the exact shape of
#       the TODO #241 bug (§11.24.4) where the v2 pair were literally the same
#       function whenever ctx == sector||bidx.  [46] guards the v2 pair;
#   (d) this harness's standalone v3 fpe/twk copies agree byte-for-byte with the
#       shipped suite, as [46] and [47] do for their own copies.
# hske-duplex3 is not checked here because this harness has no duplex at all,
# in either version; the C and Go harnesses cover it in their own [48].
# ---------------------------------------------------------------------------

def test_nl_fscx_v3_consumers():
    print("[48] NL-FSCX v3 consumers: round-trip, v2 separation, fpe/twk  [SECURITY]")
    N = _iters(50)
    poly = GF_POLY[_KEYBITS]
    sector, bidx = 0x0123456789ABCDEF, 0x00C0FFEE
    tw12 = _twk_tweak(sector, bidx)
    bad_rt = same_as_v2 = fpe_eq_twk = n_run = 0
    for _ in _trange(N):
        n_run += 1
        P = BitArray.random(_KEYBITS)
        K = BitArray.random(_KEYBITS)
        key_b = K.uint.to_bytes(_KEYBITS // 8, 'big')

        # hske-nla3
        E3 = nl_fscx_revolve_v3(P, K, _R3_VALUE)
        if nl_fscx_revolve_v3_inv(E3, K, _R3_VALUE).uint != P.uint:
            bad_rt += 1
        if nl_fscx_revolve_v2(P, K, _R_VALUE).uint == E3.uint:
            same_as_v2 += 1

        # hpke-nl3: El Gamal, both sides deriving the same key
        priv = random.getrandbits(_KEYBITS) or 1
        r    = random.getrandbits(_KEYBITS) or 1
        pub  = gf_pow(GF_GEN, priv, poly, _KEYBITS)
        R    = gf_pow(GF_GEN, r, poly, _KEYBITS)
        enc_key = BitArray(_KEYBITS, gf_pow(pub, r, poly, _KEYBITS))
        dec_key = BitArray(_KEYBITS, gf_pow(R, priv, poly, _KEYBITS))
        C3 = nl_fscx_revolve_v3(P, enc_key, _R3_VALUE)
        if nl_fscx_revolve_v3_inv(C3, dec_key, _R3_VALUE).uint != P.uint:
            bad_rt += 1

        # fpe --v3 / twk --v3, and the 12-byte-context collision (c)
        F3 = fpe_v3_encrypt_test(P, key_b, tw12)
        if fpe_v3_decrypt_test(F3, key_b, tw12).uint != P.uint:
            bad_rt += 1
        if fpe_encrypt_test(P, key_b, tw12).uint == F3.uint:
            same_as_v2 += 1
        T3 = twk_v3_encrypt_test(P, key_b, sector, bidx)
        if twk_v3_decrypt_test(T3, key_b, sector, bidx).uint != P.uint:
            bad_rt += 1
        if twk_encrypt_test(P, key_b, sector, bidx).uint == T3.uint:
            same_as_v2 += 1
        if F3.uint == T3.uint:
            fpe_eq_twk += 1

    # (d) cross-check the harness copies against the shipped suite
    drift = "n/a (suite not importable)"
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_v3c", _p)
        _m = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(_m)
        mism = 0
        for _ in range(3):
            pv = random.getrandbits(_KEYBITS)
            kb = random.getrandbits(_KEYBITS).to_bytes(_KEYBITS // 8, 'big')
            if (fpe_v3_encrypt_test(BitArray(_KEYBITS, pv), kb, b'ctx').uint
                    != _m.fpe_v3_encrypt(_m.BitArray(_KEYBITS, pv), kb, b'ctx').uint):
                mism += 1
            if (twk_v3_encrypt_test(BitArray(_KEYBITS, pv), kb, sector, bidx).uint
                    != _m.twk_v3_encrypt(_m.BitArray(_KEYBITS, pv), kb, sector, bidx).uint):
                mism += 1
        drift = str(mism)
    except Exception as exc:                       # pragma: no cover
        drift = f"n/a ({type(exc).__name__})"

    ok = (bad_rt == 0 and same_as_v2 == 0 and fpe_eq_twk == 0 and drift == "0")
    print(f"    n={n_run}  round-trip fails={bad_rt}  v3==v2={same_as_v2}  "
          f"fpe-v3==twk-v3 at 12-byte ctx={fpe_eq_twk}  suite mismatches={drift}  "
          f"[{'PASS' if ok else 'FAIL'}]\n")


# Security test [49]: the HKEX-RNL peer-m_blind substitution guard (TODO #261).
# m_blind is chosen by the INITIATOR and its uniformity rests entirely on that
# party's RNG (TODO #89), so the responder cannot verify the draw -- it can only
# reject the degenerate shapes that would break the construction outright:
#   * a sparse m_blind (few non-zero coefficients) makes C = round_p(m_blind*s)
#     leak s almost directly;
#   * a clustered m_blind (all coefficients in a narrow band) collapses the
#     rounding noise the hardness argument depends on.
# Until TODO #261 this guard was UNTESTED IN ALL FOUR LANGUAGES, and Python's
# suite did not have it at all -- only a private copy inside the CLI.  Every
# rejection case is preceded by the accept-control (a), because a guard that
# rejects everything, or a suite that fails to import, would otherwise score a
# perfect pass on (b)-(e).  Same discipline as tests/cli/lib_malformed.sh.
# As [46]/[47]/[48] do, this harness's own copy is cross-checked against the
# shipped suite, since this file is standalone by design.
# ---------------------------------------------------------------------------

def _rnl_validate_m_blind_test(poly, q=RNLQ):
    """Reference copy of the suite's guard; cross-checked against it below."""
    n = len(poly)
    if n == 0:
        return False
    if sum(1 for c in poly if c != 0) < n // 4:
        return False
    return (max(poly) - min(poly)) >= q // 4


def test_rnl_m_blind_guard():
    print("[49] HKEX-RNL peer-m_blind substitution guard  [SECURITY]")
    v = _rnl_validate_m_blind_test
    n = 256
    N = _iters(50)
    bad_accept = bad_reject = n_run = 0
    for _ in _trange(N):
        n_run += 1
        # (a) accept-control: a genuine uniform draw must pass, or every
        #     rejection case below is vacuous.
        uniform = _rnl_rand_poly(n, RNLQ)
        if not v(uniform):
            bad_reject += 1
        # (f) TODO #371: rnl_validate_pub is the same two tests over Z_p, for a
        #     peer's public value C.  (a)'s draw reduced mod p is the accept-
        #     control (no new draw); then all-zero, sparse at full range,
        #     clustered at full count, and both sides of the count boundary.
        #     The suite's own function is cross-checked on these below.
        pub_shapes = [([c % RNLP for c in uniform], True), ([0] * n, False),
                      ([RNLP - 1] * (n // 8) + [0] * (n - n // 8), False),
                      ([1 + j % (RNLP // 8 - 1) for j in range(n)], False),
                      ([RNLP - 1] * (n // 4) + [0] * (n - n // 4), True),
                      ([RNLP - 1] * (n // 4 - 1) + [0] * (n - n // 4 + 1), False)]
        for poly, want in pub_shapes:
            got = v(poly, RNLP)
            if got != want:
                if got:
                    bad_accept += 1
                else:
                    bad_reject += 1
        # (b) the all-zero polynomial
        if v([0] * n):
            bad_accept += 1
        # (c) sparse: n/8 non-zero coefficients, full range -- fails the count
        #     bound while passing the range one, so it isolates check (1).
        sparse = [0] * n
        for i in range(n // 8):
            sparse[i] = RNLQ - 1
        if v(sparse):
            bad_accept += 1
        # (d) clustered: every coefficient non-zero but confined to [0, q/8) --
        #     passes the count bound, fails the range one, isolating check (2).
        if v([random.randrange(RNLQ // 8) or 1 for _ in range(n)]):
            bad_accept += 1
        # (e) the count boundary itself, both sides of it.  Range is full in
        #     both, so only the non-zero count decides.
        for nz, want in ((n // 4, True), (n // 4 - 1, False)):
            poly = [0] * n
            for i in range(nz):
                poly[i] = RNLQ - 1
            got = v(poly)
            if got != want:
                if got:
                    bad_accept += 1
                else:
                    bad_reject += 1

    # Cross-check this harness's copy against the shipped suite.
    drift = "n/a (suite not importable)"
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_mbg", _p)
        _m = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(_m)
        mism = 0
        for _ in range(200):
            shape = random.randrange(4)
            if shape == 0:
                poly = _rnl_rand_poly(n, RNLQ)
            elif shape == 1:
                poly = [0] * n
            elif shape == 2:
                poly = [random.randrange(RNLQ // 8) for _ in range(n)]
            else:
                poly = [RNLQ - 1 if i < random.randrange(n) else 0 for i in range(n)]
            if _m.rnl_validate_m_blind(poly, RNLQ) != v(poly, RNLQ):
                mism += 1
            pp = [c % RNLP for c in poly]          # TODO #371: the Z_p guard too
            if _m.rnl_validate_pub(pp) != v(pp, RNLP):
                mism += 1
        drift = str(mism)
    except Exception as e:                      # noqa: BLE001 - reported, not raised
        drift = f"n/a ({type(e).__name__})"

    ok = (bad_accept == 0 and bad_reject == 0 and drift == "0")
    print(f"    n={n_run}  bad accepts={bad_accept}  bad rejects={bad_reject}  "
          f"suite mismatches={drift}  [{'PASS' if ok else 'FAIL'}]\n")


# Security test [50]: HCRED-KKW prove/verify and its rejection axes (TODO #266).
#
# WHY THIS EXISTS.  KKW shipped in all four languages under TODO #261 verified
# only STRUCTURALLY -- round-trips plus rejection checks written by hand during
# each port and then thrown away.  Three of the four ports carried a real
# transcription bug found that way (Go's inverted aux-reveal condition; C's
# under-allocated commitment buffer and flipped bit convention), and none of
# those checks survived as a regression guard.  KAT/hcred_kkw.json now pins the
# VERIFY side across all four languages; this is the PROVE side, which a
# consume-only vector cannot reach by construction.
#
# WHY IT IMPORTS THE SUITE INSTEAD OF RE-IMPLEMENTING.  Tests [46]-[49] each
# keep a local copy cross-checked against the shipped suite, because they are
# small.  KKW is ~113 lines of interlocking cut-and-choose machinery, and a
# second copy here would be a new place for exactly the divergence this test
# guards against.  So it calls the suite directly, as the C and Go harnesses do.
# ---------------------------------------------------------------------------

def test_hcred_kkw():
    print("[50] HCRED-KKW prove/verify + rejection axes  [PQC-EXT]")
    import copy as _copy
    n = 32
    N_par, M, tau = 4, 4, 2       # demo params; production is (64, 343, 27)
    N = g_rounds if g_rounds > 0 else 1
    suite = None
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_kkw", _p)
        suite = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(suite)
    except Exception as e:                      # noqa: BLE001 - reported, not raised
        print(f"    suite not importable: {type(e).__name__}  [FAIL]\n")
        return

    ok_verify = 0
    rejected = {k: 0 for k in ("wrong_msg", "flip_W", "flip_u", "flip_t",
                               "flip_pre_root", "relabel_pbar")}
    n_run = 0
    t0 = time.perf_counter()
    msg = b"HCRED-KKW test [50]"
    for i in range(N):
        if g_time_limit > 0 and time.perf_counter() - t0 >= g_time_limit and i:
            break
        n_run += 1
        m = suite._rnl_poly_add(suite._rnl_m_poly(n),
                                suite._rnl_rand_poly(n, suite.RNLQ), suite.RNLQ)
        seed_H = suite.BitArray.random(n)
        s, C, e_int = suite.hcred_user_keygen(m, n)
        y = suite.hcred_syndrome(seed_H, e_int, n)
        p = suite.hcred_prove_kkw(s, m, C, seed_H, y, n, N_par=N_par, M=M,
                                  tau=tau, msg_bytes=msg)

        # (a) accept-control.  Without it every rejection below is vacuous: a
        #     verifier that refused everything would score a perfect 6/6.
        if suite.hcred_verify_kkw(m, C, seed_H, y, p, n, msg):
            ok_verify += 1

        # (b)-(g) the six axes each port was independently debugged against,
        #     the same set KAT/hcred_kkw.json's tamper table applies.
        e0 = sorted(p["online"])[0]
        r0 = sorted(p["pre"])[0]
        # (b) MESSAGE BINDING.  THREE independent bindings, not the one
        #     term a reader models: the opened SUBSET, the rho PROJECTION
        #     (drawn from a hash over `stmt`, so a tampered message moves it
        #     and the residual check fails at 1 - 1/q per opened emulation)
        #     and the pbar challenge.  ~2e-12 at this triple (TODO #322).
        if not suite.hcred_verify_kkw(m, C, seed_H, y, p, n, msg + b"!"):
            rejected["wrong_msg"] += 1

        q = _copy.deepcopy(p); q["W"] += 1
        if not suite.hcred_verify_kkw(m, C, seed_H, y, q, n, msg):
            rejected["flip_W"] += 1

        q = _copy.deepcopy(p)
        q["online"][e0]["u"] = (q["online"][e0]["u"] + 1) % suite.RNLQ
        if not suite.hcred_verify_kkw(m, C, seed_H, y, q, n, msg):
            rejected["flip_u"] += 1

        q = _copy.deepcopy(p)
        q["online"][e0]["t"][0] = (q["online"][e0]["t"][0] + 1) % suite.RNLQ
        if not suite.hcred_verify_kkw(m, C, seed_H, y, q, n, msg):
            rejected["flip_t"] += 1

        q = _copy.deepcopy(p)
        _b = bytearray(q["pre"][r0]); _b[0] ^= 1; q["pre"][r0] = bytes(_b)
        if not suite.hcred_verify_kkw(m, C, seed_H, y, q, n, msg):
            rejected["flip_pre_root"] += 1

        q = _copy.deepcopy(p)
        q["online"][e0]["pbar"] = (q["online"][e0]["pbar"] + 1) % N_par
        if not suite.hcred_verify_kkw(m, C, seed_H, y, q, n, msg):
            rejected["relabel_pbar"] += 1

    ok = (n_run > 0 and ok_verify == n_run
          and all(v == n_run for v in rejected.values()))
    miss = ",".join(k for k, v in rejected.items() if v != n_run) or "none"
    print(f"    n={n_run}  verified={ok_verify}/{n_run}  "
          f"rejections missed={miss}  (N={N_par}, M={M}, tau={tau})  "
          f"[{'PASS' if ok else 'FAIL'}]\n")


# Security test [51]: the QC-MDPC weak-key screen (TODO #261).
# qcmdpc_key_is_strong rejects and redraws any private polynomial whose cyclic
# distance spectrum has a multiplicity above QCMDPC_MAX_MULT = 5 -- the screen
# TODO #235 Part 1 added to make the entire measured DFR tail unreachable from
# keygen.  Until TODO #261 it was UNTESTED IN ALL FOUR LANGUAGES: it is called
# only from qcmdpc_keygen, so nothing in tests/suite/, SelfTest.java or
# tests/cli/ ever exercised it, and a screen that accepted everything would have
# passed the entire repo -- the same four-way absence #261 found for
# rnl_validate_m_blind before it became test [49].
#
# SCOPE, so this test is not mistaken for a wider claim: the screen covers
# KEYGEN only.  No PEM decode path checks an imported key's spectrum, in any
# language, and that is a recorded position rather than an oversight -- a
# supplied arithmetic-progression key fails its own decapsulations, a
# self-inflicted denial of service and not a confidentiality break
# (SecurityProofsCode/qcmdpc_dfr_weak_keys.py section 4).
#
# The supports below are PINNED, not sampled, so each case asserts a known
# answer rather than a probable one.  Every one is exactly QCMDPC_D elements,
# because C's qcmdpc_key_is_strong takes a QcMdpcPriv whose support arrays are
# fixed at that width and could not be handed a shorter list.  They were
# RE-DERIVED at BIKE-128's r = 12323, d = 71 by TODO #276; the previous set was
# 15 elements over r = 523 with an accept-control on a bound of 5, and the names
# no longer carry the number (B5/B6 became BOUND/OVER) so the next parameter
# move cannot leave them lying.  A run of L consecutive positions gives cyclic
# distance 1 a multiplicity of L-1, which is how both boundary cases are built.
#   AP1  : 0..70 -- distance 1 occurs 70 times.  The arithmetic progression the
#          screen exists to reject.
#   AP35 : step 35 -- the same multiplicity at a non-unit step, so a screen
#          keyed on consecutive integers rather than on the spectrum fails here.
#   BOUND: max multiplicity exactly _QC_MAX_MULT_T -- ACCEPTED, and the boundary
#          from below.  Its {0..6} run contributes 6 at distance 1; the other
#          points are placed so nothing else reaches that.
#   OVER : the run is {0..7} instead, so distance 1 goes to _QC_MAX_MULT_T + 1
#          and it must be REJECTED.  A minimal pair with BOUND: one element
#          carries it across the threshold.
#   WRAP : the discriminator for the CYCLIC distance.  Its run straddles zero
#          (12318..12322, 0..2), so the true multiplicity is _QC_MAX_MULT_T + 1
#          and it must be rejected -- but computed WITHOUT min(d, r-d) the run
#          splits in two and the largest count is _QC_MAX_MULT_T, which would be
#          accepted.  An implementation that forgot the cyclic fold passes every
#          other case here and fails only this one.
# As [46]-[49] do, this harness's own copy is cross-checked against the shipped
# suite, since this file is standalone by design.  r AND THE BOUND ARE READ FROM
# THE SUITE rather than written here: they are not this test's to pin, and a
# hardcoded r=523 folding a 12323-bit support's distances reports multiplicity
# 19 for a key whose true multiplicity is 4.
# ---------------------------------------------------------------------------

def _qc_suite_const(name, fallback):
    """Read a QC-MDPC parameter from the shipped suite.

    This harness is standalone by design and keeps its own copy of the
    multiplicity FUNCTION (cross-checked against the suite below, as [46]-[49]
    do), but a PARAMETER is not this test's to own: a hardcoded r=523 folds a
    12323-bit support's distances onto each other and reports multiplicity 19
    for a key whose true multiplicity is 4 -- a loud failure of a screen that
    is working.  The fallback keeps the file runnable if the suite cannot be
    loaded at all; the cross-check below is what catches a stale one."""
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          'src/python/herradura_suite.py')
        _spec = _ilu.spec_from_file_location('_qcsuite', _p)
        _m = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_m)
        return getattr(_m, name)
    except Exception:
        return fallback


_QC_R_T        = _qc_suite_const('_QCMDPC_R', 12323)
_QC_MAX_MULT_T = _qc_suite_const('_QCMDPC_MAX_MULT', 6)

_QC_SUP_AP1  = list(range(71))
_QC_SUP_AP35 = [(35 * i) % _QC_R_T for i in range(71)]
_QC_SUP_BOUND = [
    0, 1, 2, 3, 4, 5, 6, 146, 158, 514, 534, 631, 652, 791, 1387, 1404,
    1645, 1931, 2060, 2180, 2352, 2468, 2549, 2714, 2986, 3365, 3493,
    3729, 3991, 4338, 4459, 4475, 4850, 5182, 5188, 5197, 5233, 5652,
    5779, 5952, 6182, 6365, 6374, 6407, 6471, 6475, 6689, 7099, 7276,
    7666, 7759, 7844, 7980, 8674, 8770, 9162, 9385, 9781, 9835, 10487,
    10523, 10552, 10743, 10880, 10902, 11159, 11175, 11292, 11309, 11518,
    12108]
_QC_SUP_OVER = [
    0, 1, 2, 3, 4, 5, 6, 7, 40, 565, 1173, 1208, 1337, 1537, 1895, 2017,
    2588, 2958, 2964, 3057, 3159, 3251, 3514, 3562, 4086, 4143, 4705,
    4727, 4989, 5010, 5023, 5088, 5200, 5310, 6069, 6161, 6505, 6553,
    6806, 7189, 7203, 7393, 7464, 7609, 7936, 8006, 8022, 8109, 8278,
    8325, 8387, 8630, 8780, 8894, 9077, 9805, 10206, 10252, 10591, 10597,
    10717, 10983, 10988, 11178, 11225, 11417, 11692, 11747, 12066, 12270,
    12313]
_QC_SUP_WRAP = [
    0, 1, 2, 170, 330, 362, 800, 910, 1035, 1379, 1404, 1720, 1968, 2088,
    2493, 2587, 2677, 3186, 3193, 3213, 3578, 3656, 3720, 3907, 3979,
    3986, 4033, 4047, 4363, 4424, 4462, 4517, 4639, 5289, 5561, 5691,
    5804, 5839, 5857, 5978, 6267, 6608, 6821, 6834, 7023, 8356, 8358,
    8415, 8618, 8883, 8898, 8920, 8946, 9352, 9603, 9721, 9727, 9739,
    10135, 10467, 10629, 10880, 11490, 11834, 11879, 12182, 12318, 12319,
    12320, 12321, 12322]


def _qc_max_mult_test(sup, r=_QC_R_T):
    """Reference copy of the suite's distance-spectrum multiplicity."""
    cnt = {}
    sl = sorted(sup)
    for i in range(len(sl)):
        for j in range(i + 1, len(sl)):
            d = (sl[j] - sl[i]) % r
            d = min(d, r - d)
            cnt[d] = cnt.get(d, 0) + 1
    return max(cnt.values()) if cnt else 0


def _qc_key_is_strong_test(sup0, sup1):
    """Reference copy of the suite's qcmdpc_key_is_strong."""
    return (_qc_max_mult_test(sup0) <= _QC_MAX_MULT_T and
            _qc_max_mult_test(sup1) <= _QC_MAX_MULT_T)


def test_qcmdpc_weak_key_screen():
    print("[51] QC-MDPC weak-key screen (distance spectrum)  [SECURITY]")
    s = _qc_key_is_strong_test
    N = _iters(50)
    bad_accept = bad_reject = n_run = 0
    wrap_missed = 0

    for _ in _trange(N):
        n_run += 1
        # (a) accept-control.  Without it a screen that rejects EVERYTHING
        #     scores a perfect pass on (b)-(f).  B5 sits exactly on the
        #     threshold, so this is also the boundary from below.
        if not s(_QC_SUP_BOUND, _QC_SUP_BOUND):
            bad_reject += 1
        # (b) the arithmetic progression the screen exists to reject
        if s(_QC_SUP_AP1, _QC_SUP_BOUND):
            bad_accept += 1
        # (c) the same multiplicity at a non-unit step
        if s(_QC_SUP_AP35, _QC_SUP_BOUND):
            bad_accept += 1
        # (d) the boundary from above -- one element moved from (a)
        if s(_QC_SUP_OVER, _QC_SUP_BOUND):
            bad_accept += 1
        # (e) BOTH supports must be screened.  A predicate that tested sup0
        #     twice, or sup1 twice, passes (a)-(d) and fails exactly here.
        if s(_QC_SUP_BOUND, _QC_SUP_OVER):
            bad_accept += 1
        # (f) the cyclic-distance discriminator: true multiplicity 6, but 5 if
        #     min(d, r-d) is omitted.  Counted separately so a failure names
        #     the cause instead of just incrementing a total.
        if s(_QC_SUP_WRAP, _QC_SUP_BOUND):
            wrap_missed += 1

    # Cross-check this harness's copy against the shipped suite, on the pinned
    # vectors and on a genuine keygen draw -- the latter also asserts that what
    # keygen PRODUCES is what the screen ACCEPTS, which no pinned vector can.
    drift = "n/a (suite not importable)"
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_qcs", _p)
        _m = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(_m)
        mism = 0
        for a in (_QC_SUP_AP1, _QC_SUP_AP35, _QC_SUP_BOUND, _QC_SUP_OVER, _QC_SUP_WRAP):
            for b in (_QC_SUP_BOUND, _QC_SUP_OVER):
                if _m.qcmdpc_key_is_strong(a, b) != s(a, b):
                    mism += 1
        sup0, sup1 = _m.qcmdpc_keygen()[:2]
        if not (_m.qcmdpc_key_is_strong(sup0, sup1) and s(sup0, sup1)):
            mism += 1
        drift = str(mism)
    except Exception as e:                      # noqa: BLE001 - reported, not raised
        drift = f"n/a ({type(e).__name__})"

    ok = (bad_accept == 0 and bad_reject == 0 and wrap_missed == 0 and drift == "0")
    print(f"    n={n_run}  bad accepts={bad_accept}  bad rejects={bad_reject}  "
          f"cyclic-fold misses={wrap_missed}  suite mismatches={drift}  "
          f"[{'PASS' if ok else 'FAIL'}]\n")


# Security test [46]: fpe/twk domain separation (TODO #242).  The two primitives
# shared an unseparated HFSCX-256(key || tweak) subkey derivation until v4.0.0,
# so a 12-byte fpe context equal to twk's sector||bidx made them the identical
# function.  This is the regression guard.  It also cross-checks this harness's
# copy of the derivation against the shipped suite: the C and Go harnesses call
# herradura.h / the herradura package directly, but this one is standalone by
# design, so nothing else would catch the copy drifting from the original.
# ---------------------------------------------------------------------------

def test_fpe_twk_domain_separation():
    print("[46] fpe/twk domain separation + no cross-primitive collision  [SECURITY]")
    N = _iters(200)
    collisions = 0; amb = 0; n_run = 0
    for _ in _trange(N):
        n_run += 1
        P      = BitArray.random(_KEYBITS)
        key    = BitArray.random(_KEYBITS).bytes
        sector = random.getrandbits(64)
        bidx   = random.getrandbits(32)
        # The exact shape that used to collide: ctx == sector_be64 || bidx_be32.
        ctx    = _twk_tweak(sector, bidx)
        if fpe_encrypt_test(P, key, ctx).uint == twk_encrypt_test(P, key, sector, bidx).uint:
            collisions += 1
        # key||tweak boundary must be encoded: (AB, C) and (A, BC) must differ.
        if fpe_encrypt_test(P, key[:2], key[2:3]).uint == \
           fpe_encrypt_test(P, key[:1], key[1:3]).uint:
            amb += 1
    # Drift check against the shipped suite, if it can be loaded.
    drift = "skipped"
    try:
        import importlib.util as _il, os as _os
        _sp = _il.spec_from_file_location(
            'herradura_suite',
            _os.path.join(_os.path.dirname(__file__), '..', '..',
                          'src/python/herradura_suite.py'))
        _m = _il.module_from_spec(_sp); _sp.loader.exec_module(_m)
        _k = b'\x5a' * 32
        ok_f = (fpe_encrypt_test(BitArray(_KEYBITS, 1), _k, b'z').uint
                == _m.fpe_encrypt(_m.BitArray(_KEYBITS, 1), _k, b'z').uint)
        ok_t = (twk_encrypt_test(BitArray(_KEYBITS, 1), _k, 3, 4).uint
                == _m.twk_encrypt(_m.BitArray(_KEYBITS, 1), _k, 3, 4).uint)
        drift = "matches" if (ok_f and ok_t) else "DRIFTED"
    except Exception as e:                      # pragma: no cover
        drift = f"skipped ({type(e).__name__})"
    good = (collisions == 0 and amb == 0 and drift != "DRIFTED")
    status = "PASS" if good else "FAIL"
    print(f"    n={n_run}  fpe/twk collisions={collisions}  key-boundary collisions={amb}"
          f"  vs shipped suite: {drift}  [{status}]")
    print()


# ---------------------------------------------------------------------------
# Security test [45]: weak-key & malformed-input rejection — appended after
# [44] to avoid renumbering (same number in C/Go/Python; TODO #131).
def test_weak_key_rejection():
    print("[45] Weak-key & malformed-input rejection (identity pubkey, "
          "zero/degenerate elements, tampered syndrome/AEAD)  [SECURITY]")
    size = 256
    poly = GF_POLY[size]
    stern_n = 32
    N = g_rounds if g_rounds > 0 else 10
    ok_hkex = ok_hpks = ok_hpke = ok_hpke_dec = 0
    ok_aead_tamper = ok_aead_key_swap = 0
    ok_v2_weak = 0

    # HPKS-Stern-F: an honestly-generated signature must be rejected when
    # verified against a corrupted (flipped-bit) syndrome.  This one runs on
    # its own fixed budget rather than N times, because it is the only check
    # here whose outcome is probabilistic (TODO #233): a bad syndrome is
    # caught only on a b=2 round -- b=2 is the ONLY branch of the verifier
    # that references the syndrome at all -- so a forgery slips through with
    # probability (2/3)^rounds per trial.  THIS LINE SAID "the b=0 round"
    # until TODO #320, as did the C and Go copies; Java's said b=2 and was
    # right, and the verifier settles it (b=0 checks wt(sr^sy) and two
    # commitment hashes, b=1 checks Hr, neither touches the syndrome).  The
    # NUMBER is (2/3)^rounds either way -- exactly one challenge value in
    # three detects -- which is why no check and no flake could ever have
    # caught it.  MEASURED at the instrument's reduced rounds=2/4/6:
    # acceptance tracked (2/3)^rounds and every accepting trial was exactly a
    # challenge string with NO b=2 round, 900/900, where the b=0 predicate
    # matched 527/900.  See spec/measure_sampled_rates.py.
    # At the old rounds=8 that is 3.90%
    # -- measured 6/200 -- which made the whole of [45] fail 38.5% of the
    # time at N=10.  STERN_ROUNDS=32 (matching the C harness's compile-time
    # SDF_ROUNDS) drops it to (2/3)^32 = 2.4e-6 -- ~8000x less likely to
    # flake, and cheaper in total too: 2.08s for STERN_TRIALS=2 against 2.86s
    # for the old ten.
    STERN_ROUNDS, STERN_TRIALS = 32, 2
    ok_stern = 0
    for _ in range(STERN_TRIALS):
        seed, e_int, syndrome = stern_f_keygen(stern_n)
        msg_s = BitArray.random(stern_n)
        sig = hpks_stern_f_sign(msg_s, e_int, seed, syndrome, stern_n,
                                STERN_ROUNDS)
        if (hpks_stern_f_verify(msg_s, sig, seed, syndrome, stern_n)
                and not hpks_stern_f_verify(msg_s, sig, seed, syndrome ^ 1,
                                            stern_n)):
            ok_stern += 1

    # Start the -t budget *after* the Stern block, not before.  It is a fixed
    # two-trial cost, and charging it to the loop's cap let it consume the
    # whole 2.0s on a slow host -- observed once, as `SKIP (no iterations
    # completed)`, which silently skipped this test's seven other checks.
    # The loop now gets exactly the budget it had before (TODO #233).
    t0 = time.perf_counter()
    for i in range(N):
        if g_time_limit > 0 and time.perf_counter() - t0 >= g_time_limit:
            N = i; break

        # HKEX-GF: a peer public key of 0 or 1 (identity) must be refused
        # before agreement -- either collapses the shared secret to a
        # constant independent of the caller's own private key.
        if not gf_pub_is_valid(0) and not gf_pub_is_valid(1):
            ok_hkex += 1

        # HPKS: an attacker who picks s at random and sets R=g^s can make
        # any (msg, pub=identity) triple satisfy the raw Schnorr equation
        # (pub^e == 1 regardless of e). The hardened verifier must reject
        # pub in {0, 1} regardless of the forged s/R/msg.
        s_forged = BitArray.random(size).uint
        R_forged = gf_pow(GF_GEN, s_forged, poly, size)
        msg = BitArray.random(size)
        if (not hpks_verify_checked(msg, 0, R_forged, s_forged, poly, size)
                and not hpks_verify_checked(msg, 1, R_forged, s_forged, poly, size)):
            ok_hpks += 1

        # HPKE: encrypt must refuse an identity/zero recipient pubkey.
        pt = BitArray.random(size)
        if (hpke_encrypt_checked(pt, 0, poly, size) is None
                and hpke_encrypt_checked(pt, 1, poly, size) is None):
            ok_hpke += 1

        # HPKE decrypt: an honestly-encrypted ct must still decrypt (sanity),
        # and decrypt must refuse a degenerate ephemeral R.
        priv = BitArray.random(size).uint
        pub = gf_pow(GF_GEN, priv, poly, size)
        R_honest, ct = hpke_encrypt_checked(pt, pub, poly, size)
        dec = hpke_decrypt_checked(ct, R_honest, priv, poly, size)
        if (dec is not None and dec.uint == pt.uint
                and hpke_decrypt_checked(ct, 0, priv, poly, size) is None
                and hpke_decrypt_checked(ct, 1, priv, poly, size) is None):
            ok_hpke_dec += 1

        # HSKE-NL-A1-AEAD: tampered ciphertext must fail the tag check, and
        # re-using the same (key, nonce) pair for a different plaintext must
        # produce a different tag/ciphertext (no silent keystream reuse).
        aead_key = BitArray.random(256)
        aead_nonce = BitArray.random(256)
        pt_bytes = bytes((j ^ i) & 0xFF for j in range(32))
        pt2_bytes = bytes((j ^ i ^ 0xFF) & 0xFF for j in range(32))
        ct_buf, tag = aead_encrypt(aead_key, aead_nonce, b'', pt_bytes)
        ct_bad = bytes([ct_buf[0] ^ 1]) + ct_buf[1:]
        if aead_decrypt(aead_key, aead_nonce, b'', ct_bad, tag) is None:
            ok_aead_tamper += 1
        ct2_buf, _ = aead_encrypt(aead_key, aead_nonce, b'', pt2_bytes)
        if ct_buf != ct2_buf:
            ok_aead_key_swap += 1

        # NL-FSCX v2 (TODO #168): keys with delta(K) in {0, 2^(n-1)} make
        # pi_K GF(2)-affine, collapsing HSKE-NL-A2/HPKE-NL to a linear map.
        # At n=256 that is every K divisible by 2^129, plus e.g. K=2^96.
        # TODO #354 widens the refusal to arc(delta(K)) <= n/4: K = 1 (delta
        # 2^64) and K = 2^95 (delta 2^253) have arc 1, and the two constructed
        # keys sit either side of the cut (arc 64 refused, arc 65 accepted).
        # The accept-controls come first, so a screen refusing everything fails.
        if (nl_v2_key_is_valid(BitArray.random(256).uint | 1, 256)
                and nl_v2_key_is_valid(0x8770eab9d82da8c8911f5a4efcbc92d37239911f000000000000000000000000, 256)
                and not nl_v2_key_is_valid(0x611bb1869a63e203dca5a88338b4bebfd0afcff7000000000000000000000000, 256)
                and not nl_v2_key_is_valid(1, 256)
                and not nl_v2_key_is_valid(1 << 95, 256)
                and not nl_v2_key_is_valid(1 << 129, 256)
                and not nl_v2_key_is_valid(1 << 130, 256)
                and not nl_v2_key_is_valid(1 << 96, 256)
                and not nl_v2_key_is_valid(0, 256)):
            ok_v2_weak += 1

    if N == 0:
        print("    SKIP (no iterations completed)\n")
        return
    status = ("PASS" if ok_hkex == N and ok_hpks == N and ok_hpke == N
              and ok_hpke_dec == N and ok_stern == STERN_TRIALS
              and ok_aead_tamper == N and ok_aead_key_swap == N
              and ok_v2_weak == N else "FAIL")
    print(f"    n={N}  hkex_reject={ok_hkex}/{N}  hpks_id_reject={ok_hpks}/{N}"
          f"  hpke_enc_reject={ok_hpke}/{N}  hpke_dec_reject={ok_hpke_dec}/{N}"
          f"  stern_synd_reject={ok_stern}/{STERN_TRIALS}"
          f"  aead_tamper_reject={ok_aead_tamper}/{N}"
          f"  aead_reuse_distinct={ok_aead_key_swap}/{N}"
          f"  v2_weak_key_reject={ok_v2_weak}/{N}  [{status}]")
    print()


def bench_fscx():
    print("[32] FSCX throughput  [CLASSICAL]")
    for size in SIZES:
        a = BitArray.random(size); b = BitArray.random(size)
        def fn():
            nonlocal a; a = fscx(a, b)
        _bench(f"bits={size:3d}", fn)
    print()


def bench_hkex_gf_pow():
    print("[33] HKEX-GF gf_pow throughput  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); a = BitArray.random(size)
        def fn(a=a, poly=poly, size=size):
            return gf_pow(GF_GEN, a.uint, poly, size)
        _bench(f"bits={size:3d}  gf_pow(g, a)", fn)
    print()


def bench_hkex_handshake():
    print("[34] HKEX-GF full handshake (4 gf_pow calls)  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425)
        def fn():
            a = BitArray.random(size); b = BitArray.random(size)
            C  = gf_pow(GF_GEN, a.uint, poly, size)
            C2 = gf_pow(GF_GEN, b.uint, poly, size)
            gf_pow(C2, a.uint, poly, size); gf_pow(C, b.uint, poly, size)
        _bench(f"bits={size:3d}", fn)
    print()


def bench_hske_roundtrip():
    print("[35] HSKE round-trip: encrypt+decrypt  [CLASSICAL]")
    for size in SIZES:
        iv = i_val(size); rv = r_val(size); sink = BitArray(size, 0)
        def fn():
            nonlocal sink
            pt = BitArray.random(size); key = BitArray.random(size)
            sink ^= fscx_revolve(fscx_revolve(pt, key, iv), key, rv) ^ pt
        _bench(f"bits={size:3d}", fn)
    print()


def bench_hpke_roundtrip():
    print("[36] HPKE encrypt+decrypt round-trip (El Gamal + fscx_revolve)  [CLASSICAL]")
    for size in GF_SIZES:
        poly = GF_POLY.get(size, 0x00000425); iv = i_val(size); rv = r_val(size)
        sink = BitArray(size, 0)
        def fn(size=size, poly=poly, iv=iv, rv=rv):
            nonlocal sink
            a   = BitArray.random(size); pt = BitArray.random(size)
            C   = gf_pow(GF_GEN, a.uint, poly, size)
            r   = BitArray.random(size); R = gf_pow(GF_GEN, r.uint, poly, size)
            enc = BitArray(size, gf_pow(C, r.uint, poly, size))
            dec = BitArray(size, gf_pow(R, a.uint, poly, size))
            sink ^= fscx_revolve(fscx_revolve(pt, enc, iv), dec, rv)
        _bench(f"bits={size:3d}", fn)
    print()


def bench_nl_fscx_revolve():
    print("[37] NL-FSCX v1 revolve throughput (n/4 steps)  [PQC-EXT]")
    for size in SIZES:
        iv = i_val(size); a = BitArray.random(size); b = BitArray.random(size)
        def fn():
            nonlocal a; a = nl_fscx_revolve_v1(a, b, iv)
        _bench(f"bits={size:3d}  v1 n/4 steps", fn)
    print("[35b] NL-FSCX v2 revolve+inv throughput (r_val steps)  [PQC-EXT]")
    for size in SIZES:
        rv = r_val(size); a = BitArray.random(size); b = BitArray.random(size)
        def fn(size=size, rv=rv, b=b):
            nonlocal a; E = nl_fscx_revolve_v2(a, b, rv); a = nl_fscx_revolve_v2_inv(E, b, rv)
        _bench(f"bits={size:3d}  v2 enc+dec r_val", fn)
    print()


def bench_hske_nl_a1_roundtrip():
    print("[38] HSKE-NL-A1 counter-mode throughput  [PQC-EXT]")
    for size in SIZES:
        iv = 3 * size // 4; sink = BitArray(size, 0)   # 3n/4 (TODO #347)
        def fn(size=size, iv=iv):
            nonlocal sink
            K    = BitArray.random(size); P = BitArray.random(size)
            N    = BitArray.random(size)
            base = BitArray(size, K.uint ^ N.uint)
            B    = BitArray(size, base.uint ^ 0)  # counter=0
            ks   = nl_fscx_revolve_v1(BitArray(size, base.rotated(size // 8).uint ^ (_RNL_KDF_DC_256 >> (256 - size))), B, iv)
            sink ^= BitArray(size, P.uint ^ ks.uint)
        _bench(f"bits={size:3d}", fn)
    print()


def bench_hske_nl_a2_roundtrip():
    print("[39] HSKE-NL-A2 revolve-mode round-trip  [PQC-EXT]")
    for size in SIZES:
        rv = r_val(size); sink = BitArray(size, 0)
        def fn(size=size, rv=rv):
            nonlocal sink
            K = BitArray.random(size); P = BitArray.random(size)
            E = nl_fscx_revolve_v2(P, K, rv)
            sink ^= nl_fscx_revolve_v2_inv(E, K, rv)
        _bench(f"bits={size:3d}", fn)
    print()


def bench_hkex_rnl_handshake():
    # Uses RNL_SIZES for speed; production uses n=256.
    print("[40] HKEX-RNL handshake throughput  [PQC-EXT]")
    print(f"     (ring sizes {RNL_SIZES}; n^2 poly-mul — O(n^2) per exchange)")
    for n_rnl in RNL_SIZES:
        m_base = _rnl_m_poly(n_rnl)
        def fn(n_rnl=n_rnl, m_base=m_base):
            a_rand  = _rnl_rand_poly(n_rnl, RNLQ)
            m_blind = _rnl_poly_add(m_base, a_rand, RNLQ)
            s_A, C_A = _rnl_keygen(m_blind, n_rnl, RNLQ, RNLP)
            s_B, C_B = _rnl_keygen(m_blind, n_rnl, RNLQ, RNLP)
            _, hint_A = _rnl_agree(s_A, C_B, RNLQ, RNLP, RNLPP, n_rnl, n_rnl)
            _rnl_agree(s_B, C_A, RNLQ, RNLP, RNLPP, n_rnl, n_rnl, hint_A)
        _bench(f"n={n_rnl:3d}  full exchange", fn)
    print()


def bench_hpks_stern_f():
    print("[41] HPKS-Stern-F sign+verify throughput (N=n, rounds=8)  [CODE-BASED PQC]")
    rounds = 8; sink = [True]  # matches C/Go's rounds=8 (TODO #146.C)
    for size in SIZES:
        sf_seed, sf_e, sf_syn = stern_f_keygen(size)
        msg = BitArray.random(size)
        def fn(s=size, se=sf_seed, e=sf_e, sy=sf_syn, ms=msg):
            sig = hpks_stern_f_sign(ms, e, se, sy, s, rounds)
            sink[0] = hpks_stern_f_verify(ms, sig, se, sy, s)
        _bench(f"bits={size:3d} rounds={rounds}  sign+verify", fn)
    print()


def bench_qcmdpc_kem():
    """[54] HPKE-Stern-KEM keygen/encap/decap cost, WITH A CONTROL (TODO #332).

    THE DEPLOYED POST-QUANTUM KEM HAD NO BENCHMARK ROW IN ANY OF THE SIX
    HARNESSES.  [41] benchmarks Stern-F, [40] HKEX-RNL at the ring #223 retired,
    and nothing measured the QC-MDPC KEM that SECURITY.md recommends over the
    classical quartet -- not keygen, not encapsulation, not decapsulation.  So
    the only published figures for it were hand-measured ones in CHANGELOG.md
    and MIGRATING.md, which nothing holds to anything.

    WHY IT CARRIES A CONTROL WHERE [32]-[43] DO NOT.  TODO #292's position is
    that a host-specific cost figure does not belong in CI, and this row prints
    in four REQUIRED jobs.  The grandfathered benchmarks print a rate nobody
    asserts on; this one earns its place by being a TEST as well as a figure,
    at no extra cost, because the operations it times are the ones it checks:

      (a) decap(encap(pk)) reproduces the encapsulated key -- the KEM's
          correctness, and the first assertion anywhere that the SUITE's
          keygen/encap/decap agree at the DEPLOYED instance on a FRESH key
          (KAT/pem/kem_* pins one PINNED key, which is a different statement);
      (b) decapsulating a uniform syndrome yields a DIFFERENT key -- the
          implicit-rejection path of TODO #235 is reached and is not silently
          returning the success-path key.

    WHICH PATH THE FIGURE MEASURED IS PRINTED, because the two differ: TODO #330
    measured 1.99 ms against 3.46 ms for the decoder in C, which is the GJS
    channel its dudect Batch 10 registers.  A single averaged "decap" rate would
    be a figure nobody could use -- rnl_deployed_ring_cost.py's precedent, where
    a Python RNL figure without its code-path label is not a figure.

    The decoder's outcome is REPORTED rather than asserted on: a uniform
    r-bit syndrome is a decodable weight-t one with probability about
    C(2r,t)/2^r = 2^-11193, so asserting "it did not decode" would be an
    assertion with a rate, and (b) holds either way (a decoded random syndrome
    gives a different error and so a different key).

    Calls the SUITE rather than keeping a local copy, as [50], [51] and [53] do:
    the KEM is hundreds of lines of interlocking machinery and a second copy
    would be a new place for the divergence it exists to measure.

    SCOPE: THREE OF THE SIX HARNESSES, AND THE REASON DIFFERS BETWEEN THE TWO
    GROUPS, said rather than inferred from silence -- TODO #323 found this axis
    reading four of six harnesses with no sentence about the other two.
    herradura_tests.{s,asm,ino} carry no QC-MDPC at all, so there is nothing to
    time.  JAVA ships the KEM (SelfTest.java's [14]) and HAD NO BENCHMARK LAYER
    of any kind -- no timing helper, no rate formatter, no throughput row for
    any protocol -- so its gap was one LAYER wide where this one was one ROW
    wide, and Java's first benchmark was a decision about where benchmarks live
    in that port rather than a KEM question.  Filed as TODO #333 (#312) and
    CLOSED at v9.5.23: that row is `[36]` in src/java/herradurakex/
    Bench.java, in Java's own numbering, and this sentence is past tense
    because of it.
    """
    print("[54] HPKE-Stern-KEM keygen/encap/decap throughput  [CODE-BASED PQC]")
    suite = None
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_kem", _p)
        suite = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(suite)
    except Exception as e:                      # noqa: BLE001 - reported, not raised
        print(f"    suite not importable: {type(e).__name__}  [FAIL]\n")
        return

    r, d, t = suite._QCMDPC_R, suite._QCMDPC_D, suite._QCMDPC_T
    print(f"    r={r}  d={d}  t={t}  (BIKE-128)")

    sup0, sup1, h0, h1, h_pub = suite.qcmdpc_keygen()
    syn, c1, K = suite.qcmdpc_encap(h_pub)
    rnd = int.from_bytes(os.urandom((r + 7) // 8), 'big') & ((1 << r) - 1)
    c1r = os.urandom(32)

    _bench("keygen (incl. weak-key screen + inversion)",
           lambda: suite.qcmdpc_keygen())
    _bench("encap", lambda: suite.qcmdpc_encap(h_pub))
    _bench("decap  SUCCESS path (decoder converges)",
           lambda: suite.qcmdpc_decap_bgf(syn, c1, sup0, sup1, h0))
    _bench("decap  IMPLICIT-REJECTION path (TODO #235)",
           lambda: suite.qcmdpc_decap_bgf(rnd, c1r, sup0, sup1, h0))

    # The control.  Fresh key, fresh ciphertext, both paths.
    ok_agree = suite.qcmdpc_decap_bgf(syn, c1, sup0, sup1, h0) == K
    K_rej    = suite.qcmdpc_decap_bgf(rnd, c1r, sup0, sup1, h0)
    ok_diff  = K_rej != K
    ok_dec = suite.qcmdpc_bgf_decode(rnd, h0, sup0, sup1) is not None

    # BIKE's transform (TODO #447): a sender who picks e itself -- weight t,
    # decodable, but not H(m) -- is rejected.  Its c0 DECODES, so the
    # H(m') = e' check and not the decoder is what rejects it, and the key it
    # gets is not K(m, c), the one it would have derived.
    pick = suite._QcMdpcPrf(int.from_bytes(os.urandom(32), 'big')).sparse_support(2 * r, t)
    f0 = sum(1 << j for j in pick if j < r)
    sf1 = {j - r for j in pick if j >= r}
    f1 = sum(1 << j for j in sf1)
    g = f0 ^ suite._qcp_mul_sparse(h_pub, sf1, r)
    m = os.urandom(32)
    c1p = bytes(a ^ b for a, b in zip(m, suite._qcmdpc_fo_l(f0, f1)))
    ok_pick_rej = suite.qcmdpc_decap_bgf(g, c1p, sup0, sup1, h0) != suite._qcmdpc_fo_k(m, g, c1p)
    ok_pick_dec = suite.qcmdpc_bgf_decode(g, h0, sup0, sup1) is not None
    print(f"    control: encap/decap agree={ok_agree}  "
          f"rejection key differs={ok_diff}  "
          f"uniform syndrome decoded={ok_dec}")
    print(f"             sender-picked e decodes={ok_pick_dec}  "
          f"and is rejected={ok_pick_rej}  "
          f"[{'PASS' if (ok_agree and ok_diff and ok_pick_dec and ok_pick_rej) else 'FAIL'}]")
    print()


def bench_zkp_rnl():
    n = 256
    print(f"[42] ZKP-RNL sign+verify throughput  (n={n})  [PQC-EXT]")
    m_base  = _rnl_m_poly(n)
    a_rand  = _rnl_rand_poly(n, RNLQ)
    m_blind = _rnl_poly_add(m_base, a_rand, RNLQ)
    s, C    = _rnl_keygen(m_blind, n, RNLQ, RNLP)
    def fn():
        try:
            w, c, z = _rnl_sigma_sign(s, m_blind, C, n, ZKP_MSG)
            _rnl_sigma_verify(m_blind, C, n, ZKP_MSG, w, c, z)
        except RuntimeError:
            pass
    _bench(f"n={n:3d}  sign+verify", fn)
    print()



# ---------------------------------------------------------------------------
# Security test [52]: the QC-MDPC PRF's seed expansion (TODO #277).
#
# WHY THIS EXISTS.  A four-way PINNED vector, because the four languages did
# not agree.  C XORed the counter into the TOP four bytes of the seed while
# Python, Go and Java XORed it into the LOW bits, so the FIRST 256-bit block
# agreed -- ctr is 0 there -- and every block after it did not.  Nothing caught
# a 3-1 split for the life of the protocol: the seed is freshly random at every
# keygen, only the resulting key travels on the wire, and no vector ever asked
# one language to reproduce another's expansion of a given seed.  Hence a
# vector rather than a round-trip.
#
# Case (b) is deliberately the SECOND support drawn from one PRF, not the
# first: the first is one block and would have passed throughout.
#
# WHY IT IMPORTS THE SUITE INSTEAD OF RE-IMPLEMENTING.  As [50] does: a local
# copy of the sampler would be a second opinion about the very byte order in
# dispute, and a vector agreeing with a local copy proves nothing.
# ---------------------------------------------------------------------------

_QCPRF_EXP_A = [
    0, 176, 178, 662, 850, 1264, 1593, 1779, 1858, 2350, 2469, 2600, 2987,
    3186, 3212, 3398, 3666, 3910, 3915, 4648, 4711, 5007, 5061, 5167,
    5434, 5645, 6096, 6231, 6246, 6461, 6492, 6521, 6844, 7123, 7332,
    7347, 7360, 7412, 7503, 7820, 7994, 8072, 8745, 8754, 8918, 9159,
    9297, 9422, 9539, 9546, 9671, 9849, 9887, 10014, 10123, 10258, 10275,
    10298, 10652, 10799, 10839, 10869, 11002, 11086, 11239, 11289, 11290,
    11870, 12072, 12192, 12256]
_QCPRF_EXP_B = [
    139, 169, 503, 600, 719, 779, 1908, 1924, 2306, 2372, 2400, 2419,
    2495, 2528, 2590, 3089, 3455, 3788, 3833, 4002, 4122, 4263, 4389,
    4638, 4859, 4981, 5074, 5135, 5495, 5697, 5761, 5995, 6211, 6373,
    6413, 6473, 6482, 6651, 6756, 7130, 7258, 7496, 7706, 7889, 8079,
    8194, 8228, 8269, 8573, 8853, 9275, 9726, 9767, 9827, 9903, 10102,
    10317, 10335, 10343, 10402, 10742, 10873, 11340, 11557, 11601, 11728,
    11801, 11960, 11981, 12062, 12236]
_QCPRF_EXP_C = [
    0, 688, 1264, 1593, 1908, 2306, 2400, 2528, 2590, 2987, 3099, 3186,
    3455, 3531, 4263, 4353, 4648, 4711, 4859, 5007, 5061, 5074, 5434,
    5645, 5975, 6096, 6211, 6231, 6235, 6242, 6335, 6373, 6473, 6651,
    7332, 7496, 7820, 7994, 8072, 8079, 8754, 8759, 8853, 8918, 9159,
    9422, 9539, 9726, 9827, 9887, 9903, 10014, 10102, 10275, 10402, 10742,
    11290, 11340, 11960, 12072, 12118, 12192, 12422, 12462, 12492, 12501,
    12826, 12923, 12985, 13042, 13102, 13341, 13603, 14247, 14695, 14742,
    14792, 14818, 14827, 14923, 15198, 15412, 15535, 15702, 15989, 16111,
    16233, 16238, 16445, 16961, 17304, 17490, 17877, 18318, 18569, 18736,
    18784, 18815, 18844, 19079, 19446, 19453, 19670, 19683, 19826, 20029,
    20212, 20517, 20551, 20896, 21068, 21415, 21598, 21994, 22090, 22172,
    22580, 22581, 22621, 22658, 22975, 23122, 23162, 23196, 23227, 23409,
    23562, 23612, 23880, 24124, 24145, 24193, 24304, 24385]
_QCPRF_EXP_D = [15116, 23126, 24012, 26239, 42936, 55252, 63878, 76470, 76783, 79122]
# the draw width is a function of the modulus, not a constant
_QCPRF_WIDTHS = [(523, 2), (1046, 2), (12323, 2), (24646, 2),
                 (49318, 2), (81946, 3), (1 << 24, 3), ((1 << 24) + 1, 4)]


def test_qcprf_seed_expansion():
    print("[52] QC-MDPC PRF seed expansion (cross-language vector)")
    suite = None
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_qcprf", _p)
        suite = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(suite)
    except Exception as e:                      # noqa: BLE001 - reported, not raised
        print(f"    suite not importable: {type(e).__name__}  [FAIL]\n")
        return

    # The moduli and weights come from the SUITE's constants, never from
    # literals: they were written 523/15 and 1046/18 here, which pinned the
    # vector to parameters this test does not own and went stale the moment
    # TODO #276 moved them.  _QCPRF_WIDTHS below keeps its literals on purpose
    # -- that one tests the draw width as a FUNCTION of the modulus, so its
    # moduli are the input, not a parameter.
    _r, _d, _t = suite._QCMDPC_R, suite._QCMDPC_D, suite._QCMDPC_T
    prf = suite._QcMdpcPrf(1)
    got_a = sorted(prf.sparse_support(_r, _d))
    # (b) the SECOND support -- the one that crosses into block ctr=1
    got_b = sorted(prf.sparse_support(_r, _d))
    # (c) the encapsulation modulus, 2r
    got_c = sorted(suite._QcMdpcPrf(1).sparse_support(2 * _r, _t))
    # (d) past the old 16-bit ceiling: terminates, and agrees with the others.
    #     The 16-bit-only sampler could not serve this modulus and did not
    #     refuse either -- its acceptance limit was zero, so it spun forever.
    got_d = sorted(suite._QcMdpcPrf(7).sparse_support(81946, 10))
    bad_w = sum(1 for m, nb in _QCPRF_WIDTHS if suite._qcprf_idx_bytes(m) != nb)
    # (e) a modulus past the draw width is refused, not looped on
    guarded = False
    try:
        suite._QcMdpcPrf(1).uniform_idx(1 << 33)
    except ValueError:
        guarded = True

    ok = (got_a == _QCPRF_EXP_A and got_b == _QCPRF_EXP_B and
          got_c == _QCPRF_EXP_C and got_d == _QCPRF_EXP_D and
          bad_w == 0 and guarded)
    print(f"    seed-1 first={got_a == _QCPRF_EXP_A} second={got_b == _QCPRF_EXP_B}  "
          f"2r={got_c == _QCPRF_EXP_C}  widths={bad_w}  m=81946={got_d == _QCPRF_EXP_D}  "
          f"guard={guarded}  [{'PASS' if ok else 'FAIL'}]\n")



# ---------------------------------------------------------------------------
# Security test [53]: the two properties no Stern test asserted (TODO #298).
#
# Every other check on Stern-F and Stern-Ring in this repo asserts COMPLETENESS
# (an honest transcript verifies) or SOUNDNESS-BY-TAMPER (a poked one does not),
# and neither can see either defect below.
#
# (a) WITNESS-WEIGHT BINDING.  The b = 0 response must bind wt(e) = t.  Until
#     v8.0.0 the prover drew r weight-t and the verifier checked wt(sigma(r))
#     for b = 0 and wt(r) for b = 1 -- both the prover's own BLINDING value --
#     so nothing bound wt(e) and the statement proved was only "I know some
#     preimage of s under H".  H is n/2 x n, so a preimage is one Gaussian
#     elimination away from the PUBLIC key: universal forgery with no secret.
#     This case builds that forgery from (seed, syndrome) alone and asserts the
#     verifier rejects it.  The honest signature is checked FIRST as an accept
#     control, because a verifier that rejected everything would otherwise
#     score the forgery case perfectly.
#
# (b) COMMITMENT DISTINCTNESS.  No commitment value may repeat across the
#     member-rounds of one ring signature.  That is TODO #297's defect -- the
#     constant b = 0 dummy c0 -- stated as an invariant rather than as a
#     cross-port comparison, so it is catchable in ONE port instead of by
#     reading four side by side, which is the whole point of #298.
#
# NOT tested here, deliberately: that a simulated b = 0 pair has the same
# wt(respA ^ respB) as a real one.  Since v8.0.0 the VERIFIER checks exactly
# that, so a simulator regression makes the signature fail to verify and the
# existing round-trip cases already catch it.  A case asserting a property the
# verifier enforces would pass vacuously.
# ---------------------------------------------------------------------------

def _stern_solve_syndrome(H_rows, syndrome, n, avoid_weight=-1):
    """Any e' with H.e'^T == syndrome, by Gaussian elimination over GF(2).
    Uses only PUBLIC data.  Free variables are left at zero, so the result
    USUALLY lands near weight n/4 rather than t -- and the exception is the
    whole reason avoid_weight exists (TODO #310).  When all t of the true
    error's positions happen to fall in pivot columns, the free-variables-zero
    solution IS the true error: weight exactly t, and a caller asserting "the
    verifier rejects a wrong-weight witness" would be asserting it of the
    GENUINE one.  That is not rare -- it is ~2^-t, one run in 16 at the
    n = 64, t = 4 these tests use, and it went red in CI.
    avoid_weight XORs KERNEL basis vectors into the solution until its weight
    differs.  A kernel vector preserves H.e'^T exactly, so the caller's
    syndrome-matches control still holds, and the off-weight witness is
    CONSTRUCTED rather than hoped for -- deterministic given the key, with no
    threshold and no retry."""
    aug = [[H_rows[i], (syndrome >> i) & 1] for i in range(len(H_rows))]
    pivots = []
    row = 0
    for col in range(n - 1, -1, -1):
        sel = None
        for k in range(row, len(aug)):
            if (aug[k][0] >> col) & 1:
                sel = k
                break
        if sel is None:
            continue
        aug[row], aug[sel] = aug[sel], aug[row]
        for k in range(len(aug)):
            if k != row and ((aug[k][0] >> col) & 1):
                aug[k][0] ^= aug[row][0]
                aug[k][1] ^= aug[row][1]
        pivots.append((col, row))
        row += 1
    e = 0
    for col, k in pivots:
        if aug[k][1]:
            e |= 1 << col
    if avoid_weight >= 0 and bin(e).count('1') == avoid_weight:
        pivot_cols = {col for col, _ in pivots}
        for c in range(n):
            if c in pivot_cols:
                continue
            v = 1 << c
            for col, k in pivots:
                if (aug[k][0] >> c) & 1:
                    v |= 1 << col
            e ^= v          # syndrome-preserving: H.v^T == 0
            if bin(e).count('1') != avoid_weight:
                break
        else:
            raise AssertionError(
                "no kernel vector moved the solution off weight "
                f"{avoid_weight}")
    return e


# ---------------------------------------------------------------------------
# Security test [55]: HPKE-RNL-KEM (TODO #458).
#
# #455 shipped the KEM with KAT replay pins and CLI tests but no numbered test,
# so a regression in one port's SUITE code was visible only through the CLI.
# EXACT, NOT SAMPLED: three fixed-seed cases, the seeds a byte formula every
# port computes identically, so all four test the same instances and no
# assertion carries a failure rate a correct implementation can hit (the
# decryption-failure rate is < 2^-307, and these instances are known to
# decapsulate).  Per case:
#
#   round trip         decap(sk, ct) == K
#   z ignored          the SAME d with a different rejection seed z' still
#                      decapsulates ct to K -- the success path never reads z
#   rejection differs  ct with one byte flipped decapsulates to K1 != K
#   ... deterministic  decapsulating it again gives K1
#   ... z-dependent    under z' it gives a key != K1: the implicit-rejection
#                      path was taken (KDF(z, H(ct))), not the success path
#   wrong key          a different d decapsulates ct to a key != K
#
# The flipped byte is in u, in v, and the last byte across the three cases;
# both fields pack exactly (10 x 1024 and 3 x 256 bits), so every flip moves a
# coefficient.  Calls the SUITE, as [52]-[54] do.
# ---------------------------------------------------------------------------

def _rnl_kem_case_seeds(c):
    f = lambda off: bytes((c * 37 + j + off) & 0xFF for j in range(32))
    return f(0), f(64), f(128), f(192)          # d, z, m, d_other


def test_rnl_kem():
    print("[55] HPKE-RNL-KEM round trip + implicit rejection + wrong key  [PQC]")
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_rkem", _p)
        suite = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(suite)
    except Exception as e:                      # noqa: BLE001 - reported, not raised
        print(f"    suite not importable: {type(e).__name__}  [FAIL]\n")
        return
    cases = 3
    ubytes = suite.RNL_KEM_PKBYTES - suite.RNL_KEM_SEEDBYTES
    flips = (0, ubytes + 20, suite.RNL_KEM_CTBYTES - 1)
    n_rt = n_zi = n_rd = n_rdet = n_rz = n_wk = 0
    for c in range(cases):
        d, z, m, d_other = _rnl_kem_case_seeds(c)
        z2 = bytes(b ^ 0xFF for b in z)
        pk, sk = suite.rnl_kem_keygen(d, z)
        _pk_o, sk_other = suite.rnl_kem_keygen(d_other, z)
        sk_z2 = d + z2
        ct, K = suite.rnl_kem_encap(pk, m)
        bad = bytearray(ct)
        bad[flips[c]] ^= 0x01
        bad = bytes(bad)
        K1 = suite.rnl_kem_decap(sk, bad)
        n_rt += suite.rnl_kem_decap(sk, ct) == K
        n_zi += suite.rnl_kem_decap(sk_z2, ct) == K
        n_rd += K1 != K
        n_rdet += suite.rnl_kem_decap(sk, bad) == K1
        n_rz += suite.rnl_kem_decap(sk_z2, bad) != K1
        n_wk += suite.rnl_kem_decap(sk_other, ct) != K
    ok = all(x == cases for x in (n_rt, n_zi, n_rd, n_rdet, n_rz, n_wk))
    print(f"    cases={cases}  round-trip={n_rt}/{cases}  z-ignored-on-success={n_zi}/{cases}")
    print(f"    rejection: differs={n_rd}/{cases}  deterministic={n_rdet}/{cases}  "
          f"z-dependent={n_rz}/{cases}  wrong-key differs={n_wk}/{cases}  "
          f"[{'PASS' if ok else 'FAIL'}]")
    print()


def _gf2_rank(rows):
    """Rank over GF(2) of integers read as bit vectors."""
    piv, r = {}, 0
    for v in rows:
        while v:
            h = v.bit_length() - 1
            if h not in piv:
                piv[h] = v
                r += 1
                break
            v ^= piv[h]
    return r


def test_hske_otp():
    # TODO #444.  Exact, not sampled: the key map T_i is read off column by
    # column as E(P = 0, K = e_j), and its rank decides the leak (Theorem 4.1).
    print("[56] HSKE-OTP odd step split: full-rank key map + one-time caveat  [SECURITY]")
    try:
        import importlib.util as _ilu
        _p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src/python/herradura_suite.py")
        _sp = _ilu.spec_from_file_location("_hsuite_otp", _p)
        suite = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(suite)
    except Exception as e:                      # noqa: BLE001 - reported, not raised
        print(f"    suite not importable: {type(e).__name__}  [FAIL]\n")
        return
    n = 256
    BA, zero = suite.BitArray, suite.BitArray(256, 0)
    rank_otp = _gf2_rank([suite.hske_otp_encrypt(zero, BA(n, 1 << j)).uint for j in range(n)])
    # The control: hske's own split, where the same measurement must SEE the leak.
    rank_hske = _gf2_rank([suite.fscx_revolve(zero, BA(n, 1 << j), n // 4).uint
                           for j in range(n)])
    cases = 3
    n_rt = n_2tp = 0
    for c in range(cases):
        f = lambda off: BA(n, int.from_bytes(bytes((c * 37 + j + off) & 0xFF
                                                   for j in range(32)), 'big'))
        P, K, P2 = f(0), f(64), f(128)
        E, E2 = suite.hske_otp_encrypt(P, K), suite.hske_otp_encrypt(P2, K)
        n_rt += suite.hske_otp_decrypt(E, K).uint == P.uint
        # Two ciphertexts under one key: P1 XOR P2 with no key material.
        n_2tp += suite.hske_otp_decrypt(BA(n, E.uint ^ E2.uint), zero).uint == P.uint ^ P2.uint
    ok = rank_otp == n and rank_hske == 130 and n_rt == cases and n_2tp == cases
    print(f"    key-map rank: hske-otp={rank_otp}/256 (256 means no leak)  control hske={rank_hske} "
          f"(130 means a 126-bit leak)")
    print(f"    cases={cases}  round-trip={n_rt}/{cases}  key-reuse leaks P1^P2={n_2tp}/{cases}  "
          f"[{'PASS' if ok else 'FAIL'}]")
    print()


def test_stern_witness_binding():
    print("[53] Stern-F witness binding + ring commitment distinctness  [SECURITY]")
    n = 64
    n_rows = n // 2
    t = max(2, n // 16)
    rounds = 12

    # (a) accept control, then the linear-algebra forgery.
    # ITS OWN ROUND COUNT (TODO #310), for CLAUDE.md's standing reason: the
    # verifier binds wt(e) only on b = 0 rounds, so a wrong-weight witness
    # survives whenever the challenge string happens to contain none of them --
    # (2/3)^rounds, which is 0.77% at the rounds = 12 the ring half uses, i.e.
    # one run in 130.  Measured: 3 acceptances in 400 trials, and all 3 were
    # exactly the 3 no-b=0 challenge strings.  At 64 it is 5.4e-12
    # ((2/3)^64; a hand-computed 5.5e-11 stood here and in the other three
    # ports until TODO #319 derived it -- wrong in the CONSERVATIVE direction,
    # which is why no check and no flake could ever have caught it).
    forge_rounds = 64
    seed, e_int, syn = stern_f_keygen(n)
    H_rows = [_stern_matrix_row(seed.uint, i, n).uint for i in range(n_rows)]
    msg = BitArray.random(n)
    honest = hpks_stern_f_sign(msg, e_int, seed, syn, n, forge_rounds)
    honest_ok = hpks_stern_f_verify(msg, honest, seed, syn, n)

    e_forged = _stern_solve_syndrome(H_rows, syn, n, avoid_weight=t)
    solved = _stern_syndrome(seed.uint, e_forged, n, n_rows) == syn
    off_weight = bin(e_forged).count('1') != t
    forged = hpks_stern_f_sign(msg, e_forged, seed, syn, n, forge_rounds)
    forged_ok = hpks_stern_f_verify(msg, forged, seed, syn, n)

    # (b) commitment distinctness over one ring signature
    k = 3
    ring_keys = []
    ring_es = []
    for _ in range(k):
        s_i, e_i, syn_i = stern_f_keygen(n)
        ring_keys.append((s_i, syn_i))
        ring_es.append(e_i)
    j = 1
    rmsg = os.urandom(32)
    rsig = hpks_stern_ring_sign_local(rmsg, ring_es[j], j, ring_keys, n, rounds)
    ring_ok = hpks_stern_ring_verify_local(rmsg, rsig, ring_keys, n, rounds)
    # TODO #415: the signature carries D and, per round, ONE unopened
    # commitment; all rounds + 1 must differ (fresh randomness every round).
    vlen = k * (n // 8) + (k + 7) // 8
    unopened, p = [rsig[:32]], 36                    # D, then the grinding counter (TODO #500)
    for b in _ring_challenges_local(_stern_grind_seed(rsig[:32], int.from_bytes(rsig[32:36], 'big')),
                                    rounds):
        unopened.append(rsig[p:p + 32])
        p += 96 + (2 * vlen if b == 0 else vlen)
    dups = len(unopened) - len(set(unopened))

    ok = (honest_ok and solved and off_weight and not forged_ok
          and ring_ok and dups == 0)
    print(f"    n={n} rounds={forge_rounds}  honest={honest_ok}  "
          f"forged-witness wt={bin(e_forged).count('1')} (t={t}) "
          f"syndrome-matches={solved}  forgery-accepted={forged_ok}")
    print(f"    ring k={k} verified={ring_ok}  repeated commitments="
          f"{dups}/{rounds + 1}  [{'PASS' if ok else 'FAIL'}]\n")


def bench_zkp_nl():
    n = 32; rounds = 16
    print(f"[43] ZKP-NL prove+verify throughput  (n={n}, rounds={rounds})  [PQC-EXT]")
    A, B, y = _zkp_nl_keygen(n)
    def fn():
        proof = _zkp_nl_prove(A, B, y, n, rounds, ZKP_MSG)
        _zkp_nl_verify(B, y, n, rounds, ZKP_MSG, proof)
    _bench(f"n={n:2d}  rounds={rounds}  prove+verify", fn)
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_SHARD_DEFAULT = 10   # seconds, for a function _SHARD_COST does not know yet


def _parse_shard(text):
    m = re.fullmatch(r"(\d+)/(\d+)", text)
    if not m or not 1 <= int(m.group(1)) <= int(m.group(2)):
        raise argparse.ArgumentTypeError(f"expected K/N with 1 <= K <= N, got {text!r}")
    return int(m.group(1)), int(m.group(2))


def _shard_of(fns, cost, k, n):
    """Shard k of n: a longest-first greedy over cost, ties broken by name, so
    every runner computes the same partition (TODO #392)."""
    c = lambda f: cost.get(f.__name__, _SHARD_DEFAULT)
    shards, loads = [[] for _ in range(n)], [0] * n
    for f in sorted(fns, key=lambda f: (-c(f), f.__name__)):
        i = min(range(n), key=lambda j: (loads[j], j))
        shards[i].append(f)
        loads[i] += c(f)
    return shards[k - 1]


if __name__ == '__main__':
    # --- Arg parsing (CLI overrides env vars) ---
    parser = argparse.ArgumentParser(
        description="Herradura KEx — Security & Performance Tests (Python)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Env vars: HTEST_ROUNDS=N  HTEST_TIME=T  (CLI flags override env)")
    parser.add_argument('-r', '--rounds', type=int, default=0,
                        metavar='N', help='max iterations per security test (default: test-specific)')
    parser.add_argument('-t', '--time', type=float, default=0.0,
                        metavar='T', dest='time_limit',
                        help='benchmark duration and per-test time cap in seconds')
    parser.add_argument('--shard', type=_parse_shard, default=(1, 1),
                        metavar='K/N', help='run only shard K of N of the test '
                        'functions (TODO #392); default 1/1, everything')
    args = parser.parse_args()

    # env var fallbacks (only if CLI not set)
    _env_r = os.environ.get('HTEST_ROUNDS', '')
    _env_t = os.environ.get('HTEST_TIME', '')
    if args.rounds == 0 and _env_r.isdigit() and int(_env_r) > 0:
        args.rounds = int(_env_r)
    if args.time_limit == 0.0 and _env_t:
        try:
            args.time_limit = float(_env_t)
        except ValueError:
            pass

    # apply to module-level globals (module-level code; no 'global' keyword needed)
    if args.rounds > 0:
        g_rounds = args.rounds
    if args.time_limit > 0:
        g_bench_sec  = args.time_limit
        g_time_limit = args.time_limit

    print("=== Herradura KEx \u2014 Security & Performance Tests (Python) ===")
    if g_rounds > 0 or g_time_limit > 0:
        parts = []
        if g_rounds > 0:     parts.append(f"rounds={g_rounds}")
        if g_time_limit > 0: parts.append(f"time_limit={g_time_limit:.2f}s")
        print(f"    Config: {', '.join(parts)}")
    # Which _rnl_poly_mul path is live?  numpy is not a declared dependency and
    # the CI image may or may not carry it, so the run has to say so itself —
    # otherwise the logs cannot tell a 5x-slower ring from a 5x-slower host
    # (TODO #225).  RNL_SIZES is printed alongside because it is the ring the
    # tests actually exercise, which is NOT the suite's deployed RNLN.
    print(f"    Ring:   _rnl_poly_mul={'numpy NTT' if _NUMPY else 'pure-Python NTT'}"
          f", RNL_SIZES={RNL_SIZES}")
    print()

    # The run list, in order: a string is a section header, a function a test
    # or benchmark.  `--shard K/N` (TODO #392) runs a partition of the
    # functions, computed by _shard_of below; headers print when their section
    # has a function in the shard.
    _RUN = [
        "--- Security Tests: Classical Protocols ---\n",
        test_hkex_gf_correctness,
        test_avalanche,
        test_orbit_period,
        test_bit_frequency,
        test_hkex_gf_key_sensitivity,
        test_hkex_gf_eve_resistance,
        test_hpks_schnorr_correctness,
        test_hpks_schnorr_eve_resistance,
        test_hpke_roundtrip,

        "--- Security Tests: PQC Extension (NL-FSCX + HKEX-RNL) ---\n",
        test_nl_fscx_v1_nonlinearity,
        test_nl_fscx_v2_bijective_inverse,
        test_hske_nl_a1_correctness,
        test_hske_nl_a2_correctness,
        test_hkex_rnl_correctness,
        test_hpks_nl_correctness,
        test_hpke_nl_correctness,

        "--- Security Tests: Code-Based PQC (Stern-F) ---\n",
        test_hpks_stern_f_correctness,
        test_hpke_stern_f_correctness,

        "--- Security Tests: Hash (HFSCX-256) ---\n",
        test_hfscx_256,

        "--- Security Tests: Code-Based PQC (Ring Signatures) ---\n",
        test_hpks_stern_ring_correctness,

        "--- Security Tests: ZKP (Ring-LWR Sigma + NL-FSCX ZKBoo) ---\n",
        test_zkp_rnl_correctness,
        test_zkp_nl_correctness,

        "--- Security Tests: FPE / Tweakable / Accumulator (78.A/B/J) ---\n",
        test_fpe_correctness,
        test_twk_correctness,
        test_accumulator_correctness,

        "--- Security Tests: Masking / Ratchet (78.H/C) ---\n",
        test_masked_hske,
        test_ratchet_forward_secrecy,
        test_hske_nl_aead,
        test_hdrbg,
        test_wots_xmss,
        test_hpkst,

        "--- Performance Benchmarks ---\n",
        bench_fscx,
        bench_hkex_gf_pow,
        bench_hkex_handshake,
        bench_hske_roundtrip,
        bench_hpke_roundtrip,
        bench_nl_fscx_revolve,
        bench_hske_nl_a1_roundtrip,
        bench_hske_nl_a2_roundtrip,
        bench_hkex_rnl_handshake,
        bench_hpks_stern_f,
        bench_zkp_rnl,
        bench_zkp_nl,
        bench_qcmdpc_kem,

        # Security test [44] appended after benchmarks to preserve [32]-[43] numbering.
        "--- Security Test [44]: HCRED hybrid credential ---\n",
        test_hcred,

        # Security test [45] appended after [44] to avoid renumbering (TODO #131).
        test_weak_key_rejection,
        test_fpe_twk_domain_separation,
        test_nl_fscx_v3,
        test_nl_fscx_v3_consumers,
        test_rnl_m_blind_guard,
        test_hcred_kkw,
        test_qcmdpc_weak_key_screen,
        test_qcprf_seed_expansion,
        test_stern_witness_binding,
        test_rnl_kem,
        test_hske_otp,
    ]
    # Seconds per function at -t 2.0, measured on an aarch64 SBC (CI runners
    # are about 1.6x faster; only the ratios matter).  A stale figure only
    # unbalances the shards.  A function missing here costs _SHARD_DEFAULT and
    # still runs; an entry naming no function in _RUN is an error.
    _SHARD_COST = {
        "test_hkex_gf_correctness": 13, "test_avalanche": 5, "test_orbit_period": 1,
        "test_bit_frequency": 1, "test_hkex_gf_key_sensitivity": 11,
        "test_hkex_gf_eve_resistance": 11, "test_hpks_schnorr_correctness": 13,
        "test_hpks_schnorr_eve_resistance": 13, "test_hpke_roundtrip": 13,
        "test_nl_fscx_v1_nonlinearity": 5, "test_nl_fscx_v2_bijective_inverse": 9,
        "test_hske_nl_a1_correctness": 4, "test_hske_nl_a2_correctness": 3,
        "test_hkex_rnl_correctness": 3, "test_hpks_nl_correctness": 15,
        "test_hpke_nl_correctness": 16, "test_hpks_stern_f_correctness": 30,
        "test_hpke_stern_f_correctness": 45, "test_hfscx_256": 6,
        "test_hpks_stern_ring_correctness": 3, "test_zkp_rnl_correctness": 9,
        "test_zkp_nl_correctness": 67, "test_fpe_correctness": 6,
        "test_twk_correctness": 6, "test_accumulator_correctness": 6,
        "test_masked_hske": 1, "test_ratchet_forward_secrecy": 1,
        "test_hske_nl_aead": 29, "test_hdrbg": 3, "test_wots_xmss": 45, "test_hpkst": 2,
        "bench_fscx": 8, "bench_hkex_gf_pow": 9, "bench_hkex_handshake": 9,
        "bench_hske_roundtrip": 8, "bench_hpke_roundtrip": 9,
        "bench_nl_fscx_revolve": 17, "bench_hske_nl_a1_roundtrip": 8,
        "bench_hske_nl_a2_roundtrip": 9, "bench_hkex_rnl_handshake": 9,
        "bench_hpks_stern_f": 156, "bench_zkp_rnl": 6, "bench_zkp_nl": 73,
        "bench_qcmdpc_kem": 9, "test_hcred": 33, "test_weak_key_rejection": 15,
        "test_fpe_twk_domain_separation": 3, "test_nl_fscx_v3": 6,
        "test_nl_fscx_v3_consumers": 3, "test_rnl_m_blind_guard": 1,
        "test_hcred_kkw": 11, "test_qcmdpc_weak_key_screen": 1,
        "test_qcprf_seed_expansion": 1, "test_stern_witness_binding": 56,
        "test_rnl_kem": 12, "test_hske_otp": 1,
    }
    _run_fns = [x for x in _RUN if callable(x)]
    _stale = sorted(set(_SHARD_COST) - {f.__name__ for f in _run_fns})
    if _stale:
        _emit("*** FAILED: _SHARD_COST names no function in _RUN: %s ***"
              % ", ".join(_stale))
        sys.exit(2)
    _mine = {f.__name__ for f in _shard_of(_run_fns, _SHARD_COST, *args.shard)}
    if args.shard[1] > 1:
        print(f"--- Shard {args.shard[0]}/{args.shard[1]}: {len(_mine)} of "
              f"{len(_run_fns)} test functions ---\n")
    _header = None
    for _x in _RUN:
        if not callable(_x):
            _header = _x
            continue
        if _x.__name__ not in _mine:
            continue
        if _header is not None:
            print(_header)
            _header = None
        _x()

    # Cap accounting (TODO #225) — say what -t actually did, so a future ring or
    # parameter change can be told from a slower host by reading the log.
    if g_time_limit > 0 and _cap_sites_total:
        print(f"--- Time cap: -t {g_time_limit:.2f}s reached {_cap_sites_total} capped "
              f"call sites; truncated {_cap_sites_cut}, "
              f"{_cap_sites_short} requested fewer than {_TRANGE_POLL} iterations and "
              f"were polled every iteration, {_cap_sites_short_cut} of them truncated ---")

    # Failure gate (TODO #233).  Exit non-zero if any check reported [FAIL],
    # so that `native-python` can actually fail.  There is no allow-list: the
    # C harness's banner used to describe [4] "Bit-frequency bias" as an
    # "expected FAIL", but [4] passes in all three languages (FSCX(A,B) over
    # random A is bit-balanced; what is not PRF-like about FSCX is its
    # 3-bits-per-flip diffusion, which is test [2]'s job).  That banner line
    # has been corrected rather than encoded here as an exemption.
    if g_failures:
        _emit(f"\n*** FAILED: {g_failures} check(s) reported [FAIL] ***")
        for line in g_fail_lines:
            _emit(f"    {line}")
        sys.exit(1)
    _emit("\n*** OK: no check reported [FAIL] ***")
